"""Exercise the release gate and the workflow that wires it to publication."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
JOBS = WORKFLOW["jobs"]
SCRIPT = ROOT / ".github/scripts/required_checks.py"
REQUIRED = set(JOBS["required-checks"]["needs"])


def dependencies(job):
    needs = JOBS[job].get("needs", [])
    return [needs] if isinstance(needs, str) else needs


def gate(results):
    return subprocess.run(
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=5,
        env={**os.environ, "REQUIRED_RESULTS": json.dumps(results)},
    )


def results():
    return {name: {"result": "success"} for name in REQUIRED}


def test_gate_covers_every_normal_check_and_protects_release_chain():
    release = {"push", "deploy-staging", "promote-latest", "promotion-held", "rollback", "notify", "required-checks"}
    assert REQUIRED == set(JOBS) - release
    assert dependencies("push") == ["required-checks"]
    assert dependencies("deploy-staging") == ["push"]
    assert set(dependencies("promote-latest")) == {"push", "deploy-staging"}
    assert JOBS["required-checks"]["if"] == "always() && github.event_name != 'workflow_dispatch'"
    step = JOBS["required-checks"]["steps"][-1]
    assert step["env"] == {"REQUIRED_RESULTS": "${{ toJSON(needs) }}"}
    assert step["run"] == "python .github/scripts/required_checks.py"
    assert gate(results()).returncode == 0


@pytest.mark.parametrize("name", sorted(REQUIRED))
@pytest.mark.parametrize("state", ["failure", "cancelled", "skipped", "", "unknown"])
def test_any_incomplete_required_job_blocks_publication_and_promotion(name, state):
    statuses = results()
    statuses[name]["result"] = state
    outcome = gate(statuses)
    assert outcome.returncode == 1
    # Actions applies success() implicitly to release jobs. Follow the real
    # dependency edges: a failed gate skips publication and all descendants.
    completed = {"required-checks": "failure"}
    for job in ("push", "deploy-staging", "promote-latest"):
        assert "always()" not in JOBS[job]["if"]
        completed[job] = "skipped" if any(
            completed[parent] != "success" for parent in dependencies(job)
        ) else "success"
    assert completed["promote-latest"] == "skipped"


@pytest.mark.parametrize("payload", [None, [], {}, {"untrusted": {"result": "success"}}])
def test_missing_or_malformed_job_results_fail_closed(payload):
    assert gate(payload).returncode == 1


def test_extra_and_missing_results_cannot_pass():
    payload = results()
    payload.pop("attack-sim-test")
    assert gate(payload).returncode == 1
    payload = results()
    payload["unexpected"] = {"result": "success"}
    assert gate(payload).returncode == 1


def test_summary_excludes_untrusted_result_text(tmp_path):
    payload = results()
    payload["sast"] = {"result": "private-credential"}
    summary = tmp_path / "summary"
    outcome = subprocess.run(
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=5,
        env={**os.environ, "REQUIRED_RESULTS": json.dumps(payload), "GITHUB_STEP_SUMMARY": str(summary)},
    )
    assert outcome.returncode == 1
    assert "private-credential" not in summary.read_text() + outcome.stdout + outcome.stderr
    assert "| sast | missing or invalid |" in summary.read_text()


def test_triggers_and_manual_rollback_remain_separate():
    # PyYAML's YAML 1.1 loader treats the unquoted Actions key 'on' as True.
    triggers = WORKFLOW[True] if True in WORKFLOW else WORKFLOW["on"]
    assert set(triggers) == {"push", "pull_request", "workflow_dispatch"}
    for event in ("push", "pull_request"):
        assert triggers[event]["branches"] == ["main"]
        assert ".github/**" in triggers[event]["paths"]
        for component in ("range", "attack-sim", "detection-engine", "gap-detector",
                          "ai-copilot", "response-controller", "dashboard", "recovery", "tests"):
            assert component + "/**" in triggers[event]["paths"]
    for name in REQUIRED:
        assert JOBS[name]["if"] == "github.event_name != 'workflow_dispatch'"
    for name in ("push", "deploy-staging"):
        assert JOBS[name]["if"] == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    assert JOBS["promote-latest"]["if"].endswith("&& vars.BANTIS_PROMOTION_HOLD == ''")
    assert JOBS["promotion-held"]["if"].endswith("&& vars.BANTIS_PROMOTION_HOLD != ''")
    assert dependencies("rollback") == []
    assert JOBS["rollback"]["if"] == "github.event_name == 'workflow_dispatch' && inputs.rollback_sha != ''"
    assert triggers["workflow_dispatch"]["inputs"]["rollback_sha"]["required"] is False


def test_runtime_coverage_and_image_release_contract():
    assert set(JOBS["component-test"]["strategy"]["matrix"]["component"]) == {
        "detection-engine", "gap-detector", "ai-copilot", "response-controller",
    }
    manifests = JOBS["dependency-scan"]["strategy"]["matrix"]["requirements"]
    assert {str(path.relative_to(ROOT)) for path in ROOT.glob("*/requirements.txt")} <= set(manifests)
    assert "range/api/requirements.txt" in manifests
    scan = next(step["run"] for step in JOBS["sast"]["steps"] if step.get("name") == "Run Semgrep scan")
    for component in ("range", "attack-sim", "detection-engine", "gap-detector",
                      "ai-copilot", "response-controller", "dashboard", "recovery", "deploy"):
        assert component in scan.split()
    syntax = JOBS["dashboard-test"]["steps"][-3]["run"]
    assert "node --check dashboard/bantis_dashboard/static/engagements.js" in syntax
    assert "node --check dashboard/bantis_dashboard/static/app.js" in syntax
    assert "node --check dashboard/bantis_dashboard/static/walkthrough.js" in syntax
    assert set(JOBS["browser-test"]["strategy"]["matrix"]["mode"]) == {"token", "administrator"}
    browser = JOBS["browser-test"]["steps"][-1]["run"]
    assert "--admin-setup" in browser and "dashboard/scripts/browser_smoke.py" in browser
    assert "run_m2_baseline" not in browser and "export_sprint3" not in browser
    assert set(JOBS["platform-build"]["strategy"]["matrix"]["target"]) == {"detection", "copilot"}
    assert JOBS["platform-build"]["steps"][-1]["with"]["push"] is False
    publish = JOBS["push"]["steps"][-1]["with"]
    assert publish["context"] == "."
    assert publish["file"] == "range/api/Dockerfile"
    assert publish["push"] is True
    assert publish["tags"] == "ghcr.io/${{ env.IMAGE_NAME }}:${{ github.sha }}"


def test_artifacts_exclude_test_output_and_credentials(tmp_path):
    spec = importlib.util.spec_from_file_location("ci_report", ROOT / ".github/scripts/test_report.py")
    report = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(report)
    source = tmp_path / "raw.xml"
    source.write_text('<testsuites><testsuite><testcase name="private-token"><failure message="secret"/>'
                      '<system-out>credential</system-out></testcase><testcase><skipped/></testcase>'
                      '<testcase><error/></testcase><testcase/></testsuite></testsuites>')
    assert report.counts(source) == {"tests": 4, "failures": 1, "errors": 1, "skipped": 1}
    for job in JOBS.values():
        for step in job.get("steps", []):
            if step.get("uses", "").startswith("actions/upload-artifact@"):
                assert step["if"] == "always()"
                assert step["with"]["path"] == "${{ runner.temp }}/safe-results/counts.json"
                assert step["with"]["retention-days"] == 7
    for name in ("test", "attack-sim-test", "dashboard-test", "security-e2e", "component-test", "ci-contract"):
        uploads = [step for step in JOBS[name]["steps"]
                   if step.get("uses", "").startswith("actions/upload-artifact@")]
        assert len(uploads) == 1
        assert uploads[0]["with"]["name"].startswith(name + "-")


@pytest.mark.parametrize("state,expected", [
    ("success", "success"), ("failure", "failure"),
    ("cancelled", "failure"), ("skipped", "incomplete"),
])
def test_notification_reports_required_check_outcomes(tmp_path, state, expected):
    step = JOBS["notify"]["steps"][0]
    environment = {key: "success" for key in step["env"] if key.startswith("R_")}
    environment.update(R_REQUIRED=state, PROMOTION_HELD="false")
    output = tmp_path / "output"
    completed = subprocess.run(
        ["bash", "-e", "-c", step["run"]], capture_output=True, text=True, timeout=5,
        env={**os.environ, **environment, "GITHUB_OUTPUT": str(output)},
    )
    assert completed.returncode == 0
    assert f"status={expected}\n" in output.read_text()
    assert REQUIRED <= set(dependencies("notify"))

@pytest.mark.parametrize("content,expected", [(None, 0), ("<broken", 1)])
def test_report_handles_missing_and_malformed_xml_without_fake_counts(tmp_path, content, expected):
    source = tmp_path / "private-source.xml"
    output = tmp_path / "safe/counts.json"
    if content is not None:
        source.write_text(content)
    completed = subprocess.run(
        [sys.executable, str(ROOT / ".github/scripts/test_report.py"), str(source), str(output)],
        capture_output=True, text=True, timeout=5,
    )
    assert completed.returncode == expected
    assert not output.exists()
    assert "private-source" not in completed.stdout + completed.stderr
    assert "Traceback" not in completed.stdout + completed.stderr


def test_gap_integration_job_installs_the_detection_runtime():
    manifest = ROOT / "gap-detector/tests/requirements.txt"
    assert "-r ../../detection-engine/requirements.txt" in manifest.read_text().splitlines()
    install = next(step for step in JOBS["component-test"]["steps"]
                   if step.get("name") == "Install isolated component dependencies")
    assert install["working-directory"] == "${{ matrix.component }}"
    assert "-r tests/requirements.txt" in install["run"]


def test_range_image_build_loads_and_checks_the_producer_runtime():
    steps = JOBS['build']['steps']
    build = next(step for step in steps if step.get('name') == 'Build image (no push)')
    assert build['with']['context'] == '.'
    assert build['with']['file'] == 'range/api/Dockerfile'
    assert build['with']['load'] is True
    check = next(step for step in steps if step.get('name') == 'Verify producer runtime imports')
    assert 'docker run --rm bantis-range-api:${{ github.sha }}' in check['run']
    assert 'from app.logging_config import JSONFormatter; from event_delivery import Outbox' in check['run']
