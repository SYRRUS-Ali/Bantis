import json
from datetime import timedelta

import pytest

from gap_detector import cli, compliance
from gap_detector.api import create_app
from gap_detector.core import compare, read_history
from gap_detector.review_queue import ReviewQueue
from test_api import request
from test_suggester import NOW, event, report_for


def report(tmp_path, detected=(), late=()):
    report_for(tmp_path, *(event(name, event_id=name) for name in sorted(compliance.TECHNIQUES)))
    incidents = [{"incident_id": name, "correlated_event_ids": [name],
                  "created_at": (NOW - timedelta(seconds=1 if name in late else 200)).isoformat()}
                 for name in (*detected, *late)]
    return compare(read_history(tmp_path / "history.log"), incidents, now=NOW)


@pytest.mark.parametrize("detected,percentage", [
    ([], 0), (["malicious-dependency"], 33.33),
    (["malicious-dependency", "typosquatting"], 33.33),
    (["malicious-dependency", "leaked-secret"], 66.67),
    (["typosquatting", "leaked-secret", "compromised-ci-step"], 100),
])
def test_distinct_emitted_csf_outcomes_define_denominator(tmp_path, detected, percentage):
    result = compliance.compliance_coverage(report(tmp_path, detected))
    assert result["coverage_percentage"] == percentage
    assert result["total_controls"] == 3
    assert result["mapping_complete"] is True
    assert {item["csf_subcategory"] for item in result["controls"]} == {"ID.RA-09", "PR.DS-01", "PR.PS-01"}
    dependency = next(item for item in result["controls"] if item["csf_subcategory"] == "ID.RA-09")
    assert dependency["counts"]["gap"] == 2 - len(set(detected) & {"malicious-dependency", "typosquatting"})


def test_late_pending_invalid_and_unobserved_do_not_count(tmp_path):
    result = compliance.compliance_coverage(report(tmp_path, late=["typosquatting"]))
    assert result["coverage_percentage"] == 0
    assert sum(item["counts"]["late_detection"] for item in result["controls"]) == 1
    for status, age in [("error", 400), ("success", 0)]:
        item = event("typosquatting", status=status)
        item["timestamp"] = (NOW - timedelta(seconds=age)).isoformat()
        result = compliance.compliance_coverage(report_for(tmp_path, item))
        assert result["coverage_percentage"] == 0
        assert sum(control["observed"] for control in result["controls"]) == 1


def test_missing_mapping_does_not_inflate_percentage(tmp_path, monkeypatch):
    table = json.loads(compliance.MAPPING_PATH.read_text())
    del table["mappings"]["T1195.001"]
    path = tmp_path / "mapping.json"
    path.write_text(json.dumps(table))
    monkeypatch.setattr(compliance, "MAPPING_PATH", path)
    result = compliance.compliance_coverage(report(tmp_path, ["leaked-secret"]))
    assert result["coverage_percentage"] is None
    assert result["mapping_complete"] is False
    assert result["unmapped_mitre_techniques"] == ["T1195.001"]


def test_api_reads_current_report_and_retains_pending_endpoint(tmp_path):
    path = tmp_path / "gaps.json"
    queue = ReviewQueue(tmp_path / "queue.db")
    app = create_app(queue, path)
    assert request(app, "/coverage/compliance")["status"] == "503 Service Unavailable"
    path.write_text(json.dumps(report(tmp_path)))
    response = request(app, "/coverage/compliance")
    assert response["status"] == "200 OK"
    assert response["headers"]["Cache-Control"] == "no-store"
    assert response["body"]["coverage_percentage"] == 0
    assert response["body"]["observed_at"] == NOW.isoformat()
    path.write_text(json.dumps(report(tmp_path, ["typosquatting"])))
    assert request(app, "/coverage/compliance")["body"]["coverage_percentage"] == 33.33
    assert request(app)["body"] == {"items": []}
    assert request(app, "/coverage/compliance", "POST")["status"] == "405 Method Not Allowed"


def test_detection_before_event_emission_cannot_establish_coverage(tmp_path):
    saved = report(tmp_path, ["typosquatting"])
    run = next(item for item in saved["runs"] if item["scenario"] == "typosquatting")
    run["first_detected_at"] = (NOW - timedelta(seconds=500)).isoformat()
    with pytest.raises(ValueError, match="detection evidence"):
        compliance.compliance_coverage(saved)
    path = tmp_path / "gaps.json"
    path.write_text(json.dumps(saved))
    response = request(create_app(ReviewQueue(tmp_path / "queue.db"), path), "/coverage/compliance")
    assert response["status"] == "503 Service Unavailable"
    assert response["body"] == {"error": "Compliance coverage unavailable"}


@pytest.mark.parametrize("age", [400, 70])
def test_detection_at_emission_or_deadline_remains_valid(tmp_path, age):
    saved = report(tmp_path, ["typosquatting"])
    run = next(item for item in saved["runs"] if item["scenario"] == "typosquatting")
    run["first_detected_at"] = (NOW - timedelta(seconds=age)).isoformat()
    assert compliance.compliance_coverage(saved)["coverage_percentage"] == 33.33


@pytest.mark.parametrize("content", ["private malformed json", "[]", '{"complete":false}'])
def test_invalid_report_returns_unavailable_without_leaking(tmp_path, content):
    path = tmp_path / "gaps.json"
    path.write_text(content)
    response = request(create_app(ReviewQueue(tmp_path / "queue.db"), path), "/coverage/compliance")
    assert response["status"] == "503 Service Unavailable"
    assert response["body"] == {"error": "Compliance coverage unavailable"}


@pytest.mark.usefixtures("verified_delivery")
def test_cli_publishes_metric_without_changing_gap_exit_code(tmp_path, monkeypatch, capsys):
    report(tmp_path)
    monkeypatch.setattr(cli.IncidentClient, "incidents", lambda self: [])
    path = tmp_path / "gaps.json"
    assert cli.main(["--history", str(tmp_path / "history.log"), "--output", str(path)]) == 1
    saved = json.loads(path.read_text())
    assert saved["compliance_coverage"]["coverage_percentage"] == 0
    assert json.loads(capsys.readouterr().out)["compliance_coverage_percentage"] == 0

def test_report_health_distinguishes_configuration_and_invalid_data(tmp_path):
    queue = ReviewQueue(tmp_path / "queue.db")
    assert request(create_app(queue), "/health")["body"]["report"]["status"] == "unconfigured"
    path = tmp_path / "missing.json"
    app = create_app(queue, path)
    assert request(app, "/health")["body"]["report"]["status"] == "missing_or_unreadable"
    path.write_text("not JSON")
    assert request(app, "/health")["body"]["report"]["status"] == "invalid"
    assert not queue.path.exists()