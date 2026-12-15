import json
import logging
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO_ROOT / "detection-engine"))
sys.path.insert(0, str(_REPO_ROOT / "attack-sim"))


@pytest.fixture
def real_scenarios(tmp_path, monkeypatch):
    monkeypatch.setenv("BANTIS_ENV", "range-local")

    import scenarios.leaked_secret as ls
    import scenarios.malicious_dependency as md

    requirements_file = tmp_path / "requirements.txt"
    requirements_file.write_text("fastapi==0.120.0\n")
    monkeypatch.setattr(md, "_REQUIREMENTS_FILE", requirements_file)

    real_run = subprocess.run

    def dispatched_fake_run(cmd, **kwargs):
        if cmd[0] == "docker":
            return SimpleNamespace(returncode=1, stdout="", stderr="no matching distribution")
        if cmd[0] == "git":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd[0] == "gitleaks":
            return SimpleNamespace(returncode=1, stdout="", stderr="leak:aws-access-token")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", dispatched_fake_run)

    real_mkdtemp = ls.tempfile.mkdtemp
    monkeypatch.setattr(ls.tempfile, "mkdtemp", lambda *a, **k: real_mkdtemp(*a, dir=str(tmp_path), **k))

    return md.MaliciousDependencyScenario(), ls.LeakedSecretScenario()


def test_real_dependency_and_secret_scenarios_form_one_composite_incident(
    detection_stack, real_scenarios, monkeypatch, drain_delivery
):
    monkeypatch.setenv("DETECTION_ENGINE_URL", detection_stack.url)

    from logging_config import configure_logging

    configure_logging()

    from app.correlation import run_correlation
    from app.event_models import EventORM

    dependency_scenario, secret_scenario = real_scenarios

    dependency_result = dependency_scenario.run()
    dependency_scenario.log_result(dependency_result)
    dependency_scenario.cleanup()

    secret_result = secret_scenario.run()
    secret_scenario.log_result(secret_result)
    secret_scenario.cleanup()
    drain_delivery()

    assert dependency_result.status.value == "failure"
    assert secret_result.status.value == "failure"

    from sqlalchemy.orm import Session

    with Session(detection_stack.engine) as session:
        stored = session.query(EventORM).all()
        assert len(stored) == 2
        stored_ids = {event.event_id for event in stored}

        incidents = run_correlation(session)

        assert len(incidents) == 1
        incident = incidents[0]
        assert incident.pattern == "composite-dependency-secret"
        assert incident.severity == "high"
        assert incident.confidence == 0.6
        assert set(incident.correlated_event_ids) == stored_ids


@pytest.mark.parametrize("remove_rule", [False, True], ids=["control", "missing-composite-rule"])
def test_removed_m3_rule_surfaces_gaps_and_replacement_proposals(
    detection_stack, real_scenarios, tmp_path, monkeypatch, remove_rule, drain_delivery
):
    from app import correlation
    from app.event_models import EventORM
    from app.incident_models import IncidentORM
    from logging_config import JSONFormatter, configure_logging
    from sqlalchemy.orm import Session

    monkeypatch.setenv("DETECTION_ENGINE_URL", detection_stack.url)
    monkeypatch.delenv("DETECTION_RULE_REVIEW_QUEUE", raising=False)
    configure_logging()
    history = tmp_path / "attack.log"
    handler = logging.FileHandler(history)
    handler.setFormatter(JSONFormatter())
    logging.getLogger().addHandler(handler)
    try:
        for scenario in real_scenarios:
            try:
                result = scenario.run()
                assert result.status.value == "failure"
                scenario.log_result(result)
            finally:
                scenario.cleanup()
    finally:
        logging.getLogger().removeHandler(handler)
        handler.close()

    drain_delivery()
    if remove_rule:
        # Remove only the composite rule for this process; restore it after the test.
        monkeypatch.setattr(correlation, "_find_composite_incidents", lambda events, claimed: [])

    with Session(detection_stack.engine) as session:
        stored = session.query(EventORM).all()
        assert len(stored) == 2, "Both producer events must reach M3 before judging coverage"
        event_ids = {event.event_id for event in stored}
        # A scheduled pass preserves the composite partner hold, preventing the
        # generic burst rule from masking the deliberately removed composite.
        from app.main import app
        from app.scheduler import CorrelationScheduler
        from sqlalchemy.orm import sessionmaker
        scheduler = CorrelationScheduler(1, session_factory=sessionmaker(bind=detection_stack.engine, expire_on_commit=False))
        incidents = scheduler.run_once()
        monkeypatch.setattr(app.state, 'scheduler', scheduler)
        monkeypatch.setattr(app.state, 'scheduler_interval', 1)
        assert len(incidents) == (0 if remove_rule else 1)
        if not remove_rule:
            assert incidents[0].pattern == "composite-dependency-secret"

    deadline = datetime.now(timezone.utc).isoformat()
    output = tmp_path / "gaps.json"
    command = [sys.executable, "-m", "gap_detector", "--history", str(history),
               "--detection-url", detection_stack.url, "--output", str(output),
               "--deadline", deadline]
    for _ in range(2):
        checked = subprocess.run(command, cwd=_REPO_ROOT / "gap-detector",
                                 capture_output=True, text=True, timeout=15)
        assert checked.returncode == (1 if remove_rule else 0), checked.stderr
        report = json.loads(output.read_text())
        assert report["complete"] is True
        assert report["counts"] == {"detected": 0 if remove_rule else 2,
                                    "gap": 2 if remove_rule else 0,
                                    "late_detection": 0, "pending": 0, "invalid": 0}
        assert {run["event_id"] for run in report["runs"]} == event_ids

    monkeypatch.syspath_prepend(str(_REPO_ROOT / "gap-detector"))
    from gap_detector.review_queue import ReviewQueue, queue_path
    from gap_detector.suggester import matches_draft

    drafts = report["rule_suggestions"]["drafts"]
    proposals = ReviewQueue(queue_path(output)).list(status=None)
    assert len(drafts) == len(proposals) == (2 if remove_rule else 0)
    drain_delivery()
    if remove_rule:
        assert {draft["scenario"] for draft in drafts} == {scenario.name for scenario in real_scenarios}
        assert {gap for draft in drafts for gap in draft["evidence"]["gap_ids"]} == {
            f"gap:{event_id}" for event_id in event_ids
        }
        events = [json.loads(line) for line in history.read_text().splitlines()]
        for draft in drafts:
            assert any(matches_draft(draft, event) for event in events)
        for proposal in proposals:
            assert proposal["status"] == "pending_review"
            assert proposal["draft"]["enabled"] is False
            assert proposal["active_rule"] is None
    with Session(detection_stack.engine) as session:
        assert session.query(IncidentORM).count() == (0 if remove_rule else 1)