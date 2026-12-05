import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from app.approved_rules import load_approved_rules
from app.correlation import correlate, run_correlation
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.event_models import EventORM
from app.incident_models import IncidentORM


def rule(scenario="malicious-dependency"):
    return {"rule_id": f"scenario-{scenario}-single-event-v1", "scenario": scenario,
            "mitre_technique": "T1195.001", "confidence": 0.7}


def event(event_id="dependency", scenario="malicious-dependency", **changes):
    now = datetime.now(timezone.utc)
    values = dict(event_id=event_id, timestamp=now, received_at=now, source="attack-sim",
                  event_type="attack_scenario_run", level="INFO", logger="test", message="test",
                  details={"scenario": scenario, "status": "success"})
    values.update(changes)
    return EventORM(**values)


def registry(tmp_path, monkeypatch, status="approved", payload=None):
    path = tmp_path / "rules.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE proposals (proposal_id TEXT, status TEXT)")
        db.execute("CREATE TABLE active_rules (rule_id TEXT, proposal_id TEXT, rule_json TEXT)")
        db.execute("INSERT INTO proposals VALUES ('proposal', ?)", (status,))
        db.execute("INSERT INTO active_rules VALUES ('rule', 'proposal', ?)",
                   (json.dumps(rule() if payload is None else payload),))
    monkeypatch.setenv("DETECTION_RULE_REVIEW_QUEUE", str(path))
    return path


def test_composite_hold_priority_and_burst_priority():
    dependency = event()
    now = dependency.received_at
    assert correlate([dependency], now=now, rules=[rule()]) == []
    fallback, = correlate([dependency], now=now + timedelta(seconds=300), rules=[rule()])
    assert fallback.pattern == "scenario-malicious-dependency"
    assert fallback.confidence == 0.7
    secret = event("secret", "leaked-secret", timestamp=now + timedelta(seconds=20))
    composite, = correlate([dependency, secret], now=now, rules=[rule(), rule("leaked-secret")])
    assert composite.pattern == "composite-dependency-secret"
    burst, = correlate([dependency, event("second")], rules=[rule()])
    assert burst.pattern == "same-source-burst"


def test_scheduled_approved_fallback_does_not_claim_a_growing_burst():
    first = event("first", "typosquatting")
    start = first.received_at
    active = [rule("typosquatting")]
    assert correlate([first], now=start, rules=active) == []
    second = event("second", "typosquatting", timestamp=start + timedelta(seconds=50),
                   received_at=start + timedelta(seconds=50))
    assert correlate([first, second], now=start + timedelta(seconds=60), rules=active) == []
    burst, = correlate([first, second], now=start + timedelta(seconds=110), rules=active)
    assert burst.pattern == "same-source-burst"
    assert set(burst.correlated_event_ids) == {"first", "second"}


def test_scheduled_isolated_approved_fallback_waits_for_burst_quiet_period():
    isolated = event("isolated", "typosquatting")
    start = isolated.received_at
    active = [rule("typosquatting")]
    assert correlate([isolated], now=start + timedelta(seconds=59), rules=active) == []
    incident, = correlate([isolated], now=start + timedelta(seconds=60), rules=active)
    assert incident.pattern == "scenario-typosquatting"


def test_approved_burst_priority_persists_across_scheduled_passes(tmp_path, monkeypatch):
    registry(tmp_path, monkeypatch, payload=rule("typosquatting"))
    engine = create_engine(f"sqlite:///{tmp_path / 'scheduled.db'}")
    Base.metadata.create_all(bind=engine)
    first = event("first", "typosquatting")
    start = first.received_at
    try:
        with Session(engine) as session:
            session.add(first)
            session.commit()
            assert run_correlation(session, now=start) == []
            session.add(event("second", "typosquatting", timestamp=start + timedelta(seconds=50),
                              received_at=start + timedelta(seconds=50)))
            session.commit()
            assert run_correlation(session, now=start + timedelta(seconds=60)) == []
            incident, = run_correlation(session, now=start + timedelta(seconds=110))
            assert incident.pattern == "same-source-burst"
        with Session(engine) as session:
            assert run_correlation(session, now=start + timedelta(seconds=120)) == []
            stored, = session.query(IncidentORM).all()
            assert set(stored.correlated_event_ids) == {"first", "second"}
    finally:
        engine.dispose()


@pytest.mark.parametrize("changes", [
    {"source": "api"}, {"event_type": "http_request"},
    {"details": {"scenario": "malicious-dependency", "status": "error"}},
    {"details": {"scenario": "malicious-dependency", "status": "other"}},
    {"details": {}},
])
def test_fallback_does_not_match_unrelated_or_invalid_outcomes(changes):
    assert correlate([event(**changes)], rules=[rule()]) == []


def test_registry_opt_in_and_failure_preserve_builtin_detection(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("DETECTION_RULE_REVIEW_QUEUE", raising=False)
    assert load_approved_rules() == []
    monkeypatch.setenv("DETECTION_RULE_REVIEW_QUEUE", str(tmp_path / "missing.db"))
    assert load_approved_rules() == []
    assert not (tmp_path / "missing.db").exists()
    assert "registry unavailable" in caplog.text
    assert correlate([event(), event("secret", "leaked-secret")])[0].pattern == "composite-dependency-secret"


@pytest.mark.parametrize("status", ["pending_review", "rejected", "approved"])
def test_registry_only_loads_approved_entries(tmp_path, monkeypatch, status):
    registry(tmp_path, monkeypatch, status)
    assert load_approved_rules() == ([rule()] if status == "approved" else [])


@pytest.mark.parametrize("payload", [{}, [], {**rule(), "confidence": float("nan")},
                                     {**rule(), "scenario": "unknown"}])
def test_invalid_registry_is_not_executed(tmp_path, monkeypatch, payload):
    registry(tmp_path, monkeypatch, payload=payload)
    assert load_approved_rules() == []


@pytest.mark.parametrize("status,severity", [("success", "high"), ("failure", "medium")])
def test_approved_incidents_persist_and_remain_deduplicated(tmp_path, monkeypatch, status, severity):
    registry(tmp_path, monkeypatch)
    engine = create_engine(f"sqlite:///{tmp_path / 'events.db'}")
    Base.metadata.create_all(bind=engine)
    with Session(engine) as session:
        session.add(event(details={"scenario": "malicious-dependency", "status": status}))
        session.commit()
        created, = run_correlation(session)
        assert created.pattern == "scenario-malicious-dependency"
        incident_id = created.incident_id
    with Session(engine) as session:
        assert run_correlation(session) == []
        stored, = session.query(IncidentORM).all()
        assert stored.incident_id == incident_id
        assert stored.correlated_event_ids == ["dependency"]
        assert stored.confidence == 0.7
        assert stored.severity == severity
    engine.dispose()