import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.approved_rules import M2_SCENARIOS, _TECHNIQUES
from app.main import app


def test_default_coverage_separates_conditional_rules(monkeypatch):
    monkeypatch.delenv("DETECTION_RULE_REVIEW_QUEUE", raising=False)
    response = TestClient(app).get("/coverage")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["basis"] == "active-standalone-rules"
    assert data["total_scenarios"] == 4
    assert data["covered_scenarios"] == data["coverage_percentage"] == 0
    assert [item["scenario"] for item in data["scenarios"]] == list(M2_SCENARIOS)
    for item in data["scenarios"]:
        assert item["covered"] is False
        assert item["active_rule_ids"] == []
        assert "same-source-burst" in item["conditional_patterns"]
        assert ("composite-dependency-secret" in item["conditional_patterns"]) == (
            item["scenario"] in {"malicious-dependency", "leaked-secret"}
        )


@pytest.mark.parametrize("count", range(5))
def test_live_registry_changes_update_percentage(tmp_path, monkeypatch, count):
    path = tmp_path / "review.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE proposals (proposal_id TEXT, status TEXT)")
        db.execute("CREATE TABLE active_rules (rule_id TEXT, proposal_id TEXT, rule_json TEXT)")
        for index, scenario in enumerate(M2_SCENARIOS):
            payload = {"rule_id": f"scenario-{scenario}-single-event-v1", "scenario": scenario,
                       "mitre_technique": _TECHNIQUES[scenario], "confidence": 0.65}
            status = "approved" if index < count else "pending_review"
            db.execute("INSERT INTO proposals VALUES (?, ?)", (scenario, status))
            db.execute("INSERT INTO active_rules VALUES (?, ?, ?)",
                       (payload["rule_id"], scenario, json.dumps(payload)))
    monkeypatch.setenv("DETECTION_RULE_REVIEW_QUEUE", str(path))
    client = TestClient(app)
    data = client.get("/coverage").json()
    assert data["covered_scenarios"] == count
    assert data["coverage_percentage"] == count * 25
    assert sum(item["covered"] for item in data["scenarios"]) == count
    with sqlite3.connect(path) as db:
        db.execute("UPDATE proposals SET status = 'rejected'")
    assert client.get("/coverage").json()["coverage_percentage"] == 0


def test_unavailable_registry_does_not_claim_coverage(tmp_path, monkeypatch):
    path = tmp_path / "missing.db"
    monkeypatch.setenv("DETECTION_RULE_REVIEW_QUEUE", str(path))
    assert TestClient(app).get("/coverage").json()["covered_scenarios"] == 0
    assert not path.exists()