from fastapi.testclient import TestClient

from app.main import app


def test_registry_failure_is_degraded_without_disabling_liveness(tmp_path, monkeypatch):
    monkeypatch.setenv("DETECTION_RULE_REVIEW_QUEUE", str(tmp_path / "missing"))
    client = TestClient(app)
    health = client.get("/health").json()
    assert health["status"] == "ok"
    assert health["readiness"] == "degraded"
    assert health["registry"]["status"] == "invalid_or_unreadable"
    assert client.get("/coverage").status_code == 503
    monkeypatch.delenv("DETECTION_RULE_REVIEW_QUEUE")
    assert client.get("/health").json()["registry"]["status"] == "unconfigured"


def test_nonfinite_scheduler_intervals_are_rejected(monkeypatch):
    import pytest
    from app.scheduler import interval_from_env
    for value in ("nan", "inf", "-inf"):
        monkeypatch.setenv("CORRELATION_INTERVAL_SECONDS", value)
        with pytest.raises(ValueError):
            interval_from_env()