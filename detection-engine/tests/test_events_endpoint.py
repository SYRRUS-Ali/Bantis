import pytest

_VALID_EVENT = {
    "timestamp": "2026-09-24T12:00:00Z",
    "level": "INFO",
    "logger": "attack_sim",
    "source": "attack-sim",
    "event_type": "attack_scenario_run",
    "event_id": "11111111-1111-1111-1111-111111111111",
    "message": "no-op scenario executed",
    "details": {"scenario": "noop", "mitre_technique": "N/A", "status": "success"},
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")

    from fastapi.testclient import TestClient

    from app.db import Base, engine
    from app.main import app

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestClient(app) as test_client:
        yield test_client


def test_ingest_event_stores_it_and_returns_201(client):
    response = client.post("/events", json=_VALID_EVENT)

    assert response.status_code == 201
    body = response.json()
    assert body["event_id"] == _VALID_EVENT["event_id"]
    assert body["source"] == "attack-sim"
    assert body["details"] == _VALID_EVENT["details"]
    assert "received_at" in body


def test_ingest_conflicting_event_id_preserves_the_existing_record(client):
    client.post("/events", json=_VALID_EVENT)

    duplicate = dict(_VALID_EVENT, message="a different message, same event_id")
    response = client.post("/events", json=duplicate)

    assert response.status_code == 409
    original = client.get("/events").json()["items"][0]
    assert original["event_id"] == _VALID_EVENT["event_id"]


def test_ingest_event_missing_a_required_field_returns_422(client):
    incomplete = dict(_VALID_EVENT)
    del incomplete["source"]

    response = client.post("/events", json=incomplete)

    assert response.status_code == 422


def test_ingest_event_defaults_details_to_an_empty_dict(client):
    event = dict(_VALID_EVENT)
    del event["details"]

    response = client.post("/events", json=event)

    assert response.status_code == 201
    assert response.json()["details"] == {}


def test_health_check(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.parametrize("field", ["level", "logger", "source", "event_type", "event_id"])
def test_ingest_event_rejects_an_empty_identifier_field(client, field):
    event = dict(_VALID_EVENT, **{field: ""})

    response = client.post("/events", json=event)

    assert response.status_code == 422


def test_ingest_event_rejects_an_unknown_log_level(client):
    event = dict(_VALID_EVENT, level="BANANA")

    response = client.post("/events", json=event)

    assert response.status_code == 422


@pytest.mark.parametrize("level", ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"])
def test_ingest_event_accepts_every_real_log_level(client, level):
    event = dict(_VALID_EVENT, event_id=f"level-check-{level}", level=level)

    response = client.post("/events", json=event)

    assert response.status_code == 201

def test_a_timestamp_with_an_offset_is_stored_and_served_as_utc(client):
    event = dict(_VALID_EVENT, timestamp="2026-09-24T15:00:30+03:00")

    body = client.post("/events", json=event).json()

    assert body["timestamp"] == "2026-09-24T12:00:30Z"
    assert body["received_at"].endswith("Z")


def test_events_from_producers_in_different_timezones_still_correlate(client):
    """SQLite drops the offset on storage: un-normalized, these two events
    30s apart were stored 3 hours apart and never formed an incident.
    """
    from app.correlation import run_correlation
    from app.db import SessionLocal

    client.post("/events", json=dict(_VALID_EVENT, event_id="utc", timestamp="2026-09-24T12:00:00Z"))
    client.post("/events", json=dict(_VALID_EVENT, event_id="plus3", timestamp="2026-09-24T15:00:30+03:00"))

    with SessionLocal() as session:
        incidents = run_correlation(session)

    assert [sorted(i.correlated_event_ids) for i in incidents] == [["plus3", "utc"]]