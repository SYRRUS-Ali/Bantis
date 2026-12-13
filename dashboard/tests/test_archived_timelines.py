"""Replay retained lab records; modified inputs below are explicit regressions."""

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from bantis_dashboard.config import Settings
from bantis_dashboard.main import create_app
from test_dashboard import ORIGIN, TOKEN, login

ARCHIVE = Path(__file__).resolve().parents[2] / "ai-copilot/eval/sprint3_incidents.json"
RECORDS = json.loads(ARCHIVE.read_text())["incidents"]


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


@pytest.fixture(params=RECORDS, ids=lambda item: item["incident"]["pattern"])
def archive_stack(request):
    record = copy.deepcopy(request.param)
    incident = record["incident"]
    event_path = f"/incidents/{incident['incident_id']}/events"

    def handle(req):
        if req.url.path == event_path:
            return httpx.Response(200, json=record["events"])
        if req.url.path == f"/incidents/{incident['incident_id']}":
            return httpx.Response(200, json=incident)
        if req.url.path == "/events":
            return httpx.Response(200, json={"total": 0, "limit": 500, "items": []})
        return httpx.Response(200, json={"total": 1, "limit": 1, "offset": 0, "items": [incident]})

    app = create_app(Settings(token=TOKEN, origin=ORIGIN, poll_seconds=300), transport=httpx.MockTransport(handle))
    with TestClient(app) as client:
        login(client)
        yield client, record


def test_retained_archive_evidence_is_complete_unique_and_chronological(archive_stack):
    client, record = archive_stack
    incident = record["incident"]
    expected = sorted(record["events"], key=lambda event: (utc(event["timestamp"]), event["event_id"]))
    ids = [event["event_id"] for event in expected]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(incident["correlated_event_ids"])
    result = client.get(f"/api/incidents/{incident['incident_id']}/events")
    assert result.status_code == 200
    assert [event["event_id"] for event in result.json()] == ids
    assert [utc(event["timestamp"]) for event in result.json()] == [utc(event["timestamp"]) for event in expected]
    for projected, source in zip(result.json(), expected):
        assert "message" not in projected
        assert "tool_output_tail" not in projected["details"]
        assert projected["details"].get("scenario") == source["details"].get("scenario")
    stages = client.get(f"/api/incidents/{incident['incident_id']}/walkthrough").json()["stages"]
    evidence = stages["events"]["evidence"]
    assert evidence["status"] == "available"
    assert [event["event_id"] for event in evidence["data"]["items"]] == ids
    assert evidence["data"]["missing_event_ids"] == []
    assert set(stages["events"]["live"]["data"]["missing_event_ids"]) == set(ids)


def test_reversed_archive_transport_is_sorted_without_changing_event_identity(archive_stack):
    client, record = archive_stack
    record["events"].reverse()
    path = f"/api/incidents/{record['incident']['incident_id']}/events"
    result = client.get(path).json()
    assert [event["event_id"] for event in result] == [event["event_id"] for event in sorted(record["events"], key=lambda item: (utc(item["timestamp"]), item["event_id"]))]


def test_offset_equivalents_and_equal_timestamp_ties_are_stable(archive_stack):
    client, record = archive_stack
    instant = utc(record["events"][0]["timestamp"])
    for index, event in enumerate(record["events"]):
        offset = timezone(timedelta(hours=3 if index % 2 else -4))
        event["timestamp"] = instant.astimezone(offset).isoformat()
    result = client.get(f"/api/incidents/{record['incident']['incident_id']}/events").json()
    assert [utc(event["timestamp"]) for event in result] == [instant] * len(result)
    assert [event["event_id"] for event in result] == sorted(event["event_id"] for event in record["events"])


def test_missing_archive_events_remain_explicit_in_aggregation(archive_stack):
    client, record = archive_stack
    removed = record["events"].pop()
    result = client.get(f"/api/incidents/{record['incident']['incident_id']}/walkthrough").json()
    evidence = result["stages"]["events"]["evidence"]
    assert evidence["status"] == "available"
    assert evidence["data"]["missing_event_ids"] == [removed["event_id"]]


def test_invalid_archived_timestamp_is_a_source_error_not_an_empty_timeline(archive_stack):
    client, record = archive_stack
    record["events"][0]["timestamp"] = "invalid"
    path = f"/api/incidents/{record['incident']['incident_id']}"
    assert client.get(path + "/events").status_code == 502
    stages = client.get(path + "/walkthrough").json()["stages"]
    assert stages["incident"]["status"] == "available"
    assert stages["events"]["evidence"]["status"] == "unavailable"
    assert stages["events"]["evidence"]["error"]["status_code"] == 502