import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from bantis_dashboard.audit import AuditReader
from bantis_dashboard.config import Settings
from bantis_dashboard.main import create_app
from bantis_dashboard.response import ResponseController
from test_dashboard import EVENT, INCIDENT, ORIGIN, TOKEN, login
from test_dashboard import stack as basic_stack  # noqa: F401 -- shared pytest fixture

PATH = "/api/incidents/incident-1/walkthrough"
REPORT = {
    "basis": "timely-detection-of-mapped-m2-outcomes", "framework": "NIST CSF 2.0",
    "observed_at": "2026-12-13T08:00:00Z", "mapping_complete": True,
    "covered_controls": 0, "total_controls": 0, "coverage_percentage": None,
    "unmapped_mitre_techniques": [], "controls": [],
    "limitation": "Mapped detection evidence does not establish compliance.",
}


@pytest.fixture
def stack(tmp_path, monkeypatch):
    upstream = {"incident_status": 200, "evidence_status": 200, "coverage": REPORT,
                "copilot_status": 200, "coverage_status": 200, "calls": []}

    def handle(request):
        upstream["calls"].append((request.method, request.url.path))
        path = request.url.path
        if path == "/incidents/incident-1":
            return httpx.Response(upstream["incident_status"], json=INCIDENT)
        if path == "/incidents/incident-1/events":
            return httpx.Response(upstream["evidence_status"], json=[{
                **EVENT, "event_id": "e-a", "details": {"scenario": "typosquatting",
                                                           "tool_output_tail": "private"},
            }])
        if path == "/incidents/incident-1/analysis":
            return httpx.Response(upstream["copilot_status"], json=upstream.get("analysis_record", {
                "incident_id": "incident-1", "status": "not_recorded",
            }))
        if path == "/incidents/incident-1/questions":
            return httpx.Response(200, json=[])
        if path == "/coverage/compliance":
            return httpx.Response(upstream["coverage_status"], json=upstream["coverage"])
        if path == "/events":
            return httpx.Response(200, json={"total": 0, "limit": 500, "items": []})
        return httpx.Response(200, json={"total": 0, "limit": 1, "offset": 0, "items": []})

    def pending(self, incident_id, decision=None, *, timeout=120):
        assert incident_id == "incident-1" and decision is None and timeout == 3
        upstream["calls"].append(("READ", "controller"))
        return {"dry_run": True, "items": []}

    def audit(self, **filters):
        assert filters == {"incident_id": "incident-1", "limit": 20, "offset": 0}
        return {"items": [], "total": 0, "limit": 20, "offset": 0,
                "through_sequence": 5, "integrity": "consistent"}

    monkeypatch.setattr(ResponseController, "request", pending)
    monkeypatch.setattr(AuditReader, "page", audit)
    transport = httpx.MockTransport(handle)
    app = create_app(Settings(token=TOKEN, origin=ORIGIN, poll_seconds=300,
                              copilot_token="copilot-test-token", response_enabled=True,
                              audit_path=tmp_path / "audit.sqlite3",
                              gap_detector_url="http://coverage.test"),
                     transport=transport, copilot_transport=transport,
                     coverage_transport=transport)
    with TestClient(app) as client:
        yield client, app, upstream


def test_authentication_and_read_only_contract(stack):
    client, _, upstream = stack
    assert client.get(PATH).status_code == 401
    assert not any(path.endswith("/analysis") for _, path in upstream["calls"])
    login(client)
    response = client.get(PATH)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["schema_version"] == 1 and data["incident_id"] == "incident-1"
    stages = data["stages"]
    assert set(stages) == {"events", "incident", "analysis", "response", "compliance"}
    assert stages["incident"]["data"]["incident_id"] == "incident-1"
    evidence = stages["events"]["evidence"]["data"]
    assert evidence["missing_event_ids"] == ["e-b"]
    assert evidence["items"][0]["details"] == {"scenario": "typosquatting"}
    assert stages["analysis"]["record"]["data"]["status"] == "not_recorded"
    assert stages["response"]["proposals"]["data"]["items"] == []
    assert stages["response"]["audit"]["data"]["through_sequence"] == 5
    assert stages["compliance"]["mapping"]["data"]["nist_csf_controls"][0]["csf_subcategory"] == "ID.RA-09"
    coverage = stages["compliance"]["coverage"]
    assert coverage["status"] == "available"
    assert coverage["data"]["coverage_percentage"] is None
    assert all(method in {"GET", "READ"} for method, _ in upstream["calls"])
    assert "private" not in json.dumps(data)
    assert client.post(PATH, json={}).status_code == 405


def test_required_incident_error_stops_optional_reads(stack):
    client, _, upstream = stack
    login(client)
    upstream["incident_status"] = 404
    assert client.get(PATH).status_code == 404
    assert not any(path.endswith("/analysis") or path == "controller"
                   for _, path in upstream["calls"])


@pytest.mark.parametrize("key,stage,component", [
    ("evidence_status", "events", "evidence"),
    ("copilot_status", "analysis", "record"),
    ("coverage_status", "compliance", "coverage"),
])
def test_optional_failure_is_isolated(stack, key, stage, component):
    client, _, upstream = stack
    login(client)
    upstream[key] = 503
    response = client.get(PATH)
    assert response.status_code == 200
    stages = response.json()["stages"]
    assert stages[stage][component]["status"] == "unavailable"
    assert stages[stage][component]["error"]["status_code"] == 503
    assert stages["incident"]["status"] == "available"


@pytest.mark.parametrize("report", [{}, {**REPORT, "coverage_percentage": 101},
                                      {**REPORT, "observed_at": "invalid"}])
def test_malformed_coverage_is_not_forwarded(stack, report):
    client, _, upstream = stack
    login(client)
    upstream["coverage"] = report
    coverage = client.get(PATH).json()["stages"]["compliance"]["coverage"]
    assert coverage["status"] == "unavailable"
    assert coverage["data"] is None and coverage["error"]["status_code"] == 502


def test_live_join_is_exact_and_preserves_staleness(stack):
    client, app, _ = stack
    login(client)
    app.state.live_feed.snapshot = {
        **app.state.live_feed.snapshot, "status": "unavailable",
        "last_success_at": "2026-12-13T08:00:00Z", "gap_possible": True,
        "items": [{**EVENT, "event_id": "e-a"}, EVENT],
    }
    live = client.get(PATH).json()["stages"]["events"]["live"]
    assert live["status"] == "stale"
    assert [item["event_id"] for item in live["data"]["items"]] == ["e-a"]
    assert live["data"]["missing_event_ids"] == ["e-b"]
    assert live["data"]["gap_possible"] is True


def test_optional_reads_are_concurrent(stack, monkeypatch):
    client, app, _ = stack
    login(client)
    arrived = set()
    gate = asyncio.Event()

    async def arrive(name):
        arrived.add(name)
        if len(arrived) == 3:
            gate.set()
        await asyncio.wait_for(gate.wait(), timeout=1)
        return []

    async def copilot(incident_id, resource):
        return await arrive(resource)

    monkeypatch.setattr(app.state.copilot, "request", copilot)
    monkeypatch.setattr(app.state.coverage, "report", lambda: arrive("coverage"))
    assert client.get(PATH).status_code == 200
    assert arrived == {"analysis", "questions", "coverage"}


def test_unconfigured_sources_do_not_read_network(basic_stack):
    client, _, upstream = basic_stack
    login(client)
    stages = client.get(PATH).json()["stages"]
    for component in (stages["analysis"]["record"], stages["analysis"]["questions"],
                      stages["response"]["audit"], stages["response"]["proposals"],
                      stages["compliance"]["coverage"]):
        assert component["status"] == "unconfigured" and component["data"] is None
    assert stages["events"]["live"]["status"] in {"available", "unavailable"}
    assert not any(request.url.path.endswith("/analysis") for request in upstream["requests"])


@pytest.mark.parametrize("component", ["audit", "proposals"])
def test_controller_failure_does_not_hide_other_sources(stack, monkeypatch, component):
    from bantis_dashboard.detection import UpstreamError

    client, _, _ = stack
    login(client)

    def fail(*args, **kwargs):
        raise UpstreamError(503, "Controller unavailable")

    monkeypatch.setattr(AuditReader if component == "audit" else ResponseController,
                        "page" if component == "audit" else "request", fail)
    stages = client.get(PATH).json()["stages"]
    assert stages["response"][component]["status"] == "unavailable"
    assert stages["incident"]["status"] == "available"
    assert stages["compliance"]["coverage"]["status"] == "available"


def test_coverage_configuration(monkeypatch):
    monkeypatch.setenv("DASHBOARD_TOKEN", TOKEN)
    monkeypatch.setenv("GAP_DETECTOR_API_URL", "http://127.0.0.1:8300/")
    assert Settings.from_env().gap_detector_url == "http://127.0.0.1:8300"
    with pytest.raises(ValueError):
        Settings(token=TOKEN, gap_detector_url="http://user:secret@example.com")


def test_upstream_identity_mismatch_is_rejected(stack, monkeypatch):
    from bantis_dashboard.detection import Incident

    client, app, _ = stack
    login(client)

    async def wrong_incident(incident_id):
        return Incident.model_validate({**INCIDENT, "incident_id": "another-incident"})

    monkeypatch.setattr(app.state.detection, "incident", wrong_incident)
    assert client.get(PATH).status_code == 502


def test_unrelated_evidence_is_not_returned(stack, monkeypatch):
    from bantis_dashboard.detection import Evidence

    client, app, _ = stack
    login(client)

    async def wrong_evidence(incident_id):
        return [Evidence.model_validate(EVENT)]

    monkeypatch.setattr(app.state.detection, "evidence", wrong_evidence)
    evidence = client.get(PATH).json()["stages"]["events"]["evidence"]
    assert evidence["status"] == "unavailable" and evidence["data"] is None
    assert evidence["error"]["status_code"] == 502


@pytest.mark.parametrize("failure", ["timeout", "oversized", "redirect"])
def test_coverage_transport_limits(stack, failure):
    client, app, _ = stack
    login(client)

    def handle(request):
        if failure == "timeout":
            raise httpx.ReadTimeout("private transport context", request=request)
        if failure == "redirect":
            return httpx.Response(302, headers={"Location": "http://untrusted.invalid"})
        return httpx.Response(200, content=b"x" * 2_000_001)

    app.state.coverage.client._transport = httpx.MockTransport(handle)
    coverage = client.get(PATH).json()["stages"]["compliance"]["coverage"]
    assert coverage["status"] == "unavailable"
    assert coverage["error"]["status_code"] == (502 if failure == "oversized" else 503)
    assert "private" not in json.dumps(coverage)


def test_unknown_technique_keeps_unclassified_mapping(stack, monkeypatch):
    from bantis_dashboard.detection import Incident

    client, app, _ = stack
    login(client)

    async def incident(incident_id):
        return Incident.model_validate({**INCIDENT, "mitre_techniques": ["T9999"]})

    monkeypatch.setattr(app.state.detection, "incident", incident)
    mapping = client.get(PATH).json()["stages"]["compliance"]["mapping"]["data"]
    assert mapping["unmapped_mitre_techniques"] == ["T9999"]
    assert mapping["nist_csf_controls"][0]["csf_subcategory"] is None
    assert mapping["iso27001_controls"] == []


@pytest.mark.parametrize("status", ["not_recorded", "skipped", "failed", "analyzed"])
def test_recorded_analysis_state_is_preserved(stack, status):
    client, _, upstream = stack
    login(client)
    upstream["analysis_record"] = {"incident_id": "incident-1", "status": status,
                                   "can_ask": status == "analyzed"}
    if status == "analyzed":
        upstream["analysis_record"]["analysis"] = {
            "incident_id": "incident-1", "reasoning": "Review the dependency source",
            "confidence": 0.7, "model": "test-model",
            "generated_at": "2026-12-13T08:00:00Z",
            "proposed_action": {"type": "suggest_investigation",
                                "description": "Inspect the recorded evidence",
                                "requires_approval": True},
        }
    record = client.get(PATH).json()["stages"]["analysis"]["record"]
    assert record["status"] == "available"
    assert record["data"]["status"] == status
    assert record["data"]["can_ask"] == (status == "analyzed")