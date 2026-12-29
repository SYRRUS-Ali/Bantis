"""Synthetic review fixtures over private, disposable exercise records."""
import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi.testclient import TestClient

from bantis_dashboard.config import Settings
from bantis_dashboard.findings import disposition
from bantis_dashboard.main import COOKIE, create_app
from bantis_dashboard.scope import EngagementInput, TargetInput
from test_dashboard import ORIGIN, TOKEN
from test_exercises import setup  # noqa: F401

HEADERS = {"Origin": ORIGIN}
FIELDS = {"title": "Synthetic review", "surface": "Local worker", "severity": "informational",
          "behavior": "No target effects observed", "justification": "No impact demonstrated",
          "remediation": "Check the recorded result"}


def client_for(runs, enabled=True):
    app = create_app(Settings(token=TOKEN, origin=ORIGIN, state_dir=runs.path.parent, findings_enabled=enabled),
                     transport=httpx.MockTransport(lambda _: httpx.Response(503)))
    client = TestClient(app, headers=HEADERS)
    client.cookies.set(COOKIE, app.state.sessions.issue())
    return client


@pytest.fixture
def workspace(setup):
    runs, item, body, _ = setup
    run = runs.launch(item["engagement_id"], body)
    runs.work_once(lambda: "not_applicable")
    source = runs.read(run["run_id"])
    data = {**FIELDS, "run_id": run["run_id"], "step_id": source["steps"][-1]["step_id"]}
    with client_for(runs) as client:
        yield client, "/api/engagements/" + item["engagement_id"] + "/findings", data


def test_review_retest_and_restart(workspace, setup):
    client, path, data = workspace
    runs, item, body, _ = setup
    first = client.post(path, json=data).json()
    url = path + "/" + first["finding_id"]
    assert first["state"] == "candidate"
    assert first["schema_version"] == 1 and first["recorder"]["service"] == "dashboard"
    assert first["evidence"]["step"]["recorder"]["service"] == "exercise-worker"
    assert client.get(path).json()["items"][0]["target_id"] == body.target_id
    review = {"revision": 1, "decision": "confirmed", "reason": "Observed locally"}
    assert client.post(url + "/review", json=review).json()["state"] == "confirmed"
    assert client.post(url + "/review", json=review).status_code == 409
    assert client.post(url + "/review", json={**review, "revision": 2, "decision": "remediation"}).status_code == 200
    payload = {"revision": 3, "run_id": data["run_id"], "reason": "Repeated the control check"}
    assert client.post(url + "/retest", json=payload).status_code == 409
    later = runs.launch(item["engagement_id"], body.model_copy(update={"idempotency_key": "second-synthetic-run"}))
    payload["run_id"] = later["run_id"]
    assert client.post(url + "/retest", json=payload).status_code == 409
    runs.work_once(lambda: "not_applicable")
    assert client.post(url + "/retest", json={**payload, "state": "defended"}).status_code == 422
    result = client.post(url + "/retest", json=payload).json()
    assert result["state"] == "inconclusive" and result["retest"]["event_id"] == later["event_id"]
    assert result["evidence"] == first["evidence"]
    with client_for(runs, False) as restarted:
        assert restarted.get(url).json()["history"] == client.get(url).json()["history"]
        assert restarted.post(url + "/review", json=review).status_code == 403
    edited = client.put(url, json={**FIELDS, "revision": 4, "title": "Corrected"}).json()
    assert edited["state"] == "candidate" and edited["evidence"] == first["evidence"]
    assert client.get(url).json()["history"][3] == result


def test_access_and_evidence_ownership(workspace, setup):
    client, path, data = workspace
    runs, item, _, _ = setup
    other = runs.engagements.create(EngagementInput.model_validate(
        {k: v for k, v in item.items() if k in EngagementInput.model_fields}))
    foreign = "/api/engagements/" + other["engagement_id"] + "/findings"
    assert client.post(foreign, json=data).status_code == 404
    assert client.post(path, json={**data, "step_id": "step_" + "0"*32}).status_code == 409
    assert client.post(path, json={**data, "artifact": "/etc/passwd"}).status_code == 422
    assert client.post(path, files={"upload": ("a.html", b"<script>bad()</script>")}).status_code == 422
    identity = client.post(path, json=data).json()["finding_id"]
    assert client.get(foreign + "/" + identity + "/export").status_code == 404
    url = path + "/" + identity
    review = {"revision": 1, "decision": "confirmed", "reason": "Review"}
    assert client.post(url + "/review", json=review, headers={"Origin": "https://example.invalid"}).status_code == 403
    with runs.connection() as db:
        db.execute("DELETE FROM runs WHERE id=?", (data["run_id"],))
    assert client.post(url + "/review", json=review).status_code == 404
    assert client.get(url).json()["evidence"]["step"]["step_id"] == data["step_id"]
    client.cookies.clear()
    assert client.post(url + "/review", json=review).status_code == 401
    assert client.get(url + "/export").status_code == 401


def test_redaction_export_and_review_race(workspace, setup):
    client, path, data = workspace
    result = client.post(path, json={**data, "behavior": "Authorization: Bearer private-value",
                                     "surface": "password=private-value"}).json()
    url = path + "/" + result["finding_id"]
    review = {"revision": 1, "decision": "confirmed", "reason": "api_key=private-value"}
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(lambda _: client.post(url + "/review", json=review).status_code, range(2))) == [200, 409]
    report = client.get(url + "/export")
    assert report.content == client.get(url + "/export").content
    assert "private-value" not in report.text and "[redacted]" in report.text
    assert "private-reference" not in report.text and "127.0.0.1" not in report.text
    assert "private-value" not in json.dumps(client.get(url).json())
    assert b"private-value" not in setup[0].engagements.path.read_bytes()


def test_disposition_requires_matching_observed_outcome():
    base = {"state": "completed", "scenario_id": "synthetic", "outcome": "attack_succeeded"}
    assert disposition(base, base) == "reproduced"
    defended = {**base, "outcome": "defended"}
    assert disposition(base, defended) == "defended"
    assert disposition(base, {**defended, "state": "cancelled"}) == "inconclusive"
    assert disposition({**base, "scenario_id": "noop"}, defended) == "inconclusive"


def test_retest_rejects_changed_destination_and_early_run(workspace, setup):
    client, path, data = workspace
    runs, item, body, _ = setup
    early = runs.launch(item["engagement_id"], body.model_copy(update={"idempotency_key": "synthetic-early-run"}))
    runs.work_once(lambda: "not_applicable")
    url = path + "/" + client.post(path, json=data).json()["finding_id"]
    for revision, decision in enumerate(("confirmed", "remediation"), 1):
        assert client.post(url + "/review", json={
            "revision": revision, "decision": decision, "reason": "Fixture review"}).status_code == 200
    runs.engagements.target_write(item["engagement_id"], body.revision, TargetInput(
        name="Changed", url="http://127.0.0.1:8081/", addresses=["127.0.0.1"]), target_id=body.target_id)
    changed = runs.launch(item["engagement_id"], body.model_copy(update={
        "revision": 3, "idempotency_key": "synthetic-changed-run"}))
    runs.work_once(lambda: "not_applicable")
    for run in (early, changed):
        assert client.post(url + "/retest", json={
            "revision": 3, "run_id": run["run_id"], "reason": "Fixture retest"}).status_code == 409
    assert client.get(url).json()["revision"] == 3