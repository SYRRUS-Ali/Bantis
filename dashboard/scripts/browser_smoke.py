"""Run browser checks against disposable local services; no external APIs."""

import argparse
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]


class FixtureHandler(BaseHTTPRequestHandler):
    incident_techniques: ClassVar[list[str]] = ["T1195.001"]
    copilot_token = "browser-fixture-copilot-token"
    available = True
    live_events: ClassVar[list] = []
    analysis_state = "analyzed"
    copilot_available = True
    analysis_reasoning = '<img src=x onerror="window.untrustedExecuted=true"> Correlated evidence supports review.\n\nEvidence reviewed:\n- Dependency source\n- Incident event IDs'
    questions: ClassVar[list] = []
    archived_incidents: ClassVar[list | None] = None

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if not self.available:
            self.send_response(503)
            self.end_headers()
            return
        url = urlsplit(self.path)
        if url.path.endswith(("/analysis", "/questions")):
            if (
                self.headers.get("Authorization")
                != "Bearer " + self.copilot_token
            ):
                self.send_error(401)
                return
            if not self.copilot_available:
                self.send_error(503)
                return
            incident_id = url.path.split("/")[2]
            payload = (
                self.questions
                if url.path.endswith("/questions")
                else {
                    "incident_id": incident_id,
                    "status": self.analysis_state,
                    "can_ask": self.analysis_state == "analyzed",
                    "record_id": "record-1",
                    "recorded_at": "2026-11-09T09:00:00Z",
                    "model": "fixture-model",
                    "outcome": "flag_for_review",
                    "note": None,
                    "analysis": {
                        "incident_id": incident_id,
                        "reasoning": self.analysis_reasoning,
                        "confidence": 0.7,
                        "model": "fixture-model",
                        "generated_at": "2026-11-09T09:00:00Z",
                        "proposed_action": {
                            "type": "flag_for_review",
                            "description": "Investigate these signals.",
                            "requires_approval": True,
                        },
                    }
                    if self.analysis_state in {"analyzed", "failed"}
                    else None,
                }
            )
            self.send_json(payload)
            return
        incidents = [
            {
                "incident_id": f"incident-{index}",
                "created_at": "2026-11-09T09:00:00Z",
                "pattern": "same-source-burst",
                "window_seconds": 60,
                "correlated_event_ids": ["e-1"],
                "mitre_techniques": self.incident_techniques,
                "severity": "high" if index == 0 else "medium",
                "confidence": 0.5,
                "summary": '<img src=x onerror="window.untrustedExecuted=true">'
                if index == 0
                else f"Fixture incident {index}",
            }
            for index in range(21)
        ]
        if self.archived_incidents is not None:
            incidents = [item["incident"] for item in self.archived_incidents]
        if url.path == '/archive/events' or url.path.endswith('/evidence'):
            params = parse_qs(url.query)
            offset = int(params.get('cursor', ['0'])[0])
            count = 601
            self.send_json({'total':count,'limit':100,'snapshot':601,
                'next_cursor':str(offset+100) if offset+100 < count else None,
                'retention':{'exported_events':4},
                'items':[{'event_id':f'archive-{index:04d}', 'timestamp':'2001-01-01T00:00:00.123456Z',
                    'received_at':'2026-01-01T00:00:00.654321Z','level':'INFO','logger':'archive-fixture',
                    'source':'synthetic-archive','event_type':'fixture','details':{},'message':'Private fixture body'}
                    for index in range(offset,min(offset+100,count))]})
            return
        if url.path == "/events":
            limit = int(parse_qs(url.query).get("limit", [500])[0])
            payload = {
                "total": len(self.live_events),
                "limit": limit,
                "items": sorted(
                    self.live_events,
                    key=lambda event: (event["received_at"], event["event_id"]),
                    reverse=True,
                )[:limit],
            }
        elif url.path.endswith("/events"):
            payload = [
                {
                    "event_id": "e-1",
                    "timestamp": "2026-11-09T09:00:00Z",
                    "source": "fixture",
                    "event_type": "attack_scenario_run",
                    "details": {
                        "scenario": "malicious-dependency",
                        "tool_output_tail": "private-tool-output",
                    },
                }
            ]
            if self.archived_incidents is not None:
                record = next((item for item in self.archived_incidents
                               if item["incident"]["incident_id"] == url.path.split("/")[2]), None)
                if record is None:
                    self.send_json({"detail": "Incident not found"}, status=404)
                    return
                payload = record["events"]
        elif url.path == "/incidents":
            params = parse_qs(url.query)
            items = incidents
            if "severity" in params:
                items = [
                    item for item in items if item["severity"] == params["severity"][0]
                ]
            if "pattern" in params:
                items = [
                    item for item in items if item["pattern"] == params["pattern"][0]
                ]
            limit = int(params.get("limit", [20])[0])
            offset = int(params.get("offset", [0])[0])
            payload = {
                "total": len(items),
                "limit": limit,
                "offset": offset,
                "items": items[offset : offset + limit],
            }
        else:
            payload = next((item for item in incidents if item["incident_id"] == url.path.split("/")[2]), None)
            if payload is None:
                self.send_json({"detail": "Incident not found"}, status=404)
                return
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.headers.get("Authorization") != "Bearer " + self.copilot_token:
            self.send_error(401)
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        record = {
            "followup_id": f"question-{len(self.questions) + 1}",
            "incident_id": self.path.split("/")[2],
            "asked_at": "2026-11-09T10:00:00Z",
            "question": body["question"],
            "answer": "Review the evidence timeline first.",
            "model": "fixture-model",
        }
        self.questions.append(record)
        self.send_json(record, 201)


def seed_response_queue(python, state_dir, environment):
    secret = state_dir / "approver-secret"
    secret.write_text("browser-operator-secret")
    secret.chmod(0o600)
    environment.update({
        "DASHBOARD_RESPONSE_ENABLED": "true",
        "BANTIS_STATE_DIR": str(state_dir),
        "RESPONSE_APPROVER_SECRET_FILE": str(secret),
        "RESPONSE_ENABLED_ACTIONS": "lift_promotion_hold",
        "RESPONSE_DRY_RUN": "true",
        "RESPONSE_AUTO_ACTION": "",
        "RESPONSE_AUTO_REPO": "",
        "RESPONSE_GITHUB_REPO": "",
        "RESPONSE_GITHUB_TOKEN_PROMOTION": "",
    })
    now = datetime.now(UTC)
    for action_id in ("act_browser_modify", "act_browser_approve"):
        source = state_dir / "proposal.json"
        source.write_text(json.dumps({
            "action_id": action_id, "incident_id": "incident-0",
            "type": "lift_promotion_hold", "policy_rule": "B3:operator-request",
            "created_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat(),
        }))
        subprocess.run([python, str(ROOT / "response-controller/cli.py"), "propose", str(source)],
                       env=environment, check=True, capture_output=True)


def check_response_review(page):
    forms = page.locator("#response-proposals form")
    expect(forms).to_have_count(2)
    expect(page.locator("#response-notice")).to_contain_text("Dry run")
    viewport = page.viewport_size
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.locator("#incident-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
    page.set_viewport_size(viewport)
    first = forms.first
    first.get_by_label("Reason").fill("False positive")
    first.get_by_label("Operator approval secret").fill("wrong-secret")
    first.get_by_role("button", name="Dismiss", exact=True).click()
    expect(page.locator("#response-notice")).to_contain_text("Operator authentication failed")
    expect(first.get_by_label("Operator approval secret")).to_have_value("")
    expect(first.get_by_role("button", name="Approve", exact=True)).to_be_disabled()
    page.locator("#response-refresh").click()
    expect(forms.first.get_by_role("button", name="Modify", exact=True)).to_be_enabled()
    first.get_by_label("Reason").fill("Review replacement")
    first.get_by_label("Replacement parameters").fill("invalid JSON")
    first.get_by_label("Operator approval secret").fill("browser-operator-secret")
    first.get_by_role("button", name="Modify", exact=True).click()
    expect(page.locator("#response-notice")).to_contain_text("must be a JSON object")
    first.get_by_label("Replacement parameters").fill("{}")
    first.get_by_role("button", name="Modify", exact=True).click()
    expect(page.locator("#response-notice")).to_contain_text("Controller result: modified")
    expect(forms).to_have_count(2)
    expect(forms.last).not_to_contain_text("act_browser_modify")
    forms.last.get_by_label("Reason").fill("False positive")
    forms.last.get_by_label("Operator approval secret").fill("browser-operator-secret")
    forms.last.get_by_role("button", name="Dismiss", exact=True).click()
    expect(page.locator("#response-notice")).to_contain_text("Controller result: dismissed")
    expect(forms).to_have_count(1)
    forms.first.get_by_label("Operator approval secret").fill("browser-operator-secret")
    forms.first.get_by_role("button", name="Approve", exact=True).click()
    expect(page.locator("#response-notice")).to_contain_text("Controller result: invalidated")
    expect(forms).to_have_count(0)
    expect(page.locator("#response-notice")).to_contain_text("No pending controller proposals")


def check_incident_display(page, tabs, screenshots):
    issues = []
    def preserves_lines(element):
        return element.evaluate("""el => {
            const text = el.firstChild;
            const labels = ['Correlated evidence', 'Evidence reviewed:', '- Dependency source', '- Incident event IDs'];
            const positions = labels.map(label => {
                const start = text.textContent.indexOf(label);
                const range = document.createRange();
                range.setStart(text, start); range.setEnd(text, start + label.length);
                return range.getBoundingClientRect().top;
            });
            return positions.every((top, index) => index === 0 || top > positions[index - 1]);
        }""")

    tabs.nth(2).click()
    reasoning = page.locator("#walkthrough-body p").filter(has_text="Correlated evidence supports review")
    if not preserves_lines(reasoning):
        issues.append("Recorded analysis line breaks collapse in Description")
    page.locator("#walkthrough-evidence-tab").click()
    reasoning = page.locator("#walkthrough-body p").filter(has_text="Correlated evidence supports review")
    if not preserves_lines(reasoning):
        issues.append("Recorded analysis line breaks collapse in Evidence")
    page.set_viewport_size({"width": 320, "height": 640})
    page.locator("#incident-dialog").evaluate("el => el.scrollTop = el.scrollHeight")
    dialog = page.locator("#incident-dialog").bounding_box()
    close = page.locator("#close-detail").bounding_box()
    if close["y"] < dialog["y"] or close["y"] + close["height"] > dialog["y"] + dialog["height"]:
        issues.append("Close control scrolls out of the mobile incident dialog")
    if not page.locator("#close-detail").evaluate("""el => {
        const box = el.getBoundingClientRect();
        return el.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2));
    }"""):
        issues.append("Close control is obscured after scrolling")
    if page.locator("#close-detail").evaluate("""el => {
        const range = document.createRange(); range.selectNodeContents(el);
        return range.getClientRects().length;
    }""") != 1:
        issues.append("Close label wraps on the narrow mobile viewport")
    assert page.locator("#incident-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
    if screenshots:
        page.screenshot(path=str(screenshots / "incident-scroll-mobile.png"))
    page.set_viewport_size({"width": 1440, "height": 1100})
    page.locator("#incident-dialog").evaluate("el => el.scrollTop = 0")
    page.locator("#walkthrough-description-tab").click()
    tabs.nth(0).click()
    assert not issues, "; ".join(issues)


def check_walkthrough_descriptions(page, tabs):
    description = page.locator("#walkthrough-description-tab")
    evidence = page.locator("#walkthrough-evidence-tab")
    expect(description).to_have_attribute("aria-selected", "true")
    expect(page.locator("#walkthrough-body")).to_contain_text("M3 returned 1 persisted evidence event")
    tabs.nth(1).click()
    expect(page.locator("#walkthrough-body")).to_contain_text("Incident incident-0 was recorded")
    expect(page.locator("#walkthrough-body")).to_contain_text("60-second window")
    tabs.nth(2).click()
    expect(page.locator("#walkthrough-body")).to_contain_text("recorded model fixture-model reported 70% AI confidence")
    assert page.locator("#walkthrough-body img").count() == 0
    tabs.nth(3).click()
    expect(page.locator("#walkthrough-body")).to_contain_text("pending proposals for incident incident-0")
    expect(page.locator("#walkthrough-body")).to_contain_text("through sequence")
    tabs.nth(4).click()
    expect(page.locator("#walkthrough-body")).to_contain_text("1 mapped technique-to-CSF relationship")
    expect(page.locator("#walkthrough-body")).to_contain_text("ID.RA-09")
    expect(page.locator("#walkthrough-body")).to_contain_text("Not configured")
    description.focus()
    description.press("ArrowRight")
    expect(evidence).to_be_focused()
    expect(evidence).to_have_attribute("aria-selected", "true")
    expect(page.locator("#walkthrough-body")).to_have_attribute("aria-labelledby", "walkthrough-evidence-tab")
    evidence.press("Home")
    expect(description).to_be_focused()
    expect(page.locator("#walkthrough-body")).to_have_attribute("aria-labelledby", "walkthrough-description-tab")
    evidence.click()
    tabs.nth(0).click()


def check_description_refresh(page, tabs):
    page.locator("#walkthrough-description-tab").click()
    tabs.nth(2).click()
    FixtureHandler.analysis_state = "skipped"
    try:
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-body")).to_contain_text("Recorded analysis was skipped")
        assert "reported 70%" not in page.locator("#walkthrough-body").inner_text()
    finally:
        FixtureHandler.analysis_state = "analyzed"
    FixtureHandler.incident_techniques = ["T0000"]
    try:
        tabs.nth(4).click()
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-body")).to_contain_text("0 mapped technique-to-CSF relationships and 1 Unclassified")
        expect(page.locator("#walkthrough-body")).to_contain_text("Unclassified techniques: T0000")
    finally:
        FixtureHandler.incident_techniques = ["T1195.001"]
    payload = page.request.get(page.evaluate("location.origin") + "/api/incidents/incident-0/walkthrough").json()
    for percentage, complete, expected in [
        (None, False, "No coverage percentage is available"),
        (0, True, "Mapped detection coverage is 0%"),
    ]:
        payload["stages"]["compliance"]["coverage"].update(status="available", error=None, data={
            "coverage_percentage": percentage, "mapping_complete": complete,
            "covered_controls": 0, "total_controls": 3,
            "observed_at": "2026-12-13T08:00:00Z",
            "limitation": "Fixture report: mapped detection evidence does not establish compliance.",
        })
        page.route("**/api/incidents/*/walkthrough", lambda route: route.fulfill(json=payload))
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-body")).to_contain_text(expected)
        expect(page.locator("#walkthrough-body")).to_contain_text("not a score for the selected incident")
        page.unroute("**/api/incidents/*/walkthrough")
    page.locator("#walkthrough-refresh").click()
    expect(page.locator("#walkthrough-body")).to_contain_text("Not configured")
    page.locator("#walkthrough-evidence-tab").click()


def check_walkthrough_code(page, tabs, screenshots):
    requests = []

    def record(request):
        if "/api/walkthrough/code/" in request.url:
            requests.append(request)

    page.on("request", record)
    try:
        page.locator("#walkthrough-code-tab").click()
        expected = ["ingest_event", "correlate", "create_app.analysis", "handle", "Incident.nist_csf_controls"]
        for index, symbol in enumerate(expected):
            tabs.nth(index).click()
            expect(page.locator("#walkthrough-body h4").first).to_have_text(symbol)
            expect(page.locator("#walkthrough-notice")).to_contain_text("Source read")
            expect(page.locator("#walkthrough-body")).to_contain_text("File SHA-256:")
            source = page.locator("#walkthrough-body pre code").first.text_content()
            assert "def " in source
            assert page.locator("#walkthrough-body pre code").count() == (2 if index == 4 else 1)
        assert len(requests) == 5 and all(item.method == "GET" for item in requests)
        assert page.evaluate("walkthrough.data") is None
        page.locator("#walkthrough-m8-toggle").click()
        expect(page.locator("#walkthrough-m8-body")).to_contain_text("ID.RA-09")
        expect(page.locator("#walkthrough-notice")).to_contain_text("Source read")
        page.locator("#walkthrough-m8-toggle").click()
        tabs.nth(0).click()
        expect(page.locator("#walkthrough-body h4")).to_have_text("ingest_event")
        assert len(requests) == 5
        page.locator("#walkthrough-code-tab").press("Home")
        # Description reuses the response already loaded by the M8 layer.
        expect(page.locator("#walkthrough-description-tab")).to_be_focused()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Loaded")
        page.locator("#walkthrough-description-tab").press("End")
        expect(page.locator("#walkthrough-code-tab")).to_be_focused()
        expect(page.locator("#walkthrough-body")).to_have_attribute("aria-labelledby", "walkthrough-code-tab")
        page.route("**/api/walkthrough/code/*", lambda route: route.fulfill(status=503, json={"detail": "Fixture source read failure"}))
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Showing stale source excerpts")
        expect(page.locator("#walkthrough-body h4")).to_have_text("ingest_event")
        page.unroute("**/api/walkthrough/code/*")
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Source read")
        if screenshots:
            page.locator("#walkthrough-view-tabs").scroll_into_view_if_needed()
            page.screenshot(path=str(screenshots / "walkthrough-code-desktop.png"))
        page.set_viewport_size({"width": 320, "height": 640})
        assert page.locator("#incident-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
        if screenshots:
            page.locator("#walkthrough-view-tabs").scroll_into_view_if_needed()
            page.screenshot(path=str(screenshots / "walkthrough-code-mobile.png"))
        page.set_viewport_size({"width": 1440, "height": 1100})
        payload = page.evaluate("walkthrough.code.events.data")
        payload["snippets"][0]["code"] = '<img src=x onerror="window.untrustedExecuted=true">\nprint("literal source")'
        page.route("**/api/walkthrough/code/events", lambda route: route.fulfill(json=payload))
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-body pre code")).to_contain_text("literal source")
        assert page.locator("#walkthrough-body img").count() == 0
        assert page.evaluate("window.untrustedExecuted") is None
        payload["snippets"][0].update(status="unavailable", code=None, detail="Source excerpt unavailable in this installation.")
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-body")).to_contain_text("Source excerpt unavailable in this installation")
        expect(page.locator("#walkthrough-body pre code")).to_have_count(0)
        page.unroute("**/api/walkthrough/code/events")
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-body pre code")).to_contain_text("def ingest_event")
        payload = page.evaluate("walkthrough.code.events.data")
        page.evaluate("""payload => {
            window.codeOriginalFetch = window.fetch;
            window.fetch = (...args) => String(args[0]) === '/api/walkthrough/code/events'
                ? new Promise(resolve => { window.releaseCodeRead = () => resolve(new Response(JSON.stringify(payload), {status: 200})); })
                : window.codeOriginalFetch(...args);
        }""", payload)
        page.locator("#walkthrough-refresh").click()
        page.wait_for_function("typeof window.releaseCodeRead === 'function'")
        tabs.nth(2).click()
        expect(page.locator("#walkthrough-body h4")).to_have_text("create_app.analysis")
        page.evaluate("""async () => {
            window.fetch = window.codeOriginalFetch; window.releaseCodeRead();
            await new Promise(resolve => setTimeout(resolve, 20));
        }""")
        expect(page.locator("#walkthrough-body h4")).to_have_text("create_app.analysis")
        expect(page.locator("#walkthrough-refresh")).to_be_enabled()
        page.locator("#walkthrough-description-tab").click()
        tabs.nth(0).click()
    finally:
        page.remove_listener("request", record)


def check_walkthrough_m8(page, tabs, screenshots):
    toggle = page.locator("#walkthrough-m8-toggle")
    layer = page.locator("#walkthrough-m8")
    body = page.locator("#walkthrough-m8-body")
    reads = []

    def record(request):
        if request.url.endswith("/walkthrough"):
            reads.append(request.method)

    page.on("request", record)
    try:
        expect(toggle).to_have_attribute("aria-expanded", "false")
        toggle.click()
        expect(toggle).to_have_attribute("aria-expanded", "true")
        for index in range(5):
            tabs.nth(index).click()
            expect(layer).to_be_visible()
            expect(page.locator("#walkthrough-m8-stage")).to_contain_text(tabs.nth(index).inner_text())
            expect(body).to_contain_text("T1195.001 → ID.RA-09")
            expect(body).to_contain_text("Mapping scope: emitted")
            expect(body).to_contain_text("Not configured")
        assert reads == []
        iso = body.locator("details")
        assert not iso.evaluate("el => el.open")
        iso.locator("summary").click()
        expect(iso).to_contain_text("A.5.21")
        tabs.nth(1).click()
        assert iso.evaluate("el => el.open")
        iso.locator("summary").click()
        page.locator("#walkthrough-code-tab").click()
        expect(page.locator("#walkthrough-body h4")).to_have_text("correlate")
        toggle.focus()
        toggle.press("Space")
        expect(layer).to_be_hidden()
        toggle.press("Enter")
        expect(layer).to_be_visible()
        assert reads == []
        page.route("**/api/incidents/*/walkthrough", lambda route: route.fulfill(status=503, json={"detail": "Fixture M8 refresh failure"}))
        page.locator("#walkthrough-m8-refresh").click()
        expect(page.locator("#walkthrough-m8-notice")).to_contain_text("Showing stale stage data")
        expect(body).to_contain_text("ID.RA-09")
        expect(page.locator("#walkthrough-notice")).to_contain_text("Source read")
        page.unroute("**/api/incidents/*/walkthrough")
        page.locator("#walkthrough-m8-refresh").click()
        expect(page.locator("#walkthrough-m8-notice")).to_contain_text("Loaded")
        if screenshots:
            layer.scroll_into_view_if_needed()
            page.screenshot(path=str(screenshots / "m8-layer-desktop.png"))
        page.set_viewport_size({"width": 320, "height": 640})
        assert page.locator("#incident-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
        if screenshots:
            body.scroll_into_view_if_needed()
            page.screenshot(path=str(screenshots / "m8-layer-mobile.png"))
        page.set_viewport_size({"width": 1440, "height": 1100})
        FixtureHandler.incident_techniques = ["T0000"]
        try:
            page.locator("#walkthrough-m8-refresh").click()
            expect(body).to_contain_text("Unclassified techniques: T0000")
            expect(body.locator("details")).to_have_count(0)
        finally:
            FixtureHandler.incident_techniques = ["T1195.001"]
        payload = page.request.get(page.evaluate("location.origin") + "/api/incidents/incident-0/walkthrough").json()
        for percentage, expected in [(None, "Coverage unavailable"), (0, "0% mapped detection coverage")]:
            payload["stages"]["compliance"]["coverage"].update(status="available", error=None, data={
                "coverage_percentage": percentage, "covered_controls": 0, "total_controls": 3,
                "observed_at": "2026-12-13T08:00:00Z", "limitation": "Fixture exercise-wide report.",
            })
            page.route("**/api/incidents/*/walkthrough", lambda route: route.fulfill(json=payload))
            page.locator("#walkthrough-m8-refresh").click()
            expect(body).to_contain_text(expected)
            expect(body).to_contain_text("not an incident score")
            page.unroute("**/api/incidents/*/walkthrough")
        payload["stages"]["compliance"]["mapping"]["data"]["nist_csf_controls"][0]["outcome_summary"] = '<img src=x onerror="window.untrustedExecuted=true"> literal mapping text'
        page.route("**/api/incidents/*/walkthrough", lambda route: route.fulfill(json=payload))
        page.locator("#walkthrough-m8-refresh").click()
        expect(body).to_contain_text("literal mapping text")
        assert body.locator("img").count() == 0 and page.evaluate("window.untrustedExecuted") is None
        page.unroute("**/api/incidents/*/walkthrough")
        page.locator("#walkthrough-m8-refresh").click()
        expect(body).to_contain_text("Not configured")
        toggle.click()
        page.locator("#walkthrough-evidence-tab").click()
    finally:
        page.remove_listener("request", record)


def check_walkthrough(page, screenshots):
    page.set_viewport_size({"width": 1440, "height": 1100})
    tabs = page.locator("#walkthrough-tabs [role=tab]")
    expect(tabs).to_have_count(5)
    expect(page.locator("#walkthrough-view")).to_be_visible()
    expect(page.locator("#walkthrough-notice")).to_contain_text("Select a stage")
    reads = []

    def record(request):
        if request.url.endswith("/walkthrough"):
            reads.append(request.method)

    page.on("request", record)
    try:
        check_walkthrough_code(page, tabs, screenshots)
        tabs.nth(0).click()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Loaded")
        check_incident_display(page, tabs, screenshots)
        check_walkthrough_descriptions(page, tabs)
        expect(page.locator("#walkthrough-content")).to_contain_text("Persisted incident evidence")
        expect(page.locator("#walkthrough-content")).to_contain_text("malicious-dependency")
        tabs.nth(1).click()
        expect(page.locator("#walkthrough-content")).to_contain_text("Detection confidence")
        tabs.nth(2).click()
        expect(page.locator("#walkthrough-content")).to_contain_text("Analysis recorded")
        assert page.locator("#walkthrough-content img").count() == 0
        assert page.evaluate("window.untrustedExecuted") is None
        tabs.nth(3).click()
        expect(page.locator("#walkthrough-content")).to_contain_text("Audit evidence")
        tabs.nth(4).click()
        expect(page.locator("#walkthrough-content")).to_contain_text("ID.RA-09")
        expect(page.locator("#walkthrough-content")).to_contain_text("Not configured")
        expect(page.locator("#walkthrough-content")).to_contain_text("not an incident score")
        assert reads == ["GET"]
        check_walkthrough_m8(page, tabs, screenshots)
        check_description_refresh(page, tabs)
        tabs.nth(4).press("Home")
        expect(tabs.nth(0)).to_be_focused()
        expect(tabs.nth(0)).to_have_attribute("aria-selected", "true")
        tabs.nth(0).press("ArrowLeft")
        expect(tabs.nth(4)).to_be_focused()
        expect(page.locator("#walkthrough-content")).to_have_attribute("aria-labelledby", "stage-compliance")
        page.locator("#walkthrough-description-tab").click()
        if screenshots:
            page.locator("#incident-dialog").evaluate("el => el.scrollTop = 0")
            page.screenshot(path=str(screenshots / "walkthrough-description-desktop.png"))
        page.set_viewport_size({"width": 390, "height": 844})
        tabs.nth(2).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.locator("#incident-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
        if screenshots:
            page.locator("#walkthrough-view-tabs").scroll_into_view_if_needed()
            page.screenshot(path=str(screenshots / "walkthrough-description-mobile.png"))
        page.locator("#walkthrough-evidence-tab").click()
        page.route("**/api/incidents/*/walkthrough", lambda route: route.fulfill(status=503, json={"detail": "Fixture source unavailable"}))
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Showing stale stage data")
        expect(page.locator("#walkthrough-content")).to_contain_text("Analysis recorded")
        page.unroute("**/api/incidents/*/walkthrough")
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Loaded")
        FixtureHandler.copilot_available = False
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Loaded")
        expect(page.locator("#walkthrough-content")).to_contain_text("Unavailable")
        tabs.nth(1).click()
        expect(page.locator("#walkthrough-content")).to_contain_text("Detection confidence")
        FixtureHandler.copilot_available = True
        page.locator("#walkthrough-refresh").click()
        expect(page.locator("#walkthrough-notice")).to_contain_text("Loaded")
        page.set_viewport_size({"width": 1440, "height": 1100})
        old_data = page.evaluate("walkthrough.data")
        # Ignore cancellation in this fixture to exercise the late-reply guard.
        page.evaluate("""payload => {
            window.walkthroughOriginalFetch = window.fetch;
            window.fetch = (...args) => String(args[0]).endsWith('/walkthrough')
                ? new Promise(resolve => { window.releaseWalkthroughRead = () => resolve(new Response(JSON.stringify(payload), {status: 200})); })
                : window.walkthroughOriginalFetch(...args);
        }""", old_data)
        page.locator("#walkthrough-refresh").click()
        page.wait_for_function("typeof window.releaseWalkthroughRead === 'function'")
        page.evaluate("showIncident('incident-1')")
        expect(page.locator("#detail-title")).to_have_text("Fixture incident 1")
        page.evaluate("""async () => {
            window.fetch = window.walkthroughOriginalFetch;
            window.releaseWalkthroughRead();
            await new Promise(resolve => setTimeout(resolve, 20));
        }""")
        assert page.evaluate("walkthrough.data") is None
        expect(page.locator("#walkthrough-notice")).to_contain_text("Select a stage")
        page.evaluate("showIncident('incident-0')")
        expect(page.locator("#detail-content")).to_contain_text("Related NIST CSF")
        expect(page.locator("#ask-question")).to_be_enabled()
    finally:
        page.remove_listener("request", record)


def check_incidents(page, screenshots):
    page.get_by_role("link", name="Incidents", exact=True).click()
    expect(page.locator('[data-page="incidents"]')).to_have_attribute(
        "aria-current", "page"
    )
    expect(page.get_by_role("heading", name="Incidents.", exact=True)).to_be_visible()
    page.locator("#severity").select_option("high")
    page.get_by_role("button", name="Apply filters").click()
    expect(page.locator("#incident-rows tr")).to_have_count(1)
    expect(page.locator("#incident-rows")).to_contain_text("NIST CSF: ID.RA-09")
    page.locator("#incident-rows .incident-link").click()
    expect(page.locator("#detail-content")).to_contain_text("Related NIST CSF 2.0 outcomes")
    expect(page.locator("#detail-content")).to_contain_text("T1195.001 → ID.RA-09")
    iso = page.locator("#detail-content details")
    expect(iso).to_have_count(1)
    assert iso.evaluate("el => !el.open")
    iso.locator("summary").click()
    expect(iso).to_contain_text("ID.RA-09 → A.5.21")
    expect(iso.get_by_role("heading")).to_be_visible()
    iso.locator("summary").click()
    expect(page.locator("#analysis-content")).to_contain_text("Analysis recorded")
    expect(page.locator("#analysis-content")).to_contain_text(
        "70% · separate from detection confidence"
    )
    expect(page.locator("#ask-question")).to_be_enabled()
    assert page.locator("#analysis-panel img").count() == 0
    check_walkthrough(page, screenshots)
    check_response_review(page)
    page.locator("#question").fill("Why review this evidence?")
    page.locator("#ask-question").click()
    expect(page.locator("#conversation")).to_contain_text(
        "Review the evidence timeline first."
    )
    expect(page.locator("#question")).to_have_value("")
    expect(page.locator("#ask-question")).to_be_enabled()
    FixtureHandler.copilot_available = False
    page.locator("#analysis-refresh").click()
    expect(page.locator("#analysis-notice")).to_contain_text("Showing stale analysis")
    expect(page.locator("#analysis-content")).to_contain_text("Analysis recorded")
    expect(page.locator("#ask-question")).to_be_disabled()
    FixtureHandler.copilot_available = True
    for state, label in [
        ("not_recorded", "No analysis recorded"),
        ("skipped", "Analysis skipped"),
        ("failed", "Stored analysis failed"),
    ]:
        FixtureHandler.analysis_state = state
        page.locator("#analysis-refresh").click()
        expect(page.locator("#analysis-content")).to_contain_text(label)
        expect(page.locator("#ask-question")).to_be_disabled()
    FixtureHandler.analysis_state = "analyzed"
    page.locator("#analysis-refresh").click()
    expect(page.locator("#ask-question")).to_be_enabled()
    page.locator("#question").fill("Keep my draft")
    page.locator("#analysis-refresh").click()
    expect(page.locator("#ask-question")).to_be_enabled()
    expect(page.locator("#question")).to_have_value("Keep my draft")
    page.set_viewport_size({"width": 1440, "height": 1100})
    page.locator("#incident-dialog").evaluate("el => el.scrollTop = 0")
    if screenshots:
        page.screenshot(
            path=str(screenshots / "incident-analysis-desktop.png"), full_page=True
        )
    page.set_viewport_size({"width": 390, "height": 844})
    page.locator("#incident-dialog").evaluate("el => el.scrollTop = 0")
    assert page.locator("#incident-dialog").evaluate(
        "el => el.scrollWidth <= el.clientWidth"
    )
    mapping_heading = page.get_by_role("heading", name="T1195.001 → ID.RA-09", exact=True)
    mapping_heading.scroll_into_view_if_needed()
    expect(mapping_heading).to_be_visible()
    if screenshots:
        page.screenshot(
            path=str(screenshots / "incident-analysis-mobile.png"), full_page=True
        )
    page.keyboard.press("Escape")
    expect(page.locator("#walkthrough-view")).to_be_hidden()
    expect(page.locator("#walkthrough-body")).to_be_empty()
    expect(page.locator("#incident-rows tr")).to_have_count(1)
    expect(page.locator("#severity")).to_have_value("high")
    page.locator("#incident-rows .incident-link").click()
    expect(page.locator("#question")).to_have_value("")
    expect(page.locator("#conversation")).to_contain_text("Why review this evidence?")
    page.keyboard.press("Escape")
    assert page.evaluate("window.untrustedExecuted") is None


def check_unclassified_mapping(page, screenshots):
    try:
        for techniques in [["T1195.001", "T0000", "T0000"], ["T0000"], []]:
            FixtureHandler.incident_techniques = techniques
            page.get_by_role("button", name="Apply filters").click()
            expect(page.locator("#incident-rows")).to_contain_text("Unclassified")
            if "T1195.001" in techniques:
                expect(page.locator("#incident-rows")).to_contain_text("ID.RA-09")
            page.locator("#incident-rows .incident-link").click()
            if techniques:
                heading = page.get_by_role("heading", name="T0000 → Unclassified", exact=True)
                expect(heading).to_have_count(1)
                heading.scroll_into_view_if_needed()
                expect(heading).to_be_visible()
                if techniques == ["T0000"]:
                    expect(page.locator("#detail-content details")).to_have_count(0)
            else:
                expect(page.locator("#detail-content")).to_contain_text("Unclassified: no mapped CSF outcome")
            expect(page.locator("#detail-content")).to_contain_text("Evidence timeline")
            if screenshots and techniques == ["T0000"]:
                page.screenshot(path=str(screenshots / "unclassified-incident-mobile.png"), full_page=True)
            page.keyboard.press("Escape")
    finally:
        FixtureHandler.incident_techniques = ["T1195.001"]


def check_archive_pages(page):
    page.get_by_role('link', name='Live feed').click()
    page.locator('#archive-open').click()
    expect(page.locator('#archive-page')).to_contain_text('601 retained')
    expect(page.locator('#archive-rows tr')).to_have_count(100)
    expect(page.locator('#archive-rows tr').first).to_contain_text('archive-0000')
    expect(page.locator('#archive-rows tr').first).to_contain_text('.123456 UTC')
    page.locator('#archive-next').focus()
    page.keyboard.press('Enter')
    expect(page.locator('#archive-page')).to_contain_text('Page 2')
    expect(page.locator('#archive-rows tr').first).to_contain_text('archive-0100')
    page.locator('#archive-previous').click()
    expect(page.locator('#archive-rows tr').first).to_contain_text('archive-0000')
    page.locator('#archive-incident').fill('incident-0')
    page.locator('#archive-open').click()
    expect(page.locator('#archive-page')).to_contain_text('Page 1')
    FixtureHandler.available = False
    try:
        page.locator('#archive-open').click()
        expect(page.locator('#archive-notice')).to_contain_text('Previous page is stale')
        expect(page.locator('#archive-rows tr')).to_have_count(100)
    finally:
        FixtureHandler.available = True
    print('PASS: paged archive fixture: 601 events, microseconds, keyboard, incident scope and stale reads')


def check_live_feed(page, screenshots):
    page.set_viewport_size({"width": 1440, "height": 1100})
    page.get_by_role("link", name="Live feed").click()
    expect(page.locator("#live-notice")).to_contain_text("No events received yet")

    def event(number, *, level="INFO", source="pipeline", event_type="http_request"):
        return {
            "event_id": f"event-{number}",
            "timestamp": "2020-01-01T00:00:00Z",
            "received_at": f"2026-11-09T09:{number // 60:02d}:{number % 60:02d}Z",
            "level": level,
            "logger": "fixture",
            "source": source,
            "event_type": event_type,
            "message": "private-message",
            "details": {
                "artifact": '<img src=x onerror="window.untrustedExecuted=true">',
                "tool_output_tail": "private-tool-output",
            },
        }

    FixtureHandler.live_events = [
        event(
            1, level="WARNING", source="attack-sim", event_type="attack_scenario_run"
        ),
        event(2),
    ]
    expect(page.locator("#live-rows tr")).to_have_count(2, timeout=10000)
    expect(page.locator("#live-connection")).to_have_text(
        "Live connection · periodic event updates"
    )
    assert page.locator("#live-rows img").count() == 0
    assert page.evaluate("window.untrustedExecuted") is None
    page.locator("#event-level").select_option("WARNING")
    expect(page.locator("#live-rows tr")).to_have_count(1)
    page.locator("#event-source").fill("absent")
    expect(page.locator("#live-notice")).to_have_text(
        "No events match the current filters."
    )
    page.locator("#event-source").fill("attack-sim")
    page.locator("#event-type").fill("attack_scenario_run")
    expect(page.locator("#live-rows tr")).to_have_count(1)
    page.get_by_role("button", name="Reset filters").click()
    page.locator("#event-search").fill("event-2")
    expect(page.locator("#live-rows tr")).to_have_count(1)
    page.get_by_role("button", name="Reset filters").click()
    expect(page.locator("#live-rows tr")).to_have_count(2)
    page.get_by_role("button", name="Pause display").click()
    FixtureHandler.live_events.append(event(3))
    expect(page.locator("#live-pending")).to_have_text(
        "1 new in current window · resume to display", timeout=10000
    )
    expect(page.locator("#live-rows tr")).to_have_count(2)
    page.get_by_role("button", name="Refresh feed").click()
    expect(page.locator("#live-rows tr")).to_have_count(2)
    page.get_by_role("button", name="Resume display").click()
    expect(page.locator("#live-rows tr")).to_have_count(3)
    expect(page.locator("#live-rows tr").first).to_contain_text("event-3")
    page.locator("#live-rows .incident-link").first.click()
    expect(page.locator("#detail-content")).to_contain_text("2020-01-01")
    assert "private-tool-output" not in page.locator("#detail-content").inner_text()
    assert "private-message" not in page.locator("#detail-content").inner_text()
    assert page.locator("#detail-content img").count() == 0
    page.keyboard.press("Escape")
    if screenshots:
        page.screenshot(path=str(screenshots / "live-feed-desktop.png"), full_page=True)
    page.get_by_role("button", name="Clear view").click()
    expect(page.locator("#live-rows tr")).to_have_count(0)
    sequence = page.evaluate("live.snapshot.sequence")
    page.wait_for_function(
        "sequence => live.snapshot.sequence > sequence", arg=sequence
    )
    expect(page.locator("#live-rows tr")).to_have_count(0)
    FixtureHandler.live_events.append(event(4))
    expect(page.locator("#live-rows tr")).to_have_count(1, timeout=10000)
    FixtureHandler.available = False
    expect(page.locator("#live-mode")).to_have_text("Unavailable", timeout=10000)
    expect(page.locator("#live-notice")).to_contain_text("Showing stale data")
    expect(page.locator("#live-rows tr")).to_have_count(1)
    FixtureHandler.available = True
    expect(page.locator("#live-mode")).to_have_text("Live", timeout=10000)
    page.evaluate("state.socket.close()")
    expect(page.locator("#live-connection")).to_have_text(
        "Live connection · periodic event updates", timeout=10000
    )
    expect(page.locator("#live-rows tr")).to_have_count(1)
    page.set_viewport_size({"width": 390, "height": 844})
    expect(page.get_by_role("heading", name="Live feed.")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if screenshots:
        page.screenshot(path=str(screenshots / "live-feed-mobile.png"), full_page=True)
    FixtureHandler.live_events.extend(event(index) for index in range(5, 506))
    expect(page.locator("#live-rows tr")).to_have_count(500, timeout=10000)
    expect(page.locator("#live-gap")).to_be_visible()
    sequence = page.evaluate("live.snapshot.sequence")
    page.wait_for_function(
        "sequence => live.snapshot.sequence > sequence", arg=sequence
    )
    expect(page.locator("#live-rows tr")).to_have_count(500)


def append_audit(path, sequence):
    payload = json.dumps(
        {
            "action_id": f"act_{sequence}",
            "event": "outcome",
            "actor": "executor",
            "initiated_by": "alice",
            "incident_id": f"incident-{sequence % 2}",
            "type": "notify_operator",
            "status": "dry_run",
            "at": "2026-11-10T09:00:00Z",
            "reason": '<img src=x onerror="window.untrustedExecuted=true">',
            "proposal": {"params": {"token": "private-audit-parameter"}},
            "state": {"secret": "private-audit-snapshot"},
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS events (sequence INTEGER PRIMARY KEY, payload TEXT NOT NULL, previous_hash TEXT, entry_hash TEXT)"
        )
        row = db.execute(
            "SELECT entry_hash FROM events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous = row[0] if row else "0" * 64
        digest = hashlib.sha256(
            f"{sequence}\n{previous}\n{payload}".encode()
        ).hexdigest()
        db.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?)",
            (sequence, payload, previous, digest),
        )


def check_audit_log(page, path, screenshots):
    page.set_viewport_size({"width": 1440, "height": 1100})
    page.get_by_role("link", name="Audit log", exact=True).click()
    expect(page.locator('[data-page="audit-log"]')).to_have_attribute(
        "aria-current", "page"
    )
    expect(page.locator("#audit-rows tr")).to_have_count(20)
    expect(page.locator("#audit-total")).to_have_text("23")
    expect(page.locator("#audit-integrity")).to_have_text("Consistent")
    assert page.evaluate("state.socket === null")
    assert page.locator("#audit-rows tr").first.inner_text().startswith("#23")
    append_audit(path, 24)
    page.locator("#audit-next").click()
    expect(page.locator("#audit-page")).to_have_text(
        "21–23 of 23 matching entries · through sequence 23"
    )
    expect(page.locator("#audit-rows tr")).to_have_count(3)
    page.locator("#audit-refresh").click()
    expect(page.locator("#audit-total")).to_have_text("24")
    expect(page.locator("#audit-rows tr").first).to_contain_text("#24")
    page.locator("#audit-actor").fill("alice")
    page.locator("#audit-action").fill("act_7")
    page.locator("#audit-filters").get_by_role("button", name="Apply filters").click()
    expect(page.locator("#audit-rows tr")).to_have_count(1)
    page.locator("#audit-rows .incident-link").click()
    expect(page.locator("#detail-content")).to_contain_text("act_7")
    expect(page.locator("#detail-content")).to_contain_text("Previous entry hash")
    expect(page.locator("#detail-content")).to_contain_text("<img src=x")
    assert "private-audit" not in page.locator("#detail-content").inner_text()
    assert page.locator("#detail-content img").count() == 0
    page.keyboard.press("Escape")
    expect(page.locator("#audit-action")).to_have_value("act_7")
    expect(page.locator("#audit-rows tr")).to_have_count(1)
    page.locator("#audit-actor").fill("nobody")
    page.locator("#audit-filters").get_by_role("button", name="Apply filters").click()
    expect(page.locator("#audit-notice")).to_have_text(
        "No audit entries match these filters."
    )
    page.locator("#audit-filters").get_by_role("button", name="Reset filters").click()
    expect(page.locator("#audit-rows tr")).to_have_count(20)
    page.locator("#audit-limit").select_option("50")
    page.locator("#audit-filters").get_by_role("button", name="Apply filters").click()
    expect(page.locator("#audit-rows tr")).to_have_count(24)
    with sqlite3.connect(path) as db:
        original = db.execute(
            "SELECT payload FROM events WHERE sequence = 1"
        ).fetchone()[0]
        db.execute("UPDATE events SET payload = '{}' WHERE sequence = 1")
    page.locator("#audit-refresh").click()
    expect(page.locator("#audit-notice")).to_contain_text(
        "Audit integrity check failed"
    )
    expect(page.locator("#audit-notice")).to_contain_text("Showing stale rows")
    expect(page.locator("#audit-integrity")).to_have_text("Not confirmed")
    expect(page.locator("#audit-rows tr")).to_have_count(24)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE events SET payload = ? WHERE sequence = 1", (original,))
    page.locator("#audit-refresh").click()
    expect(page.locator("#audit-integrity")).to_have_text("Consistent")
    moved = path.with_suffix(".unavailable")
    path.rename(moved)
    try:
        page.locator("#audit-refresh").click()
        expect(page.locator("#audit-notice")).to_contain_text(
            "Audit journal is unavailable"
        )
        expect(page.locator("#audit-rows tr")).to_have_count(24)
    finally:
        moved.rename(path)
    page.locator("#audit-refresh").click()
    expect(page.locator("#audit-integrity")).to_have_text("Consistent")
    if screenshots:
        page.screenshot(path=str(screenshots / "audit-log-desktop.png"), full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.locator("#audit-rows .incident-link").first.click()
    assert page.locator("#incident-dialog").evaluate(
        "el => el.scrollWidth <= el.clientWidth"
    )
    if screenshots:
        page.screenshot(
            path=str(screenshots / "audit-detail-mobile.png"), full_page=True
        )
    page.keyboard.press("Escape")
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM events")
    page.locator("#audit-refresh").click()
    expect(page.locator("#audit-notice")).to_have_text(
        "The controller journal has no recorded events yet."
    )
    expect(page.locator("#audit-total")).to_have_text("0")
    assert page.evaluate("window.untrustedExecuted") is None


def check_admin_setup(page, origin, token, screenshots):
    password = "browser administrator passphrase"
    expect(page.locator("#setup-screen")).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if screenshots:
        page.screenshot(path=str(screenshots / "admin-setup-mobile.png"), full_page=True)
    page.set_viewport_size({"width": 1440, "height": 1100})
    page.locator("#setup-username").fill("Browser.Admin")
    page.locator("#setup-token").fill(token)
    page.locator("#setup-password").fill(password)
    page.locator("#setup-confirmation").fill("a different passphrase")
    page.locator("#create-admin").click()
    expect(page.locator("#setup-notice")).to_contain_text("Passwords must match")
    page.locator("#setup-confirmation").fill(password)
    page.locator("#setup-token").fill("wrong-bootstrap-token")
    page.locator("#create-admin").click()
    expect(page.locator("#setup-notice")).to_contain_text("Invalid setup bootstrap token")
    expect(page.locator("#setup-username")).to_have_value("Browser.Admin")
    for field in ("#setup-token", "#setup-password", "#setup-confirmation"):
        expect(page.locator(field)).to_have_value("")
    page.locator("#setup-token").fill(token)
    page.locator("#setup-password").fill(password)
    page.locator("#setup-confirmation").fill(password)
    page.locator("#create-admin").click()
    expect(page.locator("#admin-fields")).to_be_visible()
    expect(page.locator("#login-description")).to_contain_text("Administrator created")
    expect(page.locator("#admin-username")).to_have_value("browser.admin")
    page.goto(origin + "/setup")
    expect(page.locator("#setup-screen")).to_be_hidden()
    expect(page.locator("#admin-fields")).to_be_visible()
    page.locator("#admin-username").fill("BROWSER.ADMIN")
    page.locator("#admin-password").fill("incorrect password")
    page.get_by_role("button", name="Open dashboard").click()
    expect(page.locator("#login-error")).to_contain_text("Invalid administrator username or password")
    expect(page.locator("#admin-password")).to_have_value("")
    page.locator("#admin-password").fill(password)
    page.get_by_role("button", name="Open dashboard").click()
    expect(page.locator("#workspace")).to_be_visible()
    page.reload()
    expect(page.locator("#workspace")).to_be_visible()
    assert page.evaluate("localStorage.length + sessionStorage.length") == 0
    check_permissions_setup(page, screenshots)
    check_provider_setup(page, origin)
    check_telegram_setup(page)
    check_service_startup(page, args_screenshots=screenshots)
    page.goto(origin)


def check_permissions_setup(page, screenshots):
    expect(page.locator("#permissions-view")).to_be_visible()
    expect(page.locator("#permissions-storage")).to_contain_text("Encrypted local storage: ready")
    for field in ("#permission-ai", "#permission-telegram", "#permission-response"):
        expect(page.locator(field)).not_to_be_checked()
    expect(page.locator("#permissions-next")).to_be_disabled()
    page.locator("#permissions-save").click()
    expect(page.locator("#permissions-notice")).to_contain_text("Permissions saved")
    page.reload()
    expect(page.locator("#permissions-saved")).to_contain_text("permissions are saved")
    for field in ("#permission-ai", "#permission-telegram", "#permission-response"):
        expect(page.locator(field)).not_to_be_checked()
        page.locator(field).check()
    expect(page.locator("#permissions-next")).to_be_disabled()
    page.locator("#permissions-save").click()
    expect(page.locator("#permissions-notice")).to_contain_text("Permissions saved")
    if screenshots:
        page.screenshot(path=str(screenshots / "permissions-desktop.png"), full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if screenshots:
        page.screenshot(path=str(screenshots / "permissions-mobile.png"), full_page=True)
    page.set_viewport_size({"width": 1440, "height": 1100})
    page.locator("#permissions-next").click()
    expect(page.locator("#provider-view")).to_be_visible()
    page.locator("#provider-back").click()
    expect(page.locator("#permission-ai")).to_be_checked()
    page.locator("#permissions-next").click()


def check_provider_setup(page, origin):
    expect(page.locator("#provider-view")).to_be_visible()
    expect(page.locator("#provider-model")).to_be_enabled()
    expect(page.locator("#provider-save")).to_be_disabled()
    page.locator("#provider-key").fill("browser-invalid-provider-key")
    page.locator("#provider-test").click()
    expect(page.locator("#provider-notice")).to_contain_text("rejected the API key")
    expect(page.locator("#provider-key")).to_have_value("")
    expect(page.locator("#provider-save")).to_be_disabled()
    page.locator("#provider-key").fill("browser-fixture-provider-key")
    page.locator("#provider-test").click()
    expect(page.locator("#provider-notice")).to_contain_text("Connection succeeded")
    expect(page.locator("#provider-key")).to_have_value("")
    expect(page.locator("#provider-save")).to_be_enabled()
    page.locator("#provider-model").fill("claude-different-model")
    expect(page.locator("#provider-save")).to_be_disabled()
    page.locator("#provider-key").fill("browser-fixture-provider-key")
    page.locator("#provider-test").click()
    expect(page.locator("#provider-notice")).to_contain_text("Connection succeeded")
    page.locator("#provider-save").click()
    expect(page.locator("#provider-notice")).to_contain_text("Provider saved")
    expect(page.locator("#provider-saved")).to_contain_text("claude-different-model")
    page.reload()
    page.locator("#permissions-next").click()
    expect(page.locator("#provider-saved")).to_contain_text("key stored")
    expect(page.locator("#provider-key")).to_have_value("")
    page.locator("#ai-provider").select_option("none")
    page.locator("#provider-save").click()
    expect(page.locator("#provider-saved")).to_contain_text("No AI provider")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1440, "height": 1100})
    assert page.evaluate("localStorage.length + sessionStorage.length") == 0


def check_telegram_setup(page):
    page.locator("#setup-next").click()
    expect(page.locator("#telegram-view")).to_be_visible()
    expect(page.locator("#telegram-enabled")).to_be_enabled()
    expect(page.locator("#telegram-saved")).to_contain_text("No Telegram selection")
    page.locator("#telegram-enabled").select_option("true")
    expect(page.locator("#telegram-save")).to_be_disabled()
    page.locator("#telegram-chat").fill("-100123456789")
    page.locator("#telegram-token").fill("123456789:browser-invalid-telegram-token")
    page.locator("#telegram-test").click()
    expect(page.locator("#telegram-notice")).to_contain_text("rejected the bot token")
    expect(page.locator("#telegram-token")).to_have_value("")
    expect(page.locator("#telegram-save")).to_be_disabled()
    page.locator("#telegram-token").fill("123456789:browser-fixture-telegram-token")
    page.locator("#telegram-test").click()
    expect(page.locator("#telegram-notice")).to_contain_text("Test message sent")
    expect(page.locator("#telegram-token")).to_have_value("")
    expect(page.locator("#telegram-save")).to_be_enabled()
    page.locator("#telegram-chat").fill("-100987654321")
    expect(page.locator("#telegram-save")).to_be_disabled()
    page.locator("#setup-back").click()
    expect(page.locator("#provider-view")).to_be_visible()
    page.locator("#setup-next").click()
    expect(page.locator("#telegram-chat")).to_have_value("-100987654321")
    page.locator("#telegram-token").fill("123456789:browser-fixture-telegram-token")
    page.locator("#telegram-test").click()
    expect(page.locator("#telegram-notice")).to_contain_text("Test message sent")
    page.locator("#telegram-save").click()
    expect(page.locator("#telegram-saved")).to_contain_text("-100987654321")
    expect(page.locator("#telegram-continue")).to_be_visible()
    page.reload()
    page.locator("#permissions-next").click()
    page.locator("#setup-next").click()
    expect(page.locator("#telegram-saved")).to_contain_text("token stored")
    expect(page.locator("#telegram-token")).to_have_value("")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.locator("#telegram-enabled").select_option("false")
    expect(page.locator("#telegram-credentials")).to_be_hidden()
    page.locator("#telegram-save").click()
    expect(page.locator("#telegram-saved")).to_contain_text("Telegram skipped")
    expect(page.locator("#telegram-continue")).to_be_visible()
    page.reload()
    page.locator("#permissions-next").click()
    page.locator("#setup-next").click()
    expect(page.locator("#telegram-saved")).to_contain_text("Telegram skipped")
    assert page.evaluate("localStorage.length + sessionStorage.length") == 0
    page.locator("#sign-out").click()
    expect(page.locator("#telegram-view")).to_be_hidden()
    expect(page.locator("#telegram-token")).to_have_value("")
    page.locator("#admin-username").fill("browser.admin")
    page.locator("#admin-password").fill("browser administrator passphrase")
    page.get_by_role("button", name="Open dashboard").click()
    expect(page.locator("#workspace")).to_be_visible()
    page.set_viewport_size({"width": 1440, "height": 1100})



def check_service_startup(page, *, args_screenshots):
    # The Telegram check ends by signing in again at Permissions.
    page.locator("#permissions-next").click()
    page.locator("#setup-next").click()
    expect(page.locator("#telegram-continue")).to_be_visible()
    page.locator("#services-next").click()
    expect(page.locator("#services-view")).to_be_visible()
    expect(page.locator("#services-start")).to_be_enabled()
    page.locator("#services-start").click()
    expect(page.locator("#services-phase")).to_contain_text("failed")
    expect(page.locator("#services-error")).to_contain_text("Service startup failed")
    page.locator("#services-start").click()
    expect(page.locator("#services-phase")).to_contain_text("ready")
    expect(page.locator("#services-complete")).to_be_visible()
    expect(page.locator("#services-logs")).to_contain_text("service fixture log")
    expect(page.locator("#services-logs")).to_contain_text("[REDACTED]")
    assert FixtureHandler.copilot_token not in page.locator("#services-logs").inner_text()
    assert page.locator("#services-logs img").count() == 0
    assert page.evaluate("window.untrustedExecuted") is None
    page.locator("#services-pause").click()
    frozen = page.locator("#services-logs").inner_text()
    page.wait_for_timeout(600)
    assert page.locator("#services-logs").inner_text() == frozen
    page.locator("#services-pause").click()
    page.locator("#services-source").select_option("startup")
    expect(page.locator("#services-logs")).to_contain_text("Startup is complete")
    page.locator("#services-source").select_option("all")
    # A transient session-status request failure must still reconnect the stream.
    page.route("**/api/session", lambda route: route.abort())
    page.evaluate("servicesState.socket.close()")
    expect(page.locator("#services-connection")).to_contain_text("disconnected")
    expect(page.locator("#services-connection")).to_contain_text("Live logs connected")
    page.unroute("**/api/session")
    expect(page.locator("#services-complete")).to_be_visible()
    # Late REST responses must not replace a newer streamed snapshot.
    old = page.request.get(page.evaluate("location.origin") + "/api/setup/services").json()
    old.update(revision=-1, phase="idle", ready=False)
    page.route("**/api/setup/services", lambda route: route.fulfill(json=old))
    page.locator("#services-refresh").click()
    expect(page.locator("#services-refresh")).to_be_enabled()
    expect(page.locator("#services-phase")).to_contain_text("ready")
    page.unroute("**/api/setup/services")
    if args_screenshots:
        page.screenshot(path=str(args_screenshots / "service-startup-desktop.png"), full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if args_screenshots:
        page.screenshot(path=str(args_screenshots / "service-startup-mobile.png"), full_page=True)
    page.locator("#services-back").click()
    expect(page.locator("#telegram-view")).to_be_visible()
    page.locator("#services-next").click()
    expect(page.locator("#services-phase")).to_contain_text("ready")
    page.locator("#services-clear").click()
    page.locator("#services-pause").click()
    page.locator("#services-clear").click()
    expect(page.locator("#services-logs")).to_be_empty()
    page.locator("#services-pause").click()
    page.locator("#sign-out").click()
    expect(page.locator("#services-view")).to_be_hidden()
    expect(page.locator("#services-logs")).to_be_empty()
    page.locator("#admin-username").fill("browser.admin")
    page.locator("#admin-password").fill("browser administrator passphrase")
    page.get_by_role("button", name="Open dashboard").click()
    expect(page.locator("#workspace")).to_be_visible()
    page.set_viewport_size({"width": 1440, "height": 1100})


def check_archived_timelines(page, archive_path, screenshots):
    records = json.loads(archive_path.read_text())["incidents"]
    assert records, "The incident archive is empty"

    def utc(value):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)

    FixtureHandler.archived_incidents = records
    FixtureHandler.copilot_available = False
    try:
        page.goto(page.evaluate("location.origin") + "/incidents")
        assert page.evaluate("timelineTime('2026-10-15T16:42:54.000001+03:00')") == "2026-10-15 13:42:54.000001 UTC"
        assert page.evaluate("timelineTime('2026-10-15T13:42:54Z')") == "2026-10-15 13:42:54 UTC"
        assert page.evaluate("timelineTime('invalid')") == "Unavailable"
        assert page.evaluate("timelineTime(null)") == "Unavailable"
        expect(page.locator("#incident-rows tr")).to_have_count(min(20, len(records)))
        page.evaluate("id => showIncident(id)", records[0]["incident"]["incident_id"])
        expect(page.locator("#detail-notice")).to_contain_text("Selected evidence fields")
        next_incident = records[min(1, len(records) - 1)]["incident"]
        page.evaluate("""id => {
            document.getElementById('incident-dialog').close();
            showIncident(id);
        }""", next_incident["incident_id"])
        expect(page.locator("#detail-notice")).to_contain_text("Selected evidence fields")
        expect(page.locator("#detail-title")).to_have_text(next_incident["summary"])
        for record in records:
            incident = record["incident"]
            expected = sorted(record["events"], key=lambda event: (utc(event["timestamp"]), event["event_id"]))
            # Select by identity so duplicate archive summaries are unambiguous.
            page.evaluate("id => showIncident(id)", incident["incident_id"])
            expect(page.locator("#detail-notice")).to_contain_text("Selected evidence fields")
            entries = page.locator("#incident-timeline [data-event-id]")
            expect(entries).to_have_count(len(expected))
            assert entries.evaluate_all("items => items.map(el => el.dataset.eventId)") == [event["event_id"] for event in expected]
            for index, event in enumerate(expected):
                stamp = utc(event["timestamp"]).isoformat(sep=" ").replace("+00:00", " UTC")
                expect(entries.nth(index).locator("p").first).to_contain_text(stamp)
                details = json.loads(entries.nth(index).locator("pre").inner_text())
                assert "tool_output_tail" not in details and "message" not in details
            page.locator("#stage-events").click()
            page.locator("#walkthrough-evidence-tab").click()
            expect(page.locator("#walkthrough-notice")).to_contain_text("Loaded")
            persisted = page.locator("#walkthrough-body .walkthrough-source").nth(1).locator("[data-event-id]")
            expect(persisted).to_have_count(len(expected))
            assert persisted.evaluate_all("items => items.map(el => el.dataset.eventId)") == [event["event_id"] for event in expected]
            for index, event in enumerate(expected):
                stamp = utc(event["timestamp"]).isoformat(sep=" ").replace("+00:00", " UTC")
                expect(persisted.nth(index).locator("p").first).to_contain_text(stamp)
            for width, height in [(1440, 1100), (390, 844), (320, 640)]:
                page.set_viewport_size({"width": width, "height": height})
                assert page.locator("#incident-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
                if screenshots and width != 320:
                    page.locator("#incident-timeline").scroll_into_view_if_needed()
                    page.screenshot(path=str(screenshots / f"archive-{incident['pattern']}-{width}.png"))
            page.keyboard.press("Escape")
            expect(page.locator("#incident-dialog")).not_to_be_visible()
        if len(records) > 1:
            old, current = records[:2]
            path = f"/api/incidents/{old['incident']['incident_id']}/events"
            payload = page.request.get(page.evaluate("location.origin") + path).json()
            page.evaluate("""({path, payload}) => {
                window.archiveOriginalFetch = window.fetch;
                window.fetch = (...args) => String(args[0]) === path
                    ? new Promise(resolve => {
                        document.body.dataset.archiveEvidenceHeld = 'true';
                        window.releaseArchiveEvidence = () => resolve(new Response(JSON.stringify(payload), {status: 200}));
                    })
                    : window.archiveOriginalFetch(...args);
            }""", {"path": path, "payload": payload})
            page.evaluate("id => { showIncident(id); }", old["incident"]["incident_id"])
            expect(page.locator("body")).to_have_attribute("data-archive-evidence-held", "true")
            page.evaluate("id => showIncident(id)", current["incident"]["incident_id"])
            expect(page.locator("#detail-notice")).to_contain_text("Selected evidence fields")
            page.evaluate("""async () => {
                window.fetch = window.archiveOriginalFetch; window.releaseArchiveEvidence();
                delete document.body.dataset.archiveEvidenceHeld;
                await new Promise(resolve => setTimeout(resolve, 20));
            }""")
            expected_ids = [event["event_id"] for event in sorted(current["events"], key=lambda item: (utc(item["timestamp"]), item["event_id"]))]
            assert page.locator("#incident-timeline [data-event-id]").evaluate_all("items => items.map(el => el.dataset.eventId)") == expected_ids
            expect(page.locator("#detail-title")).to_have_text(current["incident"]["summary"])
            page.keyboard.press("Escape")
        print(f"PASS: retained archive timelines: {len(records)} incidents, {sum(len(item['events']) for item in records)} events; source: {archive_path}")
    finally:
        FixtureHandler.archived_incidents = None
        FixtureHandler.copilot_available = True


def check_attack_path(page, origin, screenshots, worker):
    path = page.get_by_role('region', name='Attack Path', exact=True)
    picker = path.get_by_label('Recorded exercise')
    expect(path.locator('.path-evidence')).to_contain_text('cancelled')
    cancelled = picker.input_value()
    picker.select_option('preview')
    expect(path).to_contain_text('Fixture preview')
    expect(path).to_contain_text('Outcome uncertain')
    expect(path).to_contain_text('.123456 UTC')
    picker.select_option(cancelled)
    page.get_by_role('button', name='Start no-op exercise', exact=True).click()
    expect(path).to_contain_text('Live observation')
    identity = picker.input_value()
    url = origin + '/api/exercises/' + identity
    queued = page.request.get(url).json()
    # Duplicate, disconnected and incomplete reads must not advance the cursor.
    snapshots = [queued, None]

    def read(route):
        assert route.request.method == 'GET'
        if not snapshots:
            route.continue_()
            return
        data = snapshots.pop(0)
        if data is None:
            route.fulfill(status=503, json={})
        else:
            route.fulfill(json=data)

    page.route(url, read)
    worker()
    saved = page.request.get(url).json()
    assert saved['state'] == 'completed' and saved['outcome'] == 'not_applicable'
    snapshots.append({**saved, 'steps': saved['steps'][::2]})
    expect(path).to_contain_text('Stale or incomplete', timeout=7000)
    expect(path.locator('.path-steps li')).to_have_count(1)
    expect(path).to_contain_text('Archive replay', timeout=7000)
    page.unroute(url)
    assert not snapshots
    expect(path.locator('.path-steps li')).to_have_count(3)
    evidence = path.locator('.path-evidence')
    expect(evidence).to_contain_text('Recorded by exercise-worker')
    expected = evidence.inner_text()
    assert saved['event_id'] in expected and saved['attempt_id'] in expected
    for rate in ('2', '4'):
        path.get_by_label('Playback speed').select_option(rate)
        path.get_by_role('button', name='Play', exact=True).click()
        expect(path).to_contain_text('Step 1 of 3')
        expect(path).to_contain_text('Step 3 of 3')
        assert evidence.inner_text() == expected
    path.get_by_label('Playback speed').select_option('1')
    path.get_by_role('button', name='Restart playback').press('Enter')
    path.get_by_role('button', name='Play', exact=True).click()
    path.get_by_role('button', name='Pause', exact=True).press('Enter')
    path.get_by_role('button', name='Next step').press('Enter')
    expect(evidence).to_contain_text(saved['steps'][1]['step_id'])
    path.locator('summary').click()
    expect(path.locator('pre')).to_contain_text('def work_once')
    page.emulate_media(reduced_motion='reduce')
    for width in (1440, 768, 390, 320):
        page.set_viewport_size({'width': width, 'height': 900})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
        assert path.locator('[aria-current]').evaluate("el => getComputedStyle(el).animationName") == 'none'
        if screenshots:
            path.locator('details').evaluate('el => el.open = false')
            path.screenshot(path=str(screenshots / f'attack-path-{width}.png'))
    page.emulate_media(reduced_motion='no-preference')
    picker.select_option(cancelled)
    picker.select_option(identity)
    expect(evidence).to_contain_text(saved['event_id'])
    assert page.request.get(url).json() == saved
    print('PASS: recorded no-op playback, fixture preview, resync, keyboard and mobile')


def check_findings(page, origin, screenshots, worker):
    page.get_by_role('link', name='Review in Findings').click()
    root = page.locator('.findings')
    expect(root.get_by_label('Recorded run')).not_to_have_value('')
    for label, value in [('Title', 'Synthetic worker review'), ('Affected surface', 'Disposable local worker'),
                         ('Observed behavior', '<script>unsafe()</script>\nNo target effect observed'),
                         ('Severity justification', 'No impact demonstrated'), ('Remediation', 'Check the next observation')]:
        root.get_by_label(label, exact=True).fill(value)
    root.get_by_role('button', name='Save candidate').click()
    expect(root.locator('.finding-detail')).to_contain_text('<script>unsafe()</script>')
    assert not root.locator('script').count()
    for decision in ('confirmed', 'remediation'):
        root.get_by_label('Decision', exact=True).select_option(decision)
        root.get_by_label('Reason').fill('Synthetic fixture review')
        root.get_by_role('button', name='Save review').click()
        expect(root.locator('.finding-detail')).to_contain_text(decision + ' · Revision')
    root.get_by_role('link', name='Inspect original observation').click()
    expect(page.locator('.path-evidence')).to_contain_text('scenario returned')
    assert '#run=' in page.url
    page.get_by_role('button', name='Start no-op exercise', exact=True).click()
    expect(page.locator('.path-status')).to_contain_text('Live observation')
    worker()
    expect(page.locator('.path-status')).to_contain_text('Archive replay')

    def unavailable(route):
        expect(root.get_by_role('status')).to_have_text('Loading findings…')
        for label in ('Filter by state', 'Filter by severity'):
            expect(root.get_by_label(label)).to_be_disabled()
        route.fulfill(status=503, json={'detail': 'Fixture findings unavailable'})

    page.route('**/api/engagements/*/findings', unavailable, times=1)
    page.goto(origin + '/findings')
    expect(root.get_by_role('status')).to_have_text('Fixture findings unavailable')
    for label in ('Filter by state', 'Filter by severity'):
        expect(root.get_by_label(label)).to_be_disabled()
    page.reload()
    expect(root.get_by_label('Filter by severity')).to_be_enabled()
    root.get_by_label('Filter by state').select_option('remediation')
    root.get_by_role('button', name='Synthetic worker review', exact=False).click()
    root.get_by_label('Recorded run').select_option(index=1)
    root.get_by_label('Reason').fill('token=synthetic-private-value')
    root.get_by_role('button', name='Record retest').click()
    expect(root.locator('.finding-detail')).to_contain_text('inconclusive · Revision 4')
    expect(root.locator('.finding-detail')).to_contain_text('[redacted]')
    report = page.request.get(origin + root.get_by_text('Export redacted JSON').get_attribute('href'))
    assert report.ok and report.json()['state'] == 'inconclusive'
    assert 'synthetic-private-value' not in report.text()
    if screenshots:
        (screenshots / 'synthetic-finding.json').write_bytes(report.body())
    for width in (1440, 768, 390, 320):
        page.set_viewport_size({'width': width, 'height': 900})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
        if screenshots:
            root.screenshot(path=str(screenshots / f'findings-{width}.png'))
    print('PASS: synthetic finding, operator review, no-op retest, safe output and JSON export')


def check_engagements(page, origin, configured, screenshots, worker=None):
    page.goto(origin + '/engagements')
    expect(page.locator('#workspace-mode')).to_have_text('SCOPE RECORDS')
    if not configured:
        expect(page.locator('#engagements-capability')).to_contain_text('not configured')
        expect(page.locator('#engagement-new')).to_be_disabled()
        return
    expect(page.locator('#engagements-notice')).to_contain_text('No engagements yet')
    page.get_by_role('button', name='New engagement').click()
    page.locator('#e-name').fill('Synthetic local lab <script>')
    page.locator('#e-owner').fill('Fixture owner')
    page.locator('#e-authorized-by').fill('Fixture authorizer')
    page.locator('#e-authorization-reference').fill('private-browser-authorization')
    page.locator('#e-cleanup').fill('Remove disposable fixture files after the exercise.')
    page.locator('#engagement-scenarios input[value="noop"]').check()
    page.locator('#e-confirmed').check()
    page.locator('#e-status').select_option('active')
    page.get_by_role('button', name='Save scope', exact=True).click()
    expect(page.locator('#engagement-identity')).to_contain_text('Scope revision 1')
    assert '<script>' in page.locator('#e-name').input_value()
    page.locator('#target-name').fill('Synthetic Range')
    page.locator('#target-url').fill('http://LOCALHOST:8080/lab/')
    page.get_by_role('button', name='Save target', exact=True).click()
    expect(page.locator('#engagement-identity')).to_contain_text('Scope revision 2')
    expect(page.locator('#engagement-targets')).to_contain_text('http://localhost:8080/lab')
    # Keyboard target editing and a genuine optimistic conflict.
    page.get_by_role('button', name='Edit target', exact=True).focus()
    page.keyboard.press('Enter')
    expect(page.locator('#target-name')).to_be_focused()
    page.locator('#target-name').fill('Edited fixture target')
    page.get_by_role('button', name='Save target', exact=True).click()
    expect(page.locator('#engagement-identity')).to_contain_text('Scope revision 3')
    identity = page.url.rsplit('/', 1)[-1]
    response = page.request.get(origin + '/api/engagements/' + identity)
    item = response.json()
    payload = {key: value for key, value in item.items() if key not in ('engagement_id', 'targets', 'created_at', 'updated_at')}
    payload['name'] = 'Concurrent fixture change'
    assert page.request.put(origin + '/api/engagements/' + identity, data=payload, headers={'Origin': origin}).status == 200
    page.locator('#e-name').fill('Retained local edit')
    page.get_by_role('button', name='Save scope', exact=True).click()
    expect(page.locator('#engagements-notice')).to_contain_text('Scope changed')
    expect(page.locator('#e-name')).to_have_value('Retained local edit')
    page.get_by_role('button', name='Refresh scope').click()
    expect(page.locator('#engagement-identity')).to_contain_text('Scope revision 4')
    expect(page.locator('#e-name')).to_have_value('Concurrent fixture change')
    page.get_by_text('Safe scope export', exact=True).click()
    page.get_by_role('button', name='Load export', exact=True).click()
    expect(page.locator('#engagement-export-output')).to_contain_text('localhost')
    assert 'private-browser-authorization' not in page.locator('#engagement-export-output').inner_text()
    # Read failure retains an explicitly stale view and offers refresh.
    page.route('**/api/engagements/' + identity, lambda route: route.fulfill(status=503, json={'detail': 'Fixture scope read unavailable'}))
    page.get_by_role('button', name='Refresh scope').click()
    expect(page.locator('#engagements-notice')).to_contain_text('stale')
    page.unroute('**/api/engagements/' + identity)
    page.get_by_role('button', name='Refresh scope').click()
    expect(page.locator('#engagements-notice')).to_contain_text('Scope loaded')
    for width, height in ((1440, 1100), (768, 1024), (390, 844), (320, 780)):
        page.set_viewport_size({'width': width, 'height': height})
        page.emulate_media(reduced_motion='reduce')
        overflow = page.evaluate("""() => [...document.querySelectorAll('#workspace *')].filter(el => {
            const r = el.getBoundingClientRect(); return r.width && r.right > window.innerWidth;
        }).map(el => ({tag: el.tagName, id: el.id, width: el.getBoundingClientRect().width, right: el.getBoundingClientRect().right}))""")
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), (width, overflow)
        expect(page.locator('#engagements-title')).to_be_visible()
        if screenshots:
            page.screenshot(path=str(screenshots / f'engagements-{width}.png'), full_page=True)
    # Larger text exposes intrinsic-width assumptions across platform fonts.
    page.set_viewport_size({'width': 320, 'height': 780})
    page.evaluate("document.documentElement.style.fontSize = '18px'")
    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), '320px enlarged text'
    if screenshots:
        page.screenshot(path=str(screenshots / 'engagements-320-large-text.png'), full_page=True)
    page.evaluate("document.documentElement.style.removeProperty('font-size')")
    page.set_viewport_size({'width': 1440, 'height': 1100})
    page.emulate_media(reduced_motion='no-preference')
    for route, title in [('targets', 'Approved target scope.'), ('exercises', 'Exercises / Attack Path.'), ('findings', 'Findings / Retests.'), ('evidence', 'Evidence workspace.')]:
        page.goto(origin + '/' + route)
        expect(page.locator('#workbench-title')).to_have_text(title)
        expect(page.locator('#workspace-context-status')).to_contain_text('Revision 4')
        for width in (1440, 768, 390, 320):
            page.set_viewport_size({'width': width, 'height': 900})
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), (route, width)
            if screenshots:
                page.screenshot(path=str(screenshots / f'workspace-{route}-{width}.png'), full_page=True)
        assert page.get_by_role('button', name='Start exercise', exact=True).count() == 0
        if route == 'exercises' and worker:
            expect(page.locator('#workbench-content')).to_contain_text('No recorded exercises')
            page.get_by_role('button', name='Start no-op exercise', exact=True).click()
            expect(page.locator('#workbench-content')).to_contain_text('queued')
            page.get_by_role('button', name='Cancel exercise', exact=True).click()
            expect(page.locator('#workbench-content')).to_contain_text('cancelled')
            check_attack_path(page, origin, screenshots, worker)
            check_findings(page, origin, screenshots, worker)
    page.set_viewport_size({'width': 1440, 'height': 1100})
    page.goto(origin + '/engagements/' + identity)
    expect(page.locator('#engagement-identity')).to_contain_text('Scope revision 4')
    # Logout removes private form values as well as visible workspace data.
    page.get_by_role('button', name='Sign out').click()
    expect(page.locator('#e-authorization-reference')).to_have_value('')
    page.locator('#admin-username').fill('browser.admin')
    page.locator('#admin-password').fill('browser administrator passphrase')
    page.get_by_role('button', name='Open dashboard').click()
    expect(page.locator('#engagement-identity')).to_contain_text('Scope revision 4')
    page.goto(origin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--python",
        default=str(ROOT / "range/.venv/bin/python"),
        help="Interpreter with dashboard dependencies",
    )
    parser.add_argument(
        "--screenshots",
        type=Path,
        help="Optional directory for desktop and mobile screenshots",
    )
    parser.add_argument("--admin-setup", action="store_true", help="Exercise first-run administrator setup and account sign-in")
    parser.add_argument("--incident-archive", type=Path,
                        default=ROOT / "ai-copilot/eval/sprint3_incidents.json",
                        help="Read-only retained incident/evidence JSON export for timeline checks")
    parser.add_argument("--exercises", action="store_true", help="Check explicit no-op queue/cancel controls in administrator mode")
    parser.add_argument("--readiness", action="store_true", help="Verify exercise delivery against a disposable Detection Engine")
    args = parser.parse_args()
    if args.readiness:
        if not args.exercises or not args.screenshots:
            parser.error("--readiness requires --exercises and a new --screenshots directory")
        args.screenshots.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.exercises and not args.admin_setup:
        parser.error("--exercises requires --admin-setup")
    with (
        tempfile.TemporaryDirectory(prefix="bantis-audit-browser-") as audit_dir,
        tempfile.TemporaryDirectory(prefix="bantis-response-browser-") as response_dir,
        tempfile.TemporaryDirectory(prefix="bantis-admin-browser-") as admin_dir,
        tempfile.TemporaryDirectory(prefix="bantis-provider-browser-") as provider_fixture_dir,
        ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler) as upstream,
        ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler) as analysis_upstream,
    ):
        audit_path = Path(audit_dir) / "reviews.sqlite3"
        for sequence in range(1, 24):
            append_audit(audit_path, sequence)
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        analysis_thread = threading.Thread(target=analysis_upstream.serve_forever, daemon=True)
        analysis_thread.start()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        token = secrets.token_urlsafe(32)
        environment = {
            **os.environ,
            "DASHBOARD_TOKEN": token,
            "DASHBOARD_FINDINGS_ENABLED": "true" if args.exercises else "false",
            "DASHBOARD_EXERCISE_ENABLED": "true" if args.exercises else "false",
            "BANTIS_ENV": "range-local",
            "DASHBOARD_STATE_DIR": admin_dir if args.admin_setup else "",
            "BANTIS_SECRETS_KEY_FILE": "",
            "DASHBOARD_ORCHESTRATION_ENABLED": "true" if args.admin_setup else "false",
            "DASHBOARD_ORCHESTRATION_RANGE": "false",
            "DASHBOARD_ENGAGEMENT_EDIT_ENABLED": "true" if args.admin_setup else "false",
            "DASHBOARD_ORIGIN": origin,
            "DETECTION_ENGINE_URL": f"http://127.0.0.1:{upstream.server_port}",
            "DASHBOARD_POLL_SECONDS": "1",
            "DASHBOARD_AUDIT_PATH": str(audit_path),
            "COPILOT_API_URL": f"http://127.0.0.1:{analysis_upstream.server_port}",
            "COPILOT_API_TOKEN": "browser-fixture-copilot-token",
            "GAP_DETECTOR_API_URL": "",
        }
        seed_response_queue(args.python, Path(response_dir), environment)
        factory = "bantis_dashboard.main:create_app"
        if args.admin_setup:
            # Inject fixture transports only in this disposable test factory.
            # Production uses the fixed HTTPS Anthropic and Telegram endpoints.
            fixture = Path(provider_fixture_dir) / "provider_browser_fixture.py"
            fixture.write_text('''import asyncio
import json
from pathlib import Path
import httpx
from bantis_dashboard.main import create_app as dashboard_app
from bantis_dashboard.telegram_setup import TEST_MESSAGE
from bantis_dashboard.secret_store import SecretStore

def handle(request):
    if request.headers.get("x-api-key") != "browser-fixture-provider-key":
        return httpx.Response(401, json={"error": "private-provider-error"})
    return httpx.Response(200, json={"type": "message", "role": "assistant", "content": [{"type": "text", "text": "OK"}]})

def telegram(request):
    if "browser-fixture-telegram-token" not in request.url.path:
        return httpx.Response(401, json={"ok": False, "error_code": 401, "description": "private-telegram-error"})
    chat_id = int(json.loads(request.content)["chat_id"])
    return httpx.Response(200, json={"ok": True, "result": {"message_id": 1, "chat": {"id": chat_id}, "text": TEST_MESSAGE}})

class ComposeFixture:
    def __init__(self):
        self.attempts = 0
        self.services = []

    async def run(self, argv, *, env, cwd, line=None, timeout=30, capture=False):
        if "context" in argv:
            return 0, "unix:///var/run/docker.sock"
        if "info" in argv or "config" in argv:
            return 0, ""
        if "ps" in argv:
            return 0, json.dumps([{"Service": name, "State": "running", "Health": "healthy"} for name in self.services])
        if "logs" in argv:
            counter = 0
            while True:
                if line:
                    await line(f"2026-11-24T10:00:{counter:02d}Z service fixture log <img src=x onerror=window.untrustedExecuted=true>")
                    await line("Authorization: Bearer " + SecretStore(Path(env["BANTIS_ORCHESTRATION_STATE"])).read("orchestration")[0]["copilot_api_token"])
                counter += 1
                await asyncio.sleep(0.3)
        if "up" in argv:
            self.attempts += 1
            if line:
                await line("Building fixture services")
            if self.attempts == 1:
                return 1, ""
            self.services = argv[argv.index("--wait-timeout") + 2:]
            return 0, ""
        raise RuntimeError("Unexpected fixture command")

def create_app():
    return dashboard_app(provider_transport=httpx.MockTransport(handle), telegram_transport=httpx.MockTransport(telegram), orchestration_runner=ComposeFixture())
''')
            environment["PYTHONPATH"] = provider_fixture_dir + os.pathsep + str(ROOT / "dashboard")
            factory = "provider_browser_fixture:create_app"
        process = subprocess.Popen(
            # The interpreter is an operator CLI argument; argv and fixture code are fixed.
            # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            [
                args.python,
                "-m",
                "uvicorn",
                factory,
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--loop",
                "asyncio",
                "--log-level",
                "error",
                "--no-access-log",
            ],
            cwd=ROOT / "dashboard",
            env=environment,
        )
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    # The origin is fixed loopback with an OS-assigned fixture port.
                    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
                    with urlopen(origin + "/health", timeout=1) as response:
                        assert response.status == 200
                    break
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(
                            "Disposable dashboard did not start"
                        ) from None
                    time.sleep(0.1)
            if args.admin_setup:
                # Playwright may use a separate interpreter without app dependencies.
                credential = subprocess.run(
                    # The interpreter is an operator CLI argument; argv and fixture code are fixed.
                    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
                    [args.python, "-c", "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); from bantis_dashboard.secret_store import SecretStore; print(SecretStore(Path(sys.argv[2])).read('orchestration')[0]['copilot_api_token'])",
                     str(ROOT / "dashboard"), admin_dir],
                    text=True, capture_output=True, check=True,
                )
                FixtureHandler.copilot_token = credential.stdout.strip()
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                page = browser.new_page(viewport={"width": 1440, "height": 1100})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(origin)
                if args.admin_setup:
                    check_admin_setup(page, origin, token, args.screenshots)
                else:
                    page.get_by_label("Dashboard access token").fill("wrong")
                    page.get_by_role("button", name="Open dashboard").click()
                    expect(page.locator("#login-error")).to_contain_text("Invalid dashboard access token")
                    page.get_by_label("Dashboard access token").fill(token)
                    page.get_by_role("button", name="Open dashboard").click()
                expect(page.locator("#incident-rows tr")).to_have_count(20)
                expect(page.locator("#connection-label")).to_have_text(
                    "Live connection · periodic updates"
                )
                expect(page.locator("#total-incidents")).to_have_text("21")
                assert page.evaluate("window.untrustedExecuted") is None
                assert page.locator("#incident-rows img").count() == 0
                page.locator("#next").click()
                expect(page.locator("#page-label")).to_have_text(
                    "21–21 of 21 matching incidents"
                )
                page.locator("#previous").click()
                expect(page.locator("#incident-rows tr")).to_have_count(20)
                page.locator("#severity").select_option("high")
                page.get_by_role("button", name="Apply filters").click()
                expect(page.locator("#incident-rows tr")).to_have_count(1)
                page.locator(".incident-link").click()
                expect(page.locator("#detail-notice")).to_contain_text(
                    "Selected evidence fields"
                )
                expect(page.locator("#detail-content")).to_contain_text(
                    "malicious-dependency"
                )
                assert (
                    "private-tool-output"
                    not in page.locator("#detail-content").inner_text()
                )
                page.get_by_role("button", name="Close ×").click()
                page.locator("#pattern").fill("missing-pattern")
                page.get_by_role("button", name="Apply filters").click()
                expect(page.locator("#list-notice")).to_have_text(
                    "No incidents match these filters."
                )
                page.get_by_role("button", name="Reset", exact=True).click()
                expect(page.locator("#incident-rows tr")).to_have_count(20)
                if args.screenshots:
                    args.screenshots.mkdir(parents=True, exist_ok=True)
                    page.screenshot(
                        path=str(args.screenshots / "dashboard-desktop.png"),
                        full_page=True,
                    )
                FixtureHandler.available = False
                expect(page.locator("#engine-status")).to_have_text(
                    "Unavailable", timeout=10000
                )
                expect(page.locator("#list-notice")).to_contain_text(
                    "Showing stale data", timeout=10000
                )
                expect(page.locator("#incident-rows tr")).to_have_count(20)
                expect(page.locator("#total-incidents")).to_have_text("21")
                FixtureHandler.available = True
                expect(page.locator("#engine-status")).to_have_text(
                    "Available", timeout=10000
                )
                page.evaluate("state.socket.close()")
                expect(page.locator("#connection-label")).to_have_text(
                    "Live connection · periodic updates", timeout=10000
                )
                page.set_viewport_size({"width": 390, "height": 844})
                expect(
                    page.get_by_role("heading", name="Environment overview.")
                ).to_be_visible()
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
                if args.screenshots:
                    page.screenshot(
                        path=str(args.screenshots / "dashboard-mobile.png"),
                        full_page=True,
                    )
                check_incidents(page, args.screenshots)
                check_unclassified_mapping(page, args.screenshots)
                check_live_feed(page, args.screenshots)
                check_archive_pages(page)
                check_audit_log(page, audit_path, args.screenshots)
                check_archived_timelines(page, args.incident_archive, args.screenshots)
                if args.exercises:
                    # Disposable fixture stop state, only after response-review checks finish.
                    stop = Path(response_dir) / 'kill-switch'
                    stop.write_text(json.dumps({'level':'auto-off','ai_off':True}))
                    stop.chmod(0o600)
                def run_worker():
                    subprocess.run(
                        [args.python, "-m", "bantis_dashboard.exercise_worker", "--once"],
                        env={**environment, "PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT / "dashboard")])},
                        cwd=ROOT, check=True, timeout=15,
                    )

                check_engagements(page, origin, args.admin_setup, args.screenshots,
                                  run_worker if args.exercises else None)
                page.get_by_role("button", name="Sign out").click()
                expect(page.locator("#audit-rows tr")).to_have_count(0)
                expect(page.locator("#login-screen")).to_be_visible()
                expect(page.locator("#incident-rows tr")).to_have_count(0)
                expect(page.locator("#live-rows tr")).to_have_count(0)
                expect(page.locator("#walkthrough-view")).to_be_hidden()
                expect(page.locator("#walkthrough-body")).to_be_empty()
                assert page.evaluate("Object.keys(walkthrough.code).length") == 0
                expect(page.locator("#walkthrough-m8")).to_be_hidden()
                expect(page.locator("#walkthrough-m8-body")).to_be_empty()
                expect(page.locator("#walkthrough-m8-toggle")).to_have_attribute("aria-expanded", "false")
                if args.admin_setup:
                    expect(page.locator("#admin-fields")).to_be_visible()
                    expect(page.locator("#admin-password")).to_have_value("")
                    expect(page.locator("#setup-screen")).to_be_hidden()
                assert not errors, errors
                if args.readiness:
                    from readiness import measure
                    measure(args, Path(admin_dir), browser.version)
                browser.close()
                print(
                    f"PASS: {'administrator wizard, permissions, encrypted storage, AI provider, optional Telegram, orchestration, live service logs, and sign-in, ' if args.admin_setup else ''}engagement scope, dashboard, five-stage walkthrough, Response review (Approve/Modify/Dismiss), Audit log, Incidents analysis and follow-ups, and Live feed, arrivals, filters, pause/resume, clear, bounded history, gaps, stale data, reconnect, desktop/mobile, text rendering, and logout"
                )
        finally:
            process.terminate()
            process.wait(timeout=5)
            analysis_upstream.shutdown()
            analysis_thread.join(timeout=5)
            upstream.shutdown()
            thread.join(timeout=5)


if __name__ == "__main__":
    main()