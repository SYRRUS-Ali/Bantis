"""Real producer formatting, HTTP ingestion, scheduling, and gap-detector CLI."""

import importlib.util
import json
import logging
import os
import socket
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

from gap_detector.client import IncidentClient
from gap_detector.review_queue import ReviewQueue, queue_path

ROOT = Path(__file__).resolve().parents[2]


def test_saved_producer_log_compared_with_real_scheduled_incidents(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    credentials = tmp_path / 'producers.json'
    token = 'gap-integration-fixture-token-with-32-bytes'
    credentials.write_text(json.dumps([{'id':'gap-fixture','token':token,'sources':['attack-sim']}]))
    credentials.chmod(0o600)
    env = {**os.environ, "DETECTION_PRODUCERS_FILE": str(credentials), "DATABASE_URL": f"sqlite:///{tmp_path / 'detection.db'}",
           "CORRELATION_INTERVAL_SECONDS": "0.02",
           "DETECTION_RULE_REVIEW_QUEUE": str(tmp_path / "gaps.json.review.sqlite3")}
    env.pop("BANTIS_ALLOW_UNAUTHENTICATED_EVENTS", None)
    with (tmp_path / "server.log").open("w") as server_log:
        server = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=ROOT / "detection-engine", env=env, stdout=server_log, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with urlopen(url + "/health", timeout=0.2) as response:
                        assert response.status == 200
                    break
                except (URLError, TimeoutError):
                    if server.poll() is not None or time.monotonic() > deadline:
                        raise AssertionError("temporary Detection Engine failed to start")
                    time.sleep(0.05)

            spec = importlib.util.spec_from_file_location("attack_logging", ROOT / "attack-sim/logging_config.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            formatter = module.JSONFormatter()
            now = datetime.now(timezone.utc)
            lines = []
            for event_id, scenario, status, age in [
                ("dependency", "malicious-dependency", "failure", 0),
                ("secret", "leaked-secret", "failure", 0),
                ("isolated", "typosquatting", "success", 400),
                ("lost", "compromised-ci-step", "success", 400),
                ("invalid", "compromised-ci-step", "error", 400),
            ]:
                record = logging.LogRecord("attack_sim", logging.INFO, "", 0, "exercise result", (), None)
                record.created = (now - timedelta(seconds=age)).timestamp()
                record.event_id = event_id
                record.source = "attack-sim"
                record.event_type = "attack_scenario_run"
                record.details = {"scenario": scenario, "status": status}
                line = formatter.format(record)
                lines.append(line)
                if event_id != "lost":  # producer evidence exists despite a forwarding loss
                    request = Request(url + "/events", data=line.encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
                    with urlopen(request, timeout=2) as response:
                        assert response.status == 201
            history = tmp_path / "attack.log"
            history.write_text("\n".join(lines) + "\nsuccess: scenario finished\n")
            client = IncidentClient(url, page_size=1)
            deadline = time.monotonic() + 5
            while True:
                try:
                    if client.incidents():
                        break
                except ValueError:
                    pass  # scheduler insertion can invalidate a scan; retry as the service does
                assert time.monotonic() < deadline, "scheduler did not form the composite incident"
                time.sleep(0.02)
            before_drafting = client.incidents()
            output = tmp_path / "gaps.json"
            command = [sys.executable, "-m", "gap_detector", "--history", str(history),
                       "--detection-url", url, "--output", str(output)]
            result = subprocess.run(command, cwd=ROOT / "gap-detector", capture_output=True, text=True, timeout=10)
            assert result.returncode == 1, result.stderr
            report = json.loads(output.read_text())
            assert report["counts"] == {"detected": 2, "gap": 2, "late_detection": 0, "pending": 0, "invalid": 1}
            runs = {item["event_id"]: item for item in report["runs"]}
            assert runs["dependency"]["incident_ids"] == runs["secret"]["incident_ids"]
            assert runs["lost"]["state"] == runs["isolated"]["state"] == "gap"
            drafts = report["rule_suggestions"]["drafts"]
            assert {draft["scenario"] for draft in drafts} == {"typosquatting"}
            assert report["delivery_verification"]["lost"] == "not_stored"
            assert all(draft["enabled"] is False for draft in drafts)
            assert {event_id for draft in drafts for event_id in draft["evidence"]["event_ids"]} == {"isolated"}
            offline = tmp_path / "drafts.json"
            result = subprocess.run(
                [sys.executable, "-m", "gap_detector.suggester", "--report", str(output), "--output", str(offline)],
                cwd=ROOT / "gap-detector", capture_output=True, text=True, timeout=10,
            )
            assert result.returncode == 0, result.stderr
            assert json.loads(offline.read_text()) == report["rule_suggestions"]
            # Settle the isolated fixture's server receipt time before approval.
            # Old producer timestamps alone must not bypass the burst quiet period.
            with sqlite3.connect(tmp_path / "detection.db") as database:
                database.execute("UPDATE events SET received_at = ? WHERE event_id = 'isolated'",
                                 ((datetime.now(timezone.utc) - timedelta(seconds=61)).isoformat(),))
            queue = ReviewQueue(queue_path(output))
            pending = queue.list()
            assert len(pending) == len(drafts)
            assert all(item["status"] == "pending_review" for item in pending)
            for item in pending:
                decision = queue.decide(item["proposal_id"], "approved", confidence=0.65, reviewer="integration-reviewer",
                                        reason="Reviewed isolated coverage and benign cases")
                assert decision["draft"]["enabled"] is False
            deadline = time.monotonic() + 5
            while True:
                try:
                    activated = client.incidents()
                    if len(activated) == len(before_drafting) + 1:
                        break
                except ValueError:
                    pass
                assert time.monotonic() < deadline, "approved rule did not activate without restart"
                time.sleep(0.02)
            with urlopen(url + "/incidents?pattern=scenario-typosquatting", timeout=2) as response:
                fallback, = json.load(response)["items"]
            assert fallback["correlated_event_ids"] == ["isolated"]
            assert fallback["confidence"] == 0.65
            time.sleep(0.1)
            assert client.incidents() == activated
            cases = [case["event"] for draft in drafts for case in draft["validation_cases"]]
            validation = subprocess.run(
                [sys.executable, "-c",
                 "import json, sys; from app.models import EventIn; "
                 "[EventIn.model_validate(event) for event in json.load(sys.stdin)]"],
                cwd=ROOT / "detection-engine", input=json.dumps(cases),
                capture_output=True, text=True, timeout=10,
            )
            assert validation.returncode == 0, validation.stderr
            previous = output.read_bytes()
            server.terminate()
            server.wait(timeout=5)
            result = subprocess.run(command, cwd=ROOT / "gap-detector", capture_output=True, text=True, timeout=10)
            assert result.returncode == 2
            assert output.read_bytes() == previous
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)