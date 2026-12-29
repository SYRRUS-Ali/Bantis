"""Local-only measurements for the disposable browser exercise fixture."""
import hashlib
import json
import os
import platform
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from event_delivery import Outbox  # noqa: E402


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def get(url):
    with build_opener(ProxyHandler({})).open(url, timeout=2) as response:
        return json.load(response)


@contextmanager
def engine(python, directory, listener):
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    env = {"PATH": os.environ["PATH"], "DATABASE_URL": f"sqlite:///{directory / 'engine.db'}",
           "DETECTION_PRODUCERS_FILE": str(directory / "registry.json"), "CORRELATION_INTERVAL_SECONDS": "0.1"}
    process = subprocess.Popen(
        [python, "-m", "uvicorn", "app.main:app", "--fd", str(listener.fileno()), "--log-level", "error"],
        pass_fds=(listener.fileno(),), env=env, cwd=ROOT / "detection-engine")
    try:
        deadline = time.monotonic() + 15
        while True:
            try:
                if get(url + "/health")["readiness"] == "ready":
                    break
            except OSError:
                pass
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("Disposable engine did not become ready")
            time.sleep(0.1)
        yield url
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise


def verify_delivery(python, state, directory):
    token = secrets.token_urlsafe(32)
    registry = directory / "registry.json"
    registry.write_text(json.dumps([{"id": "exercise-check", "sources": ["attack-sim"], "token": token}]))
    registry.chmod(0o600)
    with closing(sqlite3.connect((state / "exercises.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
        runs = [json.loads(row[0]) for row in db.execute("SELECT payload FROM runs ORDER BY rowid")]
    assert [r["state"] for r in runs] == ["cancelled", "completed", "completed"]
    assert all(r["scenario_id"] == "noop" and r["cleanup"] == "not_required" for r in runs)
    box = Outbox(state / "exercise-outbox.sqlite3")
    assert box.status() == {"pending": len(runs)}
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        # Hold the unlistened port so no other service can receive the credential.
        box.deliver_once(f"http://127.0.0.1:{listener.getsockname()[1]}", token)
        with box.connect() as db:
            assert db.execute("SELECT count(*) FROM delivery WHERE state='pending' AND attempts=1 AND status=0").fetchone()[0] == len(runs)
            due = db.execute("SELECT max(next_at) FROM delivery").fetchone()[0]
        with engine(python, directory, listener) as url:
            time.sleep(max(0, due - time.time()))
            start = time.perf_counter()
            box.deliver_once(url, token)
            elapsed = round((time.perf_counter() - start) * 1000, 3)
            assert not box.status()
            events = {row["event_id"]: row for row in get(url + "/events")["items"]}
            receipts = []
            for run in runs:
                event = events[run["event_id"]]
                assert event["event_type"] == "exercise_observation"
                assert event["details"]["step_id"] == run["steps"][-1]["step_id"]
                assert all(event["details"][key] == run[key] for key in ("run_id", "attempt_id", "engagement_id", "target_id"))
                receipt = get(url + "/events/" + run["event_id"] + "/receipt")
                assert receipt["producer_id"] == "exercise-check" and receipt["stored"]
                receipts.append(receipt)
            assert len(events) == len(runs)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        with engine(python, directory, listener) as url:
            for receipt in receipts:
                assert get(url + "/events/" + receipt["event_id"] + "/receipt") == receipt
    with closing(sqlite3.connect(directory / "engine.db")) as db:
        schema = db.execute("SELECT version FROM schema_versions WHERE component='detection'").fetchone()[0]
    keys = ("run_id", "event_id", "attempt_id", "state", "outcome", "steps", "cleanup", "version")
    return {"runs": [{k: r[k] for k in keys} for r in runs], "engine_schema": schema,
            "pending_after_outage": len(runs), "retry_batch_ms": elapsed, "receipts_after_restart": receipts}


def measure(args, state, chromium):
    output = args.screenshots
    with tempfile.TemporaryDirectory(prefix="bantis-receipts-") as private:
        delivery = verify_delivery(args.python, state, Path(private))
    evaluator = ROOT / "detection-engine/tests/evaluate_correlation_rules.py"
    start = time.perf_counter()
    score = subprocess.run([args.python, str(evaluator)], env={"PATH": os.environ["PATH"], "DATABASE_URL": "sqlite:///:memory:"},
                           capture_output=True, text=True, timeout=30, check=True)
    elapsed = round((time.perf_counter() - start) * 1000, 3)
    (output / "correlation.txt").write_text(score.stdout)
    files = [*output.glob("attack-path-*.png"), *output.glob("findings-*.png"),
             output / "synthetic-finding.json", output / "correlation.txt"]
    report = json.loads((output / "synthetic-finding.json").read_text())
    assert [report[key]["event_id"] for key in ("evidence", "retest")] == [r["event_id"] for r in delivery["runs"][1:]]
    sources = [Path(__file__), ROOT / "dashboard/scripts/browser_smoke.py", evaluator,
               ROOT / "detection-engine/app/correlation.py", ROOT / "detection-engine/app/models.py",
               ROOT / "dashboard/bantis_dashboard/exercises.py",
               ROOT / "dashboard/bantis_dashboard/exercise_worker.py", ROOT / "dashboard/bantis_dashboard/source_code.py",
               ROOT / "event_delivery/__init__.py"]
    manifest = {
        "schema": 1, "finished_at": datetime.now(timezone.utc).isoformat(),
        "base_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_sha256": {str(p.relative_to(ROOT)): digest(p) for p in sources},
        "archive_sha256": digest(args.incident_archive),
        "tools": {"python": platform.python_version(), "playwright": version("playwright"), "chromium": chromium,
                  "service_python": subprocess.check_output([args.python, "-V"], text=True).strip()},
        "command": sys.argv, "delivery": delivery, "synthetic_batch_process_ms": elapsed,
        "artifact_sha256": {p.name: digest(p) for p in files},
        "provenance": "Disposable local no-op runs and authenticated receipts. Synthetic review and labelled batch. Browser upstream services are fixtures."
    }
    with (output / "manifest.json").open("x") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print("PASS: delayed delivery, authenticated receipts after restart and labelled correlation batch")