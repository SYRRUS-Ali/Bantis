"""Local read-only access to proposals and mapped detection coverage."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from wsgiref.simple_server import make_server

from .review_queue import ReviewQueue
from .compliance import compliance_coverage


def create_app(queue: ReviewQueue, report_path: Path | None = None):
    def app(environ, start_response):
        headers = []
        path = environ["PATH_INFO"]
        if path not in {"/health", "/rules/suggestions/pending", "/coverage/compliance"}:
            status, result = "404 Not Found", {"error": "Not found"}
        elif environ["REQUEST_METHOD"] != "GET":
            status, result = "405 Method Not Allowed", {"error": "Method not allowed"}
            headers.append(("Allow", "GET"))
        elif path == "/health":
            report = {"status": "unconfigured", "observed_at": None}
            if report_path is not None:
                try:
                    saved = compliance_coverage(json.loads(Path(report_path).read_text()))
                    report = {"status": "ready", "observed_at": saved.get("observed_at")}
                except OSError:
                    report["status"] = "missing_or_unreadable"
                except (ValueError, TypeError, AttributeError):
                    report["status"] = "invalid"
            status, result = "200 OK", {"status": "ok", "report": report}
        elif path == "/coverage/compliance":
            try:
                if report_path is None:
                    raise ValueError("report path required")
                result = compliance_coverage(json.loads(Path(report_path).read_text()))
                status = "200 OK"
            except (OSError, ValueError, TypeError, AttributeError):
                status, result = "503 Service Unavailable", {"error": "Compliance coverage unavailable"}
        else:
            try:
                result = {"items": queue.list(status="pending_review")}
                status = "200 OK"
            except (OSError, ValueError, sqlite3.Error):
                status, result = "503 Service Unavailable", {"error": "Review queue unavailable"}
        body = json.dumps(result).encode("utf-8")
        start_response(status, headers + [("Content-Type", "application/json"),
                                         ("Content-Length", str(len(body))),
                                         ("Cache-Control", "no-store")])
        return [body]

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve pending proposals and mapped detection coverage on loopback.")
    parser.add_argument("--queue", required=True, type=Path)
    parser.add_argument("--port", type=int, default=8300)
    parser.add_argument("--report", type=Path, help="Saved gap report for /coverage/compliance")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    with make_server("127.0.0.1", args.port, create_app(ReviewQueue(args.queue), args.report)) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())