"""Persistent human review and atomic registration of approved detection rules."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


def queue_path(output: Path, explicit: Path | None = None) -> Path:
    return explicit if explicit is not None else output.with_name(output.name + ".review.sqlite3")


_SELECT_PROPOSALS = """SELECT p.*, a.rule_json AS active_rule FROM proposals p
    LEFT JOIN active_rules a ON a.proposal_id = p.proposal_id"""


class ReviewQueue:
    def __init__(self, path: Path):
        self.path = Path(path)

    @contextmanager
    def _connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Restrict newly created queues; no raw event messages are stored here.
        descriptor = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(descriptor)
        with closing(sqlite3.connect(self.path, timeout=10)) as connection:
            connection.row_factory = sqlite3.Row
            with connection:
                connection.execute("""CREATE TABLE IF NOT EXISTS proposals (
                    proposal_id TEXT PRIMARY KEY,
                    draft_id TEXT NOT NULL,
                    draft_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending_review'
                        CHECK (status IN ('pending_review', 'approved', 'rejected')),
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    reviewer TEXT,
                    reason TEXT,
                    CHECK ((status = 'pending_review' AND reviewed_at IS NULL
                            AND reviewer IS NULL AND reason IS NULL)
                        OR (status != 'pending_review' AND reviewed_at IS NOT NULL
                            AND reviewer IS NOT NULL AND reason IS NOT NULL))
                )""")
                connection.execute("""CREATE TABLE IF NOT EXISTS active_rules (
                    rule_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL UNIQUE REFERENCES proposals(proposal_id),
                    rule_json TEXT NOT NULL
                )""")
                connection.execute("CREATE INDEX IF NOT EXISTS proposals_created_at ON proposals(created_at)")
            with connection:
                yield connection

    def enqueue(self, suggestions: dict) -> dict:
        """Idempotent per exact proposal; changed content needs its own review."""
        try:
            daily_limit = int(os.environ.get("RULE_PROPOSALS_DAILY_LIMIT", "20"))
        except ValueError as exc:
            raise ValueError("RULE_PROPOSALS_DAILY_LIMIT must be a nonnegative integer") from exc
        if daily_limit < 0:
            raise ValueError("RULE_PROPOSALS_DAILY_LIMIT must be a nonnegative integer")
        if (suggestions.get("schema_version") != 1
                or not isinstance(suggestions.get("drafts"), list)):
            raise ValueError("unsupported suggestions")
        rows = {}
        for draft in suggestions["drafts"]:
            if (not isinstance(draft, dict) or not isinstance(draft.get("draft_id"), str)
                    or not draft["draft_id"].strip() or draft.get("enabled") is not False
                    or draft.get("status") != "pending_review"):
                raise ValueError("only inactive pending proposals may enter review")
            payload = json.dumps(draft, sort_keys=True, separators=(",", ":"), allow_nan=False)
            proposal_id = hashlib.sha256(payload.encode()).hexdigest()
            rows[proposal_id] = (proposal_id, draft["draft_id"], payload)
        with self._connect() as connection:
            # Serialize admission across processes before reading the daily count.
            connection.execute("BEGIN IMMEDIATE")
            now = datetime.now(timezone.utc)
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            end = start + timedelta(days=1)
            used, = connection.execute(
                "SELECT COUNT(*) FROM proposals WHERE created_at >= ? AND created_at < ?",
                (start.isoformat(), end.isoformat()),
            ).fetchone()
            result = {"daily_limit": daily_limit, "inserted": 0, "existing": 0,
                      "deferred_proposal_ids": [], "resets_at": end.isoformat()}
            for proposal_id, row in rows.items():
                if connection.execute("SELECT 1 FROM proposals WHERE proposal_id = ?", (proposal_id,)).fetchone():
                    result["existing"] += 1
                elif used >= daily_limit:
                    result["deferred_proposal_ids"].append(proposal_id)
                else:
                    connection.execute("""INSERT INTO proposals
                        (proposal_id, draft_id, draft_json, created_at) VALUES (?, ?, ?, ?)""",
                        (*row, now.isoformat()))
                    used += 1
                    result["inserted"] += 1
            return result

    @staticmethod
    def _record(row) -> dict:
        result = dict(row)
        result["draft"] = json.loads(result.pop("draft_json"))
        payload = result.get("active_rule")
        result["active_rule"] = json.loads(payload) if payload is not None else None
        return result

    def list(self, status: str | None = "pending_review") -> list[dict]:
        with self._connect() as connection:
            # SQL values are bound parameters; query fragments are internal constants.
            # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query
            rows = connection.execute(_SELECT_PROPOSALS + """
                WHERE (? IS NULL OR p.status = ?) ORDER BY p.created_at, p.proposal_id""", (status, status))
            return [self._record(row) for row in rows]

    def show(self, proposal_id: str) -> dict:
        with self._connect() as connection:
            # SQL values are bound parameters; query fragments are internal constants.
            # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query
            row = connection.execute(_SELECT_PROPOSALS + " WHERE p.proposal_id = ?", (proposal_id,)).fetchone()
            if row is None:
                raise ValueError("unknown proposal")
            return self._record(row)

    def decide(self, proposal_id: str, decision: str, *, reviewer: str, reason: str, confidence: float | None = None) -> dict:
        if decision not in {"approved", "rejected"}:
            raise ValueError("unsupported review decision")
        if not isinstance(reviewer, str) or not reviewer.strip() or not isinstance(reason, str) or not reason.strip():
            raise ValueError("reviewer and reason are required")
        with self._connect() as connection:
            # The conditional update serializes competing decisions; no last-writer wins.
            cursor = connection.execute("""UPDATE proposals
                SET status = ?, reviewed_at = ?, reviewer = ?, reason = ?
                WHERE proposal_id = ? AND status = 'pending_review'""",
                (decision, datetime.now(timezone.utc).isoformat(), reviewer.strip(), reason.strip(), proposal_id))
            if cursor.rowcount != 1:
                raise ValueError("proposal is unknown or already reviewed")
            # SQL values are bound parameters; query fragments are internal constants.
            # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query
            row = connection.execute(_SELECT_PROPOSALS + " WHERE p.proposal_id = ?", (proposal_id,)).fetchone()
            if decision == "approved":
                rule = self._compile_rule(json.loads(row["draft_json"]), confidence)
                try:
                    connection.execute("INSERT INTO active_rules VALUES (?, ?, ?)",
                                       (rule["rule_id"], proposal_id, json.dumps(rule, allow_nan=False)))
                except sqlite3.IntegrityError as exc:
                    if connection.execute("SELECT 1 FROM active_rules WHERE rule_id = ?",
                                          (rule["rule_id"],)).fetchone():
                        raise ValueError("a rule for this scenario is already active") from exc
                    raise
                # SQL values are bound parameters; query fragments are internal constants.
                # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query
                row = connection.execute(_SELECT_PROPOSALS + " WHERE p.proposal_id = ?", (proposal_id,)).fetchone()
            return self._record(row)

    @staticmethod
    def _compile_rule(draft: dict, confidence: float | None) -> dict:
        from .suggester import TECHNIQUES, _draft

        if type(confidence) not in (int, float) or not 0 <= confidence <= 1:
            raise ValueError("approval requires a finite confidence between 0 and 1")
        scenario = draft.get("scenario")
        if not isinstance(scenario, str) or scenario not in TECHNIQUES:
            raise ValueError("unsupported rule scenario")
        expected = _draft(scenario, [])
        for field in ("draft_id", "selector", "correlation", "incident_template", "mitre_technique"):
            if draft.get(field) != expected[field]:
                raise ValueError("unsupported rule definition")
        return {"rule_id": draft["draft_id"], "scenario": scenario,
                "confidence": confidence, "mitre_technique": TECHNIQUES[scenario]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Review proposals and register approved rules for the Detection Engine.")
    parser.add_argument("--queue", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list")
    listing.add_argument("--status", choices=("pending_review", "approved", "rejected", "all"),
                         default="pending_review")
    show = commands.add_parser("show")
    show.add_argument("proposal_id")
    for name in ("approve", "reject"):
        decision = commands.add_parser(name)
        decision.add_argument("proposal_id", help="Full content hash from list/show")
        decision.add_argument("--reviewer", required=True)
        decision.add_argument("--reason", required=True)
        if name == "approve":
            decision.add_argument("--confidence", type=float, required=True,
                                  help="Reviewed confidence score between 0 and 1")
    args = parser.parse_args(argv)
    try:
        queue = ReviewQueue(args.queue)
        if args.command == "list":
            result = queue.list(None if args.status == "all" else args.status)
        elif args.command == "show":
            result = queue.show(args.proposal_id)
        else:
            result = queue.decide(args.proposal_id,
                                  "approved" if args.command == "approve" else "rejected",
                                  reviewer=args.reviewer, reason=args.reason,
                                  confidence=getattr(args, "confidence", None))
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(json.dumps({"status": "error", "error_type": type(exc).__name__,
                          "message": "Review queue operation failed; no rule activated."}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())