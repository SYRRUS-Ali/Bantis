"""Read the local review registry afresh for each correlation pass."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

_TECHNIQUES = {
    "malicious-dependency": "T1195.001",
    "leaked-secret": "T1552.001",
    "compromised-ci-step": "T1195.002",
    "typosquatting": "T1195.001",
}

M2_SCENARIOS = tuple(sorted(_TECHNIQUES))


observation = {"status": "unconfigured", "observed_at": None, "last_success_at": None}


def registry_status():
    return dict(observation)


def load_approved_rules() -> list[dict]:
    path = os.environ.get("DETECTION_RULE_REVIEW_QUEUE")
    observation["observed_at"] = datetime.now(timezone.utc).isoformat()
    if not path:
        observation["status"] = "unconfigured"
        return []
    try:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=10)) as connection:
            rows = connection.execute("""SELECT a.rule_json FROM active_rules a
                JOIN proposals p ON p.proposal_id = a.proposal_id
                WHERE p.status = 'approved' ORDER BY a.rule_id""").fetchall()
        rules = []
        for (payload,) in rows:
            rule = json.loads(payload)
            scenario = rule["scenario"]
            if (scenario not in _TECHNIQUES
                    or rule["rule_id"] != f"scenario-{scenario}-single-event-v1"
                    or rule["mitre_technique"] != _TECHNIQUES[scenario]
                    or type(rule["confidence"]) not in (int, float)
                    or not 0 <= rule["confidence"] <= 1):
                raise ValueError("unsupported active rule")
            rules.append(rule)
        observation.update(status="ready", last_success_at=observation["observed_at"])
        return rules
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
        # Registry failures must not disable built-in detection or retain stale rules.
        observation["status"] = "invalid_or_unreadable"
        logger.warning("Approved rule registry unavailable or invalid; using built-in rules only")
        return []