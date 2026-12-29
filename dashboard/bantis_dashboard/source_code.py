"""Fixed, bounded source references for the five walkthrough stages."""

import ast
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

Stage = Literal["events", "incident", "analysis", "response", "compliance"]
ROOT = Path(__file__).resolve().parents[2]
MAX_SOURCE_BYTES = 128_000
MAX_SNIPPET_LINES = 80

SOURCES = {
    "events": (("detection-engine/app/routers/events.py", "ingest_event",
                "Validate and persist incoming event envelopes."),),
    "incident": (("detection-engine/app/correlation.py", "correlate",
                  "Apply correlation priorities and approved rule fallbacks."),),
    "analysis": (("ai-copilot/api.py", "create_app.analysis",
                  "Retrieve recorded analysis and distinguish its stored status."),),
    "response": (("response-controller/dashboard_review.py", "handle",
                  "Read pending proposals and route explicit, authenticated review decisions."),),
    "compliance": (
        ("dashboard/bantis_dashboard/detection.py", "Incident.nist_csf_controls",
         "Project incident techniques onto the local CSF mapping table."),
        ("gap-detector/gap_detector/compliance.py", "compliance_coverage",
         "Calculate report-wide detection coverage of mapped outcomes."),
    ),
}


def _excerpt(relative_path: str, symbol: str, purpose: str) -> dict:
    result = {"path": relative_path, "symbol": symbol, "purpose": purpose,
              "language": "python", "status": "unavailable", "code": None,
              "detail": "Source excerpt is unavailable in this installation."}
    try:
        path = ROOT / relative_path
        if path.resolve() != path or not path.is_file():
            raise ValueError("Source must be a regular checkout file")
        with path.open("rb") as source:
            raw = source.read(MAX_SOURCE_BYTES + 1)
        if len(raw) > MAX_SOURCE_BYTES:
            raise ValueError("Source exceeds the read limit")
        text = raw.decode("utf-8")
        scope = ast.parse(text).body
        node = None
        for name in symbol.split("."):
            matches = [item for item in scope
                       if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                       and item.name == name]
            if len(matches) != 1:
                raise ValueError("Source symbol is missing or ambiguous")
            node = matches[0]
            scope = node.body
        start = min([node.lineno, *(item.lineno for item in node.decorator_list)])
        end = min(node.end_lineno, start + MAX_SNIPPET_LINES - 1)
        lines = text.splitlines(keepends=True)
        return {**result, "status": "available", "detail": None,
                "start_line": start, "end_line": end,
                "truncated": end < node.end_lineno,
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "code": "".join(lines[start - 1:end])}
    except (OSError, ValueError, SyntaxError, UnicodeError, RecursionError):
        return result


def stage_code(stage: Stage) -> dict:
    return {"schema_version": 1, "stage": stage,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "snippets": [_excerpt(*source) for source in SOURCES[stage]]}


def exercise_code(code: str) -> dict:
    """Resolve only known observation codes to current checkout symbols."""
    symbol = {
        "launch_accepted": "Runs.launch",
        "owned_scenario_adapter_unavailable": "Runs.launch",
        "cancellation_confirmed_before_dispatch": "Runs.cancel",
        "awaiting_worker_confirmation": "Runs.cancel",
        "worker_ownership_lost_no_retry": "Runs.work_once",
        "scope_or_stop_revalidation_failed": "Runs.work_once",
        "dispatch_intent_committed": "Runs.work_once",
        "scenario_returned": "Runs.work_once",
        "adapter_cleanup_failed": "Runs.work_once",
        "adapter_error_output_omitted": "Runs.work_once",
        "cancellation_confirmed_after_noop_return": "Runs.work_once",
    }.get(code)
    if symbol is None:
        return {"status": "unavailable", "code": None, "detail": "No source mapping for this observation."}
    return _excerpt("dashboard/bantis_dashboard/exercises.py", symbol,
                    "Current observation logic, independent of the recorded deployment.")