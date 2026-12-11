"""Observed detection coverage of mapped CSF outcomes, not control effectiveness."""

import json
import re
from pathlib import Path

from .suggester import TECHNIQUES, validate_report

MAPPING_PATH = Path(__file__).resolve().parents[2] / "docs/data/mitre-nist-csf.json"


def compliance_coverage(report: dict) -> dict:
    validate_report(report)
    table = json.loads(MAPPING_PATH.read_text())
    if (not isinstance(table, dict) or table.get("schema_version") != 1 or table.get("framework") != "NIST CSF 2.0"
            or not isinstance(table.get("mappings"), dict)):
        raise ValueError("unsupported compliance mapping")
    controls = {}
    unmapped = []
    for technique in sorted(set(TECHNIQUES.values())):
        row = table["mappings"].get(technique)
        control = row.get("csf_subcategory") if isinstance(row, dict) else None
        if (not isinstance(control, str) or not re.fullmatch(r"(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}", control)
                or row.get("scope") != "emitted"):
            unmapped.append(technique)
            continue
        item = controls.setdefault(control, {"csf_subcategory": control, "mitre_techniques": [],
                                            "scenarios": [], "detected_event_ids": [],
                                            "counts": {state: 0 for state in report["counts"]}})
        item["mitre_techniques"].append(technique)
        scenarios = sorted(scenario for scenario, value in TECHNIQUES.items() if value == technique)
        item["scenarios"].extend(scenarios)
        for run in report["runs"]:
            if run["scenario"] in scenarios:
                item["counts"][run["state"]] += 1
                if run["state"] == "detected":
                    item["detected_event_ids"].append(run["event_id"])
    items = []
    for control in sorted(controls):
        item = controls[control]
        item["scenarios"].sort()
        item["detected_event_ids"].sort()
        item["covered"] = bool(item["detected_event_ids"])
        item["observed"] = any(item["counts"].values())
        items.append(item)
    covered = sum(item["covered"] for item in items)
    return {"basis": "timely-detection-of-mapped-m2-outcomes", "framework": "NIST CSF 2.0",
            "observed_at": report["observed_at"], "mapping_complete": not unmapped,
            "covered_controls": covered, "total_controls": len(items),
            "coverage_percentage": round(100 * covered / len(items), 2) if items and not unmapped else None,
            "unmapped_mitre_techniques": unmapped, "controls": items,
            "limitation": "Mapped detection evidence does not establish control implementation or compliance."}