"""Validate the static crosswalk against M2 declarations without running attacks."""

import ast
import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA = json.loads((ROOT / "docs/data/mitre-nist-csf.json").read_text())


def test_emitted_mapping_matches_scenario_declarations():
    declared = {}
    for path in (ROOT / "attack-sim/scenarios").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.ClassDef):
                continue
            fields = {}
            for item in node.body:
                if isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant):
                    for target in item.targets:
                        if isinstance(target, ast.Name):
                            fields[target.id] = item.value.value
            technique = fields.get("mitre_technique")
            if technique and re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique):
                declared.setdefault(technique, set()).add(fields["name"])
    emitted = {technique: set(row["scenarios"]) for technique, row in DATA["mappings"].items()
               if row["scope"] == "emitted"}
    assert declared
    assert emitted == declared
    known_scenarios = set().union(*declared.values())
    for row in DATA["mappings"].values():
        assert set(row["scenarios"]) <= known_scenarios


def test_reference_contract_and_documented_table_agree():
    assert DATA["schema_version"] == 1
    assert DATA["framework"] == "NIST CSF 2.0"
    assert DATA["mapping_kind"] == "project-authored-manual"
    document = (ROOT / "docs/mitre-mapping.md").read_text()
    rows = re.findall(r"^\| `(T\d{4}(?:\.\d{3})?)` \| ([^|]+) \| `([^`]+)` \|", document, re.M)
    assert len(rows) == len(DATA["mappings"])
    assert {technique: csf for technique, _, csf in rows} == {
        technique: row["csf_subcategory"] for technique, row in DATA["mappings"].items()
    }
    for technique, label, _ in rows:
        row = DATA["mappings"][technique]
        assert row["scope"] in {"emitted", "contextual"}
        assert label.strip().startswith("Emitted:" if row["scope"] == "emitted" else "Context only:")
        for field in ("outcome_summary", "rationale", "limitation"):
            assert isinstance(row[field], str) and row[field].strip()
        assert row["scenarios"] and len(row["scenarios"]) == len(set(row["scenarios"]))
        assert row["mitre_reference"] == "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
        assert re.fullmatch(r"(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}", row["csf_subcategory"])
    # Every technique mentioned in the M2 guide, including secondary context,
    # must have a reviewed lookup entry.
    assert set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", document)) == set(DATA["mappings"])


def test_optional_iso_overlay_references_existing_csf_outcomes():
    overlay = DATA["iso27001_overlay"]
    assert overlay["framework"] == "ISO/IEC 27001:2022"
    assert overlay["mapping_kind"] == "project-authored-high-level"
    csf_ids = {row["csf_subcategory"] for row in DATA["mappings"].values()}
    assert set(overlay["mappings"]) <= csf_ids
    document = (ROOT / "docs/iso27001-overlay.md").read_text()
    rows = re.findall(r"^\| `([^`]+)` \| `(A\.[58]\.\d+)` \|", document, re.M)
    assert dict(rows) == {csf: row["annex_a_control"] for csf, row in overlay["mappings"].items()}
    assert len(rows) == len(overlay["mappings"])
    for row in overlay["mappings"].values():
        assert re.fullmatch(r"A\.[58]\.\d+", row["annex_a_control"])
        assert row["title"].strip() and row["rationale"].strip()