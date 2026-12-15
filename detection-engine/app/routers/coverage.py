"""Configured standalone M2 coverage, independent of historical incident counts."""

from fastapi import HTTPException, APIRouter, Response
from pydantic import BaseModel

from app.approved_rules import M2_SCENARIOS, load_approved_rules, registry_status

router = APIRouter(prefix="/coverage", tags=["coverage"])


class ScenarioCoverage(BaseModel):
    scenario: str
    covered: bool
    active_rule_ids: list[str]
    conditional_patterns: list[str]


class CoverageOut(BaseModel):
    basis: str
    total_scenarios: int
    covered_scenarios: int
    coverage_percentage: float
    scenarios: list[ScenarioCoverage]


@router.get("", response_model=CoverageOut)
def get_coverage(response: Response) -> CoverageOut:
    """Count scenarios with an active standalone rule for success and failure.

    Composite and burst rules require additional events and do not count toward
    this percentage. Approved fallbacks remain subject to M3's partner hold.
    """
    response.headers["Cache-Control"] = "no-store"
    rules = load_approved_rules()
    if registry_status()["status"] == "invalid_or_unreadable":
        raise HTTPException(503, "Approved rule registry invalid or unreadable")
    scenarios = []
    for scenario in M2_SCENARIOS:
        rule_ids = sorted({rule["rule_id"] for rule in rules if rule["scenario"] == scenario})
        conditional = ["same-source-burst"]
        if scenario in {"malicious-dependency", "leaked-secret"}:
            conditional.append("composite-dependency-secret")
        scenarios.append(ScenarioCoverage(
            scenario=scenario, covered=bool(rule_ids), active_rule_ids=rule_ids,
            conditional_patterns=conditional,
        ))
    covered = sum(item.covered for item in scenarios)
    return CoverageOut(
        basis="active-standalone-rules", total_scenarios=len(scenarios),
        covered_scenarios=covered, coverage_percentage=100 * covered / len(scenarios),
        scenarios=scenarios,
    )