"""Reject incomplete required-job results before publishing an image."""

import json
import os
from pathlib import Path


REQUIRED = {
    "build", "test", "sast", "secrets-scan", "dependency-scan",
    "attack-sim-test", "dashboard-test", "security-e2e", "component-test",
    "browser-test", "platform-build", "ci-contract",
}


def check(results):
    if not isinstance(results, dict) or set(results) != REQUIRED:
        raise ValueError("Required-job result set does not match the release contract")
    return all(isinstance(result, dict) and result.get("result") == "success"
               for result in results.values())


if __name__ == "__main__":
    results = {}
    try:
        results = json.loads(os.environ["REQUIRED_RESULTS"])
        passed = check(results)
    except (KeyError, ValueError):
        passed = False
    print("Required checks: " + ("passed" if passed else "blocked"))
    lines = ["| Required job | Result |", "| --- | --- |"]
    for name in sorted(REQUIRED):
        result = results.get(name, {}) if isinstance(results, dict) else {}
        state = result.get("result") if isinstance(result, dict) else None
        if state not in ("success", "failure", "cancelled", "skipped"):
            state = "missing or invalid"
        lines.append(f"| {name} | {state} |")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
            summary.write("\n".join(lines) + "\n")
    raise SystemExit(0 if passed else 1)