"""Read-only host diagnostics. Never starts services or reads secret contents."""

import json
import importlib.util
import os
import shutil
import stat
from datetime import datetime, timezone
import subprocess
from pathlib import Path

import httpx

from .config import validate_url


def inspect_runtime(environment=None, transport=None):
    env = os.environ if environment is None else environment
    checks = {"dependencies": {name: "installed" if importlib.util.find_spec(name) else "missing"
                               for name in ("fastapi", "uvicorn", "httpx", "cryptography")}}
    docker = shutil.which("docker", path=env.get("PATH", ""))
    checks["docker"] = "missing"
    checks["compose"] = "missing_or_unavailable"
    if docker:
        try:
            # The host operator selects PATH; command arguments are fixed and read-only.
            # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            result = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"],
                                    capture_output=True, timeout=5, check=False)
            checks["docker"] = "ready" if result.returncode == 0 else "unavailable"
            # The same operator-selected Docker executable receives fixed version arguments.
            # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            compose = subprocess.run([docker, "compose", "version", "--short"],
                                     capture_output=True, timeout=5, check=False)
            checks["compose"] = "installed" if compose.returncode == 0 else "missing_or_unavailable"
        except (OSError, subprocess.TimeoutExpired):
            checks["docker"] = "unavailable"
    for name, variable in (("state", "DASHBOARD_STATE_DIR"), ("registry", "DETECTION_RULE_REVIEW_QUEUE")):
        value = env.get(variable)
        checks[name] = "unconfigured"
        if value:
            try:
                path = Path(value)
                info = path.stat()
                valid_type = path.is_dir() if name == "state" else path.is_file()
                private = info.st_uid == os.getuid() and not stat.S_IMODE(info.st_mode) & 0o077
                checks[name] = "readable_private" if valid_type and private and os.access(path, os.R_OK) else "invalid_permissions_or_type"
            except OSError:
                checks[name] = "missing_or_unreadable"
    with httpx.Client(timeout=3, transport=transport, follow_redirects=False, trust_env=False) as client:
        for name, variable, default, endpoint in (
            ("detection", "DETECTION_ENGINE_URL", "http://127.0.0.1:8000", "/health"),
            ("analysis", "COPILOT_API_URL", "http://127.0.0.1:8100", "/health"),
            ("report", "GAP_DETECTOR_API_URL", "", "/health"),
        ):
            value = env.get(variable, default)
            if not value:
                checks[name] = {"status": "unconfigured"}
                continue
            try:
                response = client.get(validate_url(value) + endpoint)
                checks[name] = {"status": "reachable" if response.status_code == 200 else "not_ready",
                                "http_status": response.status_code}
                if name == "report" and response.status_code == 200:
                    status = response.json().get("report", {}).get("status")
                    checks[name]["report_status"] = status if status in ("ready", "invalid", "missing_or_unreadable", "unconfigured") else "unsupported"
                if name == "detection" and response.status_code == 200:
                    data = response.json()
                    readiness = data.get("readiness")
                    checks[name]["readiness"] = readiness if readiness in ("ready", "degraded") else "unsupported"
                    for component in ("scheduler", "registry"):
                        source = data.get(component, {})
                        observed_status = source.get("status") if isinstance(source, dict) else None
                        observation = source.get("last_success_at") if isinstance(source, dict) else None
                        try:
                            age = (datetime.now(timezone.utc) - datetime.fromisoformat(observation)).total_seconds()
                            checks[name][component] = {"observation": "fresh" if 0 <= age <= 60 else "stale"}
                        except (ValueError, TypeError):
                            checks[name][component] = {"observation": "unobserved_or_unsupported"}
                        if observed_status in ("ready", "unconfigured", "invalid_or_unreadable"):
                            checks[name][component]["status"] = observed_status
            except (httpx.HTTPError, ValueError, TypeError, AttributeError):
                checks[name] = {"status": "unavailable_or_invalid_url"}
    return checks


def main():
    print(json.dumps(inspect_runtime(), indent=2))


if __name__ == "__main__":
    main()