import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


def validate_url(value: str, *, origin: bool = False) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or (origin and parsed.path not in {"", "/"})
    ):
        raise ValueError(
            "Service URLs must be HTTP(S), without credentials, query, or fragment"
        )
    _ = parsed.port  # Validate the port before startup.
    return value.rstrip("/")


@dataclass(frozen=True)
class Settings:
    token: str = field(repr=False)
    origin: str = "http://127.0.0.1:8200"
    detection_url: str = "http://127.0.0.1:8000"
    poll_seconds: float = 5.0
    session_seconds: int = 28800
    copilot_url: str = "http://127.0.0.1:8100"
    copilot_token: str = field(default="", repr=False)
    gap_detector_url: str = ""
    audit_path: Path | None = None
    response_enabled: bool = False
    state_dir: Path | None = None
    secrets_key_file: Path | None = None
    orchestration_enabled: bool = False
    orchestration_range: bool = True
    orchestration_range_port: int = 8080
    engagement_edit_enabled: bool = False
    findings_enabled: bool = False
    exercise_enabled: bool = False
    exercise_stop_dir: Path | None = None

    def __post_init__(self):
        if self.state_dir is not None and not self.state_dir.is_absolute():
            raise ValueError("DASHBOARD_STATE_DIR must be an absolute path to a private directory")
        if self.secrets_key_file is not None and not self.secrets_key_file.is_absolute():
            raise ValueError("BANTIS_SECRETS_KEY_FILE must be an absolute path")
        if type(self.orchestration_range_port) is not int or not 1 <= self.orchestration_range_port <= 65535:
            raise ValueError("DASHBOARD_RANGE_PORT must be between 1 and 65535")
        if not 32 <= len(self.token.encode()) <= 512:
            raise ValueError("DASHBOARD_TOKEN must contain 32–512 bytes")
        object.__setattr__(self, "origin", validate_url(self.origin, origin=True))
        object.__setattr__(self, "detection_url", validate_url(self.detection_url))
        object.__setattr__(self, "copilot_url", validate_url(self.copilot_url))
        if self.gap_detector_url:
            object.__setattr__(self, "gap_detector_url", validate_url(self.gap_detector_url))
        if self.copilot_token and (
            len(self.copilot_token) < 16
            or not self.copilot_token.isascii()
            or any(c.isspace() for c in self.copilot_token)
        ):
            raise ValueError(
                "COPILOT_API_TOKEN must be at least 16 ASCII characters without whitespace"
            )
        if not math.isfinite(self.poll_seconds) or not 1 <= self.poll_seconds <= 300:
            raise ValueError("DASHBOARD_POLL_SECONDS must be between 1 and 300")
        if not 1 <= self.session_seconds <= 28800:
            raise ValueError("Session duration must be between 1 second and 8 hours")

    @classmethod
    def from_env(cls):
        return cls(
            token=os.environ.get("DASHBOARD_TOKEN", ""),
            origin=os.environ.get("DASHBOARD_ORIGIN", "http://127.0.0.1:8200"),
            detection_url=os.environ.get(
                "DETECTION_ENGINE_URL", "http://127.0.0.1:8000"
            ),
            audit_path=Path(os.environ["DASHBOARD_AUDIT_PATH"])
            if os.environ.get("DASHBOARD_AUDIT_PATH")
            else None,
            copilot_url=os.environ.get("COPILOT_API_URL", "http://127.0.0.1:8100"),
            copilot_token=os.environ.get("COPILOT_API_TOKEN", ""),
            gap_detector_url=os.environ.get("GAP_DETECTOR_API_URL", ""),
            response_enabled=os.environ.get("DASHBOARD_RESPONSE_ENABLED", "false").lower() == "true",
            state_dir=Path(os.environ["DASHBOARD_STATE_DIR"])
            if os.environ.get("DASHBOARD_STATE_DIR") else None,
            secrets_key_file=Path(os.environ["BANTIS_SECRETS_KEY_FILE"])
            if os.environ.get("BANTIS_SECRETS_KEY_FILE") else None,
            orchestration_enabled=os.environ.get("DASHBOARD_ORCHESTRATION_ENABLED", "false").lower() == "true",
            orchestration_range=os.environ.get("DASHBOARD_ORCHESTRATION_RANGE", "true").lower() == "true",
            findings_enabled=os.environ.get("DASHBOARD_FINDINGS_ENABLED", "false").lower() == "true",
            exercise_enabled=os.environ.get("DASHBOARD_EXERCISE_ENABLED", "false").lower() == "true",
            exercise_stop_dir=Path(os.environ["BANTIS_STATE_DIR"]) if os.environ.get("BANTIS_STATE_DIR") else None,
            engagement_edit_enabled=os.environ.get("DASHBOARD_ENGAGEMENT_EDIT_ENABLED", "false").lower() == "true",
            orchestration_range_port=int(os.environ.get("DASHBOARD_RANGE_PORT", "8080")),
            poll_seconds=float(os.environ.get("DASHBOARD_POLL_SECONDS", "5")),
        )