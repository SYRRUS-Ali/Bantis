import math
from datetime import datetime, timezone
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

_VALID_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def as_utc(value: datetime) -> datetime:
    """Every time is UTC inside detection-engine. SQLite drops the offset
    on storage, so an un-normalized "+03:00" would be stored as wall-clock
    time three hours off -- and correlation windows compare these values.
    A naive value is taken to already be UTC, which is what's stored.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


UtcDatetime = Annotated[datetime, AfterValidator(as_utc)]


class EventIn(BaseModel):
    timestamp: UtcDatetime
    level: str = Field(min_length=1, max_length=256)
    logger: str = Field(min_length=1, max_length=256)
    source: str = Field(min_length=1, max_length=256)
    event_type: str = Field(min_length=1, max_length=256)
    event_id: str = Field(min_length=1, max_length=256)
    message: str = Field(max_length=8192)
    details: dict = {}

    @field_validator('details')
    @classmethod
    def bounded_details(cls, value):
        stack = [(value, 0)]
        count = 0
        while stack:
            node, depth = stack.pop()
            count += 1
            if depth > 8 or count > 4096:
                raise ValueError('Event details exceed structural limits')
            if isinstance(node, dict):
                if len(node) > 256 or any(len(key) > 256 for key in node):
                    raise ValueError('Event detail keys exceed limits')
                stack.extend((item, depth + 1) for item in node.values())
            elif isinstance(node, list):
                if len(node) > 256:
                    raise ValueError('Event detail list exceeds limit')
                stack.extend((item, depth + 1) for item in node)
            elif isinstance(node, str) and len(node) > 8192:
                raise ValueError('Event detail string exceeds limit')
            elif isinstance(node, float) and not math.isfinite(node):
                raise ValueError('Event details must be finite')
        return value

    @field_validator("level")
    @classmethod
    def _level_is_a_known_log_level(cls, value: str) -> str:
        if value.upper() not in _VALID_LEVELS:
            raise ValueError(
                f"level must be one of {sorted(_VALID_LEVELS)}, got {value!r}"
            )
        return value


class EventOut(EventIn):
    received_at: UtcDatetime

    model_config = ConfigDict(from_attributes=True)


class LiveEventOut(BaseModel):
    """Selected fields for operator streaming; raw messages never enter the feed."""

    event_id: str
    timestamp: UtcDatetime
    received_at: UtcDatetime
    level: str
    logger: str
    source: str
    event_type: str
    details: dict = Field(default_factory=dict)

    model_config = ConfigDict(from_attributes=True)

    @field_validator("level")
    @classmethod
    def normalize_level(cls, value: str) -> str:
        return value.upper()

    @field_validator("details", mode="before")
    @classmethod
    def select_details(cls, value: dict) -> dict:
        allowed = {
            "scenario",
            "run_id", "step_id", "attempt_id", "engagement_id", "target_id",
            "execution_state", "attacker_outcome",
            "status",
            "mitre_technique",
            "artifact",
            "tool_returncode",
            "registry",
            "image",
        }
        return {
            key: item
            for key, item in value.items()
            if key in allowed
            and (item is None or isinstance(item, (str, int, float, bool)))
        }


class LiveEventListOut(BaseModel):
    total: int
    limit: int
    items: list[LiveEventOut]


class IncidentOut(BaseModel):
    incident_id: str
    created_at: UtcDatetime
    pattern: str
    window_seconds: int
    correlated_event_ids: list[str]
    mitre_techniques: list[str]
    severity: str
    confidence: float
    summary: str

    model_config = ConfigDict(from_attributes=True)


class IncidentListOut(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[IncidentOut]