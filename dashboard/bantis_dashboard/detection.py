import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import quote

import httpx
from pydantic import BaseModel, Field, ValidationError, computed_field, field_validator

_CSF_TABLE = json.loads(
    (Path(__file__).resolve().parents[2] / "docs/data/mitre-nist-csf.json").read_text()
)

Severity = Literal["low", "medium", "high", "critical"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LIVE_DETAILS = {
    "run_id", "step_id", "attempt_id", "engagement_id", "target_id", "execution_state", "attacker_outcome",
    "scenario",
    "status",
    "mitre_technique",
    "artifact",
    "tool_returncode",
    "registry",
    "image",
}


def _csf_mapping(technique: str) -> dict | None:
    row = _CSF_TABLE["mappings"].get(technique)
    fields = ("csf_subcategory", "outcome_summary", "rationale", "limitation", "scope")
    if not isinstance(row, dict) or not all(
        isinstance(row.get(field), str) and row[field].strip() for field in fields
    ):
        return None
    if (not re.fullmatch(r"(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}", row["csf_subcategory"])
            or row["scope"] not in {"emitted", "contextual"}):
        return None
    return row


class Incident(BaseModel):
    incident_id: str
    created_at: datetime
    pattern: str
    window_seconds: int = Field(ge=0)
    correlated_event_ids: list[str]
    mitre_techniques: list[str]
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    summary: str

    @computed_field
    @property
    def nist_csf_controls(self) -> list[dict[str, str | None]]:
        """Enrich at presentation time from the project's canonical static table."""
        controls = []
        for technique in dict.fromkeys(self.mitre_techniques):
            row = _csf_mapping(technique)
            if row is None:
                controls.append({"mitre_technique": technique, "csf_subcategory": None,
                                 "outcome_summary": "Unclassified",
                                 "rationale": "No related CSF outcome is assigned in the static mapping.",
                                 "limitation": "Review this technique manually before assigning an outcome.",
                                 "scope": "unclassified"})
                continue
            controls.append({"mitre_technique": technique,
             "csf_subcategory": row["csf_subcategory"],
             "outcome_summary": row["outcome_summary"],
             "rationale": row["rationale"], "limitation": row["limitation"],
             "scope": row["scope"]})
        return controls

    @computed_field
    @property
    def unmapped_mitre_techniques(self) -> list[str]:
        return [technique for technique in dict.fromkeys(self.mitre_techniques)
                if _csf_mapping(technique) is None]

    @computed_field
    @property
    def iso27001_controls(self) -> list[dict[str, str]]:
        """Optional high-level references layered on the incident's CSF outcomes."""
        overlay = _CSF_TABLE.get("iso27001_overlay")
        if not isinstance(overlay, dict) or overlay.get("framework") != "ISO/IEC 27001:2022":
            return []
        mappings = overlay.get("mappings")
        if not isinstance(mappings, dict):
            return []
        controls = []
        for csf in dict.fromkeys(item["csf_subcategory"] for item in self.nist_csf_controls):
            row = mappings.get(csf)
            if not isinstance(row, dict) or not all(
                isinstance(row.get(key), str) and row[key].strip()
                for key in ("annex_a_control", "title", "rationale")
            ):
                continue
            controls.append({"csf_subcategory": csf, "annex_a_control": row["annex_a_control"],
                             "title": row["title"], "rationale": row["rationale"]})
        return controls

    @field_validator("created_at")
    @classmethod
    def utc_time(cls, value):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )


class IncidentPage(BaseModel):
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    items: list[Incident]


class Evidence(BaseModel):
    event_id: str
    timestamp: datetime
    source: str
    event_type: str
    details: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def utc_time(cls, value):
        return Incident.utc_time(value)


class LiveEvent(Evidence):
    received_at: datetime
    level: LogLevel
    logger: str

    @field_validator("received_at")
    @classmethod
    def received_utc(cls, value):
        return Incident.utc_time(value)

    @field_validator("level", mode="before")
    @classmethod
    def normalize_level(cls, value):
        return value.upper() if isinstance(value, str) else value

    @field_validator("details", mode="before")
    @classmethod
    def selected_details(cls, value):
        if not isinstance(value, dict):
            raise ValueError("Expected event details")
        return {
            key: item
            for key, item in value.items()
            if key in LIVE_DETAILS
            and (item is None or isinstance(item, (str, int, float, bool)))
        }


class LiveEventPage(BaseModel):
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=500)
    items: list[LiveEvent] = Field(max_length=500)

    @field_validator("items")
    @classmethod
    def unique_events(cls, items):
        if len({event.event_id for event in items}) != len(items):
            raise ValueError("Duplicate event IDs")
        return sorted(
            items, key=lambda event: (event.received_at, event.event_id), reverse=True
        )


class ArchiveRetention(BaseModel):
    exported_events: int = Field(ge=0)
    scope: Literal['online_retained_only'] = 'online_retained_only'


class ArchivePage(BaseModel):
    items: list[LiveEvent] = Field(max_length=200)
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    next_cursor: str | None = Field(default=None, max_length=2048)
    snapshot: int = Field(ge=0)
    retention: ArchiveRetention
    missing_event_count: int | None = Field(default=None, ge=0)


class UpstreamError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message
        super().__init__(message)


class DetectionClient:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def get(self, path: str, params=None):
        try:
            async with self.client.stream("GET", path, params=params) as response:
                if response.status_code == 404:
                    if path == 'archive/events':
                        raise UpstreamError(503, 'Detection Engine archive API is unavailable; upgrade the engine')
                    raise UpstreamError(404, "Incident not found")
                if response.status_code == 413 and path.endswith('/events'):
                    raise UpstreamError(413, 'Large incident evidence requires paged archive browsing')
                if response.status_code == 409 and (path == 'archive/events' or path.endswith('/evidence')):
                    raise UpstreamError(409, 'Archive snapshot changed; open a new snapshot')
                if response.status_code != 200:
                    raise UpstreamError(503, "Detection Engine is unavailable")
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    content.extend(chunk)
                    if len(content) > 2_000_000:
                        raise UpstreamError(
                            502, "Detection Engine response exceeded the size limit"
                        )
            return json.loads(content)
        except (httpx.HTTPError, OSError) as exc:
            raise UpstreamError(503, "Detection Engine is unavailable") from exc
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise UpstreamError(502, "Detection Engine returned invalid data") from exc

    async def incidents(self, params=None) -> IncidentPage:
        try:
            return IncidentPage.model_validate(await self.get("incidents", params))
        except ValidationError as exc:
            raise UpstreamError(
                502, "Detection Engine returned invalid incident data"
            ) from exc

    async def live_events(self) -> LiveEventPage:
        try:
            return LiveEventPage.model_validate(
                await self.get("events", {"limit": 500})
            )
        except ValidationError as exc:
            raise UpstreamError(
                502, "Detection Engine returned invalid live event data"
            ) from exc

    async def incident(self, incident_id: str) -> Incident:
        try:
            return Incident.model_validate(
                await self.get(f"incidents/{quote(incident_id, safe='')}")
            )
        except ValidationError as exc:
            raise UpstreamError(
                502, "Detection Engine returned invalid incident data"
            ) from exc

    async def archive_page(self, *, incident_id=None, cursor=None):
        path = f'incidents/{quote(incident_id, safe="")}/evidence' if incident_id else 'archive/events'
        try:
            result = ArchivePage.model_validate(await self.get(path, {'limit':100, **({'cursor':cursor} if cursor else {})}))
            if len({item.event_id for item in result.items}) != len(result.items):
                raise ValueError('Repeated archive event IDs')
            return result
        except (ValidationError, ValueError) as exc:
            raise UpstreamError(502, 'Detection Engine returned invalid archive data') from exc

    async def evidence(self, incident_id: str) -> list[Evidence]:
        raw = await self.get(f"incidents/{quote(incident_id, safe='')}/events")
        try:
            if not isinstance(raw, list):
                raise TypeError("Expected an evidence list")
            result = []
            for event in raw:
                details = event.get("details", {})
                selected = {
                    key: value for key, value in details.items() if key in LIVE_DETAILS
                }
                result.append(Evidence.model_validate({**event, "details": selected}))
            return sorted(
                result,
                key=lambda item: (item.timestamp, item.event_id),
            )
        except (ValidationError, ValueError, AttributeError, TypeError) as exc:
            raise UpstreamError(
                502, "Detection Engine returned invalid evidence data"
            ) from exc