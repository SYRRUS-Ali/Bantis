"""Read-only projection of the optional saved-report coverage service."""

import json
from datetime import datetime
from typing import Annotated, Literal

import httpx
from pydantic import BaseModel, Field, ValidationError, field_validator

from .detection import Incident, UpstreamError

Count = Annotated[int, Field(strict=True, ge=0)]


class ControlCoverage(BaseModel):
    csf_subcategory: str
    mitre_techniques: list[str]
    scenarios: list[str]
    detected_event_ids: list[str]
    counts: dict[str, Count]
    covered: bool
    observed: bool


class CoverageReport(BaseModel):
    basis: Literal["timely-detection-of-mapped-m2-outcomes"]
    framework: Literal["NIST CSF 2.0"]
    observed_at: datetime
    mapping_complete: bool
    covered_controls: Count
    total_controls: Count
    coverage_percentage: float | None = Field(ge=0, le=100)
    unmapped_mitre_techniques: list[str]
    controls: list[ControlCoverage]
    limitation: str

    @field_validator("observed_at")
    @classmethod
    def utc_time(cls, value):
        return Incident.utc_time(value)


class CoverageClient:
    def __init__(self, client: httpx.AsyncClient, configured: bool):
        self.client = client
        self.configured = configured

    async def report(self):
        try:
            async with self.client.stream("GET", "coverage/compliance") as response:
                if response.status_code != 200:
                    raise UpstreamError(503, "Compliance coverage is unavailable")
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    content.extend(chunk)
                    if len(content) > 2_000_000:
                        raise UpstreamError(502, "Compliance coverage exceeded the size limit")
            return CoverageReport.model_validate(json.loads(content))
        except (httpx.HTTPError, OSError) as exc:
            raise UpstreamError(503, "Compliance coverage is unavailable") from exc
        except (ValidationError, ValueError, UnicodeError, RecursionError) as exc:
            raise UpstreamError(502, "Compliance coverage returned invalid data") from exc