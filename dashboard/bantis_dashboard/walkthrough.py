"""Compose read-only incident evidence without inferring a stage lifecycle."""

import asyncio
from datetime import datetime, timezone
from functools import partial

import anyio

from .detection import UpstreamError


def observation():
    return datetime.now(timezone.utc).isoformat()


def result(source, status, data=None, error=None):
    return {"source": source, "status": status, "observed_at": observation(),
            "data": data, "error": error}


async def read(source, operation, *, configured=True):
    if not configured:
        return result(source, "unconfigured")
    try:
        return result(source, "available", await operation())
    except UpstreamError as exc:
        return result(source, "unavailable", error={"status_code": exc.status,
                                                  "detail": exc.message})


async def aggregate(state, incident_id, controller, audit_reader):
    incident = await state.detection.incident(incident_id)
    if incident.incident_id != incident_id:
        raise UpstreamError(502, "Detection Engine returned a mismatched incident")
    incident_result = result("m3.incident", "available", incident)
    event_ids = set(incident.correlated_event_ids)
    snapshot = state.live_feed.snapshot
    live_data = {**snapshot, "items": [item for item in snapshot["items"]
                                      if item["event_id"] in event_ids]}
    live_data["missing_event_ids"] = sorted(event_ids - {
        item["event_id"] for item in live_data["items"]
    })
    live_status = ("available" if snapshot["status"] == "available" else
                   "stale" if snapshot["last_success_at"] else "unavailable")
    live_result = result("m3.live-window", live_status, live_data)

    async def evidence():
        items = await state.detection.evidence(incident_id)
        if any(item.event_id not in event_ids for item in items):
            raise UpstreamError(502, "Detection Engine returned mismatched evidence")
        return {"items": items, "missing_event_ids": sorted(
            event_ids - {item.event_id for item in items}
        )}

    evidence_result, analysis, questions, proposals, audit, coverage = await asyncio.gather(
        read("m3.incident-events", evidence),
        read("copilot.analysis", partial(state.copilot.request, incident_id, "analysis"),
             configured=state.copilot.configured),
        read("copilot.questions", partial(state.copilot.request, incident_id, "questions"),
             configured=state.copilot.configured),
        read("controller.pending", partial(anyio.to_thread.run_sync,
             partial(controller.request, incident_id, timeout=3)), configured=controller.enabled),
        read("controller.audit", partial(anyio.to_thread.run_sync,
             partial(audit_reader.page, incident_id=incident_id, limit=20, offset=0)),
             configured=audit_reader.path is not None),
        read("gap-detector.saved-report", state.coverage.report,
             configured=state.coverage.configured),
    )
    return {
        "schema_version": 1,
        "incident_id": incident_id,
        "observed_at": observation(),
        "stages": {
            "events": {"live": live_result,
                       "evidence": evidence_result},
            "incident": incident_result,
            "analysis": {"record": analysis, "questions": questions},
            "response": {"proposals": proposals, "audit": audit},
            "compliance": {
                "mapping": result("dashboard.static-mapping", "available", {
                    "nist_csf_controls": incident.nist_csf_controls,
                    "unmapped_mitre_techniques": incident.unmapped_mitre_techniques,
                    "iso27001_controls": incident.iso27001_controls,
                }),
                "coverage": coverage,
            },
        },
    }