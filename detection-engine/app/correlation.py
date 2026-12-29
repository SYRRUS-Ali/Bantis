from __future__ import annotations

import uuid
import os
import json
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.approved_rules import load_approved_rules
from app.event_models import EventORM
from app.storage_models import CorrelationCandidateORM
from app.incident_models import CriticalAlertORM, IncidentEventClaimORM, IncidentORM

SAME_SOURCE_WINDOW_SECONDS = 60
COMPOSITE_WINDOW_SECONDS = 300

_COMPOSITE_DEPENDENCY_SCENARIO = "malicious-dependency"
_COMPOSITE_SECRET_SCENARIO = "leaked-secret"

_IMAGE_PULL_EVENT_TYPE = "container_image_pull"
_UNTRUSTED_REGISTRY_MITRE_TECHNIQUE = "T1195.002"

TRUSTED_REGISTRIES = {"docker.io", "ghcr.io"}

# Worker lifecycle records retain receipts but are not attack signals.
_SAME_SOURCE_EXCLUDED_EVENT_TYPES = {"http_request", "exercise_observation"}


def _scenario_name(event: EventORM) -> str | None:
    return (event.details or {}).get("scenario")


def _is_success(event: EventORM) -> bool:
    return (event.details or {}).get("status") == "success"


def _is_error(event: EventORM) -> bool:
    return (event.details or {}).get("status") == "error"


def _is_image_pull(event: EventORM) -> bool:
    return event.event_type == _IMAGE_PULL_EVENT_TYPE


def _is_untrusted_registry_pull(event: EventORM) -> bool:
    if not _is_image_pull(event):
        return False
    registry = (event.details or {}).get("registry")
    return registry not in TRUSTED_REGISTRIES


def _mitre_technique(event: EventORM) -> str:
    return (event.details or {}).get("mitre_technique", "N/A")


def _count_successes(events: list[EventORM]) -> int:
    return sum(1 for e in events if _is_success(e))


def _confidence(base: float, per_success_bonus: float, successes: int, max_counted_successes: int) -> float:
    counted = min(successes, max_counted_successes)
    return round(base + per_success_bonus * counted, 2)


def _cluster_by_gap(events: list[EventORM], window_seconds: int) -> list[list[EventORM]]:
    if not events:
        return []

    clusters: list[list[EventORM]] = [[events[0]]]
    for event in events[1:]:
        gap = (event.timestamp - clusters[-1][-1].timestamp).total_seconds()
        if gap <= window_seconds:
            clusters[-1].append(event)
        else:
            clusters.append([event])
    return clusters


def _build_same_source_incident(group: list[EventORM]) -> IncidentORM:
    successes = _count_successes(group)
    severity = "high" if successes > 0 else "medium"
    confidence = _confidence(base=0.3, per_success_bonus=0.2, successes=successes, max_counted_successes=1)

    parts = [f"{_scenario_name(e) or e.event_type} ({e.details.get('status', e.level.lower())})" for e in group]
    summary = f"{len(group)} {group[0].source} events within {SAME_SOURCE_WINDOW_SECONDS}s: " + ", ".join(parts)

    return IncidentORM(
        incident_id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc),
        pattern="same-source-burst",
        window_seconds=SAME_SOURCE_WINDOW_SECONDS,
        correlated_event_ids=[e.event_id for e in group],
        mitre_techniques=[_mitre_technique(e) for e in group],
        severity=severity,
        confidence=confidence,
        summary=summary,
    )


def _received(event: EventORM) -> datetime:
    # received_at is set by this server; timestamp is whatever the producer
    # claims, so it can't be what decides how long to wait.
    moment = event.received_at or event.timestamp
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _awaiting_composite_partner(event: EventORM, now: datetime) -> bool:
    return (
        _scenario_name(event) in (_COMPOSITE_DEPENDENCY_SCENARIO, _COMPOSITE_SECRET_SCENARIO)
        and (now - _received(event)).total_seconds() < COMPOSITE_WINDOW_SECONDS
    )


def _burst_is_settled(cluster: list[EventORM], now: datetime) -> bool:
    quiet = (now - max(_received(e) for e in cluster)).total_seconds() >= SAME_SOURCE_WINDOW_SECONDS
    held_too_long = (now - min(_received(e) for e in cluster)).total_seconds() >= MAX_HOLD_SECONDS
    return quiet or held_too_long


def _same_source_clusters(
    events: list[EventORM], claimed: set[str], now: datetime | None = None
) -> list[list[EventORM]]:
    by_source: dict[str, list[EventORM]] = {}
    for event in events:
        if event.event_id in claimed:
            continue
        if event.event_type in _SAME_SOURCE_EXCLUDED_EVENT_TYPES:
            continue
        if now is not None and _awaiting_composite_partner(event, now):
            continue
        by_source.setdefault(event.source, []).append(event)

    clusters = []
    for source_events in by_source.values():
        source_events.sort(key=lambda e: e.timestamp)
        clusters.extend(_cluster_by_gap(source_events, SAME_SOURCE_WINDOW_SECONDS))
    return clusters


def _find_same_source_incidents(
    events: list[EventORM], claimed: set[str], now: datetime | None = None
) -> list[IncidentORM]:
    incidents: list[IncidentORM] = []
    for cluster in _same_source_clusters(events, claimed, now):
        if len(cluster) < 2:
            continue
        if now is not None and not _burst_is_settled(cluster, now):
            continue
        incidents.append(_build_same_source_incident(cluster))
        claimed.update(e.event_id for e in cluster)

    return incidents


def _build_composite_incident(dependency: EventORM, secret: EventORM) -> IncidentORM:
    pair = sorted([dependency, secret], key=lambda e: e.timestamp)
    successes = _count_successes(pair)
    severity = "critical" if successes == 2 else "high"
    confidence = _confidence(base=0.6, per_success_bonus=0.15, successes=successes, max_counted_successes=2)

    return IncidentORM(
        incident_id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc),
        pattern="composite-dependency-secret",
        window_seconds=COMPOSITE_WINDOW_SECONDS,
        correlated_event_ids=[e.event_id for e in pair],
        mitre_techniques=[_mitre_technique(e) for e in pair],
        severity=severity,
        confidence=confidence,
        summary=(
            f"malicious-dependency + leaked-secret within {COMPOSITE_WINDOW_SECONDS}s "
            f"({successes}/2 succeeded)"
        ),
    )


def _build_untrusted_registry_incident(event: EventORM) -> IncidentORM:
    registry = (event.details or {}).get("registry", "unknown")
    image = (event.details or {}).get("image", "unknown")

    return IncidentORM(
        incident_id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc),
        pattern="untrusted-registry-pull",
        window_seconds=0,
        correlated_event_ids=[event.event_id],
        mitre_techniques=[_UNTRUSTED_REGISTRY_MITRE_TECHNIQUE],
        severity="high",
        confidence=_confidence(base=0.7, per_success_bonus=0.0, successes=0, max_counted_successes=0),
        summary=f"image pulled from untrusted registry {registry!r}: {image}",
    )


def _find_untrusted_registry_incidents(events: list[EventORM], claimed: set[str]) -> list[IncidentORM]:
    incidents: list[IncidentORM] = []
    for event in events:
        if event.event_id in claimed:
            continue
        if _is_untrusted_registry_pull(event):
            incidents.append(_build_untrusted_registry_incident(event))
            claimed.add(event.event_id)

    return incidents


def _find_composite_incidents(events: list[EventORM], claimed: set[str]) -> list[IncidentORM]:
    incidents: list[IncidentORM] = []
    dependency_events = [
        e for e in events if e.event_id not in claimed and _scenario_name(e) == _COMPOSITE_DEPENDENCY_SCENARIO
    ]
    secret_events = [
        e for e in events if e.event_id not in claimed and _scenario_name(e) == _COMPOSITE_SECRET_SCENARIO
    ]

    for dependency in dependency_events:
        if dependency.event_id in claimed:
            continue
        for secret in secret_events:
            if secret.event_id in claimed:
                continue
            if abs((dependency.timestamp - secret.timestamp).total_seconds()) <= COMPOSITE_WINDOW_SECONDS:
                incidents.append(_build_composite_incident(dependency, secret))
                claimed.add(dependency.event_id)
                claimed.add(secret.event_id)
                break

    return incidents


# Longest a still-growing burst is held back before it's reported anyway.
MAX_HOLD_SECONDS = 600


def correlate(events: list[EventORM], now: datetime | None = None, *, rules: list[dict] | None = None) -> list[IncidentORM]:
    """Without `now`, the events are treated as complete (a one-off batch).
    With it, this is one scheduled pass over events still arriving: a burst
    is reported once no event has joined it for its window (or after
    MAX_HOLD_SECONDS), and a composite candidate is kept out of bursts while
    its partner can still arrive. Composites and untrusted-registry pulls
    are reported as soon as they're seen.
    """
    events = [e for e in events if not _is_error(e)]
    events = sorted(events, key=lambda e: (e.timestamp, e.event_id))
    claimed: set[str] = set()

    incidents: list[IncidentORM] = []
    incidents.extend(_find_composite_incidents(events, claimed))
    incidents.extend(_find_untrusted_registry_incidents(events, claimed))
    incidents.extend(_find_same_source_incidents(events, claimed, now))
    unsettled = {
        event.event_id
        for cluster in _same_source_clusters(events, claimed, now)
        if now is not None and not _burst_is_settled(cluster, now)
        for event in cluster
    } if now is not None and rules else set()
    for rule in rules or []:
        for event in events:
            if (event.event_id in claimed or event.event_id in unsettled or event.source != "attack-sim"
                    or event.event_type != "attack_scenario_run"
                    or _scenario_name(event) != rule["scenario"]
                    or (event.details or {}).get("status") not in ("success", "failure")):
                continue
            if now is not None and _awaiting_composite_partner(event, now):
                continue
            incidents.append(IncidentORM(
                incident_id=str(uuid.uuid4()), created_at=datetime.now(timezone.utc),
                pattern=f"scenario-{rule['scenario']}", window_seconds=0,
                correlated_event_ids=[event.event_id],
                mitre_techniques=[rule["mitre_technique"]],
                severity="high" if _is_success(event) else "medium",
                confidence=rule["confidence"],
                summary=f"Individual {rule['scenario']} scenario result requires review",
            ))
            claimed.add(event.event_id)
    return incidents


_MAX_CORRELATION_ATTEMPTS = 5


class CandidateBudgetExceeded(RuntimeError):
    pass


def load_candidates(session):
    limit = int(os.environ.get('CORRELATION_CANDIDATE_LIMIT', '2000'))
    if not 1 <= limit <= 10000:
        raise ValueError('CORRELATION_CANDIDATE_LIMIT must be between 1 and 10000')
    ids = [identity for (identity,) in session.query(CorrelationCandidateORM.event_id)
           .filter(~session.query(IncidentEventClaimORM).filter(IncidentEventClaimORM.event_id == CorrelationCandidateORM.event_id).exists())
           .limit(limit + 1)]
    if len(ids) > limit:
        raise CandidateBudgetExceeded('Correlation candidate budget exceeded; no partial claims were committed')
    result, size = [], 0
    for offset in range(0, len(ids), 50):
        rows = session.query(EventORM).filter(EventORM.event_id.in_(ids[offset:offset+50])).all()
        size += sum(len(json.dumps(item.details or {}).encode()) + len(item.message.encode())
                    + len(item.event_id.encode()) + len(item.source.encode()) for item in rows)
        if size > 8 * 1024 * 1024:
            raise CandidateBudgetExceeded('Correlation payload budget exceeded; no partial claims were committed')
        result.extend(rows)
    return sorted(result, key=lambda item: (item.timestamp, item.event_id))


def _correlate_unclaimed(session: Session, now: datetime | None = None) -> list[IncidentORM]:
    session.flush()
    from app.migrations import upgrade
    upgrade(session)
    events = load_candidates(session)

    new_incidents = correlate(events, now, rules=load_approved_rules())
    for incident in new_incidents:
        session.add(incident)
        if incident.severity == "critical":
            session.add(CriticalAlertORM(incident_id=incident.incident_id, created_at=incident.created_at))
        for event_id in incident.correlated_event_ids:
            session.add(IncidentEventClaimORM(event_id=event_id, incident_id=incident.incident_id))
    identities = [identity for incident in new_incidents for identity in incident.correlated_event_ids]
    for offset in range(0, len(identities), 200):
        session.query(CorrelationCandidateORM).filter(CorrelationCandidateORM.event_id.in_(identities[offset:offset+200])).delete(synchronize_session=False)
    session.commit()
    return new_incidents


def run_correlation(session: Session, now: datetime | None = None) -> list[IncidentORM]:
    for attempt in range(1, _MAX_CORRELATION_ATTEMPTS + 1):
        try:
            return _correlate_unclaimed(session, now)
        except IntegrityError:
            session.rollback()
            if attempt == _MAX_CORRELATION_ATTEMPTS:
                raise
    return []