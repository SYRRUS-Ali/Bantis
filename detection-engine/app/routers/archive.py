"""Bounded reads of retained evidence, separate from the live arrival window."""
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.db import get_session
from app.event_models import EventORM
from app.incident_models import IncidentEventClaimORM, IncidentORM
from app.paging import page

router = APIRouter(tags=['archive'])


@router.get('/archive/events')
def archive_events(response: Response, limit: int = Query(100, ge=1, le=200),
                   cursor: str | None = Query(None, max_length=2048), session: Session = Depends(get_session)):
    response.headers['Cache-Control'] = 'no-store'
    return page(session, session.query(EventORM), 'events', limit, cursor)


@router.get('/incidents/{incident_id}/evidence')
def evidence_page(incident_id: str, response: Response, limit: int = Query(100, ge=1, le=200),
                  cursor: str | None = Query(None, max_length=2048), session: Session = Depends(get_session)):
    if session.query(IncidentORM.incident_id).filter_by(incident_id=incident_id).first() is None:
        raise HTTPException(404, 'Incident not found')
    query = session.query(EventORM)
    expected = session.query(IncidentEventClaimORM).filter_by(incident_id=incident_id).count()
    if expected:
        query = query.join(IncidentEventClaimORM, IncidentEventClaimORM.event_id == EventORM.event_id).filter(IncidentEventClaimORM.incident_id == incident_id)
    else:
        ids = session.query(IncidentORM.correlated_event_ids).filter_by(incident_id=incident_id).scalar() or []
        if len(ids) > 2000:
            raise HTTPException(409, 'Legacy evidence membership requires a schema upgrade')
        expected = len(ids)
        query = query.filter(EventORM.event_id.in_(ids))
    response.headers['Cache-Control'] = 'no-store'
    result = page(session, query, 'incident:' + incident_id, limit, cursor)
    result['missing_event_count'] = max(0, expected - result['total'])
    return result