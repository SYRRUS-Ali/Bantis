import hashlib
import json

from fastapi import HTTPException, APIRouter, Depends, Query, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_session
from app.event_models import EventORM, EventReceiptORM
from app.producer_auth import authenticate
from app.storage_models import ArchivedEventORM
from app.retention import read_archive
from app.models import EventIn, EventOut, LiveEventListOut

router = APIRouter(prefix="/events", tags=["events"])


@router.get("", response_model=LiveEventListOut)
def recent_events(
    limit: int = Query(default=500, ge=1, le=500),
    session: Session = Depends(get_session),
) -> LiveEventListOut:
    query = session.query(EventORM)
    total = query.count()
    items = (
        query.order_by(EventORM.received_at.desc(), EventORM.event_id.desc())
        .limit(limit)
        .all()
    )
    return LiveEventListOut(total=total, limit=limit, items=items)


@router.post("", response_model=EventOut)
def ingest_event(
    event: EventIn, response: Response, session: Session = Depends(get_session),
    producer: dict = Depends(authenticate)
) -> EventORM:
    if producer['sources'] is not None and event.source not in producer['sources']:
        raise HTTPException(403, 'Producer is not authorized for this source')
    digest = hashlib.sha256(json.dumps(event.model_dump(mode='json'), sort_keys=True, separators=(',', ':')).encode()).hexdigest()

    def duplicate():
        receipt = session.get(EventReceiptORM, event.event_id)
        if receipt is None or receipt.producer_id != producer['id'] or receipt.payload_hash != digest:
            raise HTTPException(409, 'Event ID conflicts with stored evidence')
        response.status_code = status.HTTP_200_OK
        retained = session.get(EventORM, event.event_id)
        if retained is not None:
            return retained
        try:
            return read_archive(session.get(ArchivedEventORM, event.event_id))
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            raise HTTPException(503, 'Archived delivery evidence unavailable') from None

    existing = session.get(EventORM, event.event_id)
    if existing is not None or session.get(ArchivedEventORM, event.event_id) is not None:
        return duplicate()

    row = EventORM(**event.model_dump())
    session.add(row)
    session.add(EventReceiptORM(event_id=event.event_id, producer_id=producer["id"], payload_hash=digest))
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        return duplicate()

    session.refresh(row)
    response.status_code = status.HTTP_201_CREATED
    return row

@router.get('/{event_id:path}/receipt')
def delivery_receipt(event_id: str, session: Session = Depends(get_session)):
    receipt = session.get(EventReceiptORM, event_id)
    event = session.get(EventORM, event_id)
    if event is None:
        archived = session.get(ArchivedEventORM, event_id)
        if archived is None:
            raise HTTPException(404, 'Event has not reached storage')
        try:
            payload = read_archive(archived)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            raise HTTPException(503, 'Archived delivery evidence unavailable') from None
        return {'event_id': event_id, 'stored':True, 'archived':True,
                'producer_id':receipt.producer_id if receipt else 'historical-unattributed',
                'timestamp':payload['timestamp'], 'received_at':payload['received_at']}
    return {'event_id': event.event_id, 'stored': True,
            'producer_id': receipt.producer_id if receipt else 'historical-unattributed',
            'timestamp': event.timestamp.isoformat(), 'received_at': event.received_at.isoformat()}