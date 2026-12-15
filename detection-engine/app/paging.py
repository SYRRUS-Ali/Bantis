"""SQLite keyset snapshots; producer time never controls ingestion membership."""
import base64
import json
from datetime import datetime

from fastapi import HTTPException
from sqlalchemy import func, tuple_

from app.event_models import EventORM
from app.models import EventOut, as_utc
from app.storage_models import EventPositionORM, ArchivedEventORM


def page(session, query, scope, limit, cursor):
    if session.bind.dialect.name != 'sqlite':
        raise HTTPException(501, 'Stable archive snapshots currently require SQLite')
    connection = session.connection()
    if not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql('BEGIN')
    if cursor:
        try:
            data = json.loads(base64.b64decode(cursor.encode(), altchars=b'-_', validate=True))
            if (data['scope'] != scope or type(data['version']) is not int or data['version'] != 1
                    or type(data['fence']) is not int or not 0 <= data['fence'] <= 9223372036854775807
                    or type(data['total']) is not int or not 0 <= data['total'] <= 9223372036854775807):
                raise ValueError()
            after = as_utc(datetime.fromisoformat(data['time']))
            identity = data['id']
            if not isinstance(identity, str) or len(identity) > 256:
                raise ValueError()
        except (ValueError, KeyError, TypeError, UnicodeError, RecursionError):
            raise HTTPException(422, 'Invalid archive cursor') from None
        fence = data['fence']
    else:
        fence = session.query(func.max(EventPositionORM.sequence)).scalar() or 0
        after = identity = None
    query = query.join(EventPositionORM, EventPositionORM.event_id == EventORM.event_id).filter(EventPositionORM.sequence <= fence)
    total = query.count()
    if cursor and data.get('total') != total:
        raise HTTPException(409, 'Archive snapshot changed through retention; refresh the page')
    if after is not None:
        query = query.filter(tuple_(EventORM.timestamp, EventORM.event_id) > tuple_(after, identity))
    rows = query.order_by(EventORM.timestamp, EventORM.event_id).limit(limit + 1).all()
    items, encoded, used = [], [], 0
    for row in rows[:limit]:
        item = EventOut.model_validate(row).model_dump(mode='json')
        size = len(json.dumps(item).encode())
        if items and used + size > 1_000_000:
            break
        items.append(row)
        encoded.append(item)
        used += size
    next_cursor = None
    if len(rows) > len(items):
        last = items[-1]
        data = {'version':1, 'scope':scope, 'fence':fence, 'total':total,
                'time':as_utc(last.timestamp).isoformat(timespec='microseconds'), 'id':last.event_id}
        next_cursor = base64.urlsafe_b64encode(json.dumps(data, separators=(',', ':')).encode()).decode()
    return {'items':encoded,
            'total':total, 'limit':limit, 'next_cursor':next_cursor, 'snapshot':fence,
            'retention':{'exported_events':session.query(ArchivedEventORM).count(), 'scope':'online_retained_only'}}