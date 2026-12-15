from datetime import timedelta

from test_events_endpoint import client
from test_storage_work import NOW, row
from app.db import SessionLocal


def seed(*items):
    with SessionLocal() as session:
        session.add_all(items)
        session.commit()


def test_snapshot_paging_preserves_precision_and_ignores_new_arrivals(client):
    moment = NOW.replace(microsecond=123456)
    seed(row('a', timestamp=moment), row('b', timestamp=moment), row('c',timestamp=moment+timedelta(microseconds=1)))
    first = client.get('/archive/events?limit=1').json()
    assert first['items'][0]['event_id'] == 'a'
    assert '.123456' in first['items'][0]['timestamp']
    seed(row('new-late-arrival', timestamp=moment-timedelta(days=1)))
    second = client.get('/archive/events', params={'limit':1,'cursor':first['next_cursor']}).json()
    assert second['items'][0]['event_id'] == 'b'
    third = client.get('/archive/events', params={'limit':1,'cursor':second['next_cursor']}).json()
    assert third['items'][0]['event_id'] == 'c'
    assert third['next_cursor'] is None and third['total'] == 3
    assert client.get('/archive/events?limit=1').json()['items'][0]['event_id'] == 'new-late-arrival'


def test_invalid_cursor_and_limits_are_explicit(client):
    assert client.get('/archive/events?limit=201').status_code == 422
    assert client.get('/archive/events?cursor=malformed').status_code == 422


def test_large_incident_evidence_uses_pages_instead_of_live_window(client):
    from test_incidents_endpoint import _seed_incident
    identities=[f'large-{index:04d}' for index in range(601)]
    seed(*(row(identity) for identity in identities))
    _seed_incident('large',correlated_event_ids=identities)
    assert client.get('/incidents/large/events').status_code == 413
    cursor=None
    found=[]
    while True:
        page=client.get('/incidents/large/evidence',params={'limit':100,**({'cursor':cursor} if cursor else {})}).json()
        assert len(page['items']) <= 100 and page['total'] == 601
        found.extend(item['event_id'] for item in page['items'])
        cursor=page['next_cursor']
        if cursor is None:
            break
    assert found == identities


def test_retention_change_requires_refresh_instead_of_skipping_rows(client,tmp_path):
    from app.retention import export_batch
    seed(row('retained-a',kind='http_request'),row('retained-b',kind='http_request'))
    first=client.get('/archive/events?limit=1').json()
    with SessionLocal() as session:
        export_batch(session,tmp_path/'archive',NOW+timedelta(days=1),limit=1,execute=True)
        session.commit()
    assert client.get('/archive/events',params={'cursor':first['next_cursor']}).status_code == 409


def test_incident_page_reports_missing_legacy_evidence(client):
    from test_incidents_endpoint import _seed_incident
    _seed_incident('missing',correlated_event_ids=['missing-data'])
    page=client.get('/incidents/missing/evidence').json()
    assert page['items'] == [] and page['missing_event_count'] == 1


def test_cursor_integer_bounds_are_validated_before_sql(client):
    import base64,json
    seed(row('a'),row('b'))
    page=client.get('/archive/events?limit=1').json()
    data=json.loads(base64.urlsafe_b64decode(page['next_cursor']))
    data['fence']=2**100
    cursor=base64.urlsafe_b64encode(json.dumps(data).encode()).decode()
    assert client.get('/archive/events',params={'cursor':cursor}).status_code == 422