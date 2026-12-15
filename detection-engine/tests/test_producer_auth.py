import json

from test_events_endpoint import _VALID_EVENT, client


def test_auth_scope_conflicts_and_limits(tmp_path, monkeypatch, client):
    monkeypatch.delenv('BANTIS_ALLOW_UNAUTHENTICATED_EVENTS', raising=False)
    monkeypatch.delenv('DETECTION_PRODUCERS_FILE', raising=False)
    assert client.post('/events', json=_VALID_EVENT).status_code == 503
    path = tmp_path / 'producers.json'
    path.write_text(json.dumps([{'id':'fixture','token':'x'*32,'sources':['attack-sim']}]))
    path.chmod(0o600)
    monkeypatch.setenv('DETECTION_PRODUCERS_FILE',str(path))
    assert client.post('/events', json=_VALID_EVENT).status_code == 401
    headers = {'Authorization':'Bearer '+'x'*32}
    event = {**_VALID_EVENT,'event_id':'authenticated-event'}
    assert client.post('/events', json={**event,'source':'api'}, headers=headers).status_code == 403
    assert client.post('/events', json=event, headers=headers).status_code == 201
    assert client.post('/events', json=event, headers=headers).status_code == 200
    assert client.post('/events', json={**event,'message':'changed'}, headers=headers).status_code == 409
    receipt = client.get('/events/authenticated-event/receipt').json()
    assert receipt['producer_id'] == 'fixture' and receipt['stored'] is True
    path.write_text(json.dumps([{'id':'other','token':'y'*32,'sources':['attack-sim']}]))
    assert client.post('/events', json=event, headers={'Authorization':'Bearer '+'y'*32}).status_code == 409
    assert client.get('/events/authenticated-event/receipt').json()['producer_id'] == 'fixture'
    encoded = {**event, 'event_id':'with/slash'}
    other_headers = {'Authorization':'Bearer '+'y'*32}
    assert client.post('/events', json=encoded, headers=other_headers).status_code == 201
    assert client.get('/events/with%2Fslash/receipt').json()['stored'] is True

    assert client.post('/events', content=b'x'*65537, headers=headers).status_code == 413


def test_producer_rate_limit_and_validation_do_not_echo_secrets(tmp_path, monkeypatch, client):
    path = tmp_path / 'producers.json'
    path.write_text(json.dumps([{'id':'limited','token':'z'*32,'sources':['attack-sim']}]))
    path.chmod(0o600)
    monkeypatch.setenv('DETECTION_PRODUCERS_FILE',str(path))
    headers = {'Authorization':'Bearer '+'z'*32}
    event = {**_VALID_EVENT,'event_id':'limited-identity'}
    for _ in range(120):
        assert client.post('/events', json=event, headers=headers).status_code in (200,201)
    assert client.post('/events', json=event, headers=headers).status_code == 429
    invalid = client.post('/events', content=b'{"private-secret":', headers=headers)
    assert invalid.status_code == 400 and 'private-secret' not in invalid.text