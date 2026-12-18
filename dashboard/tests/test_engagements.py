"""Synthetic scope records; no target or operator dataset is contacted."""
import ast
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from bantis_dashboard.admin import AdminError
from bantis_dashboard.config import Settings
from bantis_dashboard.engagements import EngagementStore
from bantis_dashboard.main import COOKIE, create_app
from bantis_dashboard.scope import SCENARIOS, DestinationCheck, EngagementInput, TargetInput, normalize_url, validate_destination
from test_dashboard import ORIGIN, TOKEN

HEADERS = {'Origin': ORIGIN}


def body(**changes):
    now = datetime.now(timezone.utc)
    return {'name': 'Synthetic local lab', 'status': 'active', 'owner': 'Fixture owner',
            'authorized_by': 'Fixture authorizer', 'authorization_reference': 'private-reference',
            'authorization_confirmed': True, 'starts_at': (now - timedelta(minutes=5)).isoformat(),
            'ends_at': (now + timedelta(hours=1)).isoformat(), 'scenario_ids': ['noop'],
            'cleanup_requirements': 'Remove disposable fixture files', **changes}


def app_for(directory, enabled=True):
    return create_app(Settings(token=TOKEN, origin=ORIGIN, state_dir=directory, engagement_edit_enabled=enabled),
                      transport=httpx.MockTransport(lambda _: httpx.Response(503)))


@pytest.fixture
def workspace(tmp_path):
    app = app_for(tmp_path / 'state')
    with TestClient(app) as client:
        # Synthetic authenticated session; administrator password contracts are tested separately.
        client.cookies.set(COOKIE, app.state.sessions.issue())
        yield client, app, tmp_path / 'state'


def create(client, **changes):
    response = client.post('/api/engagements', json=body(**changes), headers=HEADERS)
    assert response.status_code == 201, response.text
    return response.json()


def target(client, item):
    response = client.post(f"/api/engagements/{item['engagement_id']}/targets", headers=HEADERS,
                           json={'revision': item['revision'], 'name': 'Synthetic Range',
                                 'url': 'http://LOCALHOST:8080/lab/', 'addresses': ['127.0.0.1']})
    assert response.status_code == 201, response.text
    return response.json()


def test_crud_revision_export_and_restart(workspace):
    client, _, directory = workspace
    item = target(client, create(client))
    identity = item['engagement_id']
    assert item['targets'][0]['url'] == 'http://localhost:8080/lab'
    assert item['revision'] == 2
    update = {k: v for k, v in item.items() if k in EngagementInput.model_fields}
    assert client.put(f'/api/engagements/{identity}', json={**update, 'revision': 1}, headers=HEADERS).status_code == 409
    updated = client.put(f'/api/engagements/{identity}', json={**update, 'name': 'Renamed', 'revision': 2}, headers=HEADERS)
    assert updated.status_code == 200 and updated.json()['revision'] == 3
    for response in (client.get(f'/api/engagements/{identity}/export'), client.get('/api/engagements')):
        assert all(private not in response.text for private in ['private-reference', 'Fixture owner', 'Fixture authorizer'])
    assert client.get(f'/api/engagements/{identity}').json()['authorization_reference'] == 'private-reference'
    store = EngagementStore(directory)
    assert store.detail(identity)['targets'] == item['targets']
    assert store.path.stat().st_mode & 0o077 == 0
    assert client.delete(f'/api/engagements/{identity}?revision=2', headers=HEADERS).status_code == 409
    assert client.delete(f'/api/engagements/{identity}?revision=3', headers=HEADERS).status_code == 200
    assert client.get(f'/api/engagements/{identity}').status_code == 404
    with sqlite3.connect(store.path) as db:
        assert db.execute('SELECT COUNT(*) FROM targets').fetchone()[0] == 1
        assert db.execute('SELECT COUNT(*) FROM scope_changes').fetchone()[0] == 4


def test_auth_disabled_capability_and_unconfigured_storage(tmp_path):
    app = app_for(tmp_path / 'state', enabled=False)
    with TestClient(app) as client:
        assert client.get('/api/engagements').status_code == 401
        client.cookies.set(COOKIE, app.state.sessions.issue())
        assert client.get('/api/engagements').status_code == 200
        assert client.post('/api/engagements', json=body(), headers=HEADERS).status_code == 403
        assert client.get('/api/engagements/capabilities').json()['start_exercise'] is False
    app = create_app(Settings(token=TOKEN, origin=ORIGIN), transport=httpx.MockTransport(lambda _: httpx.Response(503)))
    with TestClient(app) as client:
        client.cookies.set(COOKIE, app.state.sessions.issue())
        assert client.get('/api/engagements').status_code == 503
        assert not client.get('/api/engagements/capabilities').json()['configured']


def test_all_mutations_check_session_and_exact_origin(workspace):
    client, app, _ = workspace
    item = target(client, create(client))
    base = f"/api/engagements/{item['engagement_id']}"
    tid = item['targets'][0]['target_id']
    target_body = {'revision': 2, 'name': 'x', 'url': 'http://127.0.0.1/', 'addresses': ['127.0.0.1']}
    for method, url, payload in [('POST', '/api/engagements', body()), ('PUT', base, body(revision=2)),
        ('DELETE', base + '?revision=2', None), ('POST', base + '/targets', target_body),
        ('PUT', base + '/targets/' + tid, target_body), ('DELETE', base + '/targets/' + tid + '?revision=2', None)]:
        options = {'json': payload} if payload is not None else {}
        assert client.request(method, url, **options).status_code == 403
        client.cookies.clear()
        assert client.request(method, url, headers=HEADERS, **options).status_code == 401
        client.cookies.set(COOKIE, app.state.sessions.issue())


def test_target_ids_duplicates_and_registration_never_resolves(workspace, monkeypatch):
    import socket
    client, _, _ = workspace
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *args: pytest.fail('No registration DNS lookup allowed'))
    first = target(client, create(client))
    second = create(client, name='Other engagement')
    tid = first['targets'][0]['target_id']
    path = f'/api/engagements/{first["engagement_id"]}/targets/{tid}'
    assert client.get(path).status_code == 200
    foreign = f'/api/engagements/{second["engagement_id"]}/targets/{tid}'
    assert client.get(foreign).status_code == 404
    assert client.delete(foreign + '?revision=1', headers=HEADERS).status_code == 404
    duplicate = client.post(f'/api/engagements/{first["engagement_id"]}/targets', headers=HEADERS,
        json={'revision': 2, 'name': 'Duplicate', 'url': 'http://localhost.:8080/lab', 'addresses': ['127.0.0.1']})
    assert duplicate.status_code == 409
    assert client.delete(path + '?revision=1', headers=HEADERS).status_code == 409
    assert client.delete(path + '?revision=2', headers=HEADERS).json()['revision'] == 3
    assert client.get(path).status_code == 404


@pytest.mark.parametrize('url', ['http://8.8.8.8/', 'http://0.0.0.0/', 'http://169.254.169.254/',
    'http://[::]/', 'http://user:password@localhost/', 'http://localhost:0/', 'http://localhost:65536/',
    'http://localhost/a/../b', 'http://localhost/%2e%2e/', 'http://localhost/%252e/',
    'http://localhost/a\\b', 'http://localhost/a?secret=x', 'http://localhost/#x',
    'http://localhost/\npath', 'http://2130706433/', 'http://0177.0.0.1/'])
def test_unsafe_target_identities(url):
    with pytest.raises(ValueError):
        TargetInput(name='Synthetic', url=url, addresses=['127.0.0.1'])


def test_ipv6_pins_and_non_loopback_addresses():
    assert normalize_url('http://[::1]:8080/lab/') == 'http://[::1]:8080/lab'
    assert normalize_url('http://[::ffff:127.0.0.1]:8080/') == 'http://127.0.0.1:8080/'
    for url, addresses in [('http://127.0.0.1/', ['127.0.0.2']), ('http://localhost/', ['10.0.0.1'])]:
        with pytest.raises(ValueError):
            TargetInput(name='Synthetic', url=url, addresses=addresses)


def test_scope_preview_rejects_expiry_redirect_escape_dns_change(workspace):
    client, _, _ = workspace
    item = target(client, create(client))
    check = {'target_id': item['targets'][0]['target_id'], 'scenario_id': 'noop',
             'url': 'http://localhost:8080/lab/step', 'resolved_addresses': ['127.0.0.1'], 'redirects': ['/lab/next']}
    endpoint = f'/api/engagements/{item["engagement_id"]}/scope-check'
    response = client.post(endpoint, json=check, headers=HEADERS)
    assert response.status_code == 200 and response.json()['execution_authorized'] is False
    for change in [{'resolved_addresses': ['8.8.8.8']}, {'resolved_addresses': ['127.0.0.2']},
        {'resolved_addresses': ['127.0.0.1', '::1']}, {'scenario_id': 'leaked-secret'},
        {'redirects': ['http://outside.example/lab']}, {'redirects': ['/outside']},
        {'redirects': ['http://localhost:8081/lab']}, {'redirects': ['/lab/\nstep']}, {'url': 'http://localhost:8080/laboratory'}]:
        assert client.post(endpoint, json=check | change, headers=HEADERS).status_code == 422
    with pytest.raises(ValueError, match='window'):
        validate_destination(item, item['targets'][0], DestinationCheck(**check), now=datetime.now(timezone.utc) + timedelta(days=1))
    assert client.post(f'/api/engagements/{item["engagement_id"]}/runs', headers=HEADERS).status_code == 404


def test_invalid_catalog_window_and_limits():
    for changes in [{'scenario_ids': ['unknown']}, {'scenario_ids': ['noop', 'noop']}, {'authorization_confirmed': False},
        {'max_requests': 501}, {'max_concurrency': 5}, {'starts_at': '2026-01-01T00:00:00'}, {'ends_at': '2020-01-01T00:00:00Z'}]:
        with pytest.raises(ValueError):
            EngagementInput(**body(**changes))


def test_parallel_writers_and_storage_failure(workspace):
    client, _, directory = workspace
    item = create(client)
    def save(name):
        try:
            return EngagementStore(directory).update(item['engagement_id'], 1, EngagementInput(**body(name=name)))['revision']
        except AdminError as exc:
            return exc.status
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(save, ['First', 'Second'])) == [2, 409]
    path = directory / 'engagements.sqlite3'
    with sqlite3.connect(path) as db:
        db.execute('PRAGMA user_version=99')
    with pytest.raises(AdminError):
        EngagementStore(directory)
    assert client.get('/api/engagements').status_code == 503
    path.unlink()
    assert client.get('/api/engagements').status_code == 503 and not path.exists()


def test_catalog_matches_existing_scenario_registration():
    root = Path(__file__).resolve().parents[2]
    names = set()
    for filename in ('noop', 'typosquatting', 'malicious_dependency', 'leaked_secret', 'compromised_ci_step'):
        for definition in ast.parse((root / 'attack-sim/scenarios' / f'{filename}.py').read_text()).body:
            if isinstance(definition, ast.ClassDef):
                for statement in definition.body:
                    if isinstance(statement, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'name' for t in statement.targets):
                        names.add(ast.literal_eval(statement.value))
    assert names == set(SCENARIOS)


def test_existing_incidents_stay_accessible_and_unassigned(tmp_path):
    from test_dashboard import INCIDENT
    upstream_requests = []
    def handle(request):
        upstream_requests.append(request.method)
        if request.url.path.endswith('/incident-1'):
            return httpx.Response(200, json=INCIDENT)
        return httpx.Response(200, json={'items': [INCIDENT], 'total': 1, 'limit': 20, 'offset': 0})
    app = create_app(Settings(token=TOKEN, origin=ORIGIN, state_dir=tmp_path / 'state', engagement_edit_enabled=True),
                      transport=httpx.MockTransport(handle))
    with TestClient(app) as client:
        client.cookies.set(COOKIE, app.state.sessions.issue())
        before = client.get('/api/incidents/incident-1').json()
        target(client, create(client))
        after = client.get('/api/incidents/incident-1').json()
        assert before == after
        assert 'engagement_id' not in after and 'target_id' not in after
        assert all(method == 'GET' for method in upstream_requests)


def test_expired_scope_and_preview_errors_do_not_echo_private_input(workspace):
    client, _, _ = workspace
    now = datetime.now(timezone.utc)
    item = target(client, create(client, starts_at=(now-timedelta(hours=2)).isoformat(), ends_at=(now-timedelta(hours=1)).isoformat()))
    check = {'target_id': item['targets'][0]['target_id'], 'scenario_id': 'noop',
             'url': 'http://localhost:8080/lab', 'resolved_addresses': ['127.0.0.1']}
    endpoint = f'/api/engagements/{item["engagement_id"]}/scope-check'
    assert client.post(endpoint, json=check, headers=HEADERS).status_code == 422
    item = target(client, create(client))
    endpoint = f'/api/engagements/{item["engagement_id"]}/scope-check'
    check['target_id'] = item['targets'][0]['target_id']
    for change in [{'resolved_addresses': ['private-invalid-address']}, {'url': 'http://localhost:private-invalid-port/lab'},
                   {'url': 'http://[private-invalid-host]/lab'}, {'redirects': ['http://[private-invalid-redirect]/lab']}]:
        response = client.post(endpoint, json=check | change, headers=HEADERS)
        assert response.status_code == 422 and 'private-invalid' not in response.text


def test_view_only_permission_blocks_each_write_route(tmp_path):
    app = app_for(tmp_path / 'state', enabled=False)
    with TestClient(app) as client:
        client.cookies.set(COOKIE, app.state.sessions.issue())
        base = '/api/engagements/eng_' + 'a'*32
        target_body = {'revision': 1, 'name': 'Synthetic', 'url': 'http://127.0.0.1/', 'addresses': ['127.0.0.1']}
        for method, url, payload in [('PUT', base, body(revision=1)), ('DELETE', base+'?revision=1', None),
            ('POST', base+'/targets', target_body), ('PUT', base+'/targets/tgt_'+'b'*32, target_body),
            ('DELETE', base+'/targets/tgt_'+'b'*32+'?revision=1', None)]:
            options = {'json': payload} if payload is not None else {}
            assert client.request(method, url, headers=HEADERS, **options).status_code == 403


def test_application_restart_preserves_records_but_not_session(workspace):
    client, _, directory = workspace
    item = target(client, create(client))
    app = app_for(directory)
    with TestClient(app) as restarted:
        restarted.cookies.set(COOKIE, client.cookies[COOKIE])
        endpoint = '/api/engagements/' + item['engagement_id']
        assert restarted.get(endpoint).status_code == 401
        restarted.cookies.set(COOKIE, app.state.sessions.issue())
        assert restarted.get(endpoint).json() == item