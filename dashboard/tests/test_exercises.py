"""Disposable no-op orchestration fixtures, never attack or Git execution."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from bantis_dashboard.admin import AdminError
from bantis_dashboard.engagements import EngagementStore
from bantis_dashboard.exercises import Launch, Runs
from bantis_dashboard.scope import EngagementInput, TargetInput


@pytest.fixture
def setup(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    stop=tmp_path/'stop'; stop.mkdir(mode=0o700)
    switch=stop/'kill-switch'; switch.write_text(json.dumps({'level':'auto-off'})); switch.chmod(0o600)
    monkeypatch.setenv('BANTIS_ENV','range-local')
    store=EngagementStore(tmp_path)
    current=datetime.now(timezone.utc)
    item=store.create(EngagementInput(name='Synthetic exercise',owner='fixture',authorized_by='fixture',authorization_reference='private-reference',
        authorization_confirmed=True,status='active',starts_at=current-timedelta(minutes=1),ends_at=current+timedelta(hours=1),scenario_ids=['noop'],cleanup_requirements='No effects'))
    item=store.target_write(item['engagement_id'],1,TargetInput(name='Synthetic',url='http://127.0.0.1:8080/',addresses=['127.0.0.1']))
    runs=Runs(tmp_path,store,stop)
    body=Launch(target_id=item['targets'][0]['target_id'],scenario_id='noop',revision=2,idempotency_key='synthetic-request-123')
    return runs,item,body,stop


def test_duplicate_launch_restart_and_evidence_failure(setup):
    runs,item,body,stop=setup
    first=runs.launch(item['engagement_id'],body)
    assert runs.launch(item['engagement_id'],body)['run_id']==first['run_id']
    calls=[]
    assert runs.work_once(lambda: calls.append(1) or 'not_applicable')
    assert not runs.work_once(lambda: calls.append(2))
    assert calls==[1]
    saved=runs.read(first['run_id'])
    assert saved['state']=='completed' and saved['outcome']=='not_applicable'
    assert 'private-reference' not in json.dumps(saved)
    class Failed:
        def enqueue(self,event): raise OSError('private credential')
    runs.publish(Failed())
    assert runs.read(first['run_id'])['delivery']=='enqueue_failed'
    class Saved:
        def enqueue(self,event):
            assert event['details']['run_id']==first['run_id']
            assert event['details']['attempt_id']==first['attempt_id']
    runs.publish(Saved())
    assert runs.read(first['run_id'])['delivery']=='queued'
    assert Runs(runs.path.parent,runs.engagements,stop).launch(item['engagement_id'],body)['run_id']==first['run_id']


def test_cancellation_and_worker_crash_never_replay(setup):
    runs,item,body,_=setup
    first=runs.launch(item['engagement_id'],body)
    runs.cancel(first['run_id'])
    assert not runs.work_once(lambda: pytest.fail('Cancelled job executed'))
    other=body.model_copy(update={'idempotency_key':'other-fixture-key'})
    run=runs.launch(item['engagement_id'],other)
    with runs.connection() as db:
        runs.observation(run,'running','synthetic_crash_after_intent'); runs.save(db,run)
    assert not runs.work_once(lambda: pytest.fail('Unknown attempt replayed'))
    assert runs.read(run['run_id'])['state']=='unknown'


def test_stop_scope_conflict_and_worker_revalidation(setup):
    runs,item,body,stop=setup
    with pytest.raises(AdminError):
        runs.launch(item['engagement_id'],body.model_copy(update={'revision':1}))
    run=runs.launch(item['engagement_id'],body)
    with pytest.raises(AdminError):
        runs.launch(item['engagement_id'],body.model_copy(update={'idempotency_key':'second-concurrent-key'}))
    switch=stop/'kill-switch'; switch.write_text('{"level":"execution-off"}')
    assert runs.work_once(lambda: pytest.fail('Stopped job executed'))
    assert runs.read(run['run_id'])['state']=='blocked'


def test_cancel_race_and_adapter_error_are_distinct(setup):
    runs,item,body,_=setup
    run=runs.launch(item['engagement_id'],body)
    def adapter():
        assert runs.cancel(run['run_id'])['state']=='cancellation_requested'
        return 'not_applicable'
    runs.work_once(adapter)
    assert runs.read(run['run_id'])['state']=='cancelled'
    other=runs.launch(item['engagement_id'],body.model_copy(update={'idempotency_key':'failure-fixture-key'}))
    def error(): raise RuntimeError('private output')
    runs.work_once(error)
    result=runs.read(other['run_id'])
    assert result['state']=='failed' and result['outcome']=='execution_error'
    assert 'private output' not in json.dumps(result)


def test_api_permission_authentication_and_exact_origin(tmp_path):
    import httpx
    from fastapi.testclient import TestClient
    from bantis_dashboard.config import Settings
    from bantis_dashboard.main import COOKIE, create_app
    from test_dashboard import ORIGIN,TOKEN
    for enabled in (False, True):
        app=create_app(Settings(token=TOKEN,origin=ORIGIN,state_dir=tmp_path/str(enabled),exercise_enabled=enabled),transport=httpx.MockTransport(lambda _:httpx.Response(503)))
        with TestClient(app) as client:
            assert client.get('/api/exercises/capabilities').status_code==401
            client.cookies.set(COOKIE,app.state.sessions.issue())
            capabilities = client.get('/api/exercises/capabilities').json()
            assert capabilities['launch'] == enabled
            assert capabilities['run_schema'] == 1
            assert capabilities['recorder']['version'] == app.version
            assert client.post('/api/exercises/run_fixture/cancel').status_code==403
            if not enabled:
                assert client.get('/api/exercises?engagement_id=eng_fixture').status_code==403


def test_actual_registered_noop_and_environment_guard(setup, monkeypatch):
    import sys
    original_path = sys.path.copy()
    from bantis_dashboard.exercise_worker import noop
    runs,item,body,_=setup
    run=runs.launch(item['engagement_id'],body)
    assert runs.work_once(noop)
    assert runs.read(run['run_id'])['outcome']=='not_applicable'
    monkeypatch.delenv('BANTIS_ENV')
    from scenarios.base import ScenarioEnvironmentError
    with pytest.raises(ScenarioEnvironmentError):
        noop()
    assert sys.path == original_path


def test_http_launch_and_disposable_worker_process(setup):
    import os
    import subprocess
    import sys
    import httpx
    from pathlib import Path
    from fastapi.testclient import TestClient
    from bantis_dashboard.config import Settings
    from bantis_dashboard.main import COOKIE,create_app
    from test_dashboard import ORIGIN,TOKEN
    runs,item,body,stop=setup
    root=Path(__file__).resolve().parents[2]
    app=create_app(Settings(token=TOKEN,origin=ORIGIN,state_dir=runs.path.parent,exercise_enabled=True,exercise_stop_dir=stop),transport=httpx.MockTransport(lambda _:httpx.Response(503)))
    with TestClient(app) as client:
        client.cookies.set(COOKIE,app.state.sessions.issue())
        response=client.post('/api/engagements/'+item['engagement_id']+'/runs',json=body.model_dump(),headers={'Origin':ORIGIN})
        assert response.status_code==202
        result=response.json()
        assert 'scope' not in result
        for invalid in ("", "eng_invalid"):
            assert client.get("/api/exercises", params={"engagement_id": invalid}).status_code == 422
        history = client.get("/api/exercises", params={"engagement_id": item["engagement_id"]})
        assert [entry["run_id"] for entry in history.json()] == [result["run_id"]]
        env={'PATH':os.environ.get('PATH',''),'PYTHONPATH':str(root)+':'+str(root/'dashboard'),
             'DASHBOARD_STATE_DIR':str(runs.path.parent),'BANTIS_STATE_DIR':str(stop),
             'BANTIS_ENV':'range-local','DASHBOARD_EXERCISE_ENABLED':'true'}
        subprocess.run([sys.executable,'-m','bantis_dashboard.exercise_worker','--once'],cwd=root,env=env,capture_output=True,check=True,timeout=15)
        saved=client.get('/api/exercises/'+result['run_id']).json()
        assert saved['state']=='completed' and saved['transport']['state']=='pending'
        assert saved['target_name'] == 'Synthetic' and saved['scope_revision'] == 2
        assert saved['step_count'] == 3
        assert [step['sequence'] for step in saved['steps']] == [1, 2, 3]
        path = '/api/exercises/' + result['run_id'] + '/steps/'
        for step, symbol in zip(saved['steps'], ['Runs.launch', 'Runs.work_once', 'Runs.work_once']):
            url = path + step['step_id'] + '/code'
            excerpt = client.get(url).json()
            assert excerpt['symbol'] == symbol and step['code'] in excerpt['code']
        assert client.get(path + 'missing/code').status_code == 404
        assert client.post('/api/engagements/'+item['engagement_id']+'/runs',json=body.model_dump(),headers={'Origin':ORIGIN}).json()['run_id']==result['run_id']
        client.cookies.clear()
        assert client.get(url).status_code == 401


def test_history_filters_before_limiting_recent_runs(setup):
    runs, item, body, _ = setup
    original = runs.launch(item["engagement_id"], body)
    other = "eng_" + "0" * 32
    with runs.connection() as db:
        db.executemany(
            "INSERT INTO runs(id, payload) VALUES (?, ?)",
            ((str(i), json.dumps({**original, "run_id": str(i), "engagement_id": other, "state": "completed"}))
             for i in range(51)),
        )
    assert runs.read(engagement_id="") == []
    assert [r["run_id"] for r in runs.read(engagement_id=item["engagement_id"])] == [original["run_id"]]
    assert [r["run_id"] for r in runs.read(engagement_id=other)] == [str(i) for i in range(50, 0, -1)]


def test_other_catalog_adapters_are_recorded_blocked_never_executed(setup):
    runs,item,body,_=setup
    scope=runs.engagements.detail(item['engagement_id'])
    fields={k:v for k,v in scope.items() if k in EngagementInput.model_fields}
    fields['scenario_ids']=['noop','leaked-secret']
    updated=runs.engagements.update(item['engagement_id'],2,EngagementInput(**fields))
    request=body.model_copy(update={'scenario_id':'leaked-secret','revision':updated['revision']})
    run=runs.launch(item['engagement_id'],request)
    assert run['state']=='blocked'
    assert not runs.work_once(lambda: pytest.fail('Git-mutating adapter dispatched'))


def test_parallel_admission_and_exclusive_worker_ownership(setup):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    runs,item,body,_=setup
    entered,release=Event(),Event()
    calls=[]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda _:runs.launch(item['engagement_id'],body),range(2)))
        assert results[0]['run_id']==results[1]['run_id']
        def held():
            calls.append(1); entered.set()
            assert release.wait(5)
            return 'not_applicable'
        future=pool.submit(runs.work_once,held)
        try:
            assert entered.wait(5)
            assert not runs.work_once(lambda:pytest.fail('Second worker dispatched'))
        finally:
            release.set()
        assert future.result(timeout=5)
    assert calls==[1]


def test_expired_window_and_foreign_target_block_launch(setup):
    runs,item,body,_=setup
    fields={k:v for k,v in item.items() if k in EngagementInput.model_fields}
    current=datetime.now(timezone.utc)
    fields.update(starts_at=current-timedelta(hours=2),ends_at=current-timedelta(hours=1))
    updated=runs.engagements.update(item['engagement_id'],2,EngagementInput(**fields))
    with pytest.raises(AdminError):
        runs.launch(item['engagement_id'],body.model_copy(update={'revision':updated['revision']}))
    with pytest.raises(AdminError):
        runs.launch(item['engagement_id'],body.model_copy(update={'target_id':'tgt_'+'f'*32}))


def test_unknown_observation_has_no_source_mapping():
    from bantis_dashboard.source_code import exercise_code

    assert exercise_code("unrecognized")["code"] is None
    assert exercise_code("awaiting_worker_confirmation")["symbol"] == "Runs.cancel"

def test_cleanup_failure_survives_cancellation_and_restart(setup, monkeypatch):
    from bantis_dashboard.exercise_worker import noop
    runs, item, body, stop = setup
    run = runs.launch(item["engagement_id"], body)
    noop()  # Load the registered adapter before replacing its cleanup hook.
    from scenarios.noop import NoopScenario

    def fail_cleanup(self):
        runs.cancel(run["run_id"])
        raise RuntimeError("private cleanup output")

    monkeypatch.setattr(NoopScenario, "cleanup", fail_cleanup)
    assert runs.work_once(noop)
    restarted = Runs(runs.path.parent, runs.engagements, stop)
    saved = restarted.read(run["run_id"])
    assert saved["cleanup"] == "failed"
    assert saved["state"] == "failed" and saved["outcome"] == "execution_error"
    assert "private cleanup output" not in json.dumps(saved)
    assert not restarted.work_once(lambda: pytest.fail("Failed cleanup replayed"))


def test_corrupt_exercise_database_is_not_recreated(setup):
    runs, _, _, stop = setup
    runs.path.write_bytes(b"invalid fixture database")
    with pytest.raises(AdminError) as error:
        Runs(runs.path.parent, runs.engagements, stop)
    assert error.value.status == 503
    assert runs.path.read_bytes() == b"invalid fixture database"


def test_full_queue_retries_only_publication(setup, monkeypatch):
    from pathlib import Path
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]))
    from event_delivery import Outbox
    runs, item, body, stop = setup
    run = runs.launch(item["engagement_id"], body)
    assert runs.work_once(lambda: "not_applicable")
    path = runs.path.parent / "exercise-outbox.sqlite3"
    box = Outbox(path, limit=1)
    box.enqueue({"event_id": "occupied"})
    runs.publish(box)
    assert runs.read(run["run_id"])["delivery"] == "enqueue_failed"
    restarted = Runs(runs.path.parent, runs.engagements, stop)
    assert not restarted.work_once(lambda: pytest.fail("Publication replayed execution"))
    restarted.publish(Outbox(path, limit=2))
    assert box.status() == {"pending": 2}
    assert restarted.read(run["run_id"])["transport"]["state"] == "pending"

def test_step_recorder_preserves_mixed_versions_and_legacy_steps(setup, monkeypatch):
    runs, item, body, stop = setup
    monkeypatch.setenv("BANTIS_BUILD_REVISION", "A" * 40)
    first = runs.launch(item["engagement_id"], body)
    monkeypatch.setenv("BANTIS_BUILD_REVISION", "b" * 64)
    runs.work_once(lambda: "not_applicable")
    steps = Runs(runs.path.parent, runs.engagements, stop).read(first["run_id"])["steps"]
    assert [step["recorder"]["service"] for step in steps] == ["dashboard", "exercise-worker", "exercise-worker"]
    assert [step["recorder"]["revision"] for step in steps] == ["a" * 40, "b" * 64, "b" * 64]
    # A version-one run may have been queued before writer metadata was available.
    prior = runs.launch(item["engagement_id"], body.model_copy(update={"idempotency_key": "legacy-request-key"}))
    del prior["steps"][0]["recorder"]
    with runs.connection() as db:
        runs.save(db, prior)
    monkeypatch.setenv("BANTIS_BUILD_REVISION", "invalid-private-value")
    saved = runs.cancel(prior["run_id"])
    assert "recorder" not in saved["steps"][0]
    assert saved["steps"][1]["recorder"]["revision"] is None
    assert "invalid-private-value" not in json.dumps(saved)