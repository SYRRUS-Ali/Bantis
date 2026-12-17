"""Recovery drills use disposable state and an in-memory stand-in action."""
import json
from datetime import timedelta

import pytest

from approval_flow import ReviewStore
from config import ControllerConfig
from helpers import FakeAction, T0, make, proposal
from kill_switch import Level, engage, read_state, trip
from recovery_control import inspect_recovery, resume, save_checkpoint


def state(tmp_path):
    directory = tmp_path / 'controller'
    directory.mkdir(mode=0o700)
    store = ReviewStore(directory / 'reviews.sqlite3')
    engage(directory, Level.EXECUTION_OFF, 'drill', 'operator', ai_off=True)
    anchor = tmp_path / 'anchors'
    anchor.mkdir(mode=0o700)
    boundary = save_checkpoint(store, directory, anchor / 'checkpoint.json')
    return directory, store, boundary


def review(store, directory, boundary):
    info = inspect_recovery(store, directory, boundary)
    return {'review_token': info['review_token'], 'reason': 'Inspected stand-in target and evidence',
            'invalidate_pending_approvals': True,
            'uncertain_attempts': {str(a['sequence']): 'Stand-in target inspected; no retry authorized'
                                   for a in info['uncertain_attempts']}}


def test_checkpoint_accepts_later_appends_but_detects_tail_and_replacement(tmp_path):
    directory, store, _ = state(tmp_path)
    try:
        store.record({'action_id': 'a', 'event': 'first'})
        boundary = store.verify()
        store.record({'action_id': 'a', 'event': 'legitimate append'})
        assert store.verify(checkpoint=boundary)['count'] == 2
        store.db.execute('DELETE FROM events WHERE sequence >= 1')
        with pytest.raises(ValueError, match='shorter'):
            store.verify(checkpoint=boundary)
        store.record({'action_id': 'a', 'event': 'replacement'})
        with pytest.raises(ValueError, match='boundary'):
            store.verify(checkpoint=boundary)
    finally:
        store.close()


def test_resume_revokes_surviving_approvals_and_keeps_attempt_markers(tmp_path):
    directory, store, boundary = state(tmp_path)
    try:
        pending = proposal(required_approvals=2)
        expired = proposal(expires_at=T0 + timedelta(seconds=1))
        attempted = proposal()
        with store.transaction():
            for p in (pending, expired, attempted):
                store._insert(p)
            store.db.execute('INSERT INTO approvals VALUES (?, ?, ?)', (pending.action_id, 'operator', '{}'))
            store.record({'action_id': attempted.action_id, 'event': 'executing', 'attempt_id': 'crash'})
        trip(directory, Level.EXECUTION_OFF, 'uncertain effect')
        config = ControllerConfig(directory)
        form = review(store, directory, boundary)
        broken = {**form, 'uncertain_attempts': {}}
        with pytest.raises(ValueError, match='every uncertain'):
            resume(store, config, boundary, broken, 'operator')
        assert not read_state(directory).execution_allowed
        result = resume(store, config, boundary, form, 'operator')
        assert result['revoked_approvals'] == 1
        assert store.already_executed(attempted.action_id)
        assert store.get(attempted.action_id)[1] == 'executing'
        assert store.db.execute('SELECT COUNT(*) FROM approvals').fetchone()[0] == 0
        assert read_state(directory).level == Level.AUTO_OFF
        assert read_state(directory).ai_off
        assert inspect_recovery(store, directory, boundary)['execution_allowed_by_switch'] is True
        with pytest.raises(ValueError, match='changed'):
            resume(store, config, boundary, form, 'operator')
        # Restart does not erase the crash marker or make it eligible again.
        store.close()
        store = ReviewStore(directory / 'reviews.sqlite3')
        action = FakeAction()
        executor, _ = make(directory, [action], recorder=store)
        assert executor.run(attempted, now=T0).status == 'refused'
        assert action.done_steps == []
    finally:
        store.close()


def test_resume_rejects_live_configuration_stale_inspection_and_missing_confirmation(tmp_path):
    directory, store, boundary = state(tmp_path)
    try:
        form = review(store, directory, boundary)
        with pytest.raises(ValueError, match='DRY_RUN'):
            resume(store, ControllerConfig(directory, dry_run=False), boundary, form, 'operator')
        with pytest.raises(ValueError, match='invalidation'):
            resume(store, ControllerConfig(directory), boundary,
                   {**form, 'invalidate_pending_approvals': False}, 'operator')
        store.record({'action_id': 'a', 'event': 'new observation'})
        with pytest.raises(ValueError, match='changed'):
            resume(store, ControllerConfig(directory), boundary, form, 'operator')
        assert not read_state(directory).execution_allowed
    finally:
        store.close()


def test_checkpoint_cannot_be_written_into_controller_state_or_overwrite_anchor(tmp_path):
    directory, store, boundary = state(tmp_path)
    try:
        with pytest.raises(ValueError, match='outside'):
            save_checkpoint(store, directory, directory / 'anchor.json')
        with pytest.raises(FileExistsError):
            save_checkpoint(store, directory, tmp_path / 'anchors/checkpoint.json')
    finally:
        store.close()


def test_cli_authentication_and_recovery_commands(tmp_path, monkeypatch, capsys):
    from cli import main
    directory, store, boundary = state(tmp_path)
    store.close()
    monkeypatch.setenv('BANTIS_STATE_DIR', str(directory))
    monkeypatch.setenv('RESPONSE_DRY_RUN', 'true')
    key = tmp_path / 'secret'
    key.write_text('private-test-secret')
    key.chmod(0o600)
    monkeypatch.setenv('RESPONSE_APPROVER_SECRET_FILE', str(key))
    anchor = tmp_path / 'anchors/checkpoint.json'
    assert main(['recovery-inspect', '--checkpoint', str(anchor)]) == 0
    info = json.loads(capsys.readouterr().out)
    form = tmp_path / 'review.json'
    form.write_text(json.dumps({'review_token': info['review_token'], 'reason': 'Disposable drill',
                              'invalidate_pending_approvals': True, 'uncertain_attempts': {}}))
    form.chmod(0o600)
    monkeypatch.setattr('cli.getpass.getpass', lambda _: 'wrong-secret')
    assert main(['resume', '--checkpoint', str(anchor), '--review', str(form)]) == 2
    assert not read_state(directory).execution_allowed
    monkeypatch.setattr('cli.getpass.getpass', lambda _: 'private-test-secret')
    assert main(['resume', '--checkpoint', str(anchor), '--review', str(form)]) == 0
    assert read_state(directory).level == Level.AUTO_OFF


def test_missing_database_does_not_become_successful_empty_recovery(tmp_path, monkeypatch):
    from cli import main
    monkeypatch.setenv('BANTIS_STATE_DIR', str(tmp_path))
    assert main(['recovery-inspect', '--checkpoint', str(tmp_path / 'missing')]) == 2
    assert not (tmp_path / 'reviews.sqlite3').exists()


def test_interrupted_resume_keeps_execution_stopped(tmp_path, monkeypatch):
    directory, store, boundary = state(tmp_path)
    try:
        form = review(store, directory, boundary)
        monkeypatch.setattr('recovery_control._write', lambda *args: (_ for _ in ()).throw(OSError('synthetic crash')))
        with pytest.raises(OSError):
            resume(store, ControllerConfig(directory), boundary, form, 'operator')
        assert not read_state(directory).execution_allowed
        assert store.audit()[-1]['event'] == 'recovery_reviewed'
        with pytest.raises(ValueError, match='changed'):
            resume(store, ControllerConfig(directory), boundary, form, 'operator')
    finally:
        store.close()


def test_partial_restore_cannot_resume_even_with_existing_database(tmp_path):
    directory, store, boundary = state(tmp_path)
    try:
        (directory / 'recovery-incomplete').write_text('interrupted copy')
        with pytest.raises(ValueError, match='incomplete'):
            inspect_recovery(store, directory, boundary)
    finally:
        store.close()


def test_authentication_refuses_symlink_or_oversized_secret(tmp_path, monkeypatch):
    from cli import _authenticate
    secret = tmp_path / 'private'
    secret.write_text('secret')
    secret.chmod(0o600)
    link = tmp_path / 'link'
    link.symlink_to(secret)
    monkeypatch.setenv('RESPONSE_APPROVER_SECRET_FILE', str(link))
    with pytest.raises(OSError):
        _authenticate('secret')
    monkeypatch.setenv('RESPONSE_APPROVER_SECRET_FILE', str(secret))
    secret.write_text('x' * 16385)
    with pytest.raises(ValueError, match='size limit'):
        _authenticate('secret')


def test_non_object_review_and_malformed_stop_fail_cleanly(tmp_path):
    from recovery_control import private_json
    directory, store, boundary = state(tmp_path)
    try:
        form = tmp_path / 'review.json'
        form.write_text('[]')
        form.chmod(0o600)
        with pytest.raises(ValueError, match='JSON object'):
            private_json(form)
        switch = directory / 'kill-switch'
        switch.write_text('{}')
        with pytest.raises(ValueError, match='Malformed stop'):
            inspect_recovery(store, directory, boundary)
    finally:
        store.close()