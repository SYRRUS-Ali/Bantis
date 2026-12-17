"""Synthetic offline recovery fixtures; no operator state or services are touched."""
import hashlib
import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.fernet import Fernet, InvalidToken

from recovery.bundle import export_bundle, restore_bundle, verify_bundle


def fixtures(tmp_path):
    tmp_path.chmod(0o700)
    source = tmp_path / 'source'
    source.mkdir(mode=0o700)
    db = source / 'events.db'
    with sqlite3.connect(db) as connection:
        connection.executescript("CREATE TABLE schema_versions(component TEXT, version INTEGER); INSERT INTO schema_versions VALUES ('detection', 1); CREATE TABLE events(event_id TEXT PRIMARY KEY, received_at TEXT); INSERT INTO events VALUES ('original-id', '2026-12-01T08:03:23.123456Z');")
    key = tmp_path / 'escrow.key'
    key.write_bytes(Fernet.generate_key())
    key.chmod(0o600)
    envelope = {'version': 2, 'ciphertext': Fernet(key.read_bytes()).encrypt(
        json.dumps({'purpose': 'permissions', 'data': {'execution': False}}).encode()).decode()}
    (source / 'permissions.json').write_text(json.dumps(envelope))
    (source / 'evidence.jsonl').write_text('{"event_id":"original-id"}\n')
    plan = {'build': 'synthetic-recovery-fixture', 'assets': [
        {'name': 'detection.db', 'kind': 'sqlite', 'source': str(db)},
        {'name': 'permissions.json', 'kind': 'encrypted-config', 'purpose': 'permissions',
         'source': str(source / 'permissions.json')},
        {'name': 'evidence.jsonl', 'kind': 'file', 'source': str(source / 'evidence.jsonl')}]}
    return plan, key


def digest(path):
    return hashlib.sha256((path / 'manifest.json').read_bytes()).hexdigest()


def test_round_trip_preserves_identity_times_and_stops_execution(tmp_path):
    plan, key = fixtures(tmp_path)
    bundle, target = tmp_path / 'bundle', tmp_path / 'clean'
    manifest = export_bundle(plan, bundle, quiesced=True)
    original_digest = digest(bundle)
    loaded, checks = verify_bundle(bundle, key_file=key, manifest_sha256=original_digest)
    assert loaded == manifest
    assert next(c for c in checks if c['name'] == 'permissions.json')['key_checked']
    result = restore_bundle(bundle, target, key_file=key, manifest_sha256=original_digest)
    assert result['deployment_ready'] is False and result['execution'] == 'off'
    assert json.loads((target / 'controller/kill-switch').read_text())['ai_off'] is True
    with sqlite3.connect(target / 'detection.db') as db:
        assert db.execute('SELECT * FROM events').fetchone() == ('original-id', '2026-12-01T08:03:23.123456Z')
    assert not list(target.rglob('*.key'))
    assert all((p.stat().st_mode & 0o077) == 0 for p in target.rglob('*'))
    with pytest.raises(FileExistsError):
        restore_bundle(bundle, target, key_file=key, manifest_sha256=original_digest)


def test_corruption_missing_snapshot_and_manifest_tampering_fail_before_restore(tmp_path):
    plan, key = fixtures(tmp_path)
    bundle = tmp_path / 'bundle'
    export_bundle(plan, bundle, quiesced=True)
    saved = digest(bundle)
    db = bundle / 'detection.db'
    old = db.read_bytes()
    db.write_bytes(b'corrupt')
    with pytest.raises(ValueError):
        restore_bundle(bundle, tmp_path / 'clean', key_file=key, manifest_sha256=saved)
    assert not (tmp_path / 'clean').exists()
    db.unlink()
    with pytest.raises(FileNotFoundError):
        verify_bundle(bundle)
    db.write_bytes(old)
    content = json.loads((bundle / 'manifest.json').read_text())
    content['build'] = 'substituted'
    (bundle / 'manifest.json').write_text(json.dumps(content))
    with pytest.raises(ValueError, match='independently'):
        verify_bundle(bundle, manifest_sha256=saved)


def test_wrong_missing_and_public_keys_fail(tmp_path):
    plan, key = fixtures(tmp_path)
    bundle = tmp_path / 'bundle'
    export_bundle(plan, bundle, quiesced=True)
    with pytest.raises(ValueError, match='escrowed'):
        restore_bundle(bundle, tmp_path / 'clean', manifest_sha256=digest(bundle))
    with pytest.raises(FileNotFoundError):
        verify_bundle(bundle, key_file=tmp_path / 'missing')
    original = key.read_bytes()
    key.write_bytes(Fernet.generate_key())
    with pytest.raises(InvalidToken):
        verify_bundle(bundle, key_file=key)
    key.write_bytes(original)
    key.chmod(0o644)
    with pytest.raises(ValueError, match='Private'):
        verify_bundle(bundle, key_file=key)


def test_export_requires_quiescence_and_safe_inventory(tmp_path):
    plan, key = fixtures(tmp_path)
    with pytest.raises(ValueError, match='writer'):
        export_bundle(plan, tmp_path / 'bundle', quiesced=False)
    for name in ('../outside', 'manifest.json', 'controller'):
        plan['assets'][0]['name'] = name
        with pytest.raises(ValueError):
            export_bundle(plan, tmp_path / 'bundle', quiesced=True)
    plan['assets'][0]['name'] = 'key'
    plan['assets'][0]['source'] = str(key.parent / '.secrets.key')
    with pytest.raises(ValueError, match='non-key'):
        export_bundle(plan, tmp_path / 'bundle', quiesced=True)


def test_partial_export_has_no_valid_manifest_and_restore_failure_has_no_completion(tmp_path, monkeypatch):
    import recovery.bundle as module
    plan, key = fixtures(tmp_path)
    bundle = tmp_path / 'bundle'
    original = module.write_file
    def fail_manifest(path, data):
        if path.name == 'manifest.json':
            raise OSError('synthetic interruption')
        return original(path, data)
    monkeypatch.setattr(module, 'write_file', fail_manifest)
    with pytest.raises(OSError):
        export_bundle(plan, bundle, quiesced=True)
    with pytest.raises(FileNotFoundError):
        verify_bundle(bundle)
    assert not (bundle / 'manifest.json').exists()
    monkeypatch.setattr(module, 'write_file', original)
    good = tmp_path / 'good'
    export_bundle(plan, good, quiesced=True)
    def fail_asset(path, data):
        if path.name == 'evidence.jsonl':
            raise OSError('synthetic interruption')
        return original(path, data)
    monkeypatch.setattr(module, 'write_file', fail_asset)
    with pytest.raises(OSError):
        restore_bundle(good, tmp_path / 'partial', key_file=key, manifest_sha256=digest(good))
    assert not (tmp_path / 'partial/restore-report.json').exists()
    assert json.loads((tmp_path / 'partial/controller/kill-switch').read_text())['level'] == 'execution-off'


def test_restore_controller_preserves_durable_marker(tmp_path):
    plan, key = fixtures(tmp_path)
    controller = tmp_path / 'reviews.sqlite3'
    with sqlite3.connect(controller) as db:
        db.executescript("CREATE TABLE proposals(action_id TEXT, payload TEXT, status TEXT); CREATE TABLE approvals(action_id TEXT, approver TEXT, payload TEXT); CREATE TABLE events(sequence INTEGER, payload TEXT, previous_hash TEXT, entry_hash TEXT); INSERT INTO proposals VALUES ('already-attempted', '{}', 'executing');")
    plan['assets'].append({'name': 'reviews.db', 'kind': 'controller-db', 'source': str(controller)})
    bundle = tmp_path / 'bundle'
    export_bundle(plan, bundle, quiesced=True)
    restore_bundle(bundle, tmp_path / 'restored', key_file=key, manifest_sha256=digest(bundle))
    with sqlite3.connect(tmp_path / 'restored/controller/reviews.sqlite3') as db:
        assert db.execute('SELECT status FROM proposals').fetchone()[0] == 'executing'


def test_manifest_paths_and_symlink_assets_are_rejected(tmp_path):
    plan, key = fixtures(tmp_path)
    bundle = tmp_path / 'bundle'
    export_bundle(plan, bundle, quiesced=True)
    path = bundle / 'evidence.jsonl'
    path.unlink()
    path.symlink_to(Path(plan['assets'][2]['source']))
    with pytest.raises(OSError):
        verify_bundle(bundle)


def test_cli_does_not_print_private_failures(tmp_path, monkeypatch, capsys):
    from recovery.__main__ import main
    monkeypatch.setattr('sys.argv', ['recovery', 'verify', '--bundle', str(tmp_path / 'secret-path')])
    assert main() == 2
    output = capsys.readouterr().out
    assert 'secret-path' not in output
    assert json.loads(output)['deployment_ready'] is False


def test_archive_inventory_requires_every_referenced_record(tmp_path):
    plan, key = fixtures(tmp_path)
    archive_body = Path(plan['assets'][2]['source']).read_bytes()
    with sqlite3.connect(plan['assets'][0]['source']) as db:
        db.execute('CREATE TABLE archived_events(event_id TEXT, archive_file TEXT, offset INTEGER, length INTEGER, sha256 TEXT)')
        db.execute('INSERT INTO archived_events VALUES (?, ?, ?, ?, ?)',
                   ('original-id', 'evidence.jsonl', 0, len(archive_body), hashlib.sha256(archive_body).hexdigest()))
    bundle = tmp_path / 'bundle'
    export_bundle(plan, bundle, quiesced=True)
    verify_bundle(bundle)
    manifest = json.loads((bundle / 'manifest.json').read_text())
    manifest['assets'] = [a for a in manifest['assets'] if a['name'] != 'evidence.jsonl']
    (bundle / 'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='lacks'):
        verify_bundle(bundle)


def test_current_detection_schema_round_trip_preserves_membership_and_receipts(tmp_path):
    import os
    import subprocess
    import sys
    tmp_path.chmod(0o700)
    database = tmp_path / 'detection.db'
    root = Path(__file__).resolve().parents[1]
    code = '''
from datetime import UTC, datetime
from sqlalchemy.orm import Session
from app.db import engine, init_db
from app.event_models import EventORM, EventReceiptORM
from app.incident_models import IncidentEventClaimORM
from app.storage_models import EvidenceHoldORM
init_db()
with Session(engine) as session:
    session.add(EventORM(event_id='synthetic-held-event', timestamp=datetime(2026, 12, 1, 1, 2, 3, 123456, tzinfo=UTC), level='INFO', logger='recovery-fixture', source='recovery-fixture', event_type='synthetic', message='Synthetic recovery evidence', details={}))
    session.add(EventReceiptORM(event_id='synthetic-held-event', producer_id='fixture', payload_hash='original-hash'))
    session.add(EvidenceHoldORM(event_id='synthetic-held-event', reason='Synthetic finding reference'))
    session.add(IncidentEventClaimORM(event_id='synthetic-held-event', incident_id='synthetic-incident'))
    session.commit()
engine.dispose()
'''
    subprocess.run([sys.executable, '-c', code], cwd=root / 'detection-engine',
                   env={'PATH': os.environ.get('PATH', ''), 'DATABASE_URL': f'sqlite:///{database}'},
                   check=True, capture_output=True, text=True, timeout=20)
    bundle = tmp_path / 'bundle'
    manifest = export_bundle({'build': 'synthetic-current-schema', 'assets': [
        {'name': 'events.db', 'kind': 'sqlite', 'source': str(database)}]}, bundle, quiesced=True)
    assert manifest['assets'][0]['schema']['component_versions'] == [['detection', 1]]
    restore_bundle(bundle, tmp_path / 'restored', manifest_sha256=digest(bundle))
    with sqlite3.connect(database) as source, sqlite3.connect(tmp_path / 'restored/events.db') as restored:
        for table in ('events', 'event_receipts', 'incident_event_claims', 'evidence_holds',
                      'event_positions', 'correlation_candidates', 'schema_versions'):
            assert source.execute(f'SELECT * FROM {table}').fetchall() == restored.execute(f'SELECT * FROM {table}').fetchall()