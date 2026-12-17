"""Private snapshot bundles. All service writers must be stopped by the operator."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_ASSETS = 64
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")
KINDS = {'sqlite', 'file', 'encrypted-config', 'controller-db'}


def private_directory(path: Path):
    if not path.is_absolute():
        raise ValueError('Absolute private directory required')
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Operator-owned directory with mode 0700 required')


def read_file(path: Path, limit=MAX_FILE, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size > limit
                or (private and (info.st_uid != os.getuid() or info.st_mode & 0o077))):
            raise ValueError('Bounded regular file required')
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError('File exceeds recovery budget')
    return data


def write_file(path: Path, body: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(body)
        output.flush()
        os.fsync(output.fileno())


def sync_directory(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sqlite_info(path: Path):
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        deadline = time.monotonic() + 15
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError('SQLite integrity check failed')
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        versions = [list(row) for row in db.execute('SELECT component, version FROM schema_versions')] if 'schema_versions' in tables else []
        return {'user_version': db.execute('PRAGMA user_version').fetchone()[0],
                'tables': tables, 'component_versions': versions}


def snapshot(source: Path, destination: Path):
    # Validate the actual source before SQLite opens it, and bound the backup work.
    read_file(source)
    deadline = time.monotonic() + 15
    page_size = 4096
    def progress(status, remaining, total):
        if total * page_size > MAX_FILE or time.monotonic() > deadline:
            raise ValueError('SQLite snapshot exceeded time or page budget')
    with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as src:
        page_size = src.execute('PRAGMA page_size').fetchone()[0]
        if src.execute('PRAGMA page_count').fetchone()[0] * page_size > MAX_FILE:
            raise ValueError('SQLite snapshot exceeds file budget')
        write_file(destination, b'')
        with closing(sqlite3.connect(destination)) as dst:
            src.backup(dst, pages=128, progress=progress, sleep=0.01)
    with destination.open('rb') as saved:
        os.fsync(saved.fileno())


def export_bundle(plan: dict, destination: Path, *, quiesced: bool):
    if not quiesced:
        raise ValueError('Stop every writer and explicitly confirm --quiesced')
    private_directory(destination.parent)
    assets = plan.get('assets')
    if not isinstance(assets, list) or not 1 <= len(assets) <= MAX_ASSETS:
        raise ValueError('Plan requires 1 to 64 explicitly inventoried assets')
    build = plan.get('build')
    if not isinstance(build, str) or not 1 <= len(build) <= 128:
        raise ValueError('An explicit build identifier is required')
    names = set()
    controllers = 0
    for item in assets:
        name, kind = item['name'], item['kind']
        source = Path(item['source'])
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in names or name in {'manifest.json', 'restore-report.json', 'controller'} or kind not in KINDS:
            raise ValueError('Invalid or duplicate recovery asset')
        if not source.is_absolute() or source.is_symlink() or source.name in {'.secrets.key', 'approver-secret', 'token'}:
            raise ValueError('Explicit absolute non-key source required; escrow keys separately')
        if destination == source or destination in source.parents:
            raise ValueError('Export destination must be separate from sources')
        controllers += kind == 'controller-db'
        names.add(name)
    if controllers > 1:
        raise ValueError('Only one controller database can be restored')
    destination.mkdir(mode=0o700)
    started = time.monotonic()
    manifest = {'version': 1, 'build': build, 'started_at': datetime.now(UTC).isoformat(),
                'consistency': 'operator-quiesced', 'key_policy': 'separate escrow; no keys exported', 'assets': []}
    total = 0
    for item in assets:
        name, kind = item['name'], item['kind']
        source, target = Path(item['source']), destination / name
        captured_at = datetime.now(UTC).isoformat()
        if kind in {'sqlite', 'controller-db'}:
            snapshot(source, target)
            schema = sqlite_info(target)
        else:
            write_file(target, read_file(source))
            schema = None
        body = read_file(target)
        if kind == 'encrypted-config':
            envelope = json.loads(body)
            if not isinstance(envelope, dict) or envelope.get('version') != 2 or not isinstance(envelope.get('ciphertext'), str):
                raise ValueError('Only version 2 encrypted configuration can be exported')
            if item.get('purpose') not in {'permissions', 'orchestration', 'telegram', 'ai-provider'}:
                raise ValueError('Encrypted configuration purpose required')
        total += len(body)
        if total > MAX_TOTAL:
            raise ValueError('Recovery bundle exceeds total budget')
        manifest['assets'].append({'name': name, 'kind': kind, 'bytes': len(body),
                                  'sha256': hashlib.sha256(body).hexdigest(), 'schema': schema,
                                  'purpose': item.get('purpose'), 'captured_at': captured_at})
    manifest['completed_at'] = datetime.now(UTC).isoformat()
    manifest['duration_seconds'] = round(time.monotonic() - started, 6)
    _verify_archive_references(destination, manifest)
    write_file(destination / 'manifest.json', json.dumps(manifest, indent=2).encode())
    sync_directory(destination)
    sync_directory(destination.parent)
    return manifest


def verify_bundle(directory: Path, *, key_file: Path | None = None, manifest_sha256: str | None = None):
    private_directory(directory)
    manifest_body = read_file(directory / 'manifest.json', 131072, private=True)
    if manifest_sha256 is not None and hashlib.sha256(manifest_body).hexdigest() != manifest_sha256:
        raise ValueError('Manifest differs from independently retained digest')
    manifest = json.loads(manifest_body)
    if manifest.get('version') != 1 or not isinstance(manifest.get('assets'), list) or not 1 <= len(manifest['assets']) <= MAX_ASSETS:
        raise ValueError('Unsupported recovery manifest')
    names, total, checks = set(), 0, []
    for item in manifest['assets']:
        name, kind = item['name'], item['kind']
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in names or name in {'manifest.json', 'restore-report.json', 'controller'} or kind not in KINDS:
            raise ValueError('Invalid recovery manifest asset')
        names.add(name)
        data = read_file(directory / name, private=True)
        total += len(data)
        if total > MAX_TOTAL or len(data) != item['bytes'] or hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError('Recovery asset missing, corrupt or over budget')
        if kind in {'sqlite', 'controller-db'} and sqlite_info(directory / name) != item['schema']:
            raise ValueError('SQLite schema differs from manifest')
        if kind == 'controller-db':
            if sum(a['kind'] == kind for a in manifest['assets']) != 1:
                raise ValueError('Duplicate controller database')
            required = {'proposals', 'approvals', 'events'}
            if not required <= set(item['schema']['tables']):
                raise ValueError('Controller schema is incomplete')
        decrypted = None
        if kind == 'encrypted-config':
            envelope = json.loads(data)
            if envelope.get('version') != 2 or not isinstance(envelope.get('ciphertext'), str):
                raise ValueError('Encrypted configuration required')
            if key_file is not None:
                from cryptography.fernet import Fernet
                info = key_file.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise ValueError('Private operator-owned escrow key required')
                payload = json.loads(Fernet(read_file(key_file, 128)).decrypt(envelope['ciphertext'].encode()))
                if payload.get('purpose') != item['purpose'] or not isinstance(payload.get('data'), dict):
                    raise ValueError('Decrypted configuration purpose mismatch')
                decrypted = True
        captured = datetime.fromisoformat(item['captured_at'])
        if captured.tzinfo is None:
            raise ValueError('Snapshot capture time must include timezone')
        checks.append({'name': name, 'integrity': 'checked', 'key_checked': decrypted,
                       'snapshot_age_seconds': max(0, (datetime.now(UTC) - captured).total_seconds())})
    _verify_archive_references(directory, manifest)
    return manifest, checks


def _verify_archive_references(directory: Path, manifest: dict):
    files = {a['name'] for a in manifest['assets'] if a['kind'] == 'file'}
    for item in manifest['assets']:
        if item['kind'] not in {'sqlite', 'controller-db'} or 'archived_events' not in item['schema']['tables']:
            continue
        with closing(sqlite3.connect((directory / item['name']).as_uri() + '?mode=ro', uri=True)) as db:
            if db.execute('SELECT COUNT(*) FROM archived_events').fetchone()[0] > 10000:
                raise ValueError('Archive reference verification exceeds recovery budget')
            for identity, filename, offset, length, digest in db.execute(
                    'SELECT event_id, archive_file, offset, length, sha256 FROM archived_events'):
                if (filename not in files or type(offset) is not int or type(length) is not int
                        or not 0 <= offset <= MAX_FILE or not 0 < length <= 262144):
                    raise ValueError('Recovery inventory lacks a bounded archive reference')
                fd = os.open(directory / filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as source:
                    source.seek(offset)
                    body = source.read(length)
                if hashlib.sha256(body).hexdigest() != digest or json.loads(body).get('event_id') != identity:
                    raise ValueError('Archived event reference failed integrity verification')


def restore_bundle(directory: Path, destination: Path, *, key_file=None, manifest_sha256: str):
    if not re.fullmatch('[0-9a-f]{64}', manifest_sha256):
        raise ValueError('Independently retained manifest digest required')
    manifest, checks = verify_bundle(directory, key_file=key_file, manifest_sha256=manifest_sha256)
    if any(a['kind'] == 'encrypted-config' for a in manifest['assets']) and key_file is None:
        raise ValueError('Verify the separately escrowed key before restoring encrypted configuration')
    private_directory(destination.parent)
    # Never replace a deployment or merge with a partial restore.
    destination.mkdir(mode=0o700)
    started = time.monotonic()
    controller = destination / 'controller'
    controller.mkdir(mode=0o700)
    write_file(controller / 'recovery-incomplete', b'Restore has not completed')
    write_file(controller / 'kill-switch', json.dumps({'level': 'execution-off', 'ai_off': True,
               'reason': 'Restored state requires authenticated recovery review', 'set_by': 'recovery',
               'set_at': datetime.now(UTC).isoformat()}).encode())
    restored = []
    for item in manifest['assets']:
        target = controller / 'reviews.sqlite3' if item['kind'] == 'controller-db' else destination / item['name']
        data = read_file(directory / item['name'], private=True)
        if hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError('Asset changed during restore; destination remains incomplete')
        write_file(target, data)
        restored.append(str(target.relative_to(destination)))
    report = {'version': 1, 'build': manifest['build'], 'checks': checks, 'restored': restored,
              'execution': 'off', 'deployment_ready': False,
              'duration_seconds': round(time.monotonic() - started, 6)}
    write_file(destination / 'restore-report.json', json.dumps(report, indent=2).encode())
    sync_directory(destination)
    (controller / 'recovery-incomplete').unlink()
    sync_directory(controller)
    sync_directory(destination.parent)
    return report