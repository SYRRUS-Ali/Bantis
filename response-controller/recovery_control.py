"""Authenticated recovery review; never performs a target action or clears attempt markers."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

from kill_switch import OPERATOR_FILE, TRIPWIRE_FILE, Level, _locked, _parse, _write, read_state


def private_json(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > 131072):
            raise ValueError('Private bounded operator-owned review file required')
        body = source.read(131073)
        if len(body) > 131072:
            raise ValueError('Recovery review exceeds size limit')
        try:
            data = json.loads(body)
        except RecursionError as exc:
            raise ValueError('Recovery review is too deeply nested') from exc
        if not isinstance(data, dict):
            raise ValueError('Recovery review must be a JSON object')
        return data


def checkpoint_file(path: Path, state_dir: Path):
    if not path.is_absolute() or path.resolve().is_relative_to(state_dir.resolve()):
        raise ValueError('Checkpoint must be stored outside controller state')
    return private_json(path)


def save_checkpoint(store, state_dir: Path, output: Path):
    if not output.is_absolute() or output.resolve().is_relative_to(state_dir.resolve()):
        raise ValueError('Checkpoint must be stored outside controller state')
    info = output.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Private operator-owned checkpoint directory required')
    with store.locked(), store.transaction():
        boundary = store.verify()
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as target:
            json.dump(boundary, target)
            target.flush()
            os.fsync(target.fileno())
        fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return boundary


def inspect_recovery(store, state_dir: Path, checkpoint: dict):
    if (state_dir / 'recovery-incomplete').exists():
        raise ValueError('Restore is incomplete; use a new clean restore destination')
    if (store.db.execute('SELECT COUNT(*) FROM events').fetchone()[0] > 10000
            or store.db.execute('SELECT COUNT(*) FROM proposals').fetchone()[0] > 1000):
        raise ValueError('Recovery inspection budget exceeded; reconcile a bounded deployment offline')
    head = store.verify(checkpoint=checkpoint)
    state = read_state(state_dir)
    pending, uncertain = [], []
    for row in store.db.execute('SELECT action_id, status FROM proposals ORDER BY action_id'):
        proposal, status = store.get(row['action_id'])
        if status == 'pending':
            pending.append({'action_id': proposal.action_id, 'proposal_hash': proposal.proposal_hash, 'expired': proposal.is_expired(datetime.now(UTC)),
                            'approvals': store.db.execute('SELECT COUNT(*) FROM approvals WHERE action_id=?',
                                                        (proposal.action_id,)).fetchone()[0]})
    # An executing marker without a successful verified outcome is uncertain,
    # including failures, partial effects and missing final outcomes after a crash.
    attempts = {}
    for entry in store.audit():
        key = (entry['action_id'], entry.get('attempt_id', 'legacy'))
        if entry['event'] == 'executing':
            attempts[key] = {'action_id': entry['action_id'], 'attempt_id': key[1],
                             'sequence': entry['sequence'], 'completed': False}
        elif key in attempts and entry['event'] == 'outcome' and entry.get('status') == 'succeeded':
            attempts[key]['completed'] = True
    uncertain = [{k: v for k, v in item.items() if k != 'completed'}
                 for item in attempts.values() if not item['completed']]
    switch_files = {}
    for name in (OPERATOR_FILE, TRIPWIRE_FILE):
        path = state_dir / name
        if path.exists():
            data = private_json(path)
            try:
                _parse(path)
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError('Malformed stop state; engage emergency-stop before reviewing recovery') from exc
            switch_files[name] = data
        else:
            switch_files[name] = None
    body = {'checkpoint': checkpoint, 'journal': head, 'stop': {'level': state.level.value, 'ai_off': state.ai_off},
            'pending': pending, 'uncertain_attempts': uncertain, 'switch_files': switch_files}
    body['review_token'] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    body['execution_allowed_by_switch'] = state.execution_allowed
    return body


def resume(store, config, checkpoint: dict, review: dict, actor: str):
    if not config.dry_run:
        raise ValueError('Recovery requires RESPONSE_DRY_RUN=true; live configuration needs a separate review')
    if not actor.strip() or not isinstance(review.get('reason'), str) or not review['reason'].strip() or len(review['reason']) > 2000:
        raise ValueError('Authenticated operator and recovery reason required')
    with store.locked(), _locked(config.state_dir):
        with store.transaction():
            inspection = inspect_recovery(store, config.state_dir, checkpoint)
            if review.get('review_token') != inspection['review_token']:
                raise ValueError('Recovery state changed; inspect and review the current state')
            if inspection['stop']['level'] != Level.EXECUTION_OFF:
                raise ValueError('Engage emergency-stop before reviewing recovery')
            if review.get('invalidate_pending_approvals') is not True:
                raise ValueError('Explicit approval invalidation confirmation required')
            confirmations = review.get('uncertain_attempts')
            required = {str(item['sequence']) for item in inspection['uncertain_attempts']}
            if (not isinstance(confirmations, dict) or set(confirmations) != required
                    or any(not isinstance(v, str) or not v.strip() or len(v) > 2000 for v in confirmations.values())):
                raise ValueError('Document target-state reconciliation for every uncertain attempt sequence')
            revoked = store.db.execute("DELETE FROM approvals WHERE action_id IN (SELECT action_id FROM proposals WHERE status='pending')").rowcount
            # Commit revocations and review before lowering either stop file.
            store.record({'action_id': 'recovery', 'event': 'recovery_reviewed', 'actor': actor,
                          'at': datetime.now(UTC).isoformat(), 'reason': review['reason'],
                          'review_token': inspection['review_token'], 'checkpoint': checkpoint,
                          'revoked_approvals': revoked, 'reviewed_attempts': len(confirmations),
                          'uncertain_attempts': confirmations})
        # Auto execution and model calls remain off. No old execution marker is removed.
        # Clear the tripwire while the durable operator stop still blocks execution.
        (config.state_dir / TRIPWIRE_FILE).unlink(missing_ok=True)
        _write(config.state_dir / OPERATOR_FILE, Level.AUTO_OFF, True,
               'Recovery reviewed; manual approvals required; model calls remain off', actor)
        return {'level': 'auto-off', 'ai_off': True, 'dry_run': True, 'revoked_approvals': revoked,
                'reviewed_attempts': len(confirmations), 'external_effects': 0}