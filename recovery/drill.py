"""Disposable recovery drill with one local stand-in effect and no network calls."""
import hashlib
import json
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from .bundle import export_bundle, restore_bundle


def run():
    # Controller modules are standalone; load their existing CLI import boundary.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'response-controller'))
    from actions.base import Action, ActionResult
    from approval_flow import ReviewStore
    from config import ControllerConfig
    from executor import Executor
    from kill_switch import Level, engage, read_state
    from models import Approval, Proposal
    from recovery_control import inspect_recovery, resume, save_checkpoint
    from registry import ActionRegistry

    with tempfile.TemporaryDirectory(prefix='bantis-recovery-drill-') as temporary:
        root = Path(temporary)
        state = root / 'state'
        state.mkdir(mode=0o700)
        anchors = root / 'anchors'
        anchors.mkdir(mode=0o700)
        effects = []

        class StandIn(Action):
            type = 'hold_promotion'

            def preconditions(self, proposal, params):
                return []

            def plan(self, proposal, params):
                return 'Append one disposable in-memory effect'

            def execute(self, proposal, params, guard):
                guard.check()
                effects.append(proposal.action_id)
                return ActionResult(detail={'local_effects': len(effects)})

            def verify(self, proposal, params, result):
                return effects.count(proposal.action_id) == 1

        registry = ActionRegistry()
        registry.register(StandIn())
        store = ReviewStore(state / 'reviews.sqlite3')
        try:
            proposal = Proposal(incident_id='synthetic-recovery-drill', type='hold_promotion', policy_rule='B:drill')
            store._insert(proposal)
            engage(state, Level.CLEAR, 'Disposable stand-in only', 'drill')
            approval = Approval(action_id=proposal.action_id, approver='drill',
                                hash_prefix=proposal.proposal_hash[:12], approved_at=datetime.now(UTC))
            config = ControllerConfig(state, enabled_actions=frozenset({'hold_promotion'}), dry_run=False)
            with store.locked():
                outcome = Executor(registry, config, store).run(proposal, [approval])
            if outcome.status != 'succeeded' or len(effects) != 1:
                raise AssertionError('Stand-in did not complete exactly once')
            engage(state, Level.EXECUTION_OFF, 'Snapshot drill', 'drill', ai_off=True)
            boundary = save_checkpoint(store, state, anchors / 'checkpoint.json')
        finally:
            store.close()
        bundle = root / 'bundle'
        plan = {'build': 'synthetic-local-drill', 'assets': [
            {'name': 'reviews.db', 'kind': 'controller-db', 'source': str(state / 'reviews.sqlite3')}]}
        manifest = export_bundle(plan, bundle, quiesced=True)
        digest = hashlib.sha256((bundle / 'manifest.json').read_bytes()).hexdigest()
        started = time.monotonic()
        restored = root / 'restored'
        report = restore_bundle(bundle, restored, manifest_sha256=digest)
        store = ReviewStore(restored / 'controller/reviews.sqlite3')
        try:
            restored_state = restored / 'controller'
            if read_state(restored_state).execution_allowed:
                raise AssertionError('Restore unexpectedly enabled execution')
            inspection = inspect_recovery(store, restored_state, boundary)
            resume(store, ControllerConfig(restored_state), boundary,
                   {'review_token': inspection['review_token'], 'reason': 'Verified disposable stand-in effect',
                    'invalidate_pending_approvals': True, 'uncertain_attempts': {}}, 'drill')
            # Even an explicitly live executor cannot repeat the saved attempt.
            live = ControllerConfig(restored_state, enabled_actions=frozenset({'hold_promotion'}), dry_run=False)
            with store.locked():
                replay = Executor(registry, live, store).run(proposal, [approval])
            if replay.status != 'refused' or len(effects) != 1:
                raise AssertionError('Recovery replayed a durable attempt')
        finally:
            store.close()
        return {'fixture': 'synthetic; local in-memory target; no network or operator data',
                'backup_seconds': manifest['duration_seconds'], 'restore_seconds': report['duration_seconds'],
                'restore_and_review_seconds': round(time.monotonic() - started, 6),
                'recoverable_data_age_seconds': report['checks'][0]['snapshot_age_seconds'],
                'local_effects_before_restore': 1, 'local_effects_after_replay_attempt': len(effects),
                'replay_status': replay.status, 'automatic_execution': 'off', 'model_calls': 'off'}


if __name__ == '__main__':
    print(json.dumps(run(), indent=2))