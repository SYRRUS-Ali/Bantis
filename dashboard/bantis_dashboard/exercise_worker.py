"""One owned worker for the explicitly supported no-op adapter."""
import argparse
import os
import sys
import time
from pathlib import Path

from .engagements import EngagementStore
from .exercises import CleanupFailed, Runs


def noop():
    scenario_dir = str(Path(__file__).resolve().parents[2] / 'attack-sim')
    sys.path.insert(0, scenario_dir)
    try:
        from scenarios.noop import NoopScenario
    finally:
        sys.path.remove(scenario_dir)
    scenario=NoopScenario()
    try:
        result=scenario.run()
        if result.status.value != 'success':
            raise ValueError('No-op adapter failed')
        return 'not_applicable'
    finally:
        try:
            scenario.cleanup()
        except Exception:
            raise CleanupFailed from None


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once',action='store_true')
    args=parser.parse_args()
    if os.environ.get('DASHBOARD_EXERCISE_ENABLED', '').lower() != 'true':
        parser.error('Host exercise capability must be explicitly enabled')
    directory=Path(os.environ['DASHBOARD_STATE_DIR'])
    runs=Runs(directory,EngagementStore(directory),Path(os.environ['BANTIS_STATE_DIR']))
    from event_delivery import Outbox
    outbox=Outbox(directory/'exercise-outbox.sqlite3')
    while True:
        runs.work_once(noop)
        runs.publish(outbox)
        if args.once:
            return
        time.sleep(0.25)


if __name__=='__main__':
    main()