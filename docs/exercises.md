# Controlled no-op exercises

The exercise dispatcher currently supports only the registered `noop` scenario.
It runs the actual NoopScenario class, which touches no target, creates no child
process and has no attacker objective. Its successful result is `not_applicable`,
not `attack_succeeded`. This is a run-lifecycle implementation, not validation of
the other attack scenarios or a general shell runner.

The other catalog adapters are deliberately unavailable: malicious-dependency and
compromised-ci-step refer to checkout paths, leaked-secret creates Git commits,
and typosquatting invokes a package installer. Owned disposable resource adapters,
per-process timeouts and child-tree cancellation for those scenarios remain
unimplemented. Do not point legacy scenarios at the application checkout. This
dispatcher never invokes them; no operator command for an unsupported adapter is
presented as a completed integration.

## Records and state

With the host capability enabled, private `exercises.sqlite3` schema version 1
stores stable run, attempt, step and evidence event IDs, an immutable engagement
and target snapshot, accepted revision, timestamps and fixed observation codes.
Reads exclude private authorization snapshots. Raw command output and exception
text are never stored. At most 500 retained runs and one queued/running exercise
are accepted; the database size ceiling is 16 MiB. History is not purged.

Launch requires an authenticated dashboard session, exact Origin, explicit host
capability, current scope revision, active confirmed UTC window, target ownership,
allowed `noop` scenario, `BANTIS_ENV=range-local` and readable controller stop
files permitting execution. The worker rechecks those conditions before dispatch.
It makes no DNS lookup or target request. Future network adapters still require
connected-peer pinning and every redirect/step guard; these records alone grant
no network authority.

A caller-generated idempotency key binds one exact launch request. Reusing it
returns the same run even after a lost response; conflicting reuse returns 409.
A second outstanding run is refused. Dispatch intent commits before the adapter
runs. A host-local advisory lock provides exclusive worker ownership. After a
worker crash, a running intent becomes `unknown`, never automatically queued
again. This assumes a local filesystem with working advisory locks.

Queued cancellation becomes confirmed `cancelled` before dispatch. Cancellation
of running work records `cancellation_requested`; only worker return confirms it.
A lost worker leaves uncertainty. No-op has no child process to kill and cleanup
is `not_required`. Adapter exceptions produce `execution_error`; success of a
no-op is separate from an attack or a defensive outcome. A cleanup hook
exception records failed cleanup and failed execution even if a cancellation
was already requested. No irreversible marker
is cleared and browser disconnects never launch/restart work.

Only terminal observations enter a durable producer outbox with explicit
run/step/attempt/engagement/target IDs. Failed enqueue stays visible and is retried
without executing again. `queued` means accepted into the transport outbox, not
delivered. Reads expose pending/blocked transport status when observed; a missing
outbox row is `not_observed`, not proof of delivery. Check the Detection Engine's
receipt endpoint for the exact event ID to establish storage acceptance. Keep the
run database, engagement database and outbox together in private recovery exports.

## Startup

Use the [existing administrator setup](engagements.md#enable-and-sign-in), preserving
its state directory and encryption key. Install dashboard requirements first.
From the repository root, set these for both the dashboard and worker:

```bash
export DASHBOARD_STATE_DIR="$HOME/.local/state/bantis-dashboard"
export DASHBOARD_EXERCISE_ENABLED=true
export BANTIS_ENV=range-local
export BANTIS_STATE_DIR=/absolute/private/controller-state
export PYTHONPATH="$PWD:$PWD/dashboard"
```

Point `BANTIS_STATE_DIR` at the existing controller stop directory. Inspect it
using the controller CLI. Do not create a clear stop file or bypass authenticated
recovery just to launch an exercise; follow the [recovery runbook](recovery-runbook.md).
Missing, malformed or stopped state blocks dispatch. Existing `auto-off` permits
explicit manual exercises; it does not enable automatic execution.

Terminal 1, with the existing administrator/bootstrap configuration:

```bash
dashboard/.venv/bin/python -m uvicorn bantis_dashboard.main:create_app --factory --host 127.0.0.1 --port 8200 --workers 1
```

Terminal 2, with the same environment:

```bash
dashboard/.venv/bin/python -m bantis_dashboard.exercise_worker
```

The worker may instead use `--once` for one dispatch/reconciliation pass. It
requires the host capability independently of the browser. Starting the dashboard
alone never starts this worker or the existing detection services.

Terminal 3, if evidence delivery is wanted, configure an existing trusted producer
credential authorized for source `attack-sim` and event type `exercise_observation`:

```bash
export EVENT_OUTBOX_PATH="$DASHBOARD_STATE_DIR/exercise-outbox.sqlite3"
export EVENT_PRODUCER_TOKEN_FILE=/absolute/private/exercise-producer-token
export DETECTION_ENGINE_URL=http://127.0.0.1:8000
dashboard/.venv/bin/python -c 'from event_delivery import main; main()'
```

Provision the producer registry and token using the [event-delivery contract](event-delivery.md).
No real token is generated or published here. The Detection Engine must be running
separately. Evidence delivery failure does not change a no-op into an attack failure
or authorize another attempt. Inspect the outbox with the same command plus
`--status`. Nothing sends provider or Telegram messages as part of this worker.

## Inspect and verify

Sign in, create an authorized current engagement allowing `noop`, register a
loopback target, and open `/exercises`. Select that engagement. With the host
capability enabled, choose a target and explicitly press **Start no-op exercise**.
The selected active run refreshes automatically. Use **Refresh context** for new
runs or later delivery changes. **Cancel exercise** requests cancellation; selecting another page or
Code/M8 never executes anything. All target URLs here remain metadata.

API routes: POST `/api/engagements/{id}/runs`, GET `/api/exercises?engagement_id=...`,
GET `/api/exercises/{run_id}`, POST `/api/exercises/{run_id}/cancel`, and GET
`/api/exercises/capabilities`. Launch body fields are `target_id`, `scenario_id`
(a registered catalog ID; only `noop` dispatches, others record `blocked`), current `revision`, and a stable 16–100 character `idempotency_key`.
Never replace a key merely because the response was lost. A deliberate new
exercise needs its own new key after the prior run is terminal.

```bash
(cd dashboard && ../range/.venv/bin/python -m pytest tests/test_exercises.py -q)
```

Fixtures exercise duplicate admission, crash reconciliation, scope/stop checks,
cancellation races, failed evidence enqueue, authorization and the real registered
no-op/environment guard. They do not validate package tools, child process cleanup,
network timeout handling or Git-mutating attacks. Those execution adapters and
real target effects remain additional operator checks. The optional
[workbench validation](workbench-validation.md) checks the browser worker's
actual outgoing events against a temporary authenticated Detection Engine.

## Attack Path

Open **Exercises → Attack Path** and select a run from the latest 50 for the
engagement. The target name, target ID and approved revision come from the
launch snapshot. The selector also offers a separate **Fixture preview** of an
interrupted worker. Preview data stays in the browser and has no delivery or
execution authority.

**Live observation** reads the selected active run every two seconds. The view
accepts a complete ordered snapshot with matching IDs, a contiguous sequence
and the previously observed prefix. A failed or inconsistent read retains the
last good path with a stale warning. Recovery reads the full run again. A bad
initial history requires **Refresh context**. Sequence numbers are one-based
positions in the stored array, not independent proof of storage integrity.
A fast worker can finish between polls. All retained steps still appear.

**Archive replay** moves a cursor through those observations. Use **Play**,
**Pause**, **Previous step**, **Next step**, **Restart playback** or select a
step directly. **Follow latest** returns to the live edge of an active run.
Speed changes the display interval (1.6 seconds per step at 1×). Recorded times
keep their original precision and order. The latest record stays visible while
inspecting earlier steps. The list shows up to seven adjacent observations.
Keyboard controls work with motion disabled.

Each node shows its observation and attempt IDs. Only the terminal observation
references the outgoing event. Dispatch intent is not proof of a target effect.
A completed no-op carries no attacker objective. **Code** uses authenticated
GET `/api/exercises/{run_id}/steps/{step_id}/code` to show a fixed, bounded
current-checkout excerpt, not a historical source snapshot. No technique,
incident membership or compliance result is inferred from the scenario name.

To reproduce the disposable administrator browser check from the repository root
with the dashboard dependencies installed:

```bash
dashboard/.venv/bin/python -m pip install -r .github/requirements-browser.txt
dashboard/.venv/bin/python -m playwright install chromium
dashboard/.venv/bin/python dashboard/scripts/browser_smoke.py --python "$PWD/dashboard/.venv/bin/python" --admin-setup --exercises --screenshots /tmp/bantis-path-shots
```

The check runs the registered no-op once against disposable state. It simulates
read failures separately and does not send evidence to a Detection Engine.