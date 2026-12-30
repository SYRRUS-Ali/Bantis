# Workbench operations and handoff

The supported host is Linux with Python 3.12 or newer, local storage with
advisory locks and one trusted administrator. The dashboard, exercise worker,
Detection Engine and event sender are separate processes. This path does not
require Compose, a provider, Telegram, a Gap Detector report or a live target.
For a separate managed deployment see [service orchestration](../dashboard/README.md#service-orchestration-and-live-logs).
Do not run both stacks on the same ports.

## Fresh local lab

Use an isolated shell with no existing deployment settings. Run these blocks
in one Bash session from inside the checkout. Existing installations should
keep their administrator database, encryption key, registry, controller stop
directory and service configuration. Never initialize a fresh lab over them.

### Install

```bash
cd "$(git rev-parse --show-toplevel)"
python3 -m venv "$HOME/.local/share/bantis/workbench-venv"
export P="$HOME/.local/share/bantis/workbench-venv/bin/python"
"$P" -m pip install -r dashboard/requirements.txt -r detection-engine/requirements.txt -r response-controller/requirements.txt
"$P" -m pip check
```

### Initialize disposable state once

```bash
umask 077
LAB="$(mktemp -d "${TMPDIR:-/tmp}/bantis-workbench.XXXXXXXX")" || exit 1
export LAB
printf 'Disposable lab directory %s\n' "$LAB"
mkdir -m 700 "$LAB/controller" "$LAB/dashboard" "$LAB/archive"
"$P" - "$LAB" <<'PY'
import json, secrets, sys
from pathlib import Path
lab = Path(sys.argv[1])
token = secrets.token_urlsafe(32)
with (lab / "producer-token").open("x") as out:
    out.write(token)
with (lab / "producers.json").open("x") as out:
    json.dump([{"id": "workbench", "sources": ["attack-sim"], "token": token}], out)
PY
```

The temporary directory is for this disposable demonstration. Keep durable
state on private persistent storage with separate credential escrow. For
restarts, reuse the original absolute `LAB` and interpreter path. Skip all
initialization commands.

### Configure the session

```bash
export PYTHONPATH="$PWD:$PWD/dashboard"
export DASHBOARD_STATE_DIR="$LAB/dashboard" BANTIS_STATE_DIR="$LAB/controller"
export DASHBOARD_ORIGIN=http://127.0.0.1:8200
export DASHBOARD_ENGAGEMENT_EDIT_ENABLED=true DASHBOARD_EXERCISE_ENABLED=true
export DASHBOARD_FINDINGS_ENABLED=true BANTIS_ENV=range-local RESPONSE_DRY_RUN=true
export DETECTION_ENGINE_URL=http://127.0.0.1:8000
export DATABASE_URL="sqlite:///$LAB/events.db" DETECTION_ARCHIVE_DIR="$LAB/archive"
export DETECTION_PRODUCERS_FILE="$LAB/producers.json"
export EVENT_PRODUCER_TOKEN_FILE="$LAB/producer-token"
export EVENT_OUTBOX_PATH="$DASHBOARD_STATE_DIR/exercise-outbox.sqlite3"
export DASHBOARD_TOKEN="$("$P" -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

For the **new disposable controller only**, establish an audited manual-only
stop policy. Do not change an existing stop or tripwire to get a run through.
For a stopped deployment use [authenticated recovery](recovery-runbook.md).

```bash
"$P" response-controller/cli.py kill --level auto-off --ai-off --reason "Initialize manual-only disposable lab"
"$P" response-controller/cli.py status
```

### Start and inspect

Use unused loopback ports. Keep this shell open so the process IDs remain
available for shutdown. Service logs go to the private lab directory.

```bash
"$P" -m uvicorn app.main:app --app-dir detection-engine --host 127.0.0.1 --port 8000 --workers 1 >"$LAB/engine.log" 2>&1 &
ENGINE_PID=$!
"$P" -m uvicorn bantis_dashboard.main:create_app --factory --host 127.0.0.1 --port 8200 --workers 1 >"$LAB/dashboard.log" 2>&1 &
DASH_PID=$!
"$P" -m bantis_dashboard.exercise_worker >"$LAB/worker.log" 2>&1 &
WORKER_PID=$!
"$P" -m event_delivery >"$LAB/delivery.log" 2>&1 &
DELIVERY_PID=$!
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "$DETECTION_ENGINE_URL/health"
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "$DASHBOARD_ORIGIN/health"
printf 'First setup only, bootstrap token %s\n' "$DASHBOARD_TOKEN"
```

Open [Setup](http://127.0.0.1:8200/setup), create the administrator with the
printed token, then sign in using the account. Never share that token or save
it in a report. Existing accounts sign in with their password. Token-only
mode uses the configured dashboard token without a state directory and cannot
persist engagements. The administrator account does not authorize controller
approvals. Leave external providers and messaging disabled.

## Operator checks

1. In `/engagements`, record actual local authorization, current UTC window,
   active status, limits, cleanup and the allowed `noop` scenario. Register an
   approved loopback target such as `http://127.0.0.1:8200/` with pin
   `127.0.0.1` for this owned lab. Verify the revision in `/targets`.
2. Select the same engagement on `/exercises`. **Start no-op exercise** is
   explicit. The worker rechecks scope and stop state and makes no target
   connection. **Cancel exercise** cancels queued work immediately. A running
   request awaits confirmation. A failed cleanup remains failed. A lost
   dispatch becomes unknown on worker recovery and must be investigated
   before launching anything else. Never edit the database to force a retry.
3. Use Attack Path to follow live observations, inspect Code or replay a
   retained run. Fixture preview is synthetic. Compare the step and terminal
   event IDs with `/live-feed`. The no-op outcome is `not_applicable`.
   No incident is expected. The incident walkthrough at `/incidents` and
   archived evidence at `/evidence` remain environment-wide. Old incidents
   have no inferred engagement or finding assignment.
4. Choose **Review in Findings**, save an observation and inspect its evidence
   at `/findings`. Record a reason for confirmation or dismissal. After a
   remediation decision, run a fresh matching no-op and refresh Findings.
   A no-op retest remains inconclusive. Review the redacted export privately.
   See [findings](findings.md) and [exercise lifecycle](exercises.md).

### Diagnostics

```bash
"$P" -m bantis_dashboard.diagnostics
"$P" -m event_delivery --status
"$P" response-controller/cli.py status
curl -fsS "$DETECTION_ENGINE_URL/events?limit=5"
```

Use the actual terminal event ID from Attack Path for the storage check:

```bash
curl -fsS "$DETECTION_ENGINE_URL/events/${EVENT_ID:?Set EVENT_ID to the recorded event ID}/receipt"
```

Verify the producer and stored flag. Missing outbox rows alone do not establish
delivery. Inspect blocked responses and [producer configuration](event-delivery.md)
before explicitly retrying with `"$P" -m event_delivery --retry-blocked`.
This requeues all blocked rows. Never retry an identity conflict blindly.
Optional analysis or report sources can remain unavailable. Engine reads lack
authentication. Keep the listener private and protect logs and raw evidence.

### Shutdown, retention and recovery

Finish or explicitly cancel outstanding work and inspect its terminal state.
Check delivery counts before stopping the sender. In the original shell,
verify the job identities with `jobs -l` and stop only this lab's processes:

```bash
kill "$DASH_PID" "$WORKER_PID" "$DELIVERY_PID" "$ENGINE_PID"
wait "$DASH_PID" "$WORKER_PID" "$DELIVERY_PID" "$ENGINE_PID" || true
```

Keep the stopped directory until evidence and backup requirements are met.
No-op requires no target cleanup. Neither deleting a scope nor expiring its
window purges records. The run store retains up to 500 runs and the Findings
picker uses the most recent 50. Hold referenced engine events before any
[retention maintenance](storage-lifecycle.md#explicit-retention-and-evidence-protection).
These commands audit and preview only:

```bash
PYTHONPATH=detection-engine "$P" -m app.retention --archive-dir "$DETECTION_ARCHIVE_DIR" --audit --limit 100
PYTHONPATH=detection-engine "$P" -m app.retention --archive-dir "$DETECTION_ARCHIVE_DIR" --older-than-days 30 --limit 100
"$P" -m recovery.drill
```

The recovery drill uses a disposable stand-in. Follow the [offline export,
verification and restore runbook](recovery-runbook.md) for real state. Inventory
the administrator database, encrypted configuration, engagements including
findings, exercises, outbox, engine database, archives and controller journal
at the same stopped boundary. Escrow keys, bootstrap and producer credentials
separately. Restore to a new private location, verify the checkpoint and
receipts, and keep execution stopped pending review.

## Change and compatibility record

The annotated tag **v1.3.0-workbench** identifies commit `bcf3beb`. Relative to the local
`v1.2.0-compliance-mapping` baseline, the checkout adds the incident walkthrough,
engagement scope, durable no-op execution, playback, finding revisions,
authenticated event delivery and recovery checks.
Deployment acceptance requires independent verification.

Dashboard and worker share the dashboard package version. The authenticated
`GET /api/exercises/capabilities` reports the current dashboard recorder and
run schema. New step and finding revision records identify their own writer.
Set `BANTIS_BUILD_REVISION` independently in each process only when its build
is known. A full 40- or 64-digit hexadecimal revision is accepted. Invalid or
absent values yield null. This is operator-supplied metadata. Code excerpts
and source hashes describe local files and cannot attest to a deployed binary.

Run payloads and finding revisions use schema 1. Existing rows without recorder
fields retain unknown provenance. Opening an existing store does not rewrite
those rows. Enabling finding writes adds the version table to the engagement
database. Back up before upgrading, review [engine schema migration](storage-lifecycle.md#versioned-upgrade)
and do not downgrade a live database. Historical archives and IDs remain
accessible under their original contracts. Existing users can leave all
three new write switches disabled.

Review [the measured validation record](workbench-validation.md) separately
from deployment acceptance. Checkout-writing, package-installing and
Git-mutating adapters remain blocked in the dispatcher. General child-process
limits, third-party integrations and production recovery are outside the
validated path.