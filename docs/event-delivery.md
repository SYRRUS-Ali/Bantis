# Producer authentication and durable event delivery

Event ingestion and delivery are separate from rule approval and response
execution. A producer's configured credential establishes identity. The event
`source` field is evidence data constrained by that identity's allowed sources;
it is never an authentication credential.

## Ingestion contract

`POST /events` requires `Authorization: Bearer <producer token>`. Configure
`DETECTION_PRODUCERS_FILE` with a private JSON file containing records:

```json
[{"id":"range","token":"<32-to-512-character-private-ASCII-token>","sources":["api"]}]
```

Tokens must contain no whitespace. Up to 16 unique identities/tokens are allowed.
Without configuration, ingestion returns 503; invalid credentials return 401,
and an unauthorized source returns 403. Reads remain unauthenticated local-lab
interfaces: keep the engine bound to loopback or its private Compose network.
Do not expose it publicly. `BANTIS_ALLOW_UNAUTHENTICATED_EVENTS=true` is an
explicit test-only compatibility mode when no credential file is configured;
its receipts identify the sender as `unauthenticated-lab`.

The engine bounds bodies to 65,536 bytes, identifiers to 256 characters,
messages/detail strings to 8,192 characters, detail containers to 256 entries,
and detail depth to eight. Validation responses do not echo submitted data.
Authenticated producers receive up to 120 ingestion attempts per fixed minute
per engine process, including retries. Exceeding that returns 429 with
`Retry-After`. Use one engine process for the local lab; these limits are not a
shared multi-host quota or a substitute for ingress controls.

An identical retry from the same identity returns 200; first storage returns
201. A changed payload or different identity for the same ID returns 409. The
original event and receipt remain unchanged. Existing historical rows are not
rewritten or attributed retrospectively; attempting to resend an old ID without
an authenticated receipt conflicts. New receipts are stored in a separate table,
created during normal database initialization without changing historical rows.

## Durable producer outboxes

Range and attack-simulator logging keep stdout output and queue events locally
before transport. Set `EVENT_OUTBOX_PATH` and `EVENT_PRODUCER_TOKEN_FILE` whenever
`DETECTION_ENGINE_URL` is configured. Outboxes and their directories must be
private and owned by the process user. Credentials are read from host-selected
files; tokens are not persisted in queued payloads or printed in delivery errors.

Each outbox admits at most 1,000 records and each event at most 65,536 encoded
bytes. SQLite is capped at 16,384 pages (normally 64 MiB). Pending and blocked
records both occupy capacity. A full queue, oversized event or storage failure
prints a delivery warning while preserving stdout. An application request does
not wait for HTTP delivery; bounded local SQLite persistence remains synchronous.
Disk failure can prevent queue admission and must be investigated.

The background worker preserves event IDs and historical timestamps. It sends
at most 20 records per pass with two-second network timeouts. Transport failures,
429 and server errors retry with exponential delays capped at 60 seconds.
Other responses, including authorization, conflict and validation failures,
block that record until an operator corrects the cause and explicitly retries.
Successful acknowledgements remove queued records. Server receipt time is
separate from the original producer timestamp; replay never rewrites either.

The Range process includes a background worker while running. Short-lived
simulator commands may exit with pending events; keep the independent worker
running to drain their persistent outbox, including after a crash or restart.
From the repository root, using the same environment as the producer:

```bash
export EVENT_OUTBOX_PATH="$HOME/.local/state/bantis-producer/outbox.sqlite3"
export EVENT_PRODUCER_TOKEN_FILE=/absolute/private/producer-token
export DETECTION_ENGINE_URL=http://127.0.0.1:8000
python3 -m event_delivery
```

Use the simulator's existing authorized local-lab commands in another terminal
with these same variables. Starting the delivery worker does not execute an
attack or replay an archive. Inspect state counts and HTTP-result counts (0 means transport failure) without
creating a missing database. An empty outbox alone does not prove storage; check
the engine receipt for that event ID:

```bash
python3 -m event_delivery --status
```

After fixing a blocked credential, scope or payload issue, explicit retry keeps
the original queued ID and payload:

```bash
python3 -m event_delivery --retry-blocked
```

Invalid payloads need operator investigation; retrying unchanged invalid data
will block again. Do not edit historical evidence or silently assign a new ID.

## Managed configuration and mounts

Managed Setup generates a dedicated Range token in `range-producer/token` and
its scoped registry record in `producer-registry/producers.json`, beneath the
private dashboard state directory. The Range container sees only its token and
writable `range-delivery` directory. The engine receives the registry read-only.
To authorize the host simulator, add a distinct `attack-sim` identity with only
`attack-sim` in `sources` to that private registry and place its matching token in
a separate private host file. Preserve the managed Range entry. Credentials are
not accepted from browser requests or event payloads.

For a one-time host simulator identity after managed Setup has initialized the
registry, the following operator-run command creates a new private token without
printing it or replacing an existing identity/token:

```bash
export DASHBOARD_STATE_DIR="${DASHBOARD_STATE_DIR:-$HOME/.local/state/bantis-dashboard}"
export PRODUCER_STATE="$HOME/.local/state/bantis-attack-producer"
python3 - <<'PYSETUP'
import json, os, secrets, tempfile
from pathlib import Path
registry = Path(os.environ['DASHBOARD_STATE_DIR']) / 'producer-registry/producers.json'
if registry.stat().st_mode & 0o077:
    raise SystemExit('Producer registry must be private')
records = json.loads(registry.read_text())
if any(record['id'] == 'attack-sim' for record in records):
    raise SystemExit('Identity already exists; reuse its original token file')
state = Path(os.environ['PRODUCER_STATE'])
state.mkdir(mode=0o700, parents=True, exist_ok=True)
if state.stat().st_mode & 0o077:
    raise SystemExit('Producer directory must be private')
token = secrets.token_urlsafe(32)
with os.fdopen(os.open(state / 'token', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as output:
    output.write(token)
records.append({'id':'attack-sim','token':token,'sources':['attack-sim']})
with tempfile.NamedTemporaryFile(mode='w', dir=registry.parent, delete=False) as output:
    os.fchmod(output.fileno(), 0o600)
    json.dump(records, output)
    output.flush()
    os.fsync(output.fileno())
os.replace(output.name, registry)
print('Host simulator identity configured; token was not printed')
PYSETUP
export EVENT_PRODUCER_TOKEN_FILE="$PRODUCER_STATE/token"
export EVENT_OUTBOX_PATH="$PRODUCER_STATE/outbox.sqlite3"
export DETECTION_ENGINE_URL=http://127.0.0.1:8000
python3 -m event_delivery
```

Use these producer variables in the simulator terminal too. This explicit
configuration command does not start an exercise. If it fails between creating
the token and publishing the registry, inspect the private files before retrying;
it deliberately refuses to overwrite an existing token.


Configuration mounts now use `detection-config` (permissions and Telegram) and
`copilot-config` (permissions, provider and service-token documents). They do not
mount the administrator database or the complete state directory. The separate
runtime key directory contains only the required decryption key. Directory
mounts observe atomic encrypted-document replacements after configuration saves.
Possessing that key does not expose documents absent from the service mount.
The rule-registry parent must contain only its SQLite database and sidecars;
managed startup rejects broader directories. Unconfigured rule mounts use an
empty private directory. The host account and Docker administrator remain
trusted deployment principals.

The Range Docker build now uses repository-root context to include the shared
stdlib delivery module. Its Dockerfile-specific ignore file allows only runtime
source and requirements, excluding operator state and secrets:

```bash
docker build -f range/api/Dockerfile -t bantis-range:local .
```

The published image remains the Range API image; no new image publication or
registry tag is introduced. Existing healthy containers are not silently
recreated by Setup. To apply the new mounts to an existing lab, first inspect
only the project associated with your configured state directory:

```bash
export BANTIS_PROJECT="$(python3 -c 'import hashlib,os; print("bantis-" + hashlib.sha256(os.environ["DASHBOARD_STATE_DIR"].encode()).hexdigest()[:12])')"
docker ps --filter "label=com.docker.compose.project=$BANTIS_PROJECT" --format '{{.Names}}'
```

When ready for that lab's services to stop, run the following manual command,
then wait for Setup to observe stopped services and select **Start all configured
services**. Compose rebuilds and applies the changed mounts. This command does
not delete containers, volumes, databases or administrator state:

```bash
docker ps -q --filter "label=com.docker.compose.project=$BANTIS_PROJECT" | xargs -r docker stop
```


## Storage and gap triage

`GET /events/<event_id>/receipt` confirms storage, producer identity, event time
and receipt time; 404 means the event has not reached storage. The existing
engine `/health` exposes scheduler observations. Delivery acknowledgement alone
does not prove correlation or detection.

The Gap Detector CLI checks receipts and scheduler freshness before generating
new suggestions. `delivery_verification` distinguishes `not_stored`,
`scheduler_unverified` and `stored_scheduler_fresh`. A missing-storage or
unverified-scheduler case does not generate a selector proposal. The comparison
still reports the missing incident honestly. Historical reports lacking these
observations remain compatible with the offline draft library; they cannot
establish transport health retrospectively.

```bash
PYTHONPATH=gap-detector range/.venv/bin/python -m gap_detector --history /absolute/private/attack.log --detection-url http://127.0.0.1:8000 --output /absolute/private/gaps.json
```

## Verification

```bash
range/.venv/bin/python -m pytest event_delivery/tests tests/test_ci_contract.py -q
(cd detection-engine && ../range/.venv/bin/python -m pytest tests -q)
(cd gap-detector && ../range/.venv/bin/python -m pytest tests -q)
range/.venv/bin/python -m pytest dashboard/tests -q
range/.venv/bin/python dashboard/scripts/orchestration_smoke.py
```

Use the prepared test environment documented in the CI guide. Tests use local
HTTP fixtures and disposable databases/containers. The root composite fixture
mocks Git operations, preserving real scenario file mutation, delivery and
correlation without creating commits. Simulator tests that create actual scratch
commits remain operator-run checks. Synthetic fixture events are not real attacks.