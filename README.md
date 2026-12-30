# Bantis

[![Bantis supply chain security lab. Follow live events through incident review and audit.](docs/images/workbench/bantis.png)](docs/dashboard-tour.md)

**[Dashboard tour](docs/dashboard-tour.md)** · [Run locally](#quick-start) · [Architecture](#what-is-included) · [Validation](docs/workbench-validation.md) · [Security](SECURITY.md) · [MIT license](LICENSE)

Bantis is a self-hosted lab for investigating software supply chain events.
Follow a pipeline event into a correlated incident, inspect its evidence,
review a proposed response and trace the decision in the audit log.

**[Workbench v1.3.0 baseline](docs/workbench-operations.md#change-and-compatibility-record)** · Linux · Python 3.12+ · One trusted operator

| [Incident investigation](docs/dashboard-tour.md#investigation) | [Audit log](docs/dashboard-tour.md#audit-log) |
| --- | --- |
| [![Incident evidence mapped to a NIST CSF outcome](docs/images/workbench/m8-layer-desktop.png)](docs/images/workbench/m8-layer-desktop.png) | [![Audit journal with 24 matching entries](docs/images/workbench/audit-log-preview.png)](docs/images/workbench/audit-log-preview.png) |

*Screenshots use disposable lab data. [See all six views](docs/dashboard-tour.md).*

## Quick start

Choose one setup. Both use the same local ports.

- **[Standalone lab](docs/workbench-operations.md#fresh-local-lab)** — Start here for the dashboard, engine, worker and event sender. No Docker or external accounts are required.
- **[Managed services](#managed-services)** — Use the dashboard wizard to run the Docker Compose stack, optionally including the instrumented Range.

A fresh database starts empty. The [operator checks](docs/workbench-operations.md#operator-checks)
walk through a no-op exercise and its delivery receipt. Expect a recorded
event without an incident. For populated examples, use the [browser validation](docs/workbench-validation.md#reproduce).

## Operator workflow

| View | Operator action |
| --- | --- |
| [Engagements and Targets](docs/engagements.md) | Record authorization, window and permitted scenarios. Inspect the exact target and loopback pins. |
| [Exercises and Attack Path](docs/exercises.md) | Explicitly queue a no-op, cancel or replay observed steps. The worker runs separately. |
| [Findings and Retests](docs/findings.md) | Review evidence, justify severity, record remediation and attach a later run. No-op retests are inconclusive. |
| [Evidence](docs/workspace-interface.md) | Browse unassigned historical incidents and retained events. Existing incident membership is preserved. |

## What is included

| Component | Purpose |
| --- | --- |
| [Range](range/README.md) | FastAPI, PostgreSQL, Redis, and Nginx application stack with structured event logging. |
| [Attack Simulator](attack-sim/README.md) | Four supply-chain scenarios: malicious dependency, leaked secret, compromised CI step, and typosquatting. |
| [Detection Engine](detection-engine/README.md) | Event ingestion, three built-in correlation patterns, approved scenario fallbacks, incident and coverage APIs, scorecard, and optional Telegram alerts for critical incidents. |
| [Gap Detector](gap-detector/README.md) | Compares producer history with incidents, reports gaps, drafts inactive rules, and provides a daily-limited review queue with manual approval and a pending-suggestions API. |
| [AI Copilot](ai-copilot/README.md) | Optional Claude-based incident analysis and follow-up answers. Recommendations do not execute actions. |
| [Dashboard](dashboard/README.md) | Setup wizard, service orchestration, live logs, incidents, evidence, live feed, audit history, and optional response review. |
| [Response Controller](response-controller/README.md) | Host-local policy, approval, execution, stop, rollback, and audit controls, separate from Copilot. |

```mermaid
flowchart LR
    R[Range] --> E[Detection Engine]
    A[Attack Simulator] --> E
    A -->|saved producer history| G[Gap Detector]
    E -->|persisted incident membership| G
    G --> Q[Rule review queue]
    Q -->|operator approval| V[Active rule registry]
    V -->|read on correlation passes| E
    E --> C[Optional Copilot]
    E --> D[Dashboard]
    C --> D
    D -->|review context| H[Response Controller]
    E -->|critical incident, when enabled| T[Telegram]
```

The wizard starts the managed Docker Compose services. The Dashboard itself runs on the host and does not receive the Docker socket. The Response Controller remains a host-local tool with its own state and authorization.

## M9: Five-stage incident walkthrough

Open an incident and move between **Live events**, **Incident**, **Analysis**,
**Response review** and **Compliance**. Each stage has Description, Evidence
and Code tabs. The mapping view stays available across all five stages.

The [timeline guide](docs/interactive-timeline.md) covers navigation and
source excerpts. The [aggregation API](docs/m9-aggregation-api.md) describes
freshness, missing sources and partial failures. The [original design](docs/m9-design.md)
records the scope and assumptions.

## M8: Basic NIST CSF mapping and evidence

[Review the mapping table](docs/compliance-mapping.md) and the [evidence profile](docs/nist-csf-profile.md).

<details>
<summary>Mapping scope, coverage API and verification</summary>

The [scope](docs/m8-scope.md) and [closure summary](docs/m8-closure.md)
describe the `v1.2.0-compliance-mapping` baseline and its evidence limits.
The following mapping and presentation capabilities are implemented:

| Capability | Current behavior | Reference |
| --- | --- | --- |
| Manual MITRE-to-CSF lookup | Six relationships: three emitted technique IDs across four M2 scenarios, plus three contextual secondary techniques. Each has a rationale and limitation. | [Complete mapping](docs/compliance-mapping.md), [canonical JSON](docs/data/mitre-nist-csf.json) |
| Incident display | Dashboard rows show related CSF IDs; details show each relationship. Missing assignments display **Unclassified** with no invented CSF ID. | [Incident guide](dashboard/README.md#incidents-and-ai-analysis) |
| Mapped detection coverage | Gap Detector reports and `GET /coverage/compliance` summarize timely detection evidence over the three distinct outcomes mapped to emitted M2 techniques. Repeated runs do not inflate coverage; missing mappings make the percentage unavailable. | [Coverage API](gap-detector/README.md#compliance-coverage-endpoint) |
| Evidence validation | Contradictory saved reports, including detection timestamps before event emission, are rejected rather than counted as coverage. | [Known issues](docs/known-issues.md#saved-gap-reports-accepted-detection-before-event-emission) |
| Optional ISO reference layer | Three CSF outcomes link to high-level ISO/IEC 27001:2022 Annex A topics in a collapsed incident-detail section. No ISO score or conformity claim is made. | [Overlay guide](docs/iso27001-overlay.md) |

These are project-authored relationships and lab evidence summaries. A mapped
or detected outcome does not prove implemented controls, mitigation effectiveness
or organizational compliance. The Gap Detector metric also differs from M3's
`GET /coverage`, which counts configured standalone detection rules.

To inspect mapped coverage using an existing completed gap report, start the
local API from the repository root with the prepared project environment:

```bash
PYTHONPATH=gap-detector range/.venv/bin/python -m gap_detector.api \
  --queue /tmp/bantis-purple/gaps.json.review.sqlite3 \
  --report /tmp/bantis-purple/gaps.json \
  --port 8300
```

Then open `http://127.0.0.1:8300/coverage/compliance`. The API reads the saved
report; regenerate it to reflect newer exercise results and inspect its
`observed_at`. See the linked guide for report generation and error behavior.

The [Current/Target Profile](docs/nist-csf-profile.md) covers eight selected
outcomes across the six functions and records three prioritized follow-up
actions. The [mapping summary](docs/m8-diploma-summary.md) includes a preserved loop example. Several outcomes remain unevidenced, particularly
independent-source correlation and full-lab recovery; document delivery is not
proof of compliance.

The [M8 validation record](docs/m8-validation.md) contains the completed local
checks, reproduced fixes and evidence limits for the implemented features.

</details>

## M7: Purple Team loop

M7 delivers the feedback path from a missed M2 execution to a reviewed M3
fallback rule: deadline-based comparison, inactive drafts, persistent review
decisions, daily queue admission limits, hot-loaded approved rules, and
`GET /coverage` for configured standalone coverage. The batch baseline checks
producer evidence before shutting down its temporary Detection Engine.

The [complete architecture and operator workflow](docs/purple-team-loop.md)
explains data flow, timing, storage, APIs, failure behavior and ownership.
The [M7 closure](docs/m7-closure.md) records delivered scope and local
verification for the `v1.1.0-purple-team-loop` baseline.

Configured coverage is not a measured detection success rate. Proposals remain
inactive until explicit review, and telemetry loss requires pipeline repair.
Operational weekly review and deployed-range validation remain outside the
available evidence; see the [rule assessments](docs/rule-quality-review.md)
and [verified integration finding](docs/integration-findings.md).

## Managed services

<details>
<summary>Docker Compose requirements, administrator setup and optional alerts</summary>

### Requirements

- Linux host with Docker Engine and Docker Compose v2 available to the account running the Dashboard.
- Python 3.12 or newer for the Dashboard host process.
- A private host state directory outside the repository.
- Range credentials in `range/.env` if you plan to start the Range services. You can omit Range by setting `DASHBOARD_ORCHESTRATION_RANGE=false`.

Keep published ports on loopback. Event ingestion requires scoped producer credentials. Engine reads are accessible to anyone who can reach the service.

### Prepare Range configuration

If you want the Range in the managed stack, create `range/.env` from the example, replace every placeholder with private values, and restrict the file to the owner:

```bash
test -e range/.env || cp range/.env.example range/.env
chmod 600 range/.env
```

Edit `range/.env` before continuing. Keep database credentials, Redis credentials, JWT keys, and connection strings consistent. These existing Range settings are not copied into the Dashboard secret store. To run only platform services, set `DASHBOARD_ORCHESTRATION_RANGE=false` instead.

### Start the Dashboard

From the repository root:

```bash
python3 -m venv dashboard/.venv
dashboard/.venv/bin/python -m pip install -r dashboard/requirements.txt

export DASHBOARD_STATE_DIR="${DASHBOARD_STATE_DIR:-$HOME/.local/state/bantis-dashboard}"
export DASHBOARD_ORIGIN=http://127.0.0.1:8200
export DASHBOARD_ORCHESTRATION_ENABLED=true
if [ -z "${DASHBOARD_TOKEN:-}" ]; then
  export DASHBOARD_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  printf 'First setup only, bootstrap token %s\n' "$DASHBOARD_TOKEN"
fi

cd dashboard
.venv/bin/python -m uvicorn bantis_dashboard.main:create_app --factory --host 127.0.0.1 --port 8200 --workers 1
```

Open **http://127.0.0.1:8200/setup**. Create the administrator account, sign in, and follow the setup steps:

1. Choose permissions explicitly. Capabilities start disabled.
2. Select Claude and test/save a provider key, or choose **No AI**.
3. Test/save Telegram or skip it.
4. Choose **Start all configured services** and wait for health checks.

The state directory and encryption key must remain private and available across restarts. Back up the key separately from encrypted configuration. See [administrator setup and encrypted storage](dashboard/README.md#administrator-setup) and [orchestration details](dashboard/README.md#service-orchestration-and-live-logs) for recovery, port settings, and security details.

The Dashboard opens at **http://127.0.0.1:8200/**. Use the navigation for **Overview**, **Live feed**, **Incidents**, **Audit log**, and **Setup**. The service startup status and live container logs are under **Setup → Start Services**.

### Telegram incident alerts

When **Allow Telegram messages** is enabled and tested Telegram credentials are saved, the Detection Engine sends alerts for incidents whose severity is `critical`. Current high-severity incidents remain visible in the Dashboard without Telegram messages. Failed or uncertain deliveries remain in a persistent outbox for retry. The feature is optional; Telegram credentials are stored encrypted locally and read-only by the managed Detection Engine.

</details>

## Exercise boundaries

The workbench supports the registered no-op only. Use the
[operator checks](docs/workbench-operations.md#operator-checks) to verify
launch, playback and delivery. The [standalone catalog](attack-sim/README.md)
has separate safety requirements and does not enforce dashboard scope.
Never use the application checkout as a disposable exercise target.

## Security boundaries and limitations

- **Single trusted operator.** Keep the Dashboard on loopback or behind authenticated TLS. The setup administrator is not the Response Controller approval credential.
- **Producer trust.** A producer credential authorizes specific sources. Its events still require review. Engine read routes require a trusted network boundary.
- **Supply-chain scope.** Detection depends on instrumented services emitting events. Bantis does not detect activity that produces no supported event and is not a network IDS. See the [threat model](docs/threat-model.md).
- **Optional external providers.** Selecting Claude sends the Copilot's allowlisted incident evidence to Anthropic and may incur charges. No AI is a supported configuration. Telegram alerts contact Telegram only when configured and permitted.
- **Recommendations do not execute.** Copilot output is untrusted review context. The controller derives proposals from incident facts and uses separate policy, approvals, and host credentials. Automatic promotion holds are a narrow, separately configured controller option; the setup wizard does not enable them. See [controller security guarantees](docs/response-controller-security.md).
- **Local audit limits.** Hash-chained local history detects inconsistent records but does not prevent a privileged host user from replacing the files. Independent audit anchoring is an operator responsibility.
- **Not multi-tenant.** The managed stack is intended for one trusted operator on one local host.

## Verification

See the [local results and reproduction steps](docs/workbench-validation.md) and the [CI release gates](docs/ci-quality-gates.md).

<details>
<summary>Component tests and operational references</summary>

Install the dependencies for the component you are checking, then follow its test instructions:

- [Dashboard tests and browser flow](dashboard/README.md#verify)
- [Detection Engine tests](detection-engine/README.md#running-the-tests)
- [Gap Detector tests](gap-detector/README.md#validation)
- [Attack Simulator tests](attack-sim/README.md#running-the-tests)
- [Copilot tests](ai-copilot/README.md#running-the-tests)
- [Response Controller tests](response-controller/README.md#running-the-tests)
- [Cross-component integration tests](tests/README.md)

The end-to-end browser smoke test uses disposable fixture services and does not send real Telegram messages. The optional Docker orchestration smoke test builds a temporary stack, checks health and event ingestion, and removes only its own containers and database volume. It requires a running Docker daemon and may download images/dependencies:

```bash
python3 dashboard/scripts/browser_smoke.py --python "$PWD/dashboard/.venv/bin/python" --admin-setup
dashboard/.venv/bin/python dashboard/scripts/orchestration_smoke.py
```

For installation and component-specific run commands, use the linked READMEs. Design references and security decisions are collected under [`docs/`](docs/).

Use the [Purple Team loop](docs/purple-team-loop.md) to review a simulator scenario
that produces no M3 incident, record the detection gap, assign remediation,
and verify the original conditions before closure.
For service ports, approved-rule mounts, readiness observations and read-only
host checks, see [Local runtime diagnostics](docs/local-runtime.md).
Producer credentials, durable outboxes and storage-based gap triage are described
in [Event delivery](docs/event-delivery.md).
[Storage lifecycle](docs/storage-lifecycle.md) covers candidate budgets, schema
upgrades, protected retention and the paged archive in Live feed. Reproducible
measurements are recorded in [Storage performance](docs/storage-performance.md).
[Recovery runbook](docs/recovery-runbook.md) covers private state exports, clean
restore verification, independent checkpoint custody and authenticated dry-run
resumption.
[Engagements and target scope](docs/engagements.md) documents authorized local lab
records, target identity validation, scope revisions and the Engagements workspace.

</details>

## Maintenance

The workbench milestone is complete. The [maintenance status](docs/maintenance-mode.md)
describes the support scope. For existing installations, review
[runtime diagnostics](docs/local-runtime.md) and the [recovery runbook](docs/recovery-runbook.md)
before changing stored evidence or service configuration.