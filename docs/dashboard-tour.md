# Bantis dashboard tour

These six views come from local browser tests with disposable data. Each view
uses its own fixture. The sample counts describe separate snapshots. The
markup visible in some fields tests how the dashboard displays untrusted text.

[Overview](#overview) · [Live feed](#live-feed) · [Investigation](#investigation) · [Target scope](#target-scope) · [Playback](#playback) · [Audit log](#audit-log)

## Overview

The engine reports 21 incidents. Compare severity, technique and detection
confidence before opening an incident. The controller status is independent
of the engine connection.

![Overview showing 21 correlated incidents and a mixture of high and medium severity rows](images/workbench/dashboard-preview.png)

## Live feed

Three events match the current filters. Each row identifies its source, type
and arrival time. Events can appear here before the engine groups them into
an incident.

![Three incoming events in the live feed, including a warning](images/workbench/live-feed-preview.png)

## Investigation

The [five-stage walkthrough](interactive-timeline.md) follows live events,
the incident, analysis, response review and compliance. In this example
the incident maps technique `T1195.001` to NIST CSF `ID.RA-09`. The optional
coverage report is unavailable. A mapping alone cannot establish compliance.

![Incident tab with the NIST mapping and optional ISO references](images/workbench/m8-layer-desktop.png)

## Target scope

One registered target is within the approved window at revision 4. Review
the [engagement scope](engagements.md) before starting an exercise.

![Approved scope with one local target, its address and the active revision](images/workbench/workspace-targets-1440.png)

## Playback

The [exercise worker](exercises.md) records launch acceptance, dispatch intent
and return. This replay pauses at step two. The no-op completes without
contacting the target. Its result cannot demonstrate remediation.

![Recorded three-step no-op with dispatch intent selected](images/workbench/attack-path-1440.png)

## Audit log

The local journal contains 24 matching entries. Inspect the event, actor and
outcome for each decision. A consistent local chain still requires an
independent checkpoint for external verification.

![Audit log with 24 matching records and a consistent local chain](images/workbench/audit-log-preview.png)

[Run a fresh lab](workbench-operations.md#fresh-local-lab) · [Reproduce the validation](workbench-validation.md) · [Back to Bantis](../README.md)