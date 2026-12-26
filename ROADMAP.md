# DFHarness roadmap

The goal is to shorten the time between an examiner's question and an answer another examiner can check.

## Current work · Faster intake

A [three-image run](RESOURCE_BASELINE.md) took 8 minutes 50 seconds. Once the index was ready, the first page of the combined timeline usually took under a third of a second. The largest opportunity we measured was in reading the images.

We tried two ways to reduce repeated directory reads.

- **Reuse the index.** We ruled this out. A missing child could go undetected.
- **Keep a live filesystem open.** The lab reproduced every tested listing. Production still runs individual commands. [See the measurements and limits](RESOURCE_BASELINE.md#shared-live-session).

### Before enabling the shared reader

The [paired imports](RESOURCE_BASELINE.md#paired-windows-imports) took 27–29% less time with the shared reader. Listing hashes and extracted files matched on both images. Production still uses individual commands.

The [recovery tests](docs/validation.md#interrupted-case-imports) now distinguish a worker that reported insufficient storage from one that disappeared without recording a cause.

Coverage now shows intake reads without a recorded outcome. [Repeated live reads](docs/validation.md#repeating-a-directory-read) preserved the original attempts and indexed rows.

The shared reader now uses the worker’s directory audit path in the lab. [Fallback and interruption tests](docs/validation.md#shared-reader-and-fallback) preserved failed attempts and prevented repeated index batches.

1. Isolate native reads in a supervised process. Test a stalled or crashed read, cancellation while blocked and worker cleanup before enabling the faster reader.
2. Reconcile committed artifact rows with missing import audits across parser types. Continue to block automatic resume until the worker can identify which inputs were already indexed.

## What works today

| Area | Where to check it |
| --- | --- |
| Multiple devices, partition discovery and application parsing | [Intake guide](docs/intake.md) and [artifact reference](docs/artifacts.md) |
| Offline triage and repeatable tests | [Practice lab](docs/development.md#practice-lab) |
| Cross-device files, volume references and timelines | [Investigation guide](docs/investigation.md) |
| Chat steering, request limits and resumable runs | [Chat guide](docs/chat.md) |
| Citation replay and saved reviewer decisions | [Review workflow](docs/investigation.md#review-a-finding) |
| Interrupted intake, low disk space and unavailable media | [Recovery tests](backend/tests/test_intake_recovery.py) |

## Still unmeasured

The [competition pilot](COMPETITION_SCOPE.md) needs human participants. We have no measured time saving for examiners and no general accuracy estimate for AI assistance. Keep the pilot separate from worker performance tests. Revisit team features and reporting once the trials identify where people lose time.
