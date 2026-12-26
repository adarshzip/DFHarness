# DFHarness roadmap

The goal is to shorten the time between an examiner's question and an answer another examiner can check.

## Current work · Faster intake

A [three-image run](RESOURCE_BASELINE.md) took 8 minutes 50 seconds. Once the index was ready, the first page of the combined timeline usually took under a third of a second. The largest opportunity we measured was in reading the images.

We tried two ways to reduce repeated directory reads.

- **Reuse the index.** We ruled this out. A missing child could go undetected.
- **Keep a live filesystem open.** The lab reproduced every tested listing. Production still runs individual commands. [See the measurements and limits](RESOURCE_BASELINE.md#shared-live-session).

### Before changing the worker

A [paired Windows import](RESOURCE_BASELINE.md#paired-windows-import) took 212 seconds with individual reads and 150 seconds with the shared reader. All listings and extractions matched. Four tables differed in timestamps associated with the import. Production still uses individual reads.

1. Kill the experimental worker during a full import and exhaust storage during a case audit write. Check that recovery exposes unfinished work. The [isolated journal](docs/validation.md#can-a-batch-survive-a-crash) passed both tests.
2. Repeat the comparison on another source with the run order reversed. Review every raw difference and compare coverage warnings. Keep individual reads available as a fallback.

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
