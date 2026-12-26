# DFHarness roadmap

The goal is to shorten the time between an examiner's question and an answer another examiner can check.

## Current work · Can an examiner trust the answer?

In a [public deleted-file trial](docs/recovery-trial.md), the agent said three documents could not be recovered. Direct examination found data from two of them. The first priority is to make the extent of an investigation clear and give examiners a way to check beyond directory listings.

[Disk search](docs/investigation.md#when-a-name-is-missing) now covers exact text outside the filesystem index. Chat shows unsuccessful text searches and links to the audit. [Direct checks](docs/recovery-trial.md#follow-up--searching-the-logical-disk) verified the offsets and surrounding bytes on the original test image. The model has yet to repeat the task with the new tools.

In a [fresh USB exercise](docs/receipt-trial.md) the agent used disk search but missed a quantity and a filename trace. The search tool now decodes nearby text and checks three encodings together. Offline checks confirmed both clues are visible. Whether the agent interprets them correctly remains open.

In the [two-device transfer trial](docs/transfer-trial.md), the agent used all its tool rounds before reading any logs. None of six decisions met the evidence criteria. One offline file review now returns hashes and selected log text across both devices.

**Next · Check the investigation under the same budget.** Vary the source devices and transfer direction. Include an interrupted operation and a case with a recorded removal. Score whether the agent examines both devices, identifies the decisive events and cites records another examiner can reproduce. Track examiner effort separately from model runtime.

## Deferred work

[Earlier Windows imports](RESOURCE_BASELINE.md#paired-windows-imports) ran 27–29% faster in the lab before we added [process supervision](docs/validation.md#shared-reader-and-fallback). Recheck speed and output equivalence before changing production. Keep automatic resume disabled until committed rows can be reconciled with missing import audits across parsers.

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
