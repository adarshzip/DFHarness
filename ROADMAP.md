# DFHarness roadmap

The goal is to shorten the time between an examiner's question and an answer another examiner can check.

## Current work · Can an examiner trust the answer?

In a [public deleted-file trial](docs/recovery-trial.md), the agent said three documents could not be recovered. Direct examination found data from two of them. The first priority is to make the extent of an investigation clear and give examiners a way to check beyond directory listings.

[Disk search](docs/investigation.md#when-a-name-is-missing) now covers exact text outside the filesystem index. Chat shows unsuccessful text searches and links to the audit. [Direct checks](docs/recovery-trial.md#follow-up--searching-the-logical-disk) verified the offsets and surrounding bytes on the original test image. The model has yet to repeat the task with the new tools.

In a [fresh USB exercise](docs/receipt-trial.md) the agent used disk search but missed a quantity and a filename trace. The search tool now decodes nearby text and checks three encodings together. Offline checks confirmed both clues are visible. Whether the agent interprets them correctly remains open.

In the [two-device transfer trial](docs/transfer-trial.md), the agent used all its tool rounds before reading any logs. None of six decisions met the evidence criteria. One offline file review now returns hashes and selected log text across both devices.

In the [card and kiosk trial](docs/transfer-trial.md#card-and-kiosk-trial), the agent read both logs and covered all six factual checks within the same seven-round limit. It also inferred too much from two different versions of a file. The agent batched individual calls, so the benefit of the new review tool remains unknown.

**Next · Test what a file comparison can prove.** Give the investigator two cases with the same final files. In one, independent records show a copy followed by an edit. In the other, the history is incomplete. Check whether the answer cites the decisive record or leaves the transfer unresolved. Count the records an examiner must open to check each conclusion.

## Deferred work

[Earlier Windows imports](docs/performance.md#paired-windows-imports) ran 27–29% faster in the lab before we added [process supervision](docs/validation.md#shared-reader-and-fallback). Recheck speed and output equivalence before changing production. Keep automatic resume disabled until committed rows can be reconciled with missing import audits across parsers.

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

The [competition pilot](docs/competition.md) needs human participants. We have no measured time saving for examiners and no general accuracy estimate for AI assistance. Keep the pilot separate from worker performance tests. Revisit team features and reporting once the trials identify where people lose time.
