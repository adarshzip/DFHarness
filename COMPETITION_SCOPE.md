# Competition readiness and scalability

Proposed scope for DFHarness. No competition mode, new service or parallel processing is approved here.

## What would make this useful?

A teammate should be able to pick up an answer, reproduce it from the cited record, and tell which parts remain uncertain before the round ends. The primary measure is **answers submitted by the deadline that pass independent review**. Count reviews completed by the deadline separately. Include startup and intake in the round. Record reviewer effort even when review happens later.

Start with one examiner on a laptop, then test a small team sharing findings. Treat the event rules as an input. Confirm whether automation, AI, outside services and sharing evidence are permitted before the event. Practice with networking disabled and dependencies already installed. If AI is prohibited, use only permitted manual and local functions.

## 1. Timed investigation

Run a rehearsal before building a competition interface. Use two unseen, comparable synthetic cases with different filenames and values. Prepare a private answer key with acceptable evidence, alternate explanations and timestamp tolerances. Give each analyst one case with their usual tools and one with DFHarness. Swap case assignments and tool order across analysts to reduce learning effects. With one analyst, report this as a pilot.

Use a 45-minute practice round with a Windows image and removable media. Include questions with different failure modes.

| Question | What a reviewer must be able to check |
| --- | --- |
| Which attachment was sent, and when? | Message identifier, original time field, offset, UTC conversion and attachment identity |
| Was the same content on both devices? | Both evidence IDs, partition and file records, hashes and the limits of any claim about direction |
| Was a program actually run? | Execution artifact and timestamp, with installation or download evidence kept separate |
| Was the USB removed at a particular time? | Device identifier and event semantics. Allow an inconclusive answer when only installation is recorded |
| Can a deleted item be recovered? | Distinguish an indexed name from recovered and checked bytes |

Include a misleading timestamp, an unavailable source and an instruction embedded in a document. Score unsupported certainty separately from wrong answers. A second reviewer should work from the citation without seeing chat. Record time to first correct verified answer, total verified answers, rejected claims, time spent waiting, reviewer time and provider cost. Keep a record of skipped questions.

### What the two rounds can establish

The current local pilot compares manual work and the local workbench with AI off. It uses two small FAT images per round, including exported activity records. It can expose workflow friction. It cannot measure the effect of a model, native Windows parsing, or real incident throughput. The two rounds share an underlying pattern, so reserve fresh cases for testing a change.

**Decision before implementation** — Identify where an examiner actually lost time or made a consequential error. Check whether it recurs on a different collection or for a different examiner. If the issue depends on one artifact, test that parser separately. Handle evidence integrity or privacy failures immediately. A slow step in one rehearsal alone does not justify a new interface or a queue.

### Examiner judgment across cases

Three practitioner perspectives motivated questions for the evaluation. [Alexis B.](https://www.linkedin.com/posts/abrignoni_dfir-thoughts-we-are-in-a-sad-state-when-share-7541194734891880448-uN7Y/) raises the risk of leaving the examiner with only final approval. [Brett Shavers](https://www.linkedin.com/pulse/last-dfir-investigator-brett-shavers-m9xsc/) describes the pressure to turn efficiency into conclusions about people. [Joseph Greenfield](https://www.linkedin.com/posts/josephgreenfield_ive-been-reading-a-lot-of-the-great-posts-share-7450783420609114112-zFxq/) connects validation to foundational skills and permission to share data. Treat these as hypotheses to investigate. The posts do not establish how common these failures are.

For both workflows, pick one interpretation question before opening the evidence. Use the same selection rule and time allowance across comparable rounds. Keep the following notes on the answer sheet. This is a sampling procedure for the study, not a required approval step in DFHarness.

| When | What to record | What it tests |
| --- | --- | --- |
| Before searching | The question, a plausible alternative and an observation that could distinguish them. If exploring, record what would narrow the search. | Whether the examiner directed the inquiry |
| During investigation | Who proposed the decisive check, which source it used, and a result that changed or limited the initial view | Whether the examiner tested an interpretation |
| At handoff | Separate direct observations, inference and unresolved questions. If a person is implicated, identify the evidence connecting that person to the action. | Whether the conclusion exceeds the evidence |
| Independent review | Reconstruct the decisive observation from the original where feasible. Record method, shared dependencies, time and any disagreement. If only saved results exist, record that limit. | Whether a reviewer could detect a shared error |

A rerun of the same query tests repeatability. A second reader checks interpretation. An independent method can expose a parser or normalization error. Report each separately. Two front ends using the same parser can agree on the same mistake. A stored verification decision records examiner judgment and does not by itself establish which checks occurred.

### Later test of model assistance

Use unseen tasks and compare the same workbench with AI off and on. Hold tool access and time budgets constant, record model and data permissions, and vary assignment order. Keep the model away from the answer key. Record any case data sent externally. If permission is absent, keep that material local. Evaluate ordinary work alongside cases that challenge a plausible first explanation.

Vary evidence type, completeness, question wording and which explanation is true. Include situations where evidence supports a firm conclusion, contradicts it, or leaves it open. Measure both unsupported assertions and missed supported conclusions so habitual abstention cannot win. Have a reviewer grade the evidence before revealing tool choice. Test transfer on a separate collection with an independently prepared answer key. Keep that collection out of development and report exceptions. Avoid drawing general conclusions from one examiner or one image family.

## 2. Scaling on a laptop and across a team

Vary one workload dimension at a time. The existing small FAT exercise only varies device count. It cannot predict Windows parser cost, multi-gigabyte performance, concurrent access or investigator accuracy.

| Pressure | Proposed trial | Decision it informs |
| --- | --- | --- |
| Image bytes | Same file count on progressively larger raw and compressed images | Separate hashing, decompression and parsing time before changing intake order |
| Record count | Similar input bytes with many small files, dense event logs and browser records | Measure slow searches, summary refresh and timeline pagination before adding indexes |
| Device count | Add devices sequentially while repeating a known cross-device query | Validate provenance, deduplication and whether repeated work grows with each added source |
| Concurrent work | Two analysts reading a copy, then separate cases on one host | Identify lock contention, memory pressure and whether a queue would help |
| Failure and cost | Disconnect media, interrupt a worker, remove network access and exhaust a simulated budget | Verify saved evidence, explicit coverage gaps, recovery time and zero unexpected outbound calls |

For each trial record hardware, Docker limits, software versions, image format, input bytes, indexed rows, cold and warm timings, peak worker and host memory, peak temporary storage, final case size and errors. Separate model latency and cost. Repeat runs and retain raw measurements. Verify identical expected records, source attribution and usable citations before comparing speeds.

**Proposed architecture** — Keep one writer per case initially. Prefer bounded work across independent cases if measurements show spare resources. For a team, start with separate local workspaces and a handoff containing the evidence fingerprint, exact query, source record and review note. Local audit IDs alone are ambiguous across workspaces. Defer a shared web service until there is a demonstrated need and a design for access control, case isolation and conflicting edits.

### Include human review in the scaling test

For each workflow report submitted, reviewed, independently supported and pending claims. Record examiner and reviewer minutes separately. Add person-minutes even when people work concurrently, and report elapsed time separately. Include time spent on failed leads, corrections and unreviewed submissions. If the verified count is zero, report it directly and leave time per verified answer undefined. Compare workloads with similar difficulty and review coverage. A growing review backlog can absorb apparent gains from faster searches.

## What an IR reviewer could evaluate

Use a synthetic case to show a plausible claim that the examiner rejects, the specific record that changed the conclusion, and a successful independent replay. Show what remains accessible when the image is disconnected. Pair that demonstration with measured time and errors against the manual baseline, including where DFHarness lost time. Keep class data, unreleased challenges, host paths, keys and private prompts out of public material. Make speedup claims only after comparable timed trials.

