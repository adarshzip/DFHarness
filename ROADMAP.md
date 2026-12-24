# DFHarness roadmap

**Goal** — An examiner can load several images, ask a few questions and independently check the resulting claims. Measure progress by the time and cost to reach a supported finding, alongside missed evidence and unsupported claims.

The workflow runs from intake and coverage through local checks, targeted model requests and examiner review. A model can suggest a lead. The examiner decides whether the evidence supports it.

## Current baseline

Multi-source intake, filesystem indexing, selected Windows and application parsers, comparisons, timeline queries, chat presets, checkpoints and audit replay are in place. Coverage varies by source and parser. The [practice lab](README.md) exercises a synthetic case. A scripted run tests the pipeline and cannot measure model judgment.

**1 · Local triage — first pass implemented.** On indexed Windows cases, `/triage` compares parsed USB identifiers across evidence IDs before sampling and surfaces selected security events and Prefetch paths. Review [the rules](backend/app/triage.py) and [regression tests](backend/tests/test_backend.py) together. Results include support, omitted counts and schema gaps. Generic serials, missing data and routine software can mislead. These checks do not establish physical identity, transfer direction or intent.

## Delivery order

### 2 · Repeatable offline evaluation — baseline complete

The [offline evaluator](backend/app/lab_triage.py) extends `./scripts/lab.sh evaluate smoke` with synthetic Windows and removable-media records. The scenario includes unrelated devices, reused identifiers, partial tables, contradictory timestamps and a relevant record buried below the display cutoff. Expected answers stay outside the case and model context.

- Trace each expected observation through indexing, local query, model input, proposed finding and citation replay. Record the first failure stage. Mark untested stages explicitly.
- Track missed observations, false matches on negative controls, omitted rows, replay mismatches, failed tool calls and request size. Separate model usage and spend from offline measurements.
- Treat the class exercise as a holdout. Check disputed times against raw fields and time zones. Keep rubric answers out of production logic and allow independently supported discoveries.

**Exit check** — Two clean offline runs agree on evidence and citation checks. A deliberately dropped lead or mismatched citation fails the scorecard. Record the baseline before trying a small capped live comparison. Keep class images local.

**Recorded baseline, fixture v1** — Two clean scripted evaluations agreed on all fields except elapsed time. The disk exercise returned 9 of 9 supported answers and 12 valid citations. All six expected triage observations survived through replay of the shared audit, with one additional event correctly counted as omitted. No false matches or tool errors occurred. The scripted triage request measured 36,362 serialized bytes. No paid requests were made. [Regression tests](backend/tests/test_lab_triage.py) reject dropped records, incorrect citations, false matches and replay drift. The Windows check starts at CSV import. Raw Windows extraction and actual model judgment remain untested by this baseline.

### 3 · Coverage and corroboration — initial checks complete

**Partition coverage implemented** — The [version 2 fixture](backend/app/lab_triage.py) checks that one Windows host retains a missing-field warning even when a second host supplies every Prefetch column. The [outcome tests](backend/tests/test_lab_triage.py) cover empty, missing, failed and partial imports. The Coverage tab, case summary and exports use intake records. Legacy cases may lack these records.

**Volume corroboration implemented** — [Comparison](backend/app/volume_links.py) checks removable shortcut and Jump List references against [boot metadata](worker/dfworker/volume.py). It reports collisions, conflicting labels or serials and separately verified content on the same partitions. The [regression tests](backend/tests/test_backend.py) exercise reused identifiers, renamed content, missing scans, audit damage and replay. These observations cannot establish physical identity or transfer direction.

**Scheduled activity implemented** — The [task importer](worker/dfworker/tasks.py) retains local boundaries without inventing offsets. The [version 3 regression](backend/tests/test_lab_triage.py) covers a registered task and a separate action using the same executable, a completion with a nonzero result and an ambiguous local time. All ten expected observations passed offline replay. Model judgment remains unmeasured.

Prioritize the largest measured gaps. Show coverage per device and partition, including unindexed regions, parser errors and rejected records. Distinguish missing coverage from zero matches. Link host observations to storage using independent volume metadata and file hashes where available. Preserve raw time values, clock assumptions and uncertainty.

**Exit check** — Fixtures distinguish shared content from a same-name file, a repeated serial from a confirmed link, and a scheduled action from execution. Partial intake and ambiguous local times remain visible. New parsers must address a reproducible gap across more than one example.

### 4 · Targeted follow-up within budget — initial checks complete

**Request sizing and recovery implemented** — [Provider request checks](backend/app/agent/context.py) measure formatted inputs, trim older history and replace oversized observations with references. [Offline tests](backend/tests/test_context.py) cover nested paging, retries after steering, cancellation during reservation, exhaustion, resume and repeated failures. The scripted disk exercise retained 9 supported answers, 12 valid citations and zero tool errors. Version 3 triage retained 10 observations. Its small request grew from 41,104 to 41,901 bytes with the retrieval schema. This measures serialized size, not billable usage.

**SQL recovery and paging checked** — [Query helpers](backend/app/query_help.py) surface the case schema on binding errors and distinguish additional database pages from saved results omitted during prompt preparation. [Regression tests](backend/tests/test_context.py) cover partial schemas, page citations, legacy replay and the shell export. The scripted disk evaluation retained 9 of 9 supported answers and 12 of 12 citations. Version 3 triage retained all ten observations with zero failed tools. The request grew by 476 bytes to 42,377 bytes since the previous version 3 check. Fixture changes since milestone 2 prevent attributing the full size difference to paging.

**Focused live trial** — Gemini 3.5 Flash-Lite received a deliberately failed query, its schema feedback and a summary of a metadata-only subset. It returned four correct records from two pages in three requests, with no further tool failures. Both audit IDs replayed and timestamps matched a separate query against the source index. The provider reported 11,640 input and 505 output tokens, approximately $0.0048 at [standard rates](https://aistudio.google.com/docs/pricing#gemini-3.5-flash-lite). This tests recovery with a known failure and a two-row tool cap. Independent discovery and full-case accuracy remain unmeasured by this trial.

Use coverage and lead counts to retrieve specific records, page omitted results and check alternative explanations. Bound nested results as well as row counts. Use the case schema to reduce invalid SQL, stop repeated failures and preserve partial work on quota exhaustion.

**Exit check** — Simulate a rate limit, interrupted turn and exhausted budget. Resume without repeating completed checks. Compare supported findings, errors and request sizes against milestone 2 under the same limits. Report actual paid usage separately when available.

### 5 · Examiner verification — initial checks complete

**Indexed SQL review implemented** — [Check citations](frontend/src/components/CitationChecks.tsx) shows saved and replayed values beside a finding. [Tests](backend/tests/test_citation_checks.py) cover two cited pages, a changed timestamp, reordered and missing rows, damaged snapshots and a persisted rejection reason. A scripted local Chrome check took six actions and 354 ms to inspect both pages using the drawers, then one action and 116 ms with inline replay. These single runs measure automation only. Human review time is still unknown.

**Timeline review implemented** — A mixed SQL and timeline finding exposed a changed event time in a local browser test. [Lookup](backend/app/timeline.py) compares the full saved event with current indexed records. [Regression tests](backend/tests/test_citation_checks.py) cover duplicates, stale times, equivalent instants with different offsets, pagination and damaged snapshots. An offline check against an isolated class metadata subset resolved 182 download timestamps to 182 unique matches across two pages. This measures lookup consistency on indexed values. It cannot validate the source clocks or raw extraction.

**Decision history implemented** — [Saved comparisons](backend/app/review.py) bind SQL and timeline replay IDs to review notes and decisions. [Regression tests](backend/tests/test_citation_checks.py) recover two historical comparisons after index changes, chat clearing and reopening with the index offline. A local Chrome check verified matching and changed outputs after a reload, plus manual attachment and removal. These automated checks do not measure independent examiner judgment.

**Blind second review implemented** — The [six-claim exercise](backend/app/lab_review.py) uses stored evidence with the live index offline. Three fresh Gemini 3.5 Flash-Lite calls on the same synthetic claims took 1.54, 1.50 and 1.54 seconds. The first scored 4/6 verdicts and 0/6 citation pairs. Its packet omitted the query filter needed to interpret one claim. Including filters and labeling citation pairs gave 4/6 verdicts and 6/6 pairs. Adding calculated row bounds and per-import limitations gave 6/6 on both. All three recognized both changed outputs. Total estimated cost was $0.00573. These are development trials on repeated examples. [Regression tests](backend/tests/test_lab_review.py) check blindness and grading. Human review time and performance on unseen claims remain unknown.

**Investigation checks implemented** — [Agent context](backend/app/agent/evidence.py) reports row bounds and partition import gaps. [Synthetic browser tests](backend/tests/test_investigation.py) cover mixed headers, counts, time boundaries, replay and two pages of timeline events. Gemini 3.5 Flash-Lite correctly distinguished unavailable titles from blank pages on a new exercise. The first trial used the host time zone and exhausted its tool rounds without saving findings. After pinning new SQL sessions to UTC and updating the prompt, a second trial with additional out-of-day records saved two unverified findings. Both counts and last visits agreed with independent checks. All three cited queries replayed. Both trials used SQL for chronology. The timeline preset was tested separately offline. Total estimated cost was $0.0305. Human second-review time remains unmeasured.

Other structured tools still require manual review.

Make each claim navigable to the evidence ID, partition, source record, original time field and replay result. Show contradictory evidence and incomplete coverage alongside the claim. Keep routine chat concise and detailed tool activity expandable.

**Exit check** — A second reviewer can reproduce or reject a finding without reading the chat, detect a stale citation and leave a decision with a reason. Compare review time with the baseline.

### 6 · Reliability at scale — in progress

Exercise large cases, interrupted intake, low disk space and missing media. Document recovery and resource requirements. Verify that reopening a case preserves provenance, review decisions and audit history.

**Interrupted intake** — The [Docker drill](backend/app/lab_recovery.py) passed 8/8 checks with two synthetic FAT images. The second worker exited after committing its file listing. Reopening retained both listings, hashes, the first review and its citation comparison, and marked the second source partial. [Recovery tests](backend/tests/test_intake_recovery.py) also cover early retry, duplicate prevention, unavailable Docker and a worker finishing during a status check. Reconnection requires the same Docker context and does not resume parsing.

**Low disk space** — The [storage drill](backend/app/lab_recovery.py) passed 10/10 checks. A full parser output volume stopped the second import before any of its listing reached the index. The first review and citation snapshot survived. [Worker tests](worker/tests/test_storage.py) cover the 256 MiB safety margin, streamed writes and parser errors. A [SQLite page limit test](backend/tests/test_intake_recovery.py) preserved both committed listings and passed the integrity check. These tests do not simulate power loss or a host volume that stays full during recovery.

**Original media** — [Recovery tests](backend/tests/test_intake_recovery.py) cover moved files, same-size replacements, changes during verification, missing split segments, older cases and independent access to other devices. The [workbench](README.md#files-and-manual-verification) keeps saved reviews accessible and gates live reads. SHA-256 covers the selected file only.

**Large-case baseline** — [Resource measurements](RESOURCE_BASELINE.md) cover a single sequential run on 70.37 GiB of segmented images. Intake took 8 minutes 50 seconds and left 3.04 GiB of case files. Rechecked 1,959 saved extractions. Both Windows sources have partial coverage. The unlisted removable volume was found again.

**Directory lookup experiment** — [The index experiment](RESOURCE_BASELINE.md#directory-lookup-experiment) reproduced 91 of 105 post-index listings and deferred 14 to live reads. A silently incomplete index passed the proposed checks. Keep production reads live.

**Next proposed work** — Evaluate sharing a live filesystem session across directory reads while retaining independent audit records. Test on separate images before any deployment decision. The [manual and workbench pilot](COMPETITION_SCOPE.md#examiner-judgment-across-cases) remains separate and awaits human trials.

**Exit check** — Recovery tests show no duplicated evidence, silent data loss or false completion. Publish measured storage, memory and runtime for the tested sizes.

## Keeping the plan current

Keep one milestone active. For a proposed feature, name the examiner question, observed failure, smallest useful change and regression test. Assign it to a milestone or defer it. Fix evidence integrity, privacy and uncontrolled spend issues immediately. Update this file when priorities change or an exit check passes, with a link to the relevant test or evaluation. Defer report generation and broad parser expansion until the verification workflow is reliable.
