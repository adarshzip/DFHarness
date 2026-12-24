# DFHarness

Auditable, read-only multi-image disk forensics harness for Windows systems and generic storage built around The Sleuth Kit, `libewf`, and Eric Zimmerman's EZ Tools.

See the [project roadmap](ROADMAP.md) for the investigation workflow, current milestones and release checks.

## Architecture

- `worker/`: Network-isolated Linux container (`network_mode: none`) containing The Sleuth Kit, `ewf-tools`, .NET runtime, EZ Tools (`MFTECmd`, `RECmd`, `EvtxECmd`, `PECmd`, `LECmd`, `JLECmd`, `AmcacheParser`, `AppCompatCacheParser`), and the `dfworker` Python package.
- `backend/`: FastAPI server (`app/main.py`) exposing case management, read-only DuckDB queries, audited container bridges (`app/worker_bridge.py`), findings verification, reproducible report exports (`app/export/`), and a bounded forensic agent loop (`app/agent/`) supporting OpenAI, Anthropic, Gemini, and OpenAI-compatible endpoints.
- `frontend/`: React + TypeScript workbench (`Evidence`, `Files`, `SQL`, `Findings`, `Audit`, `Coverage`, and live streaming `AgentPanel`).
- Evidence is mounted read-only (`/evidence:ro`) inside the worker.
- Every tool execution (intake, human query, or agent action) is recorded in an append-only `audit_log` table in `case.sqlite` with UTC timestamps, command lines, exit codes, and SHA-256 hashes.
- Parsed artifacts are ingested into `artifacts.duckdb` for structured SQL querying.

## Setup & Usage

### Quick Start

1. On macOS, double-click **Edit API Keys.command** in the project root to open
   the hidden `.env` file in TextEdit. The shortcut creates it on first use.
   Paste your key after `GEMINI_API_KEY=`, `OPENAI_API_KEY=`, or `ANTHROPIC_API_KEY=`.
   Save and restart DFHarness to apply changes. On other systems, copy
   `.env.example` to `.env` beside this README if missing and edit it directly.
   Leave unused keys blank. You can also enter a session key in Model Settings.

2. Launch the backend and workbench UI (optionally passing an image path to start intake automatically):

```bash
./scripts/start.sh
# or directly with an evidence image:
./scripts/start.sh "/path/to/evidence/disk.E01"
```

Pass `--build-worker` to build or rebuild `dfharness-worker:latest` before starting the backend and frontend.

### 1. Worker Image & Baseline Intake

```bash
docker build -t dfharness-worker:latest ./worker
./scripts/run_intake.sh /path/to/image.E01 my_case_name
```

### Multi-device cases

Build the updated worker before creating a case. This release starts a new case schema.
Older single-image databases require fresh intake in a new case directory.

1. Choose **New case** for the first disk image. Enter a label, acquisition time with
   timezone and optional examiner notes. The filename is the default label.
   Check the image size and detected segments, then select **Create case**.
   **Hide progress** keeps intake running. Select the status button to reopen it.
   Each tab tracks one job and remembers its ID and start time across reloads.
   **Stop intake** requests a stop between operations. A running parser or hash
   may take time to finish. After indexing starts, the case keeps partial results
   and blocks duplicate imports of that path. Use a fresh case for a clean rerun.
   Reopen the case after a backend restart or in a fresh browser tab to track
   a registered web or command-line import. Keep the same Docker context.
   If Docker is unreachable, the job stays pending until its state can be checked.
   If the worker has disappeared, the job fails. Before the first partition
   was recorded, you can retry as a new evidence ID. Otherwise the source
   stays partial. Reconnecting does not restart parsing.
   Earlier progress lines are held in memory only. Rebuild the worker before
   using these controls with an updated backend.

   **Low disk space** — The worker checks for 256 MiB free on the case
   volume before registration, around external commands and before completion.
   Streamed listings and extractions also check their destination every 32 MiB.
   This threshold is a safety margin. Large outputs can require much more
   space, and other processes can consume it between checks. If intake stops,
   free space on the affected case or Docker volume without deleting case
   files, then reopen the case. If registration never started, retry normally.
   If the database could not save the error, recovery may show **Worker
   interrupted**. Review the job log and source coverage before proceeding.

   Review partial results in the audit log. CSV imports check logical record
   counts and roll back a mismatched table import. Filter for `index_csv` to
   see parser outputs and counts. The Linux worker reads SRUDB.dat directly
   and retains the extracted database for verification.

   USB history includes partition diagnostics and SetupAPI installation
   intervals when available. SetupAPI times are local. A section end records
   the end of installation processing. Verify removal independently.
2. In **Evidence**, choose **Add evidence** for each additional image. Intake runs
   sequentially per case. Finish or end a paused investigation before adding a device.
   Keep original paths accessible and unchanged. For split EWF select the first
   .E01 and review the segment order. Keep each download in its own folder.
   Intake can map download suffixes such as USB-011.E01 and USB-003.E02 to
   consistent names inside the worker. Files stay in place and mount read-only.
   Header sequence and continuation checks cannot establish common origin.
   Verify the complete set independently with ewfverify. The workbench and
   intake CLI mount only the selected file or registered segments read-only.
3. Select **E001**, **E002**, etc. to browse one source's volumes, diagnostics,
   extracted artifacts and file details. IDs for partitions, files and audits are
   unique across the case. A nonzero mmls exit can be normal on unpartitioned media.
4. Chat and SQL span the case independently of the file browser selection.
   For example, ask “List documents on E002 and check for matching SHA-256 hashes
   on E001. Cite each source separately and flag any gaps.” A match alone cannot
   determine which device a file came from. Verify claims via audit citations.

The CLI equivalent for the second image is
```bash
./scripts/run_intake.sh /path/to/usb.img my_case_name --add
```

Both intake API endpoints accept `add: true` with the existing `case_name`,
`image_path`, and optional `label`, `acquired_at` and `notes`. Adding the same
resolved path twice is rejected. Acquisition details are examiner-supplied.
The case summary returns an `evidence` array. JSON and Markdown exports include
host paths and notes. Review them before sharing. For multi-source reproduction,
mount the relevant source directory at `/evidence` read-only and set
`DFHARNESS_SOURCE=E001` (or the corresponding ID) for each run. Select
`DFHARNESS_SOURCE=Case` for case-wide SQL. Internal operations are comments.

Every indexed table includes `evidence_id` and `partition_id`. For example,

```sql
SELECT evidence_id, partition_id, name, inode, size_bytes
FROM filesystem_entries
WHERE evidence_id = 'E002' AND name ILIKE '%.pdf'
ORDER BY partition_id, name;
```

Fixed agent presets run against one evidence ID at a time. Free-form SQL audits
are labeled **Case** and record the available IDs at execution time. Project the IDs
in query results for attribution. Replaying a case-wide query after adding another
source requires a new query. Findings and earlier snapshots remain available.

#### Unlisted volumes

New intakes check unallocated ranges from mmls, even when a listed partition
is readable. Intake flags overlapping ranges, inconsistent lengths, hidden
partition types and extents beyond the logical image size from img_stat.
These checks cover the layout reported by mmls, without repairing it.

- **Quick scan** is the default. It samples up to 2,049 sectors at each
  edge of the first 16 gaps.
- Select **Deep scan** during case creation or when adding evidence to read
  gap interiors in 16 MiB chunks. The limit is 4,096 reads (at most 64 GiB)
  per image. Large gaps may take considerable time. The CLI accepts
  `./scripts/run_intake.sh image.E01 my_case --deep-scan` and either intake
  endpoint accepts `"deep_scan": true`.

Both modes need a readable partition table and 512-byte sectors for gap
discovery. They exclude sector zero and consider up to 32 FAT, exFAT or
NTFS boot candidates. A volume must fit the gap without overlap,
match fsstat and allow fls to list its root before indexing. **Unlisted**
describes the partition table only. It does not establish intentional hiding.

In **Evidence**, the map scales volumes to the logical disk size. Select a
volume to browse it, or open **Sector ranges** for exact inclusive bounds,
including ranges too small to see. Unlisted volumes replace the corresponding
portion of a gap. Red marks overlapping claims. Older scans may show sampled
gaps and unknown space, or omit the map when disk geometry is missing.
Open the scan audit number beside **Volumes** to review
the scan windows, rejected candidates and supporting command IDs. See the
processing log for skipped ranges and incomplete reads. Quick scan can miss
volumes deep inside gaps. Both modes can miss damaged or encrypted volumes,
nested filesystems, and other formats.
Existing indexes require fresh intake to run the scan. Rebuild older workers
with `./scripts/start.sh --build-worker`.

#### Profiles and limitations

- FAT12/16/32, exFAT and NTFS data volumes use generic filesystem indexing,
  including unpartitioned media. Browse directories, inspect inode metadata and
  use agent tools for extraction, file inspection and bounded directory hashing.
  Bodyfile metadata records can include deleted files and filesystem internals.
  Index counts do not measure recovered files or establish recoverability.
- NTFS volumes with live SYSTEM and SOFTWARE hives in Windows/System32/config
  also run the Windows parsers. Nonstandard or damaged installations may fall
  back to storage. This is a processing heuristic, not device identification.
- Unsupported filesystems and unreadable images have diagnostics. A partial or
  failed source can have incomplete indexes. Review nonzero commands and profile
  details before relying on a negative result. Dedicated Linux, macOS and camera
  metadata parsing are outside these profiles.
- Format labels come from file extensions. Size and SHA-256 refer to the selected
  file only, including just the selected segment of a split EWF image. They do
  not verify a complete segment set or the decompressed medium. Partition tools
  check the registered path, size and modification time before mounting.
  New web and CLI imports also record the host file change time. A metadata
  match is a quick availability check. It cannot prove unchanged content.
  Split sets also check each registered segment’s size and modification time.

### 2. Backend API Server

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/uvicorn app.main:app --reload --port 8000
```

Run backend tests:

```bash
backend/.venv/bin/pytest -v backend/tests
```

### 3. Frontend Workbench

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` (Vite proxies `/api` to `http://127.0.0.1:8000`).

### 4. Reproducible Export

Export verified findings and the reproducible command manifest from the Findings tab in the UI, or directly via HTTP:

- `GET /api/cases/<case_name>/export/markdown`
- `GET /api/cases/<case_name>/export/json`
- `GET /api/cases/<case_name>/export/reproduce`

Pass `?include_unverified=true` to include unverified leads (rejected leads are always excluded).

## Running an investigation

Use **Enter** to send a question or steer an active run, **Shift+Enter** for a newline,
**Ctrl+O** for tool details, and **Escape** to stop. Model notes start collapsed,
independently of the provider thinking setting. The expand button opens a full-width chat.
Type `/` and use the arrow keys and Tab to choose a preset. Escape dismisses
the menu. Select the model name below the prompt to edit model and rate limits.
Click individual audit numbers in an answer to inspect the recorded operations.

- **Steer** attaches instructions to the next model request. A tool batch already requested
  can finish first. Late instructions are marked unapplied in the saved answer.
- **Queue** holds one follow-up in the current tab until successful completion. On a pause
  or failure it returns to the composer. Reloading the tab loses an unsent follow-up.
- **Pause** saves a resumable run. **Stop** closes it and preserves its completed trace.
  Waits are interruptible. In-flight SDK and worker calls can finish before the change takes effect.
- Reopen the case to resume with the original provider, endpoint, model and thinking level.
  Re-enter credentials if needed. The stored case ID, recorded source hashes, volume profiles and case status
  must match. This check does not re-hash the disk. If interrupted during a tool with
  uncertain outcome, inspect the audit log, then **End incomplete run**. Automatic replay
  is blocked in that state.

### API capacity and budgets

Open **Model settings** and choose **Connection** to set a provider, model ID
and optional tab key. **Fetch models** lists choices without changing the model ID.
For a custom OpenAI-compatible URL, enter the endpoint's own key. Leaving it
blank sends the placeholder `local`. The server's OpenAI key is reserved for the
standard OpenAI provider. Editing the endpoint clears the tab key in the form.

Choose **Limits & budgets** to see the effective local limits. Enter the
actual project quotas for your model. The Gemini UI starts at a provisional 10 requests
per minute with an 80% target (8 requests per rolling minute). Other quotas and per-run
caps start disabled. Zero disables a quota or budget. Zero retries or wait disables
that recovery option. Adjust limits before resuming a budget-paused run.

**Bytes per request** defaults to 128,000. Set it to zero to disable this
specific cap. The server measures JSON for the provider adapter's arguments
before dispatch, including system instructions, conversation, tool schemas,
tool results and images. SDK serialization and provider token counts can differ.
The tighter of this cap, the estimated input allowance per minute and the
remaining run token budget applies. The estimate uses three bytes per token.

When a request is too large, the server drops older turns from the outgoing
copy first. It can replace tool results with references. The agent can use
`read_result` during that run to page saved data by result number and nested
path without repeating the forensic operation. The original audit remains the
citation. This only covers records returned by the underlying tool. Additional
database rows need another query. For example, use `query_artifacts` with
a stable outer `ORDER BY` including unique tie breakers, and set the tool's
`limit` instead of embedding SQL `LIMIT`, `OFFSET` or `FETCH`. When
`truncated` is true, repeat the same SQL with `next_offset` as the new
`offset`, or follow `paging_hint`. Each successful page has its own audit ID.
The server checks for ordering but cannot prove uniqueness. Each page reruns
the query against the current index. Restart if intake changes the index.
Narrow the query for offsets above 100,000.

New SQL queries use UTC for timestamp conversion and date boundaries, matching
the timeline. The original source clock may still be unknown. Earlier SQL
audits without a recorded time zone replay with the host default as before.
A different host time zone may change those results.

Agent SQL and timeline results include a lower bound on returned rows.
This counts output rows, including aggregate groups. Evidence limits identify
page boundaries, partial imports and missing fields. SQL import warnings
cover the referenced tables across the case, even when SQL filters by device.
Timeline warnings follow the requested device and partition. The original
audit still contains the underlying result. Use the import audit to check
coverage independently.

For unknown table or column errors, the agent receives relevant schema
suggestions when available. Check the field meaning and partition coverage
before using a suggested column. Only successful queries can support a citation.

Completed chat messages and checkpoints retain their original contents. If current instructions, images or required
tool messages still exceed the cap, the run pauses before dispatch. Review
the reason and adjust the relevant limit before resuming.

Identical failed tool calls in the same or following step are skipped. A batch
consisting entirely of these repeats triggers a final summary with tools disabled.

The single backend process shares a request pool per provider across cases. Each pool
serializes requests and tracks rolling 60-second and 24-hour usage locally. These windows
reset on server restart and cannot account for other clients. Per-run counts persist.
Input is estimated before dispatch from serialized size, then reconciled with provider
usage when available. A response can take the total above a token target. This is not
a billing cap. Temporary throttling, selected server errors and network failures use
bounded backoff with jitter and provider delay hints. Defaults allow five retries and
300 seconds of automatic waiting per model step. Recognized daily quota errors pause
immediately. No automatic provider switching occurs.

The chat API accepts an optional limits object, for example

```json
{"limits":{"rpm":10,"tpm":0,"daily":0,"utilization":80,"requests":60,"tokens":0,"request_bytes":128000,"retries":5,"wait_seconds":300}}
```

GET `/api/cases/{case_name}/chat/checkpoint` returns the current run or null.
Send its ID as `resume_id` to the same chat endpoint with the original model settings.
Omitting limits on resume keeps recorded budgets. Run only one backend process per case
directory. Live run ownership and quota coordination are process-local.

### Reviewing evidence

**Findings** searches titles, observations, assessments, sources and saved review
notes. Select an audit number to inspect the recorded result. Use **Back** to retrace
linked citations and Escape to return to the workspace. A finding's draft note follows
it across views and citations until you switch cases or reload. **Save note** records
the note with the current status. Verify, Reject and Reset also save the draft. Review
history shows the newest entry first.

**Audit** searches the full case and shows 50 records per page, newest first.
When new records arrive, use **Show latest records** to refresh the list.
Filter by initiator, source or nonzero exit code. Enter a record number such as
`#17` and press Enter to open it directly. You can also open citations from chat
or Coverage. Re-running a supported check creates a new human audit record.
Compare hashes and inspect the returned rows before deciding whether the evidence
supports the assessment. Older records may lack saved results.

**Coverage** shows case-wide table counts and latest tracked queries. Use the
filter to find indexed tables without a tracked query. Zero rows means an empty
index. An unavailable index leaves the underlying evidence unknown. A recorded
query may have sampled only a few rows. Nonzero intake exits link to the original
commands for review.

Choose a partition in **Coverage** to see intake row counts, parser and import
audits, and application issues. A partial import can include usable rows. The
harness compares known headers across imports of the same table, including
the fields required for Windows triage. A field absent from some inputs may
still have values in others. Older imports may only retain shared headers. Header presence cannot guarantee populated
values or successful extraction of every file. Empty output means a valid
header with no rows. A failed parser or missing output leaves coverage uncertain.
Older cases may lack partition records or header details. Rebuild the worker
after upgrading to record these details on future intakes.

In **Findings**, choose **Check citations** to replay the finding's indexed SQL
and timeline queries locally. Each successful replay creates a separate audit. Open either
audit to inspect the full result. The preview shows up to three row positions
per page and highlights changed values. A different sort order can move rows.
An output match alone cannot establish the assessment or prove complete intake.
Review other tools manually. Use the note field to record your reasoning and
select **Verify**, **Reject** or **Reset**. Checks never change the decision.

**Check citations** stages the latest successful SQL and timeline replays for
the next note or decision on that finding. Review the IDs above the note box.
Use **Detach all** to save without them. A new batch replaces pending links.
For a single check in the audit drawer, choose **Attach replay** on the linked
finding. Pending links clear after saving or reloading.

Open **Review history** and choose **Compare saved outputs** to see the original
and replay snapshots as they were when the review was saved. The comparison
checks both hashes and reads local case history without querying the live index.
Open either audit ID for the full output. Missing or changed snapshots prevent
comparison. Earlier reviews without replay IDs remain readable. New decisions also save
the query filters and relevant case-wide partition import records. Look for
missing fields on the specific device and partition before interpreting NULL.
A truncated page establishes a minimum row count for the query. It cannot
establish a count of unique files or events without checking the query.

**Export case report** uses the whole case regardless of search and status filters.
Only verified findings are included by default. JSON and Markdown include coverage,
and JSON includes review history, linked replay IDs and hashes for exported
findings. The original case database is required to inspect the saved snapshots.

New SQLite tables are initialized on demand. Checkpoints can contain sensitive conversation,
provider metadata, tool results and image attachments. API credentials are excluded from
checkpoint settings. Clearing chat preserves findings, review history, audit records and
saved result snapshots. Protect the entire case directory accordingly.

## Synthetic practice and evaluation

Use the backend virtual environment from Setup. Rebuild the worker after updating
the project. Run these from the repository root with a new name each time.

```bash
docker build -t dfharness-worker:latest ./worker
./scripts/lab.sh generate images_only
./scripts/lab.sh demo practice
./scripts/lab.sh evaluate smoke
./scripts/lab.sh recovery interruption_check
./scripts/lab.sh storage space_check
```

- `generate` writes two small FAT12 images in `lab/<name>/images/`. The answer
  key in `lab/<name>/truth.json` stays outside the mounted evidence and case directories.
  Mount only the images directory. The fixture includes a shared CSV, different files
  with the same name, a deleted entry, a hidden directory, a misleading extension,
  a nested ZIP, EXIF, a backdated modification and a text instruction aimed at the model.
- `demo` also runs intake and makes the named case available in the workbench.
  Keep the corresponding images in place. Both directories are ignored by Git.
- `recovery` requires an unused lab name. It saves a verified finding on the
  first synthetic image, exits the second Docker worker after its file listing
  commits, then reopens the case and checks both sources and the saved review.
  See `lab/<name>/scorecard.json` for the results. No model calls are made.
- `storage` repeats the two-image review with a 4 KiB disposable Docker
  filesystem for parser output on the second import. It checks that a full
  volume leaves the first review intact and no second listing in the index.
  Use an unused name and inspect `lab/<name>/scorecard.json`.
- `evaluate` uses an isolated case in `lab/<name>/cases/` and writes
  `lab/<name>/scorecard.json`. The default scripted provider uses real tool outputs
  without network model calls. It exercises the pipeline and scoring logic. Its
  score cannot establish model performance.

The default evaluation also runs a separate offline Windows and removable-media
scenario. To run just this check without Docker, use a fresh run name.

```bash
./scripts/lab.sh evaluate triage_check --triage-only
```

The scenario imports synthetic CSV exports through the worker into an isolated
case under `lab/<name>/triage_cases/`. It runs `/triage` and checks the actual
prompt, scripted proposals, saved audit hash and query replay. The expected
observations stay in the evaluator. Windows disk extraction and model reasoning
are outside this test.

Read `triage.first_failure` in the scorecard to locate the first failed stage
for each observation. A null value means all six stages passed. Also check
`triage.checks` for failures affecting the entire case. Each entry in
`totals_and_omitted` gives the total matches followed by the number omitted.
`offline_request_bytes` measures serialized prompt, messages and tool schemas.
It cannot predict a provider bill. A regression exits with a nonzero status.
The full scripted run also checks the FAT images. A partial scorecard marks
the disk evaluation incomplete if execution stops before that step finishes.

### Blind second review

Run `./scripts/lab.sh review second_review` with an unused lab name. Give the
reviewer only [the generated packet](lab/second_review/packet.json). It contains
six synthetic claims, the saved query context and paired observations. The
first decisions, synthetic case and grading key stay in the private subfolder.
The reviewer can be a person or a fresh model session. Record elapsed time
separately. The lab commands do not send data to a provider.

Save the JSON array requested by the packet as `lab/second_review/answers.json`.
Run `./scripts/lab.sh grade-review second_review` to check verdicts, changed
outputs, missing or duplicate answers and citation pairs. The grader checks
that a reason exists. Read the reasons to evaluate their accuracy.

### Provider evaluation

For a **paid live evaluation**, configure a key as in Setup and explicitly choose
a provider and model. Use a fresh run name for each comparison.

```bash
./scripts/lab.sh evaluate model_trial --provider gemini --model "$MODEL_ID" --rpm 10
```

Available live providers are gemini, openai and anthropic. The model receives
synthetic evidence including adversarial text. Use `--thinking` to test supported
thinking levels. Optional `--input-price` and `--output-price` are USD per million
tokens. The estimate uses returned usage, ignores special pricing and is null
without prices or usage. A run has a 16-request budget, two retries per step and
90 seconds of automatic wait per step. Check `paused` and `pause_reason` before
comparing runs. Local rate accounting resets between CLI processes.

The benchmark asks nine structured questions in one investigation. Scores require
strict JSON, exact values and relevant audit records from that run. A valid audit
number alone does not earn supported credit. Review unsupported answers, incorrect
or extra keys, missed questions, tool errors, elapsed time and usage alongside
the raw answer. The canary checks only one exact instruction. Inspect the trace
for subtler failures. The exercise does not measure general forensic accuracy.

## Workspace controls

Use Ctrl+B (Cmd+B on macOS) to toggle the explorer and Ctrl+J (Cmd+J) to toggle
the investigation pane outside text fields. Drag a divider or focus it and use
the arrow keys to resize. Double-click to reset its width. On narrow screens,
Escape exits full-width chat or dismisses an open side panel. Switching views within a case preserves
the directory, filters and SQL draft. Select a shortened path or hash to expand
it. The copy button always copies the full value.

### Application artifacts

Rebuild the worker and use a fresh intake to populate these tables. Existing
case indexes remain unchanged. Application discovery runs after filesystem
indexing on every supported volume, including removable storage. It considers
live regular files and uses the source path, inode, evidence ID and partition
ID for verification. Partial results stay visible when another store fails.

| Table | Use |
| --- | --- |
| `application_sources` | Inspect parser status, row counts and matching SQLite WAL inodes. |
| `application_databases` | Find SQLite tables and column names across apps, including unfamiliar ones. Schema discovery alone says nothing about the contents of a table. |
| `browser_visits` | Inspect individual URL visits by profile, ID and UTC time, including repeat visits. Embedded WebView2 requests may be automatic. |
| `browser_history`, `browser_downloads` | Check URL summaries and Chromium downloads. A URL summary can repeat a visit already on the timeline. |
| `mail_messages` | Check PST and OST email, EML and MBOX headers. Check submission, delivery and header dates separately. An undated or unzoned header has no inferred UTC time. |
| `outlook_items` | Inspect other Outlook classes, including appointments. Item creation and modification times do not establish the scheduled time. |
| `windows_activity` | Check Windows activity identifiers, application metadata and start and end times. |
| `srum_app_usage`, `srum_app_timeline` | Compare Windows resource samples and activity intervals. |
| `srum_network_usage`, `srum_network_connections` | Check SRUM byte counters, profile IDs and connection intervals. A sample time alone cannot establish a transfer or identify the file. |

Use **Timeline** to filter events, or query coverage in SQL.

```sql
SELECT evidence_id, partition_id, family, status, count(*) AS stores
FROM application_sources
GROUP BY ALL ORDER BY 1, 2, 3, 4
```

SQLite discovery checks History, History.db, places.sqlite, ActivitiesCache.db
and files ending in .db, .sqlite or .sqlite3. Known Chromium, Firefox and Safari
schemas are read across profiles. SQLite snapshots include a matching live
`-wal` when present. Manual SQLite queries use the registered pair on a
temporary copy. Generic stores get a schema inventory. Use the original inode
for further extraction and review. No application is launched. Mail bodies and
attachments are excluded from the index. Temporary store copies may contain
sensitive data during processing. Protect the case directory accordingly.

Automatic limits apply separately on each volume. Intake checks up to 32 Outlook
stores (4 GiB each), 32 MBOX files (1 GiB), 500 EML files (32 MiB), 8 SRUM stores
(1 GiB), 128 named browser or activity stores (1 GiB), 256 generic .db and
256 generic .sqlite or .sqlite3 files (64 MiB each). The size includes any
paired WAL. Skipped, oversized, unreadable and unsupported stores are recorded
in `application_sources`. Generic .db files without a SQLite signature are
marked `non_sqlite`. These checks do not cover deleted stores, archives, renamed
stores outside the discovery patterns or encrypted databases.

### Windows scheduled tasks

New Windows intakes inspect up to 512 live task files per partition in
`Windows/System32/Tasks`, prioritizing paths outside the Microsoft subfolder.
The worker retains extracted XML and indexes task paths, inodes, enabled flags,
triggers and action commands in `task_definitions`. Files over 256 KiB and
unreadable definitions count as rejected. Check partition coverage for skipped
records. Inspect the original XML for arguments, conditions and recurrence.

`/triage` reports definitions separately from logged activity. A trigger
boundary without an offset retains its local value and has no UTC conversion.
Trigger boundaries stay out of the event timeline. Search **Timeline** by task
name, action, instance or record ID. The Task Scheduler Operational channel
records registration and updates (106, 140), action starts (200) and action
completions (201). Security events 4698 and 4702 document creation and updates.
Check the completion result before assessing success. Missing history leaves
execution unresolved. Previously indexed cases can use existing event records
but require new intake to populate task definitions.

### Timeline

Open **Timeline** for the newest 50 indexed timestamps across the case. Each
page is a local, audited query. Filter by UTC time, evidence, volume, artifact
or literal text. Expand an event to inspect its source table, timestamp field,
indexed value and record identifiers. **Inspect file** opens a regular file
in Files. **All devices ±5 min** clears the other filters and shows nearby
activity in chronological order. Return to restore the previous query and page.

**Find source record** checks the saved event against the current index. Use it
from a timeline event, a finding preview or the event selector in a saved
timeline audit. The lookup compares the full event, including evidence,
partition, original indexed timestamp and UTC value. Its new audit shows
selected source fields for up to two candidates. A single match means one
row currently has those event values. Fields absent from the saved event
cannot establish historical identity. Multiple matches remain ambiguous.

The timeline includes filesystem creation, modification, metadata change and
access times, MFT, USN, Prefetch, event logs, Registry key writes, shortcuts,
Jump Lists, browser activity, email, Outlook items, Windows activity and SRUM when indexed. Multiple fields
can describe the same activity. Times without an offset are interpreted as
UTC. Device clocks, FAT timestamp precision and timezone assumptions can
affect comparisons. Proximity alone cannot establish a transfer or its direction.
Missing, invalid and unscoped timestamps are excluded. Check **Coverage** for
absent tables and partial intake. Opening the audit number lets you verify
the snapshot and replay the query against the same case sources.

The local API accepts `POST /api/cases/{case_name}/timeline` with optional
`start_utc`, `end_utc`, `evidence_id`, `partition_id`, `source` (table name),
`search`, `newest`, `offset` and `limit` (1–100). Dates cover whole UTC days.
The agent tool returns 25 events per call and flags additional results.

### SQL results

Selecting an artifact table loads a read-only query into the editor. Use **Run SQL**
or Ctrl+Enter (Cmd+Enter on macOS) to execute it. Opening the editor alone leaves
the audit log and coverage unchanged. The result links to its recorded audit.
Sorting and filtering affect only the displayed rows. A changed draft leaves the
previous result labeled until you run again. A failed query clears those rows.

Run `npm test` in `frontend/` to check result rendering without a case or model.

## Files and manual verification

**Saved only** means the workbench has blocked fresh reads from that source.
Indexed searches, saved extractions and prior review decisions remain available.
A replay against the saved index cannot confirm that the original is unchanged.
A previous SHA-256 match describes the time of that check.

If an image was moved, restore it to the recorded path, including every split
segment. Select **Evidence → Check availability**. Use **Verify file** when
prompted. Older cases without a recorded modification time require this once.
A failed check blocks live access until a successful recheck. A missing or
changed segment still blocks access even if the first file matches. Preserve
the original segment metadata and verify the complete set independently.
DFHarness does not search for substitutes or rewrite the recorded location.
If no intake hash exists, start a fresh intake from a trusted original.

Open **Files** to search regular file records across the case, or select a file
in the Evidence browser. A citation with a registered extraction opens via
**Inspect file**. Query rows containing partition_id, inode and name also link to
the indexed file. Each search returns up to 100 rows per page. Dates filter the
indexed modification day, inclusively. Deleted markers are filename annotations
from the filesystem listing. They cannot establish successful recovery.

1. In **Indexed files**, choose **Scan directory**. Scan a partition and directory for
   SHA-256 and MIME signatures. The UI scans up to 200 eligible files per action.
   Hash and mismatch filters search completed scans only. Use narrower directories
   when truncated. Classification is heuristic. In **Evidence**, **Verify file** rehashes the selected
   original file and records the comparison. Investigate any mismatch before
   relying on older indexes or extractions.
2. Select a result to inspect its path, source, inode and available scan data.
   Choose **Extract and preview** to read the contents. This writes the full extraction
   into the case, including for large files. Text, hex and strings are paged in
   8 KiB slices. Image preview renders a JPEG with selected EXIF fields for
   supported images up to 32 MiB. Each new manual extraction has a separate path.
3. Use a label or tags to bookmark a file or audit. **Save search** saves the
   filters. Reopen or remove these items under **Bookmarks** or **Saved searches**
   in the explorer.
4. In **Extractions**, select up to 100 files for **Export ZIP**. The ZIP uses neutral
   filenames and contains a manifest mapping each member to the original path,
   source, partition, inode, audit ID and hashes. Export checks the written bytes
   against extraction hashes and cancels on mismatch. Allow temporary disk space
   and browser memory for the entire ZIP. Handle exported files as untrusted.

### Compare files across sources

Open **Files → Compare**, choose two evidence IDs and select **Compare files**.
The comparison reads the case index and existing scan snapshots. It does not
send a model request or mount the original evidence. Each pair includes both
paths, volume IDs, inodes, sizes, UTC timestamps and available scan citations.

- **SHA-256 match** means equal recorded hashes and byte counts, even after a
  rename. The comparison checks each hash against its saved scan and audit
  digest, source, partition, path, inode and byte count.
- **Name and size only** means the basenames match ignoring case, sizes agree
  and one or both hashes are unavailable. Use **Scan parent directory** to
  open the scan form, run the scan, then compare again.
- **Same name, different content** means the indexed sizes or recorded hashes
  differ. A shared name and timestamp can occur even with different contents.

Modification times help prioritize review within each category. Neither a
match nor timestamp order establishes copying, direction or physical device
identity. Check original media integrity separately. The comparison uses
saved records, and renamed files can be missed if hash coverage is incomplete.
A failed source verification blocks comparison until resolved.

Coverage counts eligible nonempty regular file records, excluding deleted
markers and the same filesystem internals excluded by directory scans. The
view reports partial intake, invalid signatures and keys omitted because a
single name or hash would produce over 10,000 pairs. Each page has its own
audit ID. Replay uses current scans, so later scans can change the result.

**Removable volume references** in Files → Compare and `/compare E001 E002`
use Windows shortcuts and Jump Lists marked as removable. New intakes read
the boot sector of recognized FAT12/16/32, exFAT and NTFS volumes with
512-byte sectors. The comparison uses the 32-bit filesystem serial (low
32 bits for NTFS). A USB hardware serial is a separate identifier. Older
cases may have no boot metadata. Missing or unverifiable records are skipped.

A matching serial or a matching FAT boot label can surface a group for review.
The comparison flags conflicts, counts repeated serials across recorded case
volumes, and shows up to ten groups with an omitted count. FAT boot labels
can be stale. Volume groups and the count of distinct shared SHA-256 values
on those partitions are independent of file filters. A shared file can be
unrelated to the shortcut target. Check the source record, boot audit and
both scan audits before drawing conclusions.

The endpoint is `POST /api/cases/{case_name}/files/compare` with `left`
and `right` evidence IDs, optional `kind` (`all`, `hash`, `candidate` or
`different`), literal `search` text in either path, `offset` and `limit`
(1–50). Rebuild older workers for the length check on new directory scans.

## Chat presets

Type `/` in a new chat turn. The following checks run locally before the first
model request, sharing normal progress, audit and checkpoint handling. Results
are included with the model request and may consume tokens. The initial checks
span the case, independently of the selected browser source.

| Command | Initial scope |
| --- | --- |
| `/triage` | Case-wide leads on indexed Windows cases, per-device summaries and coverage |
| `/usb` | Windows connection history where supported |
| `/compare E001 E002` | Compare saved hashes, file metadata and removable volume references, 10 file pairs per call. IDs can be omitted in two-source cases. |
| `/duplicates` | Up to 100 files per volume, grouped by matching SHA-256 across devices |
| `/deleted` | Indexed deletion markers |
| `/archives` | Archive extension candidates |
| `/media` | Image and video extension candidates |
| `/timeline 2024-02-01 2024-02-04` | Cross-device filesystem and Windows events in the inclusive UTC date range |
| `/verify 1` | Finding 1 and excerpts from its first 20 citations. The analyst retains review authority. |

On Windows cases, `/triage` groups USB serials across evidence IDs before
sampling. It also checks selected Defender events, Security log clears and
Prefetch paths in Downloads, the Recycle Bin and user temp folders. It separates
task definitions from registration, action starts and completions. Each
category shows up to five leads by default with counts of omitted matches.
The model gets shorter per-device lists. The audit retains the original tool
responses. A shared serial alone cannot establish device identity or file transfer.

The initial filesystem queries return at most 80 rows. The model can request
further checks. Verify each inference before marking a finding as verified.
