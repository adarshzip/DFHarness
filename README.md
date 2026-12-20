# DFHarness

Auditable, read-only multi-image disk forensics harness for Windows systems and generic storage built around The Sleuth Kit, `libewf`, and Eric Zimmerman's EZ Tools.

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
   After a backend restart, polling reconnects to registered jobs through the
   case database. Keep the same Docker context. If Docker confirms the worker
   has disappeared, polling marks the interrupted attempt failed or partial.
   Earlier progress lines are held in memory only. Rebuild the worker before
   using these controls with an updated backend.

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
   Verify the complete set independently with ewfverify. For single files the
   parent directory is mounted read-only.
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
  check the registered path and size before mounting. New split sets also
  check each segment’s size and modification time. They do not rehash each time.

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
{"limits":{"rpm":10,"tpm":0,"daily":0,"utilization":80,"requests":60,"tokens":0,"retries":5,"wait_seconds":300}}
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

**Export case report** uses the whole case regardless of search and status filters.
Only verified findings are included by default. JSON and Markdown include coverage,
and JSON includes review history for exported findings.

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
```

- `generate` writes two small FAT12 images in `lab/<name>/images/`. The answer
  key in `lab/<name>/truth.json` stays outside the mounted evidence and case directories.
  Mount only the images directory. The fixture includes a shared CSV, different files
  with the same name, a deleted entry, a hidden directory, a misleading extension,
  a nested ZIP, EXIF, a backdated modification and a text instruction aimed at the model.
- `demo` also runs intake and makes the named case available in the workbench.
  Keep the corresponding images in place. Both directories are ignored by Git.
- `evaluate` uses an isolated case in `lab/<name>/cases/` and writes
  `lab/<name>/scorecard.json`. The default scripted provider uses real tool outputs
  without network model calls. It exercises the pipeline and scoring logic. Its
  score cannot establish model performance.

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

### Timeline

Open **Timeline** for the newest 50 indexed timestamps across the case. Each
page is a local, audited query. Filter by UTC time, evidence, volume, artifact
or literal text. Expand an event to inspect its source table, timestamp field,
indexed value and record identifiers. **Inspect file** opens a regular file
in Files. **All devices ±5 min** clears the other filters and shows nearby
activity in chronological order. Return to restore the previous query and page.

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
| `/triage` | Per-device summaries and available Windows triage |
| `/usb` | Windows connection history where supported |
| `/compare E001 E002` | Compare saved hashes and metadata, 10 pairs per call. IDs can be omitted in two-source cases. |
| `/duplicates` | Up to 100 files per volume, grouped by matching SHA-256 across devices |
| `/deleted` | Indexed deletion markers |
| `/archives` | Archive extension candidates |
| `/media` | Image and video extension candidates |
| `/timeline 2024-02-01 2024-02-04` | Cross-device filesystem and Windows events in the inclusive UTC date range |
| `/verify 1` | Finding 1 and excerpts from its first 20 citations. The analyst retains review authority. |

The initial filesystem queries return at most 80 rows. The model can request
further checks. Verify each inference before marking a finding as verified.
