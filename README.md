# DFHarness

Auditable, read-only Windows disk forensics harness built around The Sleuth Kit, `libewf`, and Eric Zimmerman's EZ Tools.

## Architecture

- `worker/`: Network-isolated Linux container (`network_mode: none`) containing The Sleuth Kit, `ewf-tools`, .NET runtime, EZ Tools (`MFTECmd`, `RECmd`, `EvtxECmd`, `PECmd`, `LECmd`, `JLECmd`, `AmcacheParser`, `AppCompatCacheParser`), and the `dfworker` Python package.
- `backend/`: FastAPI server (`app/main.py`) exposing case management, read-only DuckDB queries, audited container bridges (`app/worker_bridge.py`), findings verification, reproducible report exports (`app/export/`), and a bounded forensic agent loop (`app/agent/`) supporting OpenAI, Anthropic, Gemini, and OpenAI-compatible endpoints.
- `frontend/`: React + TypeScript workbench (`Evidence`, `Artifacts (SQL)`, `Findings`, `Audit Log`, and live streaming `AgentPanel`).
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

- **Steer** attaches instructions to the next model request. A tool batch already requested
  can finish first. Late instructions are marked unapplied in the saved answer.
- **Queue** holds one follow-up in the current tab until successful completion. On a pause
  or failure it returns to the composer. Reloading the tab loses an unsent follow-up.
- **Pause** saves a resumable run. **Stop** closes it and preserves its completed trace.
  Waits are interruptible. In-flight SDK and worker calls can finish before the change takes effect.
- Reopen the case to resume with the original provider, endpoint, model and thinking level.
  Re-enter credentials if needed. The stored case ID, recorded image hash and case status
  must match. This check does not re-hash the disk. If interrupted during a tool with
  uncertain outcome, inspect the audit log, then **End incomplete run**. Automatic replay
  is blocked in that state.

### API capacity and budgets

Open the settings gear and expand **Rate limits & investigation budgets**. Enter the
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

Click an audit number in chat, findings or coverage to open the review drawer. Audit Log
also accepts any ID in the case, including records outside the latest 500. Supported local
queries and file checks can be re-run as human operations. Compare the new audit record
and output hash, examine the rows and limitations, then record a review decision and notes.
Matching hashes alone cannot verify an inference. Older citations can lack saved results.

Coverage lists index row counts, latest tracked SQL references and nonzero intake exits.
A reference can be a limited preview or preset query. Missing indexes and untracked sources
are not proof of absent evidence. JSON and Markdown reports include coverage. JSON also
includes review history for exported findings.

New SQLite tables are initialized on demand. Checkpoints can contain sensitive conversation,
provider metadata, tool results and image attachments. API credentials are excluded from
checkpoint settings. Clearing chat preserves findings, review history, audit records and
saved result snapshots. Protect the entire case directory accordingly.
