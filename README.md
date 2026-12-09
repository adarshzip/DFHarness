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

1. Optional: copy `.env.example` to `.env` and add your `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`:

```bash
cp .env.example .env
```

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
