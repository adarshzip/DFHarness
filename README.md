# DFHarness

Auditable, read-only Windows disk forensics harness built around The Sleuth Kit, `libewf`, and Eric Zimmerman's EZ Tools.

## Milestone 1 Architecture

- `worker/`: Network-isolated Linux container (`network_mode: none`) containing The Sleuth Kit, `ewf-tools`, .NET runtime, EZ Tools (`MFTECmd`, `RECmd`, `EvtxECmd`, `PECmd`, `LECmd`), and the `dfworker` Python package.
- Evidence is mounted read-only (`/evidence:ro`) inside the worker.
- Every tool execution is recorded in an append-only `audit_log` table in `case.sqlite` with UTC timestamps, exact command lines, exit codes, and SHA-256 hashes of outputs.
- Parsed artifacts are ingested into `artifacts.duckdb` for structured SQL querying.

## Usage (Milestone 1)

Build the worker image:

```bash
docker build -t dfharness-worker:latest ./worker
```

Run baseline intake on a `.dd`, `.raw`, or `.E01` disk image:

```bash
./scripts/run_intake.sh /path/to/image.E01 my_case_name
```

Inspect the resulting case summary or run a read-only SQL query against `artifacts.duckdb`:

```bash
docker run --rm --network none -v "$(pwd)/cases/my_case_name:/case" dfharness-worker:latest \
  python3 -m dfworker.cli summary --case-dir /case

docker run --rm --network none -v "$(pwd)/cases/my_case_name:/case" dfharness-worker:latest \
  python3 -m dfworker.cli query --case-dir /case --sql "SELECT * FROM filesystem_entries LIMIT 10"
```
