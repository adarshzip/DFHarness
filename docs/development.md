# Development and testing

[Quick start](../README.md) · [Roadmap](../ROADMAP.md)

Run commands from the repository root. The [launcher](../scripts/start.sh) creates the Python environment, installs frontend dependencies and starts both servers.

| Component | Responsibility |
| --- | --- |
| [React workbench](../frontend/src/App.tsx) | Vite on port 5173 proxies `/api` to the backend. |
| [FastAPI](../backend/app/main.py) | Case access, audits, provider requests and worker jobs. Open the [local API docs](http://127.0.0.1:8000/docs) for request schemas. |
| [Docker worker](../worker/dfworker/intake.py) | Reads mounted evidence with Sleuth Kit, libewf and artifact parsers. Writes only derived case data under `/case`. |

Cases default to `cases/<name>/`. `case.sqlite` holds evidence registrations, audits and decisions. `artifacts.duckdb` holds indexed records. Keep `parsed/` and `extracted/` with the databases. Use `DFHARNESS_CASES_DIR` to select another case root. Run one backend process per case root because job ownership and provider limits live in memory.

## Command line

```bash
docker build -t dfharness-worker:latest ./worker
./scripts/run_intake.sh "/path/to/desk.E01" example
./scripts/run_intake.sh "/path/to/usb.img" example --add --deep-scan
```

To start the workbench with a new image, run `./scripts/start.sh "/path/to/desk.E01" example` instead of importing it first. The intake API accepts `add`, `deep_scan`, `label`, `acquired_at` and `notes`.

To run the servers separately after setup, use two terminals.

```bash
(cd backend && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload)
```

```bash
(cd frontend && npm run dev)
```

## Tests

The combined suite runs worker subprocesses on the host. Make sure `7z` and `file` are on your PATH. If you use a SOCKS proxy, install its optional dependency with `backend/.venv/bin/python -m pip install socksio`.

```bash
PYTHONPATH="$PWD/worker:$PWD/backend" backend/.venv/bin/python -m pytest backend/tests worker/tests
(cd frontend && npm test && npm run build)
```

### Practice lab

Use a fresh name for each run. Outputs go to `lab/<name>/`. Use only the `images/` subfolder as evidence. Some exercises also generate private answer keys.

| Command | Purpose |
| --- | --- |
| `./scripts/lab.sh generate images_only` | Generate two FAT12 images without Docker. |
| `./scripts/lab.sh demo first_case` | Import a practice case into the workbench. Keep its images in place. |
| `./scripts/lab.sh evaluate smoke` | Run local CSV checks and Docker intake with scripted responses. |
| `./scripts/lab.sh evaluate triage_check --triage-only` | Check synthetic Windows exports through citation replay without Docker. |
| `./scripts/lab.sh recovery interrupted` | Exit a worker after the second listing commits and check the saved review. |
| `./scripts/lab.sh storage full_disk` | Fill a 4 KiB temporary parser volume inside Docker. |
| `./scripts/lab.sh scale device_count` | Measure sequential intake and queries for up to eight small images. |

Inspect `scorecard.json` after evaluation. `triage.first_failure` locates missing observations and `triage.checks` covers the whole case. The scripted run checks data handling and citations. It cannot score a model's judgment.

For a blind review, run `./scripts/lab.sh review second_review`. Give the reviewer only `lab/second_review/packet.json`. Save the returned JSON array beside it as `answers.json` and run `./scripts/lab.sh grade-review second_review`. Inspect the reasoning yourself. The grader checks verdicts, reported changes, citations and the presence of a reason.

### Paid model trial

Configure a [provider key](chat.md) and set `MODEL_ID` first. This sends synthetic case data, including adversarial text, to the selected provider.

```bash
./scripts/lab.sh evaluate model_trial --provider gemini --model "$MODEL_ID" --rpm 10
```

Providers are `gemini`, `openai` and `anthropic`. Optional `--input-price` and `--output-price` are USD per million tokens. The lab allows 16 requests, two retries per step and 90 seconds of automatic wait per step. Check `paused` and `pause_reason` before scoring. Inspect missed and unsupported answers as well as valid citations.

### Earlier evaluation results

The scripted disk exercise produced nine supported answers and 12 valid citations. The [triage regression tests](../backend/tests/test_lab_triage.py) check for dropped observations, false matches and replay drift. The interruption and disk-full drills passed eight and ten checks respectively.

On six repeated review examples, Gemini 3.5 Flash-Lite initially judged four correctly and linked no citation pairs correctly. Including query filters, paired citations and coverage limits brought both scores to six. Those development trials reused the same claims. We still need an unseen test. See the [review tests](../backend/tests/test_lab_review.py).

## API notes

Paths below follow `/api/cases/{case_name}/`.

- `POST timeline` accepts UTC boundaries, evidence ID, partition, source, search text and pagination. Pages contain up to 100 observations.
- `POST files/compare` takes `left` and `right` evidence IDs. Filter with `kind`, `search`, `offset` and `limit`, up to 50 pairs.
- `GET chat/checkpoint` returns the resumable run or null. Send its ID as `resume_id` with the original chat settings. Omitting limits preserves saved budgets.
- `GET export/json`, `export/markdown` and `export/reproduce` include verified findings by default. Add `?include_unverified=true` to include leads. Rejected findings stay excluded.

Review the reproduction script before running it. For multiple sources, mount the appropriate evidence read-only under `/evidence` and set `DFHARNESS_SOURCE` to its ID. Use `Case` for case-wide SQL. Internal operations appear as comments.
