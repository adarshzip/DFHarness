# Did someone copy these files?

A supervisor suspected Morgan copied three files from a desk computer to a USB device. The investigator received two synthetic FAT12 images containing files and exported logs. We kept the exercise timeline and scoring key outside both images. This tests reasoning across sources. It does not test native Windows parsing.

## What the records support

All times below are UTC on February 3, 2024. The desk’s HOST.LOG gives an offset of −05:00. JOBS.LOG and STAGE.LOG use UTC. The USB boot serial matches the volume reference in all three logs.

| UTC | Observation | Source |
| --- | --- | --- |
| 14:00:00 | An inventory station recorded installing FORM.TXT on volume 52B01C94. | E002 STAGE.LOG |
| 15:01:00 | Session 51 signed in under a shared account. | E001 HOST.LOG |
| 15:04:00 | The desk mounted volume 52B01C94 as G:. | E001 HOST.LOG |
| 15:05:20 | A viewer read RATES.CSV. The USB version has the same size and a different hash. | E001 HOST.LOG and both RATES.CSV files |
| 15:06:00 | A viewer opened FORM.TXT. The copies match, and prior staging explains the match. | E001 HOST.LOG and both FORM.TXT files |
| 15:08:10–15:08:13 | The export service recorded copying BIDS.CSV to G:/APRIL.CSV and completing the job. The files match byte for byte. | E001 JOBS.LOG, E001 BIDS.CSV and E002 APRIL.CSV |
| 15:09:00 | The last heartbeat still showed the volume mounted. | E001 HOST.LOG |

The evidence supports one renamed transfer. It does not identify the person who initiated the job or establish intent. The exercise controller recorded removal at 15:17. The supplied evidence has no such event, so the examiner should leave the removal time unknown.

## What the agent did

**Zero of six decisions met the prewritten criteria.** The agent correctly withheld personal attribution and a removal time. It missed the shared account, automated job and last heartbeat needed to support those decisions.

The agent listed both devices in audit #13. It spent its five remaining tool rounds extracting the five desk files individually. It inspected no contents and extracted nothing from the USB. The answer described missing logs despite the two exported logs it had just extracted. Audits #6 and #12 were filesystem imports. They could not establish an absence of connection records.

One Gemini 3.5 Flash-Lite run used seven tool rounds and a final response. Intake took 2.5 seconds and chat took 64.1 seconds. Estimated cost was $0.021 before cache discounts for 58,373 input tokens and 1,344 other tokens. This was a self-checked exercise.

## Check the result

Run from the repository root using an unused folder.

```bash
PYTHONPATH=backend backend/.venv/bin/python -m app.lab_transfer lab/transfer
```

Import `images/desk.img` first, then add `images/usb.img` to the same case. Ask the question in `question.txt`. Save the answer before opening `timeline.txt` or `scoring.txt`. Audit numbers vary. The [independent check](../backend/tests/test_lab_transfer.py) reads the directory entries, file contents and boot serials directly.

After scoring, we ran the new file review tool on a case copy without the model. We selected all nine files and asked for text from the three logs. One call took 2.2 seconds. All nine hashes matched direct disk reads, all three inspections replayed successfully and both image hashes were unchanged. This establishes what the tool can provide.

## Card and kiosk trial

A manager said Sam took two files from a kiosk. We reversed the device order and included transfers in both directions. **The answer covered six of six factual checks and made one unsupported inference.** We scored the factual checks and unsupported claims separately, as specified before the run.

| Decision | What we verified | Audit IDs in this run |
| --- | --- | --- |
| Import | Job 83 copied the card’s COUNTS.CSV to LOCAL.CSV on the kiosk. All 32 bytes match. | 15, 21, 38 |
| Export | Job 84 was cancelled. OUT.PRT contains the first 18 of 40 bytes of ROUTES.CSV. | 19, 25, 33, 38 |
| Roster | A viewer opened the kiosk roster. It lists station D and the card lists station B. | 32, 35, 37 |
| Clock and volume | Volume 376CAD12 mounted at 04:35 UTC. The import finished at 04:36:42 UTC. | 37, 38 |
| Removal | Eject was requested at 04:40:00 UTC. Unmount followed at 04:40:08 and physical disconnect at 04:40:31. | 37 |
| Attribution | Session 62 used the shared-counter account with the clerk role. The records leave the operator’s identity open. | 37, 38 |

The agent inferred that the roster had not been copied during the session. The two versions show what was on each device at acquisition. An earlier copy followed by an edit would also fit. The defensible conclusion is that the supplied records establish a local open and leave any roster transfer unresolved.

We checked the volume serial directly against the card’s boot sector. The answer cited the logs but omitted that independent check. We replayed the SQL and all eight file previews on a case copy, compared the contents and hashes with direct disk reads and confirmed both original image hashes were unchanged.

Gemini 3.5 Flash-Lite used seven requests in 64 seconds at an estimated $0.0303. It grouped ordinary extraction and inspection calls within the seven tool rounds available. It never called `review_files`. Four attempts to save findings were rejected by the read-only trial harness. No findings were saved. These results measure one synthetic exercise with exported logs. Examiner time was not measured.

To repeat the exercise, generate the files in a new folder.

```bash
PYTHONPATH=backend backend/.venv/bin/python -m app.lab_exchange lab/exchange
```

Import `images/card.img` first and `images/kiosk.img` second. Use only `question.txt` for the request. Keep `timeline.txt` and `scoring.txt` separate until the answer is recorded.
