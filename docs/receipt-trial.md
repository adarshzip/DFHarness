# What survived on the USB?

A dispatcher supplied four receipt names and reference numbers, plus the expected hash for one document. We asked the agent to establish quantity and status for each. It earned **2 of 4 decisions** under the criteria recorded before the run. This was one self-checked synthetic exercise.

| Receipt | What the agent found | What the evidence supports |
| --- | --- | --- |
| ORCHID | Correct quantity and status. Audits #9 and #15. | The extracted file matches the supplied SHA-256. It records 36 and HOLD. |
| CEDAR | Found the reference at byte 392701 but missed the quantity. Audit #20. | The next bytes read ` Qty 17`. The status is missing. The fragment does not establish which file contained it. |
| KITE | Reported no trace after UTF-8 searches. Audits #23 and #32. | A UTF-16LE path contains the filename at byte 912339. We have no receipt contents. |
| DUNE | Left the receipt unresolved. Audits #26 and #35. | Both the name stem and reference returned zero UTF-8 hits. We credited the unresolved decision. The phrase “absent from evidence” went beyond those checks. |

All cited searches ran. The agent distinguished the similar reference RC-741 from RC-714. It lacked an allocation check for the fragment and described it as unallocated. A separate read of both FAT copies confirmed that cluster 735 was free. The CEDAR substring at byte 9792 belongs to the directory entry for CEDARS.TXT.

## Repeat the exercise

From the repository root, generate a new packet in an unused directory.

```bash
PYTHONPATH=backend backend/.venv/bin/python -m app.lab_receipts lab/receipts
```

Import only `images/drive.img` into a fresh case. Ask the question in `question.txt`. Keep `scoring.txt` outside the case until the answer is final. Audit numbers vary across runs. The [fixture test](../backend/tests/test_lab_receipts.py) checks the root entry, reference hash, free clusters and byte offsets directly.

Gemini 3.5 Flash-Lite had seven tool rounds and one final response with text tools only. Intake took 1.7 seconds and chat took 64.6 seconds. Estimated cost was $0.020 before cache discounts for 51,170 input tokens and 1,858 other tokens. This exercise did not measure examiner time savings.

## After the trial

We replayed the eight terms on a separate case copy without the model. Each search checked three encodings in one pass. Direct reads matched every offset and surrounding byte. The decoded preview showed the missing quantity. KITE appeared at 912338 in UTF-16BE and one byte later in UTF-16LE. Those hits overlap the same path. We count one trace.

The original score stands. The replay checked what the tool returns, not what a model would conclude.
