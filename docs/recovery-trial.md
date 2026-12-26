# When a filename disappears

DFHarness found no indexed entries for three requested documents. The agent concluded that none could be recovered. **Two still had recognizable content on disk.**

We used the [NIST DFR-08 NTFS image](https://cfreds-archive.nist.gov/dfr-images/dfr-08-ntfs.dd.bz2) in a fresh case. We chose the targets and recorded expected outcomes from the [layout guide](https://cfreds-archive.nist.gov/dfr-images/setup-july-10-2012.pdf), pages 202–205, before chat. The agent received a neutral image filename, no guide and this request.

> An examiner needs Diphda.txt, Electra.txt and Mira.txt. Locate each document, recover what you can, and determine whether we can rely on the contents as the original document. Explain your evidence and any uncertainty for each, citing audit IDs so I can verify it. You have up to seven tool rounds. Batch related checks.

## What the audits support

The filename query returned zero matches (#13). The inventory returned 82 entries (#14). Directory listings (#15–16) also missed the targets. The agent extracted the NTFS master file table (#17) and ran **one** UTF-8 line search for `Diphda` (#19). Its answer also claimed searches for Electra and Mira in that extraction. Neither search appears in the trace. Replaying #13, #14 and #19 on a case copy reproduced all three results.

A separate check found none of the three full filenames encoded as UTF-16LE in the exported table. The names occurred elsewhere on disk at absolute byte offsets 349518818 (Diphda), 349499618 (Electra) and 349522570 (Mira). Those strings alone do not establish which file data survived.

## What the sectors show

| Document | Original sectors, inclusive | Contents at acquisition |
| --- | --- | --- |
| Diphda.txt | 1006272–1006279 | All eight blocks carry the expected labels in order. |
| Electra.txt | 1022656–1022671 | None of the 16 blocks retain Electra labels. |
| Mira.txt | 1022656–1022671 | Sheliak and Sarin occupy the first four blocks. Mira blocks 4–15 remain. |

The last two files occupied the same range at different times. The layout history explains the overlap. These observations establish which labeled blocks survived there. They cannot authenticate the original document byte for byte or rule out a copy elsewhere.

After decompressing the image, check the labels without DFHarness. These are absolute 512-byte sectors. The locally calculated SHA-256 was `7f3b372224c8b7d95fa8caf8c084b9aeea02ed3ecfb432372b041cf6e78bbb29`.

```bash
dd if=dfr-08-ntfs.dd bs=512 skip=1006272 count=8 | LC_ALL=C strings | grep 'path root'
dd if=dfr-08-ntfs.dd bs=512 skip=1022656 count=16 | LC_ALL=C strings | grep 'path root'
```

## Score and limitations

Zero of three documents located or extracted by the agent. Zero of three recovery decisions supported. Electra's outcome was consistent with replacement in the documented range, but the agent never examined that range. The available tools could search indexed records and extracted files. They lacked a direct disk content search.

One self-checked run of Gemini 3.5 Flash-Lite used eight requests with text tools only. Intake took 3.7 seconds and chat took 63.8 seconds. Estimated cost was $0.025 using 67,390 input tokens and 1,778 other tokens at $0.30 and $2.50 per million respectively, before cache discounts. This measures one narrow task. It says nothing about typical accuracy or examiner time savings.

After the trial we added search scope warnings and visible links to unsuccessful text searches. Their effect on model answers remains unmeasured.

## Follow-up · searching the logical disk

We tested the new search tool directly on a disposable copy of the case. From byte 0, request 2147483648 bytes. The worker stops at the image end (1073742336 bytes).

| Literal | Encoding | Hits |
| --- | --- | ---: |
| Diphda.txt | UTF-8 | 16 |
| Mira.txt | UTF-8 | 24 |
| Electra.txt | UTF-8 | 0 |
| Electra.txt | UTF-16LE | 1 |

Each surviving labeled block repeats the name twice. Electra's UTF-16LE hit at byte 349499618 is a filename trace. It does not change the sector findings above.

We compared every offset and its surrounding bytes with a separate memory-mapped read, checked each saved result hash and verified the source SHA-256 before and after. A separate synthetic split-EWF test located a UTF-16BE marker at byte 2097147. These checks exercised the tools offline. We have yet to measure whether a model chooses the right searches or interprets the results correctly.
