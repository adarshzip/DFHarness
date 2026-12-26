# Performance measurements

On one laptop, DFHarness imported three segmented EWF images in **8 minutes 50 seconds**. The case occupied **3.04 GiB**. Both Windows imports had coverage gaps. The largest image was a USB drive. It had only 199 filesystem records and took the least time to index.

## Intake

| Source | Stored size | Filesystem rows | Time | Peak worker memory |
| --- | ---: | ---: | ---: | ---: |
| Windows A | 18.43 GiB | 486,942 | 214 s | 4.12 GiB |
| USB | 31.78 GiB | 199 | 18 s | 4.04 GiB |
| Windows B | 20.16 GiB | 552,556 | 298 s | 4.04 GiB |

The USB contained 136 records on an unlisted FAT32 volume. Both Windows sources failed a filesystem probe on a Microsoft reserved partition. Windows B also had three application stores the worker could not parse.

Of the final case, extracted files used 1.80 GiB, parser output 0.98 GiB, DuckDB 263 MiB and SQLite 2.65 MiB. Samples taken every two seconds can miss temporary files. Allow extra working space.

The integrity checks reconciled 461 CSV inputs with 2,381,141 rows across 26 tables. All 1,959 saved extractions matched their registered lengths and hashes. First-segment hashes and registered segment metadata agreed with prior records. This test did not verify the complete EWF chains.

## Where the time went

Filesystem walks took 76.72 seconds, individual directory listings 146.14 seconds and extraction commands 158.41 seconds. After indexing, the worker still made 105 directory calls taking 134.58 seconds. We tested two alternatives for those calls.

### Directory lookup experiment

Directly reconstructing listings from the index reproduced only 6 of 105. The index includes extra NTFS filename metadata, and directory stream types can differ.

A stricter rule reproduced 91 listings byte for byte and deferred 14 to live reads. It also accepted an incomplete listing after we deliberately removed a child. **We ruled out this shortcut.** A quick result could silently omit evidence.

### Shared live session

An experimental reader opened each filesystem once and called the same Sleuth Kit listing function for each directory. All 105 output hashes matched the original audits in three passes, including one in reverse order.

| Volume | Directories | Original individual calls | Shared session, median of three passes |
| --- | ---: | ---: | ---: |
| Windows A | 56 | 57.18 s | 1.13 s |
| Windows B | 49 | 77.41 s | 1.74 s |

Each session time includes opening and closing the image and filesystem, reading the directories and hashing their outputs. Container startup and writing production audit records are excluded. The original calls come from the earlier intake. Cache state was uncontrolled.

A separate check ran both methods back to back on 32 more directories from the same two volumes, including deleted entries and streams. Individual commands took 40.45 seconds combined. Shared sessions took 2.74 seconds. All outputs matched, as did two listings on a new synthetic FAT12 image.

A failed inode lookup left the next valid listing intact. [Follow-up tests](docs/validation.md) cover independent images, damaged directories, interrupted native calls and full temporary storage. **Production intake still uses individual commands.** The paired trial below measures a full Windows import.

The experiment used the Linux library interface for [Sleuth Kit 4.11.1](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.11.1/tsk/fs/tsk_fs.h) and the flags used by [fls](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.11.1/tools/fstools/fls.cpp). Local scripts and private results stay under `lab/resources_v1/`, `lab/lookup_v1/` and `lab/session_v1/`.

## Queries after intake

| Task | First call | Median of next five | Peak process memory |
| --- | ---: | ---: | ---: |
| Case summary | 133 ms | 27 ms | 84 MiB |
| Counts by device and partition | 36 ms | 18 ms | 90 MiB |
| PDF search | 67 ms | 57 ms | 210 MiB |
| Latest 50 event log entries | 113 ms | 100 ms | 303 MiB |
| Latest 50 timeline observations | 288 ms | 275 ms | 612 MiB |

Each task used a fresh backend process on disposable database copies. The count and timeline citations replayed successfully. Times exclude the browser and model calls.

### Paired Windows import

We imported Windows A twice into separate, empty cases. The control ran first. The [experimental worker](scripts/reader_lab/intake_trial.py) shared one open filesystem per NTFS partition for individual listings. Both used the same Docker image and resource limits.

| Measurement | Control | Shared reader |
| --- | ---: | ---: |
| Full import | 212.2 s | 149.9 s |
| 61 individual listings | 61.5 s | 1.9 s |
| Peak container memory | 4.12 GiB | 4.04 GiB |

The difference was 29% in this pair. Run order and filesystem caching could affect the result. The times exclude separate SHA-256 checks of all five EWF segments before and after each import. Every segment matched across checks. These checks establish consistency during the trial, not acquisition authenticity.

Both imports reported partial coverage and the same failed filesystem probe. All listing hashes and 759 extracted files matched. We rehashed the saved copies and compared 994,883 rows across 26 tables, including duplicate rows.

**Four tables differed.** The 98 Jump List, 42 shortcut and 266 Prefetch rows had source timestamps from their respective import windows. In 3,239 Registry rows the parser generated timestamped output paths. All remaining values matched. The [comparison script](scripts/reader_lab/compare.py) reports these differences and exits nonzero even when the other fields agree. See the [timestamp guidance](docs/artifacts.md#filesystems-and-windows).

A separate NIST NTFS trial raised an interruption before committing a listing. The audit recorded the error and both evidence and case stayed partial. An abrupt worker death during full intake still needs a separate recovery test.

## Test conditions

Apple M2 Pro, 12 CPU cores, 16 GiB RAM. Docker 29.10.1, worker image `469b16eabd44`, five CPUs and 5 GiB per container. Worker peak memory includes file cache. Host queries used Python 3.14.6 and DuckDB 2.0.1.

The intake clock ran from container launch through exit for each of three sequential imports. The 19 segments totalled 70.37 GiB on disk. Only one case was measured. These figures cannot predict concurrent performance or examiner time saved.
