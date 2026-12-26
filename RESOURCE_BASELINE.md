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

A failed inode lookup left the next valid listing intact. [Follow-up tests](docs/validation.md) cover independent images, damaged directories, interrupted native calls and full temporary storage. **Production intake still uses individual commands.** The paired trials below measure full Windows imports.

The experiment used the Linux library interface for [Sleuth Kit 4.11.1](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.11.1/tsk/fs/tsk_fs.h) and the flags used by [fls](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.11.1/tools/fstools/fls.cpp). Local scripts and private results stay under `lab/resources_v1/`, `lab/lookup_v1/` and `lab/session_v1/`.

## Paired Windows imports

We imported each image twice into fresh cases with the same Docker image and limits. The [experimental reader](scripts/reader_lab/intake_trial.py) kept one filesystem open per NTFS partition for individual directory listings. The control used individual commands.

| Source | First run | Control | Shared reader | Time saved | Peak memory, control / shared |
| --- | --- | ---: | ---: | ---: | ---: |
| Windows A | Control | 212.2 s | 149.9 s | 29% | 4.12 / 4.04 GiB |
| Windows B | Shared reader | 297.0 s | 215.8 s | 27% | 4.04 / 4.04 GiB |

The 61 individual listings on A took 61.5 s and 1.9 s respectively. The 54 on B took 82.7 s and 2.6 s. Cache state was uncontrolled. One pair per image gives no estimate of typical speedup.

All 11 EWF segments matched their SHA-256 checks before and after both runs. These checks were timed separately and establish consistency during testing. Across both pairs, every listing hash, all 2,544 extraction command hashes and all 1,959 saved files matched. Both paths reported partial coverage on each image.

**The raw results differed.** We compared 994,883 rows on A and 1,386,059 on B, including duplicates. Four tables differed on each image. Jump List, shortcut and Prefetch source timestamps fell within the respective import windows. Registry output paths included parser run times. All remaining fields matched. See the [timestamp guidance](docs/artifacts.md#filesystems-and-windows).

On B, one failed SQLite parser command used a different temporary path. Its input traced to the same inode and SHA-256. The other four failed commands matched. The [comparison script](scripts/reader_lab/compare.py) exits nonzero for raw differences so they remain visible for review.

## Queries after intake

| Task | First call | Median of next five | Peak process memory |
| --- | ---: | ---: | ---: |
| Case summary | 133 ms | 27 ms | 84 MiB |
| Counts by device and partition | 36 ms | 18 ms | 90 MiB |
| PDF search | 67 ms | 57 ms | 210 MiB |
| Latest 50 event log entries | 113 ms | 100 ms | 303 MiB |
| Latest 50 timeline observations | 288 ms | 275 ms | 612 MiB |

Each task used a fresh backend process on disposable database copies. The count and timeline citations replayed successfully. Times exclude the browser and model calls.

## Test conditions

Apple M2 Pro, 12 CPU cores, 16 GiB RAM. Docker 29.10.1, worker image `469b16eabd44`, five CPUs and 5 GiB per container. Worker peak memory includes file cache. Host queries used Python 3.14.6 and DuckDB 2.0.1.

We timed each import from container launch through exit. The original three-image case contained 19 segments totalling 70.37 GiB. The paired trials reused two of those images. These figures cannot predict concurrent performance or examiner time saved.
