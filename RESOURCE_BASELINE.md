# Phase 6 · Local intake and query measurements

One fresh case, three sequential imports, 19 EWF segments. Intake took **529.62 seconds** in total and left **3.04 GiB** of logical case files. This is a single-machine observation. Do not use it as an estimate for other images or a comparison with human investigation time.

## Intake

| Source | Stored GiB | Segments | Filesystem rows | Elapsed seconds | Peak container GiB | Cumulative case GiB | Coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| E001 · Windows | 18.43 | 5 | 486,942 | 213.61 | 4.12 | 1.33 | Partial |
| E002 · Removable | 31.78 | 8 | 199 | 18.44 | 4.04 | 1.33 | Ready |
| E003 · Windows | 20.16 | 6 | 552,556 | 297.57 | 4.04 | 3.04 | Partial |

Stored size sums the segment files. Volume size and bytes processed can differ considerably. E002 includes 136 records on an unlisted FAT32 volume. Both Windows sources returned a failed filesystem probe on a Microsoft reserved partition. E003 also had two unrecognized stores and one unsupported format. The parser failure and the inventory entry for that same failure account for two audit events. Three affected stores remain unresolved.

The extracted copies account for 1.80 GiB, parser outputs 0.98 GiB, DuckDB 263 MiB and SQLite 2.65 MiB. The largest observed case size was the final size. Two-second directory samples can miss temporary peaks and exclude Docker's own storage. Do not provision a drive based solely on these figures.

## Where intake spent time

| Audited operation | Calls | Total seconds |
| --- | ---: | ---: |
| Recursive filesystem listing | 8 | 76.72 |
| Individual directory listing | 117 | 146.14 |
| File extraction | 2,544 | 158.41 |

These are command durations within the elapsed times above. Other work includes hashing, discovery, parsing and indexing. All listed command argument sets were distinct within each source. Extraction includes temporary reads as well as registered copies.

Of the 117 directory listings, 12 ran before the relevant partition was indexed. All 105 later calls matched exactly one active directory record by evidence ID, partition ID and full inode identifier. They took 134.58 seconds, about 25% of total elapsed intake. This is time under investigation, **not a measured saving**. A directory record alone does not establish complete or equivalent child listings.

### Directory lookup experiment

**Decision** — Keep live directory reads. Two negative controls passed the proposed shortcut despite a missing or reordered child. A unique parent and a successful import do not establish complete, correctly ordered child records.

The lab reissued all 117 individual directory commands using the original worker image and read-only mounts. Every output hash matched its baseline audit. Twelve calls preceded their partition index and remained ineligible. The remaining 105 calls came from two Windows volumes. Direct conversion of index rows to ordered entries reproduced just six listings. The recursive index also contains NTFS filename metadata rows, and one stream appeared with a different entry type.

The experimental rule used the evidence ID, partition and full parent inode to build ordered child lists. It excluded NTFS attribute 48 metadata rows only when the filename marker agreed. It declined ambiguous or empty results, deletion markers, stream names, unexpected types and identifiers, and unsupported coverage. The rule was fixed using the first source before scoring the second. Neither the product nor its saved index was changed.

| Sample | Compared | Exact candidates | Live fallback |
| --- | ---: | ---: | ---: |
| First Windows volume, development | 56 | 51 | 5 |
| Second Windows volume, same rule | 49 | 40 | 9 |
| Additional directories across both volumes | 32 | 16 | 16 |

All 3,509 entries in the 91 eligible baseline calls matched in order, name, full inode, type and deletion flag. Reconstructed stdout also matched the saved SHA-256 on each of those 91 calls. For 926 saved extractions sharing partition, inode and basename with candidate children, local file hashes matched both the extraction register and original command audits. This overlap check does not demonstrate that a modified worker would select the same files.

The extra sample excluded original targets. On each volume, four directories per group were selected by sorting a digest of evidence ID and inode. The groups covered deleted entries, streams, large directories and small directories. All 630 returned entries in the 16 accepted listings agreed with the live parser. All 16 directories with deleted entries or streams fell back. No independent Windows installation was available. The removable volume had no eligible calls.

**Cost** — The 91 accepted calls took 114.81 seconds during baseline intake and 111.24 seconds when repeated. Building all directory lists and applying the rule took a median 0.60 and 0.68 seconds respectively over three local passes per partition. Peak host process RSS reached 524 MiB. The measurements exclude in-worker integration, validation and audit writes. They are not an end-to-end speedup.

**Failure tests** — Thirteen explicit ambiguity and coverage tests triggered fallback, including duplicate names, multiple parent paths and non-NTFS profiles. A two-child control with one missing row still looked valid. Reversing its rows was also accepted. The live reference exposed both errors. An original live-output digest is available retrospectively here, but would not exist on a new intake.

**Next experiment** — Test whether a single native filesystem session can enumerate multiple directories without changing their live semantics. Compare it against individual commands on separate images, including incomplete reads and duplicate or unusual names. Require equivalent ordering, selection, extraction hashes, cancellation and per-directory auditability. Retain the existing method if this cannot be demonstrated. The experimental scripts and private outputs are under the Git-ignored `lab/lookup_v1/` directory.

## Indexed work after intake

Each task ran in its own backend Python process on a disposable copy of the completed databases. First invocation and median of five subsequent calls are in milliseconds. OS caches were not flushed. Memory is peak host process RSS across all six calls, including imports. Browser, network and model time are excluded.

| Task | First ms | Median repeat ms | Peak MiB |
| --- | ---: | ---: | ---: |
| Case summary | 133 | 27 | 84 |
| Count filesystem entries by source and partition | 36 | 18 | 90 |
| File extension search, PDF | 67 | 57 | 210 |
| Newest 50 event log observations | 113 | 100 | 303 |
| Newest 50 observations across indexed timeline sources | 288 | 275 | 612 |

Repeated counts, search rows and timeline pages were stable. The summary check compared filesystem and source counts. The count query and both timeline queries also passed saved citation replay. These measurements cover one reader, one query shape per task and no concurrent intake.

## Checks and environment

- Apple M2 Pro, 12 CPU cores, 16 GiB host RAM. Docker 29.10.1 with about 7.65 GiB available to its VM. One network-isolated worker at a time with a five-CPU quota and 5 GiB memory limit. The container peak includes file cache. It is not a minimum RAM requirement.
- Local worker image ID starts with `469b16eabd44`. Host Python 3.14.6 and DuckDB 2.0.1. The elapsed clock includes container startup through exit, excluding initial segment discovery and post-run validation. No model requests.
- Registered segment metadata matched after intake. First-segment SHA-256 values agreed with the earlier case. No complete EWF chain verification was performed.
- SQLite integrity and foreign-key checks passed. Reconciled 461 CSV inputs and 2,381,141 indexed rows across 26 tables by source, partition and table. Application inventory counts reconciled. Bodyfile and filesystem counts agreed with the prior case by partition. Rechecked every registered extraction against its saved length and SHA-256, 1,959 in total. These checks establish internal consistency, not parser completeness.
- Local measurement scripts, logs and the fresh case are retained in the Git-ignored `lab/resources_v1/` directory. Keep this material private. Do not publish case files or raw logs. Repeat on different datasets and vary input size and record density separately before making performance claims.
