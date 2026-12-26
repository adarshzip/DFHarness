# Checking recovered files against NIST images

DFHarness recovered the exact bytes of six selected deleted files from four public images. The check used the sector locations in [NIST’s layout guide](https://cfreds-archive.nist.gov/dfr-images/setup-july-10-2012.pdf), pages 92–94, 185–188 and 244–245. It covers those files only. It cannot tell us how many other records the tool missed.

## Repeat a check

Download and decompress a [NIST DFR image](https://cfreds-archive.nist.gov/dfr-test-images.html). Keep its original filename. Import it, locate the deleted entry and extract it. Run this from the repository root with the path to the extracted file.

```bash
python3 scripts/check_nist.py dfr-02-ntfs.dd Bunda.txt /path/to/export
```

| Image | Original name | First sector of each extent | Bytes |
| --- | --- | --- | ---: |
| dfr-01-fat.dd | XBEID.TXT | 298 | 712 |
| dfr-01-fat.dd | Betelgeuse.txt | 17058 | 712 |
| dfr-01-fat.dd | Bellatrix.txt | 90243 | 712 |
| dfr-01-ntfs.dd | Bunda.txt | 107005 | 4296 |
| dfr-02-ntfs.dd | Bunda.txt | 109253 and 109269 | 8192 |
| dfr-01-xfat.dd | Betelgeuse.txt | 2392 | 4396 |

The [script](../scripts/check_nist.py) reads the image directly in 512-byte sectors. For the fragmented file it joins two 4,096-byte ranges. It compares every byte and reports a locally calculated SHA-256. Verify the source image separately.

All six entries were marked deleted and had the expected size. Five names matched exactly. FAT deletion removed the first character of `XBEID.TXT`, displayed as `_BEID.TXT`. The original name appears in the file content. The guide and volume label say FAT12 for that partition, while the boot sector and 16,216 data clusters indicate FAT16.

## What the shared reader can miss

Both readers use Sleuth Kit 4.11.1. Their root listings matched on all six volumes in two passes. Two altered copies of the FAT image show why agreement alone is insufficient.

- Truncating the image before the first root directory caused both readers to fail.
- Zeroing sectors 264–295 erased that directory. Both returned success with only virtual entries. A successful listing cannot establish that a file never existed.

In a disposable container, we stopped a child blocked on output inside the native listing call, once with SIGTERM and once with SIGKILL. A new session reproduced the original NTFS listing after each interruption.

On a full 4 KiB temporary filesystem, buffered output failed at flush. Unbuffered output silently returned zero bytes until we checked the stream error flag too. The corrected lab reader rejected both writes and read successfully once space was available. These tests did not cover production audit writes.

## Can a batch survive a crash?

The [lab journal](../scripts/reader_lab/journal.py) records each attempt before reading. It commits the raw listing, SHA-256, return code and timing together before continuing. A returned listing describes what the tool saw. It makes no claim about completeness.

We read three directories on the read-only NIST exFAT image. During the second result write we killed the process with uncommitted pages on disk. In a separate run we filled the audit filesystem. Both times the first result survived, the second had no committed outcome and the third was pending. Recovery preserved the interrupted attempt, retried the second directory and read the third. All three listings matched individual `fls` calls.

The image hash is the SHA-256 recorded at local intake. The trial checks it before reading and after normal completion. The journal can detect a changed listing against its stored hash. Anyone who can rewrite both can defeat that check. This experiment covers process failure on temporary storage. Host power loss remains untested.

### Repeat the recovery tests

Run from the repository root. The Docker trial requires the Linux worker with Sleuth Kit 4.11.1 and an unpacked `dfr-01-xfat.dd` under `lab/independent_v1/images/`. It fills only the disposable scratch mount.

```bash
backend/.venv/bin/python -m unittest discover -s scripts/reader_lab
docker run --rm --network none --read-only --memory=512m --cpus=2 \
  --tmpfs /tmp:rw,noexec,size=16m --tmpfs /scratch:rw,noexec,size=1m \
  --mount "type=bind,src=$PWD/lab/independent_v1/images,dst=/evidence,readonly" \
  --mount "type=bind,src=$PWD/scripts/reader_lab,dst=/trial,readonly" \
  dfharness-worker:latest python3 -B /trial/trial.py
```

## Interrupted case imports

We tested the second directory read during Windows intake twice. In one trial the worker died inside an audit insert. In the other, the private case volume filled before the insert. We preserved the SQLite files and opened copies through the backend twice.

Both cases reopened as partial. All 15 committed audit rows survived in each case. The first listing matched its hash. The second attempt had no result. Coverage now identifies the unfinished directory on the affected partition. The first version lost the storage diagnosis on reopening. With the job-specific recovery file, the full-disk case reported insufficient storage and the killed worker reported “Worker interrupted.” Both results survived a second reopen.

The file records a worker diagnosis. It cannot authenticate the case or establish why a worker disappeared without recording an error. These tests cover process termination and a full memory disk. They do not simulate a host losing power.

The [recovery check](../scripts/reader_lab/check_recovery.py) mounts the checkout’s worker code read-only over the Docker image. It needs an image with at least two individual NTFS directory reads early in intake. It uses a private 320 MiB memory disk and stores sensitive database snapshots and logs in a new folder. Keep that folder outside the active case library.

```bash
PYTHONPATH=backend backend/.venv/bin/python scripts/reader_lab/check_recovery.py \
  /path/to/windows.E01 lab/recovery-run
```

### Repeating a directory read

On NIST’s fragmented NTFS image, we forced an audit write to fail after the filesystem index was saved. Two live reads matched the earlier root listing. All 68 filesystem rows and the original attempts stayed unchanged. Intake rejected a second import of the same path. This checks live reads and duplicate import protection.

### Shared reader and fallback

The [offline comparison](../scripts/reader_lab/check_reads.py) imported NIST’s fragmented NTFS image through both readers. All 68 rows matched. The image exercised one native listing. An injected nonzero return preserved the failed listing and recorded the command retry separately. The case stayed partial.

The [lab supervisor](../scripts/reader_lab/supervisor.py) allows 120 seconds and 64 MiB per listing. These are experimental limits. The stall test uses one second. After sending part of a listing, a test child exited abruptly, timed out or received a cancellation through the supervisor. Each case retained one failed attempt, no listing and no retry. Killing the supervisor also stopped a blocked child in Linux.

Repeat with the pinned worker and an unpacked NIST image. The container runs offline and discards its cases on exit.

```bash
docker run --rm --network none --read-only --memory=2g \
  --tmpfs /case:rw,noexec,size=1g --tmpfs /tmp:rw,size=256m \
  --mount "type=bind,src=$PWD/lab/independent_v1/images/dfr-02-ntfs.dd,dst=/evidence/dfr-02-ntfs.dd,readonly" \
  --mount "type=bind,src=$PWD/scripts/reader_lab,dst=/trial,readonly" \
  --mount "type=bind,src=$PWD/worker/dfworker,dst=/opt/dfworker/dfworker,readonly" \
  dfharness-worker:latest python3 -B /trial/check_reads.py
```

### Interrupted indexing

We [stopped the worker](../worker/tests/test_index_interrupt.py) on either side of a DuckDB commit. Before commit, the previous schema and rows survived and a retry succeeded. After commit, a retry was rejected. Both tests preserved identical input rows and allowed a different partition to import the same data.

A [separate case test](../backend/tests/test_intake_recovery.py) stopped intake after DuckDB saved the rows but before SQLite recorded the import. Coverage flagged the missing record and linked to the original scan. Neither reopening nor a repeated import request changed the rows. These checks do not establish that an entire interrupted pipeline can resume safely.
