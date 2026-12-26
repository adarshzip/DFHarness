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

The image hash is the SHA-256 recorded at local intake. The trial checks it before reading and after normal completion. The journal can detect a changed listing against its stored hash. Anyone who can rewrite both can defeat that check. This experiment covers process failure on temporary storage. Host power loss, case database recovery and full imports remain untested here.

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
