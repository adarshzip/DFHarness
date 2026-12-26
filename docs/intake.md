# Intake and recovery

[Back to the workbench guide](../README.md)

## Add an image

Choose **New case** for the first image and **Add evidence** for each subsequent device. Intake runs one device at a time. Finish or end a paused investigation before adding another source.

Check the path, file size and segment order. The label defaults to the filename. Include a time zone if you enter an acquisition time. Labels, notes and acquisition times come from the examiner.

For split EWF, keep each set together in its own folder. Select the first `.E01`. DFHarness can map inconsistent download suffixes to sequential names inside Docker without renaming the originals. Check the mapping in **Image segments**. The intake hash covers only the selected file. Verify the complete set independently with `ewfverify`.

## Check what was indexed

Open **Evidence → Volumes**. **Sector ranges** gives exact inclusive bounds. Red indicates overlapping claims. Open the scan audit for skipped ranges, candidates and supporting commands.

| Scan | What it reads |
| --- | --- |
| Quick, default | Up to 2,049 sectors at each edge of the first 16 gaps |
| Deep | Gap interiors in 16 MiB chunks, up to 4,096 reads or 64 GiB per image |

Select **Deep scan** before intake if you suspect an unlisted volume. Both modes need a readable partition table and 512-byte sectors for gap discovery. The worker tests up to 32 FAT, exFAT or NTFS candidates. A candidate must fit the gap, pass `fsstat` and allow a root listing. An unlisted volume may have several explanations. Its presence alone cannot establish deliberate concealment.

A disk without a partition table can still open at sector zero after `mmls` fails. If intake is **Partial**, check the individual volume and its failed commands in **Audit**. A reserved partition and an unreadable application database affect different questions.

In **Coverage**, **Missing intake results** identifies a directory read or filesystem scan that started without a recorded outcome. Check the evidence ID, partition and UTC start time. A later live read gets a separate audit entry and leaves the original gap visible. Older imports without start records cannot show these gaps.

**Import unconfirmed** means the filesystem scan finished, but DFHarness has no matching record that indexing finished. Some rows may already be searchable. Open the scan audit and verify important results against the image.

## Recover a case

| What happened | What to do |
| --- | --- |
| Progress disappeared | Reopen the case using the same Docker context. **Hide progress** leaves the job running. If Docker is unreachable, restore the connection and check again. |
| You stopped intake or the worker exited | A running hash or parser may finish first. Reopening checks the job status. It does not restart parsing. |
| The source failed before a partition was recorded | Retry the image. If the failed source was registered, the retry gets a new evidence ID. |
| A partition was already recorded | Keep the partial results for review. A duplicate import of that path is blocked. Use a fresh case for a clean rerun. |
| The disk filled up | Free space outside the case on the affected host or worker volume, then reopen the case. Keep hidden files in the case folder until recovery finishes. |
| The source shows **Saved only** | Restore the original files to the recorded paths and choose **Check availability** or **Verify file** as prompted. |

During a workbench import the worker reserves a small file named `.storage-<job ID>`. If SQLite cannot save a storage error, the backend checks that file after the worker stops. Without a complete signal or saved error, **Worker interrupted** means the cause is unknown. Recovery preserves committed results. It does not resume the import.

The worker checks for 256 MiB free at startup and during intake, including every 32 MiB of streamed output. Large cases need more. See [measured disk usage](../RESOURCE_BASELINE.md).

## What a file check proves

Live reads check the registered path, size and modification time. New web and CLI imports also record the host change time. **Verify file** rereads the selected file and compares its SHA-256 with intake. Older cases without a recorded modification time require a successful check before browsing. Missing or changed segments still block live access even when the first file matches.

Saved indexes, extractions and reviews can remain accessible with the original disconnected. A replay checks saved data. To check the original, reconnect it. If there is no intake hash, start a fresh case from a trusted copy.

Cases created before multi-device support need a fresh intake. Rebuild the worker after updating DFHarness. Existing indexes do not acquire new parser results automatically.
