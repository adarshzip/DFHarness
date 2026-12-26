# Investigate a case

[Quick start](../README.md) · [Intake and recovery](intake.md) · [Artifact reference](artifacts.md)

**Selecting a device in Evidence changes the browser. SQL and chat still cover the whole case.** Include the evidence and partition IDs in queries and citations.

## Find a file

Use **Evidence** for a live directory listing. Use **Files** to search indexed regular files across devices, 100 rows at a time. Date filters apply to the indexed modification day. A deleted entry can survive after its contents have been overwritten.

### When a name is missing

Open **Files → Disk search**. Choose one device, a byte range and an exact, case-sensitive phrase. The default checks UTF-8, UTF-16LE and UTF-16BE together. Select a single encoding to narrow the search. Offsets start at zero on the logical disk, including for split EWF images.

Expand a hit to inspect the surrounding bytes. The text preview can replace unreadable characters. Use the hex and audit record to verify the match. A hit can come from a directory, a log or leftover content. It does not identify a file or prove deletion.

Each request searches up to 2 GiB and returns up to 32 hits. **More hits** continues within the selected range. **Search next range** overlaps by one byte less than the longest encoded term to catch matches across the boundary. Shorter matches can repeat there. Different encodings may also match overlapping bytes. Compare offsets before counting separate records. An incomplete read leaves a gap. The worker requires at least two 512-byte sectors and rejects a partial final sector.

### Query the index

In **SQL**, choose a table and run a read-only query with Ctrl+Enter or Cmd+Enter. For example, to find PDFs on the second device, run

```sql
SELECT evidence_id, partition_id, name, inode, size_bytes
FROM filesystem_entries
WHERE evidence_id = 'E002' AND name ILIKE '%.pdf'
ORDER BY partition_id, name, inode
```

Sorting and filtering in the results pane affect the displayed page. To search the full table, change the query. Open its audit number to see what actually ran.

## Compare two devices

**Files → Scan directory** hashes up to 200 eligible files per scan and checks their signatures. Narrow the directory if the scan is truncated. Hash, MIME and extension mismatch filters use completed scans only.

In **Files → Compare**, choose two evidence IDs. This view uses saved records. A failed source verification blocks comparison until resolved.

| Result | Follow-up |
| --- | --- |
| SHA-256 match | Check the byte counts and both scan audits. Renamed files can match. |
| Name and size only | A hash is missing. Choose **Scan parent directory** and compare again. |
| Same name, different content | Compare the sizes and hashes before assuming the files are related. |

Review coverage and omissions. Comparison excludes empty files, deletion markers and selected filesystem internals. A single name or hash producing more than 10,000 pairs is skipped. Later scans can change a replay.

**Removable volume references** compares Windows shortcuts and Jump Lists with boot metadata. A filesystem serial differs from a USB hardware serial. Check repeated serials, stale FAT labels and conflicting values before linking a volume. Shared files on those partitions may be unrelated to the shortcut.

## Check a timestamp

**Timeline** opens with the newest 50 observations. Expand an event to see its original field and identifiers. **All devices ±5 min** shows nearby activity across sources. **Find source record** compares the saved event with the current index and returns up to two candidates. Multiple matches leave the record ambiguous.

The timeline treats unzoned times as UTC. Verify the source clock, time zone and precision before ordering events. Several fields can describe the same action. Missing, invalid and unscoped times are omitted. New SQL queries also use UTC. Older audits may replay in the host time zone.

## Review a finding

1. **Coverage** shows what was indexed, skipped or partially imported for each partition. A missing field on one device can appear as a null in a combined table.
2. **Audit** shows the command, result and source. Check filters, errors and truncation. A page of ten rows cannot establish how many unique files exist.
3. In **Findings**, choose **Check citations** to rerun supported SQL and timeline queries. Check changed values and row order. After adding a device, run a new case-wide query. Other citations require manual inspection.
4. Check the decisive record independently when possible. A repeatable query can reproduce the same parsing error. Record your reasoning and choose **Verify**, **Reject** or **Reset**.

The next saved note or decision includes the staged replays. Use **Detach all** to omit them. **Review history → Compare saved outputs** reads the original and replay snapshots without rerunning the query.

## Export

**Export case report** covers the whole case, regardless of view filters. By default it includes verified findings. JSON retains review history and replay references. Keep the case database for the snapshots. Review paths, notes and extracted content before sharing.

To export individual files, choose **Extract and preview** first. This saves the entire file. Under **Extractions**, select up to 100 files and choose **Export ZIP**. The ZIP contains a manifest with original paths, identifiers and hashes. A hash mismatch cancels the export. Treat the files as untrusted.

## Keyboard shortcuts

Ctrl+B toggles the explorer. Ctrl+J toggles the investigation pane. Use Cmd on macOS. Focus a divider and use the arrow keys to resize, or double-click to reset. Select a shortened path or hash to expand it.
