# What gets indexed

[Investigation guide](investigation.md) · [Intake and recovery](intake.md)

Start with **Coverage**. Check the partition that matters to your question. A table can exist because another device supplied it. A successful query with no matches tells you little about a source that failed to import.

## Filesystems and Windows

The worker lists FAT12, FAT16, FAT32, exFAT and NTFS volumes in `filesystem_entries`. Counts include filesystem internals and deleted entries. On NTFS, live SYSTEM and SOFTWARE hives under `Windows/System32/config` trigger additional Windows parsing. A damaged or unusual installation can receive filesystem indexing only.

| Question | Records to check | Caution |
| --- | --- | --- |
| Did a file change? | `mft_entries`, `usn_journal`, `recycle_bin_entries` | Compare the record and sequence number before joining by name. |
| Did a program run? | `prefetch_entries`, `prefetch_timeline`, event logs | An installation record alone cannot prove execution. |
| Was a removable volume referenced? | `lnk_entries`, `jumplist_entries`, Registry and SetupAPI | SetupAPI section times are local. Installation completion cannot establish removal. |
| Did a scheduled task succeed? | `task_definitions`, `evtx_records` | Compare configuration, registration, action start and completion result. |

**Check which file a timestamp describes.** In shortcut, Jump List and Prefetch output, `SourceCreated`, `SourceModified` and `SourceAccessed` can date the extracted copy. For the original file, look up its record in `filesystem_entries` or `mft_entries` on the same evidence and partition. Registry `PluginDetailFile` paths can also contain the parser run time.

Task intake checks up to 512 live definitions per partition under `Windows/System32/Tasks`, starting outside the Microsoft subtree. Files over 256 KiB and unreadable XML count as rejected. Inspect the original XML for arguments and conditions. Unzoned trigger boundaries retain local values and stay out of the timeline.

In Task Scheduler Operational, check 106 and 140 for registration and updates, 200 for action start and 201 for completion. Security events 4698 and 4702 document creation and updates.

## Application stores

Discovery runs on supported volumes, including removable media. To check actual coverage, run

```sql
SELECT evidence_id, partition_id, family, status, count(*) AS stores
FROM application_sources
GROUP BY ALL ORDER BY 1, 2, 3, 4
```

| Table | What to look for |
| --- | --- |
| `application_sources` | Original paths, parser outcomes, row counts and SQLite write-ahead log identifiers |
| `application_databases` | SQLite table and column names. Inspect the store before making claims about its contents. |
| `browser_visits` | Individual visits by profile and time. WebView activity can be automatic. |
| `browser_history`, `browser_downloads` | URL summaries and Chromium downloads. Avoid counting a summary as a second visit. |
| `mail_messages` | PST, OST, EML and MBOX metadata. Separate submission, delivery and header dates. Bodies and attachments are excluded. |
| `outlook_items` | Other Outlook items. Appointment creation time can differ from the scheduled time. |
| `windows_activity` | Application identifiers and start or end times |
| `srum_app_usage`, `srum_app_timeline` | Resource samples and activity intervals |
| `srum_network_usage`, `srum_network_connections` | Network counters and connections. These cannot identify a transferred file on their own. |

SQLite discovery looks for named browser and activity stores and files ending in `.db`, `.sqlite` or `.sqlite3`. A matching live `-wal` is included when available. Manual SQLite queries use a temporary copy of the registered pair.

### Limits per volume

| Family | Maximum stores | Size per store, including WAL |
| --- | ---: | ---: |
| Outlook | 32 | 4 GiB |
| MBOX | 32 | 1 GiB |
| EML | 500 | 32 MiB |
| SRUM | 8 | 1 GiB |
| Named browser or activity database | 128 | 1 GiB |
| Generic `.db` | 256 | 64 MiB |
| Generic `.sqlite` or `.sqlite3` | 256 | 64 MiB |

Discovery can miss deleted, archived, encrypted or renamed stores. Review skipped sources in `application_sources`. For parser output counts, filter **Audit** for `index_csv`.
