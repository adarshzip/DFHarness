"""Typed forensic tool schemas and execution dispatcher for the agent."""

from __future__ import annotations

from typing import Any

from app.agent.evidence import annotate
from app.agent import file_review
from app.case_store import CaseStore
from app.comparison import Comparison
from app.timeline import TimelineQuery, SOURCES
from app.worker_bridge import DiskSearch, WorkerBridge

AGENT_TOOLS: list[dict[str, Any]] = [
    file_review.TOOL,
    {
        "name": "read_result",
        "description": "Retrieve omitted evidence from this run without rerunning a tool. Use result_number from an omission notice. Path segments are keys or zero-based list indexes as strings. Page a list, text or object keys. Cite the source audit ID.",
        "parameters": {
            "type": "object",
            "properties": {
                "result_number": {"type": "integer"},
                "path": {"type": "array", "items": {"type": "string"}},
                "offset": {"type": "integer"},
                "limit": {
                    "type": "integer",
                    "description": "1 to 25 items or up to 2000 text characters",
                },
            },
            "required": ["result_number"],
        },
    },
    {
        "name": "get_case_summary",
        "description": (
            "Return case metadata, image SHA-256, discovered partitions, row counts per "
            "DuckDB artifact table, available SQL columns, and counts of extracted files, audit records, and findings."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "compare_files",
        "description": "Compare two evidence IDs using existing directory scan hashes and indexed metadata. Returns 10 pairs per page and volume_links comparing removable LNK/Jump List serials with boot metadata independently of file filters. Check coverage and skipped keys. Candidate means same basename and size with missing hashes. Equal hashes do not establish transfer direction.",
        "parameters": {
            "type": "object",
            "properties": {
                "left": {"type": "string"},
                "right": {"type": "string"},
                "kind": {"type": "string", "enum": ["all", "hash", "candidate", "different"]},
                "search": {"type": "string", "description": "Literal substring in either path"},
                "offset": {"type": "integer"},
            },
            "required": ["left", "right"],
        },
    },
    {
        "name": "case_timeline",
        "description": "Merge indexed filesystem and Windows timestamps across devices in UTC. Dates include the whole day. Filter or page through truncated results. Similar times alone do not establish transfer.",
        "parameters": {"type": "object", "properties": {
            "start_utc": {"type": "string", "description": "ISO date or timestamp"},
            "end_utc": {"type": "string", "description": "ISO date or timestamp"},
            "evidence_id": {"type": "string"},
            "partition_id": {"type": "integer"},
            "search": {"type": "string"},
            "source": {"type": "string", "enum": list(SOURCES)},
            "offset": {"type": "integer"},
            "newest": {"type": "boolean"},
        }},
    },
    {
        "name": "get_case_leads",
        "description": (
            "Case-wide triage before sampling. Compare USB serials across indexed sources, "
            "review scheduled tasks, action events, security changes and selected execution paths. Verify leads with source records."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Rows per category, 1 to 50. Default 5.",
                }
            },
        },
    },
    {
        "name": "get_triage_overview",
        "description": (
            "Return volume counts and available Windows triage records for one source: "
            "root-level directories with creation timestamps, user profiles, top 25 most "
            "recent Prefetch executions (LastRun DESC), Registry Uninstall software entries, "
            "USBSTOR devices, SRUM network usage, and recent Jump List, Shellbag, and LNK entries."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "summarize_directory_tree",
        "description": (
            "Group non-directory MFT file counts, byte totals, and timestamp bounds by ParentPath "
            "under a directory prefix (for example '/Program Files (x68)/' or 'Users\\craig'). "
            "Use this to enumerate all sibling subfolders in an anomalous or target tree before summarizing."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path_prefix": {
                    "type": "string",
                    "description": "Directory path prefix inside the volume (supports forward or backslashes).",
                },
                "max_folders": {
                    "type": "integer",
                    "description": "Maximum folder groups to return (1-500, default 100).",
                },
            },
            "required": ["path_prefix"],
        },
    },
    {
        "name": "find_app_artifacts",
        "description": (
            "Locate an application's logs, databases, config files, folder layout, Prefetch runs, "
            "Registry entries, EVTX, indexed SQLite schemas, Windows activity and SRUM records."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "app_name": {
                    "type": "string",
                    "description": "Application name substring to search (for example TeamViewer, Discord, OneDrive).",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum rows per artifact source (1-200, default 50).",
                },
            },
            "required": ["app_name"],
        },
    },
    {
        "name": "correlate_time_window",
        "description": (
            "Build a multi-source UTC timeline slice across usn_journal, mft_entries, prefetch_timeline, "
            "evtx_records, lnk_entries, jumplist_entries, browser visits and downloads, email, Windows activity and SRUM."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "start_utc": {
                    "type": "string",
                    "description": "Window start in ISO-8601 UTC (for example 2023-08-18T03:00:00Z).",
                },
                "end_utc": {
                    "type": "string",
                    "description": "Window end in ISO-8601 UTC (for example 2023-08-18T04:15:00Z).",
                },
                "limit_per_source": {
                    "type": "integer",
                    "description": "Maximum rows returned per artifact table (1-200, default 50).",
                },
            },
            "required": ["start_utc", "end_utc"],
        },
    },
    {
        "name": "find_files_by_category",
        "description": (
            "Group files across the entire volume by ParentPath for a category (images, archives, "
            "documents, executables, torrents, or databases) to spot clusters outside normal user folders."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["images", "archives", "documents", "executables", "torrents", "databases"],
                    "description": "File category to aggregate by ParentPath.",
                },
                "exclude_system_paths": {
                    "type": "boolean",
                    "description": "Exclude Windows\\WinSxS and Windows\\System32 noise (default false).",
                },
                "max_folders": {
                    "type": "integer",
                    "description": "Maximum ParentPath groups to return (1-500, default 100).",
                },
            },
            "required": ["category"],
        },
    },
    {
        "name": "get_usb_history",
        "description": (
            "Consolidate USBSTOR and MountedDevices Registry keys, removable-drive LNK and Jump List "
            "entries, partition events, SetupAPI installation intervals and log locations."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum rows per USB artifact source (1-200, default 50).",
                },
            },
        },
    },
    {
        "name": "get_network_and_transfer_summary",
        "description": (
            "Consolidate SRUM network usage, SRUM network connections, Windows Firewall rules, "
            "RDP/SMB logon and session Event IDs, and browser downloads."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum rows per network/transfer source (1-200, default 50).",
                },
            },
        },
    },
    {
        "name": "query_artifacts",
        "description": (
            "Run a read-only DuckDB query. Use the exact column names in get_case_summary "
            "artifact_columns. Use DESCRIBE <table> for types. Include evidence_id and "
            "partition_id when available. SQL queries span the entire case. Use a stable outer ORDER BY "
            "with unique tie breakers, no SQL LIMIT/OFFSET. Repeat the same SQL with next_offset as offset for more database rows."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "Single read-only SQL SELECT/WITH/DESCRIBE/SHOW query.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum rows to return (1-1000, default 100).",
                },
                "offset": {"type": "integer", "description": "Skip 0-100000 ordered rows. Default 0."},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "list_directory",
        "description": "List directory entries on a partition using The Sleuth Kit fls.",
        "parameters": {
            "type": "object",
            "properties": {
                "partition_id": {"type": "integer", "description": "Partition ID from get_case_summary."},
                "inode": {"type": "string", "description": "Optional directory inode. Omit for root directory."},
            },
            "required": ["partition_id"],
        },
    },
    {
        "name": "get_inode_metadata",
        "description": "Inspect inode metadata via TSK istat, including $STANDARD_INFORMATION and $FILE_NAME timestamps and data runs.",
        "parameters": {
            "type": "object",
            "properties": {
                "partition_id": {"type": "integer", "description": "Partition ID from get_case_summary."},
                "inode": {"type": "string", "description": "Inode or MFT entry/attribute identifier."},
            },
            "required": ["partition_id", "inode"],
        },
    },
    {
        "name": "extract_file",
        "description": "Extract a file or stream from the disk image via TSK icat, compute MD5, SHA-1, and SHA-256 hashes, and register it for inspection.",
        "parameters": {
            "type": "object",
            "properties": {
                "partition_id": {"type": "integer", "description": "Partition ID from get_case_summary."},
                "inode": {"type": "string", "description": "Inode or MFT entry/attribute identifier."},
                "original_path": {"type": "string", "description": "Original path in the image for record-keeping."},
            },
            "required": ["partition_id", "inode"],
        },
    },
    {
        "name": "hash_and_identify_directory",
        "description": (
            "Stream indexed regular files excluding deleted entries and filesystem metadata under a filesystem path prefix via TSK icat in one audited step, "
            "computing MD5, SHA-1, and SHA-256 hashes, detecting real MIME types from magic bytes, "
            "flagging extension mismatches (spoofed extensions), and grouping duplicate hashes across subfolders."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "partition_id": {
                    "type": "integer",
                    "description": "Partition ID from get_case_summary.",
                },
                "path_prefix": {
                    "type": "string",
                    "description": "Directory path prefix inside the volume (for example '/Program Files (x68)/').",
                },
                "max_files": {
                    "type": "integer",
                    "description": "Maximum files to stream and hash (1-500, default 200).",
                },
            },
            "required": ["partition_id", "path_prefix"],
        },
    },
    {
        "name": "inspect_archive",
        "description": (
            "Inspect an extracted archive (.7z, .zip, .rar, .tar) inside the worker container, "
            "listing member paths, sizes, timestamps, magic-byte MIME types, extension mismatches, "
            "and MD5/SHA-1/SHA-256 hashes. Optionally extract specific members into extracted_files for visual review."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "extracted_file_id": {
                    "type": "integer",
                    "description": "ID of the extracted archive file from extract_file or list_extracted_files.",
                },
                "extract_members": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of relative member_path strings from the archive to extract and register.",
                },
                "max_members": {
                    "type": "integer",
                    "description": "Maximum archive members to hash and list (1-500, default 200).",
                },
            },
            "required": ["extracted_file_id"],
        },
    },
    {
        "name": "list_extracted_files",
        "description": "List all files extracted during intake or ad-hoc extraction, including extracted_file_id and relative paths for Registry hives.",
        "parameters": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "inspect_extracted_file",
        "description": "Read a bounded slice of an extracted file in text, hex, or strings mode.",
        "parameters": {
            "type": "object",
            "properties": {
                "extracted_file_id": {"type": "integer", "description": "ID from extract_file or list_extracted_files."},
                "mode": {
                    "type": "string",
                    "enum": ["text", "hex", "strings"],
                    "description": "Inspection mode (default text).",
                },
                "offset": {"type": "integer", "description": "Byte offset to start reading from (default 0)."},
                "length": {"type": "integer", "description": "Number of bytes to read (1-65536, default 4096)."},
            },
            "required": ["extracted_file_id"],
        },
    },
    {
        "name": "search_disk",
        "description": (
            "Search an exact case-sensitive literal in one logical disk, including unallocated "
            "space. Use for missing files or content beyond the index. Absolute byte start, "
            "length up to 2147483648 bytes, clipped to EOF. Omit encoding to check UTF-8 and both UTF-16 byte orders in one pass. "
            "Up to 32 hits with untrusted decoded context and exact hex. Resume at next_offset within end. "
            "Cite audit ID, encoding, range, errors and offsets. A hit alone cannot identify a file."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "evidence_id": {"type": "string"},
                "term": {"type": "string", "description": "Literal text, 1 to 128 characters."},
                "encoding": {"type": "string", "enum": ["common", "utf-8", "utf-16le", "utf-16be"]},
                "start": {"type": "integer"},
                "length": {"type": "integer"},
            },
            "required": ["evidence_id", "term", "start", "length"],
        },
    },
    {
        "name": "search_extracted_file",
        "description": (
            "Search UTF-8 text lines in one extraction. This can miss binary and UTF-16 records. Return matching "
            "line numbers and surrounding context lines. Use this instead of paging byte slices "
            "on large logs such as TeamViewer logs or setupapi.dev.log."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "extracted_file_id": {
                    "type": "integer",
                    "description": "ID from extract_file or list_extracted_files.",
                },
                "pattern": {
                    "type": "string",
                    "description": "Substring or regular expression to search for.",
                },
                "regex": {
                    "type": "boolean",
                    "description": "Interpret pattern as a Python regular expression (default false).",
                },
                "case_sensitive": {
                    "type": "boolean",
                    "description": "Match case sensitively (default false).",
                },
                "context_lines": {
                    "type": "integer",
                    "description": "Number of before/after context lines per match (0-10, default 2).",
                },
                "max_matches": {
                    "type": "integer",
                    "description": "Maximum matching lines to return (1-200, default 50).",
                },
            },
            "required": ["extracted_file_id", "pattern"],
        },
    },
    {
        "name": "inspect_extracted_image",
        "description": (
            "Visually inspect an extracted image file (.jpg, .png, .gif, .webp, .bmp). "
            "Validates and attaches a resized JPEG image to the conversation for visual review."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "extracted_file_id": {
                    "type": "integer",
                    "description": "ID from extract_file or list_extracted_files.",
                },
            },
            "required": ["extracted_file_id"],
        },
    },
    {
        "name": "query_extracted_sqlite",
        "description": (
            "Run a read-only SQL query against any extracted SQLite database file (for example "
            "third-party app databases, Teams/Discord/OneDrive/Google Drive stores, or browser "
            "databases). Use SELECT name FROM sqlite_master WHERE type='table' to list tables first."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "extracted_file_id": {
                    "type": "integer",
                    "description": "ID from extract_file or list_extracted_files.",
                },
                "sql": {
                    "type": "string",
                    "description": "Single read-only SQL SELECT/WITH/PRAGMA/EXPLAIN query.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum rows to return (1-1000, default 100).",
                },
            },
            "required": ["extracted_file_id", "sql"],
        },
    },
    {
        "name": "query_registry_key",
        "description": "Run a targeted RECmd lookup for a specific key path on an extracted Windows Registry hive.",
        "parameters": {
            "type": "object",
            "properties": {
                "hive_rel_path": {
                    "type": "string",
                    "description": "Relative path under extracted/ (for example p1/registry/system_SYSTEM), from list_extracted_files.",
                },
                "key_path": {"type": "string", "description": "Registry key path to query inside the hive."},
            },
            "required": ["hive_rel_path", "key_path"],
        },
    },
    {
        "name": "create_finding",
        "description": "Record an unverified investigative lead in the case Findings Ledger with supporting audit_ids and artifact references.",
        "parameters": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Short descriptive title for the lead."},
                "observation": {"type": "string", "description": "Exact artifact observations with UTC timestamps and sources."},
                "assessment": {"type": "string", "description": "Conservative forensic assessment separated from observation."},
                "artifact_ref": {
                    "type": "object",
                    "description": "Structured reference identifying the supporting artifact.",
                    "properties": {
                        "table": {"type": "string", "description": "DuckDB table name, if applicable."},
                        "evidence_id": {"type": "string", "description": "Evidence ID, e.g. E001."},
                        "partition_id": {"type": "integer", "description": "Partition ID."},
                        "inode": {"type": "string", "description": "TSK inode or MFT attribute ID."},
                        "mft_entry": {"type": "string", "description": "NTFS MFT entry or sequence number."},
                        "registry_key": {"type": "string", "description": "Windows Registry hive and key path."},
                        "event_record_id": {"type": "string", "description": "EVTX record number and Event ID."},
                        "extracted_file_id": {"type": "integer", "description": "Extracted file ID."},
                        "path": {"type": "string", "description": "Filesystem path inside the image."},
                        "notes": {"type": "string", "description": "Additional structured reference details."},
                    },
                },
                "audit_ids": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "List of audit_log IDs that produced the supporting evidence.",
                },
            },
            "required": ["title", "observation", "assessment", "artifact_ref", "audit_ids"],
        },
    },
]


PRESETS = {
    "get_triage_overview",
    "summarize_directory_tree",
    "find_app_artifacts",
    "correlate_time_window",
    "find_files_by_category",
    "get_usb_history",
    "get_network_and_transfer_summary",
}
for tool in AGENT_TOOLS:
    if tool["name"] in PRESETS:
        tool["parameters"]["properties"]["evidence_id"] = {
            "type": "string",
            "description": "Source from get_case_summary, e.g. E001. Required for multi-image cases.",
        }


class AgentToolkit:
    """Executes typed agent tools against CaseStore and WorkerBridge."""

    def __init__(self, case_name: str, store: CaseStore, bridge: WorkerBridge) -> None:
        self.case_name = case_name
        self.store = store
        self.bridge = bridge
        self.interrupted = lambda: False

    def execute(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "review_finding":
            from app.review import audit_detail

            finding = next(
                f
                for f in self.store.list_findings(self.case_name)
                if f["id"] == arguments["finding_id"]
            )
            records = []
            for aid in finding["audit_ids"][:20]:
                detail = audit_detail(self.store, self.case_name, aid)
                records.append(
                    dict(
                        audit_id=aid,
                        source=detail["entry"]["evidence_id"],
                        tool=detail["entry"]["tool_name"],
                        hash_matches=detail["hash_matches"],
                        excerpt=str(detail["result"])[:1500],
                    )
                )
            return dict(
                finding={k: v for k, v in finding.items() if k != "reviews"},
                citations=records,
                omitted=max(0, len(finding["audit_ids"]) - 20),
            )
        if name == "compare_files":
            query = Comparison(**{**arguments, "limit": 10})
            return self.store.compare_files(self.case_name, **query.model_dump())
        if name == "get_case_leads":
            return self.store.get_case_leads(
                self.case_name, limit=int(arguments.get("limit", 5))
            )
        if name == "case_timeline":
            query = TimelineQuery(**{**arguments, "limit": 25})
            page = self.store.case_timeline(self.case_name, **query.model_dump())
            return annotate(self.store, self.case_name, page, query)
        if name == "get_case_summary":
            summary = self.store.get_case_summary(self.case_name)
            if summary.get("artifact_tables"):
                summary["artifact_columns"] = self.store.artifact_columns(self.case_name)
            for source in summary["evidence"]:
                source.pop("host_path", None)
                source["segment_count"] = len(source.pop("segments", [])) or 1
                if scan := source.get("volume_scan"):
                    scan.pop("gap_windows", None)
                    scan.pop("gap_ranges", None)
                source.pop("notes", None)
                source.pop("intake_errors", None)
            return summary

        if name in PRESETS:
            scoped = self.store.scoped(self.case_name, arguments.get("evidence_id"))
            result = self._preset(scoped, name, arguments)
            return {**result, "evidence_id": scoped.evidence_id}

        if name == "query_artifacts":
            page = self.store.query_artifacts(
                self.case_name,
                sql=arguments["sql"],
                limit=int(arguments.get("limit", 100)),
                offset=arguments.get("offset", 0),
                initiator="agent",
            )
            return annotate(self.store, self.case_name, page)

        if name == "review_files":
            return file_review.review_files(
                self.store, self.bridge, self.case_name, arguments, self.interrupted
            )

        if name == "search_disk":
            return self.bridge.search_disk(
                self.case_name, DiskSearch.model_validate({"encoding": "common", **arguments}), initiator="agent"
            )

        if name == "list_directory":
            return self.bridge.run_list_dir(
                self.case_name,
                partition_id=int(arguments["partition_id"]),
                inode=arguments.get("inode"),
                initiator="agent",
            )

        if name == "get_inode_metadata":
            return self.bridge.run_istat(
                self.case_name,
                partition_id=int(arguments["partition_id"]),
                inode=str(arguments["inode"]),
                initiator="agent",
            )

        if name == "extract_file":
            return self.bridge.run_extract(
                self.case_name,
                partition_id=int(arguments["partition_id"]),
                inode=str(arguments["inode"]),
                original_path=arguments.get("original_path"),
                initiator="agent",
            )

        if name == "hash_and_identify_directory":
            return self.bridge.run_hash_directory(
                self.case_name,
                partition_id=int(arguments["partition_id"]),
                path_prefix=str(arguments["path_prefix"]),
                max_files=int(arguments.get("max_files", 200)),
                initiator="agent",
            )

        if name == "inspect_archive":
            raw_members = arguments.get("extract_members")
            members = [str(m) for m in raw_members] if isinstance(raw_members, list) else None
            return self.bridge.run_inspect_archive(
                self.case_name,
                extracted_file_id=int(arguments["extracted_file_id"]),
                extract_members=members,
                max_members=int(arguments.get("max_members", 200)),
                initiator="agent",
            )

        if name == "list_extracted_files":
            return {"files": self.store.list_extracted_files(self.case_name)}

        if name == "inspect_extracted_file":
            return self.store.inspect_extracted_file(
                self.case_name,
                extracted_file_id=int(arguments["extracted_file_id"]),
                mode=str(arguments.get("mode", "text")),
                offset=int(arguments.get("offset", 0)),
                length=int(arguments.get("length", 4096)),
                initiator="agent",
            )

        if name == "search_extracted_file":
            result = self.store.search_extracted_file(
                self.case_name,
                extracted_file_id=int(arguments["extracted_file_id"]),
                pattern=str(arguments["pattern"]),
                regex=bool(arguments.get("regex", False)),
                case_sensitive=bool(arguments.get("case_sensitive", False)),
                context_lines=int(arguments.get("context_lines", 2)),
                max_matches=int(arguments.get("max_matches", 50)),
                initiator="agent",
            )

            # Keep the audited payload unchanged. Carry the scope through context trimming.
            return {
                **result,
                "search_pattern": str(arguments["pattern"]),
                "regex": bool(arguments.get("regex", False)),
                "case_sensitive": bool(arguments.get("case_sensitive", False)),
                "evidence_limits": [
                    "Only UTF-8 lines of this extraction were searched. Binary records, "
                    "other encodings and data outside this file can be missed. "
                    "Report only the pattern actually searched."
                ],
            }

        if name == "inspect_extracted_image":
            return self.store.get_extracted_image_payload(
                self.case_name,
                extracted_file_id=int(arguments["extracted_file_id"]),
                initiator="agent",
            )

        if name == "query_extracted_sqlite":
            return self.store.query_extracted_sqlite(
                self.case_name,
                extracted_file_id=int(arguments["extracted_file_id"]),
                sql=str(arguments["sql"]),
                limit=int(arguments.get("limit", 100)),
                initiator="agent",
            )

        if name == "query_registry_key":
            return self.bridge.run_recmd_key(
                self.case_name,
                hive_rel_path=str(arguments["hive_rel_path"]),
                key_path=str(arguments["key_path"]),
                initiator="agent",
            )

        if name == "create_finding":
            return self.store.create_finding(
                self.case_name,
                title=str(arguments["title"]),
                observation=str(arguments["observation"]),
                assessment=str(arguments["assessment"]),
                artifact_ref=dict(arguments["artifact_ref"]),
                audit_ids=[int(i) for i in arguments["audit_ids"]],
                created_by="agent",
            )

        raise ValueError(f"Unknown tool: {name!r}")

    def _preset(self, scoped, name, arguments):
        if name == "get_triage_overview":
            return scoped.get_triage_overview(self.case_name, initiator="agent")

        if name == "summarize_directory_tree":
            return scoped.summarize_directory_tree(
                self.case_name,
                path_prefix=str(arguments["path_prefix"]),
                max_folders=int(arguments.get("max_folders", 100)),
                initiator="agent",
            )

        if name == "find_app_artifacts":
            return scoped.find_app_artifacts(
                self.case_name,
                app_name=str(arguments["app_name"]),
                limit=int(arguments.get("limit", 50)),
                initiator="agent",
            )

        if name == "correlate_time_window":
            return scoped.correlate_time_window(
                self.case_name,
                start_utc=str(arguments["start_utc"]),
                end_utc=str(arguments["end_utc"]),
                limit_per_source=int(arguments.get("limit_per_source", 50)),
                initiator="agent",
            )

        if name == "find_files_by_category":
            return scoped.find_files_by_category(
                self.case_name,
                category=str(arguments["category"]),
                exclude_system_paths=bool(arguments.get("exclude_system_paths", False)),
                max_folders=int(arguments.get("max_folders", 100)),
                initiator="agent",
            )

        if name == "get_usb_history":
            return scoped.get_usb_history(
                self.case_name,
                limit=int(arguments.get("limit", 50)),
                initiator="agent",
            )

        if name == "get_network_and_transfer_summary":
            return scoped.get_network_and_transfer_summary(
                self.case_name,
                limit=int(arguments.get("limit", 50)),
                initiator="agent",
            )

        raise ValueError("Unknown preset")
