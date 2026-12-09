"""Typed forensic tool schemas and execution dispatcher for the agent."""

from __future__ import annotations

from typing import Any

from app.case_store import CaseStore
from app.worker_bridge import WorkerBridge

AGENT_TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_case_summary",
        "description": (
            "Return case metadata, image SHA-256, discovered partitions, row counts per "
            "DuckDB artifact table, and counts of extracted files, audit records, and findings."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "get_triage_overview",
        "description": (
            "Run standard baseline Windows DFIR triage queries across indexed artifacts: "
            "root-level directories with creation timestamps, user profiles, top 25 most "
            "recent Prefetch executions (LastRun DESC), and Registry Uninstall software entries."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "query_artifacts",
        "description": (
            "Run a read-only SQL query against artifacts.duckdb. Available tables depend on "
            "intake and may include filesystem_entries, mft_entries, usn_journal, "
            "registry_entries, shimcache_entries, shellbag_entries, evtx_records, "
            "prefetch_entries, prefetch_timeline, lnk_entries, jumplist_entries, "
            "amcache_entries, recycle_bin_entries, browser_history, browser_downloads, "
            "srum_app_usage, srum_network_usage, and srum_network_connections. "
            "Use DESCRIBE <table> or SHOW TABLES to inspect columns before querying."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "Single read-only SQL SELECT/WITH/DESCRIBE/SHOW query."},
                "limit": {"type": "integer", "description": "Maximum rows to return (1-1000, default 100)."},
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
        "description": "Extract a file or stream from the disk image via TSK icat, compute its SHA-256, and register it for inspection.",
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


class AgentToolkit:
    """Executes typed agent tools against CaseStore and WorkerBridge."""

    def __init__(self, case_name: str, store: CaseStore, bridge: WorkerBridge) -> None:
        self.case_name = case_name
        self.store = store
        self.bridge = bridge

    def execute(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "get_case_summary":
            return self.store.get_case_summary(self.case_name)

        if name == "get_triage_overview":
            return self.store.get_triage_overview(self.case_name, initiator="agent")

        if name == "query_artifacts":
            return self.store.query_artifacts(
                self.case_name,
                sql=arguments["sql"],
                limit=int(arguments.get("limit", 100)),
                initiator="agent",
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
