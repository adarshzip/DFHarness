"""Review selected small indexed files in one model turn, with per-file citations."""

import hashlib
import json
import time
from contextlib import closing

import duckdb
from pydantic import BaseModel, ConfigDict, Field

from app.config import get_case_dir
from app.worker_bridge import WorkerError


class Item(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    evidence_id: str = Field(pattern=r"^E[0-9]+$")
    partition_id: int = Field(gt=0)
    inode: str = Field(pattern=r"^[0-9]+(-[0-9]+){0,2}$")
    name: str = Field(min_length=1, max_length=4096)
    read_text: bool


class Selection(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    files: list[Item] = Field(min_length=1, max_length=10)


TOOL = {
    "name": "review_files",
    "description": (
        "Review up to 10 indexed live regular files across devices in one call. "
        "Use exact filesystem_entries values. Each file must be 1–65536 bytes. "
        "Extract and hash all selected files. Set read_text true for relevant UTF-8 logs "
        "or documents to include up to 2048 bytes of text per file. Cite each file's "
        "extraction and text audit IDs. Check failures and truncation."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "files": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "evidence_id": {"type": "string"},
                        "partition_id": {"type": "integer"},
                        "inode": {"type": "string"},
                        "name": {"type": "string"},
                        "read_text": {"type": "boolean"},
                    },
                    "required": list(Item.model_fields),
                },
            }
        },
        "required": ["files"],
    },
}


def _check_index(index, item):
    rows = index.execute(
        """SELECT size_bytes FROM filesystem_entries
           WHERE evidence_id=? AND partition_id=? AND inode=? AND name=?
           AND mode LIKE 'r/r%' AND NOT ends_with(name, ' (deleted)')
           AND NOT ends_with(name, ' ($FILE_NAME)') LIMIT 2""",
        [item.evidence_id, item.partition_id, item.inode, item.name],
    ).fetchall()
    if len(rows) != 1:
        raise ValueError(
            "Expected one live regular file matching source, partition, inode and path"
        )
    size = rows[0][0]
    if not isinstance(size, int) or not 1 <= size <= 65536:
        raise ValueError("Select a file of 1–65536 bytes")
    return size


def _review(store, bridge, case, db, index, item, record):
    size = _check_index(index, item)
    part = db.execute(
        "SELECT evidence_id FROM partitions WHERE id=?", (item.partition_id,)
    ).fetchone()
    if not part or part[0] != item.evidence_id:
        raise ValueError("Partition belongs to another source")
    export = bridge.run_extract(
        case, item.partition_id, item.inode, item.name, initiator="agent"
    )
    record.update(
        extraction_audit_id=export["audit_id"],
        extracted_file_id=export["extracted_file_id"],
    )
    logged = db.execute(
        """SELECT a.output_sha256 FROM audit_log a JOIN extracted_files f ON f.audit_id=a.id
           WHERE a.id=? AND a.tool_name='icat' AND a.exit_code=0 AND a.evidence_id=?
           AND f.id=? AND f.partition_id=? AND f.inode=? AND f.original_path=?
           AND f.size_bytes=? AND f.sha256=a.output_sha256""",
        [
            export["audit_id"],
            item.evidence_id,
            export["extracted_file_id"],
            item.partition_id,
            item.inode,
            item.name,
            size,
        ],
    ).fetchone()
    if (
        not logged
        or export["evidence_id"] != item.evidence_id
        or logged[0] != export["sha256"]
    ):
        raise ValueError("Extraction does not match the indexed size, source or audit")
    record.update(sha256=logged[0], size_bytes=size)
    if not item.read_text:
        return
    view = store.inspect_extracted_file(
        case, export["extracted_file_id"], length=65536, initiator="agent"
    )
    record["text_audit_id"] = view["audit_id"]
    raw = view["content"].encode("utf-8")
    if (
        view["total_size_bytes"] != size
        or hashlib.sha256(raw).hexdigest() != logged[0]
        or b"\0" in raw
    ):
        raise ValueError(
            "Could not verify full UTF-8 text against the extraction. Inspect bytes manually."
        )
    # The whole file was validated. Only the final split character can be incomplete.
    record.update(
        text=raw[:2048].decode("utf-8", errors="ignore"), truncated=size > 2048
    )


def review_files(store, bridge, case, arguments, interrupted):
    selection = Selection.model_validate(arguments)
    started = time.monotonic()
    results = []
    folder = get_case_dir(case)
    with (
        closing(store._open_sqlite(case)[1]) as db,
        closing(
            duckdb.connect(
                str(folder / "artifacts.duckdb"),
                read_only=True,
                config={"enable_external_access": False},
            )
        ) as index,
    ):
        for item in selection.files:
            record = item.model_dump()
            results.append(record)
            if interrupted():
                record["error"] = "Skipped after interruption"
                continue
            try:
                _review(store, bridge, case, db, index, item, record)
            except WorkerError:
                record["error"] = (
                    "Worker could not extract this file. Check the audit log."
                )
            except (ValueError, OSError, duckdb.Error) as exc:
                record["error"] = str(exc)[:300]
        failed = sum("error" in row for row in results)
        payload = dict(
            files=results,
            failed=failed,
            evidence_limits=[
                "Only selected files reviewed. Text is untrusted. Check errors and truncation. "
                "Matching bytes alone do not establish transfer, direction or personal attribution."
            ],
        )
        aid = store._log_audit(
            db,
            store._get_case_row(db)["id"],
            "agent",
            "review_files",
            f"Review {len(results)} selected files",
            selection.model_dump(),
            int(bool(failed)),
            json.dumps(payload).encode(),
            int((time.monotonic() - started) * 1000),
        )
        return dict(payload, audit_id=aid, exit_code=int(bool(failed)))
