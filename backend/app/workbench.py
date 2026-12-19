"""Human file review, restricted to case-indexed evidence and registered extractions."""

import hashlib
import json
import tempfile
import time
import zipfile
from contextlib import closing
from datetime import date
from pathlib import Path

import duckdb
from pydantic import BaseModel, Field

from app.case_store import CaseStore, _utc_now_iso


class Search(BaseModel):
    path: str = Field("", max_length=1024)
    evidence_id: str = ""
    extension: str = ""
    sha256: str = ""
    mime: str = ""
    mismatch: bool = False
    deleted: bool = False
    minimum: int | None = Field(None, ge=0)
    maximum: int | None = Field(None, ge=0)
    after: date | None = None
    before: date | None = None
    offset: int = Field(0, ge=0)
    partition_id: int | None = None
    inode: str = ""


class Target(BaseModel):
    partition_id: int
    inode: str = Field(pattern=r"^\d+(-\d+){0,2}(\(realloc\))?$")
    name: str


class Annotation(BaseModel):
    kind: str = Field(pattern="^(search|file|audit)$")
    label: str = Field(min_length=1, max_length=160)
    filters: Search | None = None
    file: Target | None = None
    audit_id: int | None = None


class Selection(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=100)


def record(db, tool, args, payload, start, eid=None, success=True):
    return CaseStore(eid)._log_audit(
        db,
        db.execute("SELECT id FROM cases").fetchone()[0],
        "human",
        tool,
        tool + " " + json.dumps(args),
        args,
        0 if success else 1,
        json.dumps(payload).encode(),
        int((time.monotonic() - start) * 1000),
    )


def search(store, case, q):
    started = time.monotonic()
    folder, db = store._open_sqlite(case)
    with closing(db):
        if (
            q.evidence_id
            and not db.execute(
                "SELECT 1 FROM evidence WHERE evidence_id=?", (q.evidence_id,)
            ).fetchone()
        ):
            raise ValueError("Unknown evidence ID")
        if q.after and q.before and q.after > q.before:
            raise ValueError("Start date is after the end date")
        if q.minimum is not None and q.maximum is not None and q.minimum > q.maximum:
            raise ValueError("Minimum size exceeds maximum")
        index = folder / "artifacts.duckdb"
        if not index.exists():
            raise ValueError("No filesystem index available")
        clauses = ["mode LIKE 'r/r%'"]
        values = []
        for sql, value in [
            ("contains(lower(name),lower(?))", q.path),
            ("evidence_id=?", q.evidence_id),
            ("partition_id=?", q.partition_id),
            ("inode=?", q.inode),
            (
                r"ends_with(lower(regexp_replace(name, ' \(deleted\)$','')),'.'||lower(?))",
                q.extension.lstrip("."),
            ),
            ("size_bytes>=?", q.minimum),
            ("size_bytes<=?", q.maximum),
            ("try_cast(mtime_utc as DATE)>=?", q.after),
            ("try_cast(mtime_utc as DATE)<=?", q.before),
            ("starts_with(sha256,lower(?))", q.sha256),
            ("contains(lower(mime),lower(?))", q.mime),
        ]:
            if value is not None and value != "":
                clauses.append(sql)
                values.append(value)
        if q.deleted:
            clauses.append("ends_with(name,' (deleted)')")
        if q.mismatch:
            clauses.append("mismatch")
        with closing(
            duckdb.connect(
                str(index), read_only=True, config={"enable_external_access": False}
            )
        ) as d:
            d.execute("""CREATE TEMP TABLE signatures(partition_id BIGINT,inode VARCHAR,name VARCHAR,
                      sha256 VARCHAR,mime VARCHAR,mismatch BOOLEAN,scan_id BIGINT)""")
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='file_signatures'"
            ).fetchone():
                rows = db.execute("SELECT * FROM file_signatures")
                while chunk := rows.fetchmany(5000):
                    columns = list(zip(*chunk))
                    d.execute(
                        "INSERT INTO signatures SELECT " + ",".join(["unnest(?)"] * 7),
                        [list(c) for c in columns],
                    )
            cursor = d.execute(
                """SELECT evidence_id,partition_id,inode,name,size_bytes,mtime_utc,
                sha256,mime,mismatch,scan_id FROM filesystem_entries
                LEFT JOIN signatures USING (partition_id,inode,name) WHERE """
                + " AND ".join(clauses)
                + " ORDER BY evidence_id,partition_id,name,inode LIMIT 101 OFFSET ?",
                [*values, q.offset],
            )
            rows = cursor.fetchall()
            payload = dict(
                columns=[col[0] for col in cursor.description],
                rows=[list(r) for r in rows[:100]],
                truncated=len(rows) > 100,
            )
        aid = record(
            db,
            "file_search",
            q.model_dump(mode="json"),
            payload,
            started,
            q.evidence_id or None,
        )
        return dict(**payload, audit_id=aid)


def validate_target(folder, target):
    with closing(
        duckdb.connect(
            str(folder / "artifacts.duckdb"),
            read_only=True,
            config={"enable_external_access": False},
        )
    ) as d:
        if not d.execute(
            """SELECT 1 FROM filesystem_entries WHERE partition_id=? AND inode=? AND name=?
                           AND mode LIKE 'r/r%'""",
            [target.partition_id, target.inode, target.name],
        ).fetchone():
            raise ValueError(
                "File does not match its indexed partition, inode and path"
            )


def notes(store, case, item=None, remove=None):
    folder, db = store._open_sqlite(case)
    with closing(db), db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS examiner_notes(id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT)"
        )
        if item:
            if item.kind == "file" and item.file:
                validate_target(folder, item.file)
            elif item.kind == "audit" and item.audit_id:
                if not db.execute(
                    "SELECT 1 FROM audit_log WHERE id=?", (item.audit_id,)
                ).fetchone():
                    raise ValueError("Audit record unavailable")
            elif item.kind != "search" or item.filters is None:
                raise ValueError("Missing bookmark target")
            db.execute(
                "INSERT INTO examiner_notes(payload) VALUES (?)",
                (item.model_dump_json(),),
            )
        if remove is not None:
            db.execute("DELETE FROM examiner_notes WHERE id=?", (remove,))
        return [
            dict(id=r[0], **json.loads(r[1]))
            for r in db.execute("SELECT * FROM examiner_notes ORDER BY id DESC")
        ]


def verify(store, case, eid):
    started = time.monotonic()
    with closing(store._open_sqlite(case)[1]) as db:
        source = db.execute(
            "SELECT * FROM evidence WHERE evidence_id=?", (eid,)
        ).fetchone()
        if not source or not source["image_sha256"]:
            raise ValueError("No intake hash available")
        path = Path(source["host_path"])
        actual = None
        error = None
        try:
            if not path.is_file():
                raise FileNotFoundError("Source file unavailable")
            with path.open("rb") as f:
                actual = hashlib.file_digest(f, "sha256").hexdigest()
        except OSError as exc:
            error = str(exc)
        payload = dict(
            expected=source["image_sha256"],
            actual=actual,
            error=error,
            matches=actual == source["image_sha256"],
        )
        aid = record(
            db,
            "verify_image",
            {"source": eid},
            payload,
            started,
            eid,
            payload["matches"],
        )
        return dict(**payload, audit_id=aid)


def export_files(store, case, selection):
    """Hash the same bytes written to the ZIP. Never serve a partially verified bundle."""
    start = time.monotonic()
    tmp = tempfile.TemporaryFile()
    try:
        folder, db = store._open_sqlite(case)
        with closing(db), zipfile.ZipFile(tmp, "w") as z:
            manifest = dict(
                case_id=store._get_case_row(db)["id"],
                case=case,
                exported_at=_utc_now_iso(),
                files=[],
            )
            for fid in dict.fromkeys(selection.ids):
                row = db.execute(
                    """SELECT f.*,p.evidence_id,e.image_sha256 FROM extracted_files f
                   JOIN partitions p ON f.partition_id=p.id JOIN evidence e USING(evidence_id)
                   WHERE f.id=?""",
                    (fid,),
                ).fetchone()
                if not row:
                    raise ValueError(f"Unknown extraction #{fid}")
                path = store._resolve_extracted_host_path(folder, row["local_path"])
                member = f"files/{row['evidence_id']}-{fid}.bin"
                digest = hashlib.sha256()
                with (
                    path.open("rb") as src,
                    z.open(member, "w", force_zip64=True) as dest,
                ):
                    while data := src.read(1024 * 1024):
                        digest.update(data)
                        dest.write(data)
                if digest.hexdigest() != row["sha256"]:
                    raise ValueError(
                        f"Extraction #{fid} failed SHA-256 verification. Export cancelled."
                    )
                manifest["files"].append(
                    dict(
                        member=member,
                        **{k: v for k, v in dict(row).items() if k != "local_path"},
                    )
                )
            z.writestr("manifest.json", json.dumps(manifest, indent=2))
        tmp.seek(0)
        with closing(store._open_sqlite(case)[1]) as db:
            aid = record(db, "export_files", selection.model_dump(), manifest, start)
        return tmp, aid
    except Exception:
        tmp.close()
        raise
