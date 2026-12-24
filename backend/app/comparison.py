"""Case-local comparisons of indexed regular files on two distinct sources."""

import hashlib
import json
import re
from typing import Literal

from pydantic import BaseModel, Field

from app import volume_links


class Comparison(BaseModel):
    left: str = Field(pattern=r"^E[0-9]+$")
    right: str = Field(pattern=r"^E[0-9]+$")
    kind: Literal["all", "hash", "candidate", "different"] = "all"
    search: str = Field("", max_length=512)
    offset: int = Field(0, ge=0, le=1000000)
    limit: int = Field(20, ge=1, le=50)


def _scans(db, sql, ids):
    """Resolve each current signature against its intact, source-bound scan snapshot."""
    db.execute("""CREATE TEMP TABLE checked(evidence_id VARCHAR, partition_id BIGINT,
        inode VARCHAR, name VARCHAR, size_bytes BIGINT, sha256 VARCHAR, scan_id BIGINT)""")
    tables = {
        r[0] for r in sql.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if "file_signatures" not in tables:
        return 0
    if "audit_results" not in tables:
        raise ValueError("Scan snapshots unavailable. Rescan the directories.")
    invalid = 0
    rows = sql.execute(
        """SELECT s.audit_id, s.partition_id, s.inode, s.name, s.sha256, p.evidence_id
        FROM file_signatures s JOIN partitions p ON p.id=s.partition_id
        WHERE p.evidence_id IN (?,?) ORDER BY s.audit_id,s.partition_id,s.inode,s.name""",
        ids,
    )
    last = None
    records = {}
    batch = []

    def flush():
        if batch:
            db.execute(
                "INSERT INTO checked SELECT " + ",".join(["unnest(?)"] * 7),
                [list(values) for values in zip(*batch)],
            )
            batch.clear()

    for aid, pid, inode, name, digest, eid in rows:
        if last != (aid, pid, eid):
            last = (aid, pid, eid)
            records = {}
            row = sql.execute(
                """SELECT a.output_sha256,r.payload FROM audit_log a
                JOIN audit_results r ON r.audit_id=a.id
                WHERE a.id=? AND a.evidence_id=? AND a.tool_name='hash_and_identify_directory'
                  AND a.exit_code=0""",
                (aid, eid),
            ).fetchone()
            if row and hashlib.sha256(row[1].encode()).hexdigest() == row[0]:
                scan = json.loads(row[1])
                if scan.get("partition_id") == pid and scan.get("evidence_id") == eid:
                    records = {
                        (f["entry_number"], f["full_path"]): f for f in scan["files"]
                    }
        f = records.get((inode, name))
        if (
            not f
            or not re.fullmatch("[0-9a-f]{64}", digest or "")
            or f.get("sha256") != digest
            or f.get("size_bytes") is None
            or f["size_bytes"] != f.get("indexed_size_bytes")
        ):
            invalid += 1
            continue
        batch.append((eid, pid, inode, name, f["size_bytes"], digest, aid))
        if len(batch) >= 2000:
            flush()
    flush()
    return invalid


def run(db, sql, q):
    ids = [q.left, q.right]
    if q.left == q.right:
        raise ValueError("Choose two distinct evidence sources.")
    sources = sql.execute(
        """SELECT evidence_id,status,(SELECT exit_code FROM audit_log a
        WHERE a.evidence_id=e.evidence_id AND tool_name='verify_image' ORDER BY id DESC LIMIT 1)
        FROM evidence e WHERE evidence_id IN (?,?)""",
        ids,
    ).fetchall()
    if len(sources) != 2:
        raise ValueError("Unknown evidence source.")
    if any(row[2] for row in sources):
        raise ValueError(
            "Source verification failed. Resolve the failure and verify the source again."
        )
    if any(row[1] not in ("ready", "partial") for row in sources):
        raise ValueError("Choose two indexed sources.")
    if not db.execute(
        "SELECT 1 FROM information_schema.tables WHERE table_name='filesystem_entries' AND table_schema='main'"
    ).fetchone():
        raise ValueError("No filesystem index available.")
    volumes = sql.execute(
        "SELECT evidence_id,id FROM partitions WHERE evidence_id IN (?,?)", ids
    ).fetchall()
    if not volumes:
        raise ValueError("No indexed partitions available.")
    db.execute("CREATE TEMP TABLE volumes(evidence_id VARCHAR, partition_id BIGINT)")
    db.execute(
        "INSERT INTO volumes SELECT unnest(?),unnest(?)",
        [list(c) for c in zip(*volumes)],
    )
    invalid = _scans(db, sql, ids)
    db.execute("SET TimeZone='UTC'")
    db.execute(
        """CREATE TEMP TABLE comparable AS
        SELECT f.evidence_id, f.partition_id, f.inode::VARCHAR AS inode, f.name,
        lower(regexp_extract(f.name,'[^/]+$')) AS basename, f.size_bytes,
        TRY_CAST(f.mtime_utc AS TIMESTAMPTZ) AS modified,
        TRY_CAST(f.crtime_utc AS TIMESTAMPTZ) AS created,
        c.sha256,c.scan_id
        FROM filesystem_entries f JOIN volumes USING(evidence_id,partition_id) LEFT JOIN checked c
        USING(evidence_id,partition_id,inode,name,size_bytes)
        WHERE f.evidence_id IN (?,?) AND f.mode LIKE 'r/r%' AND f.size_bytes>0
        AND NOT ends_with(f.name,' (deleted)') AND NOT ends_with(f.name,' ($FILE_NAME)')
        AND f.name NOT IN ('/$ALLOC_BITMAP','/$UPCASE_TABLE')
        AND NOT (starts_with(f.name,'/$') AND f.inode LIKE '%-%'
                 AND try_cast(split_part(f.inode,'-',1) AS BIGINT)<16)""",
        ids,
    )
    counts = {eid: dict(eligible=0, hashed=0) for eid in ids}
    for eid, n, h in db.execute(
        "SELECT evidence_id,count(*),count(sha256) FROM comparable GROUP BY 1"
    ).fetchall():
        counts[eid] = dict(eligible=n, hashed=h)
    # Volume references remain useful when a partition contains no regular files.
    links = volume_links.compare(db, sql, ids)
    if any(not c["eligible"] for c in counts.values()) and not links["rows"]:
        raise ValueError("Both sources need indexed, nonempty regular files.")
    # Keep a common filename or repeated digest from exploding into millions of pairs.
    db.execute(
        """CREATE TEMP TABLE match_keys AS
        WITH keys AS (
          SELECT evidence_id, 'name' AS basis, basename AS k FROM comparable
          UNION ALL SELECT evidence_id,'hash',sha256 FROM comparable WHERE sha256 IS NOT NULL
        )
        SELECT basis,k,count(*) FILTER(evidence_id=?) * count(*) FILTER(evidence_id=?) AS pairs
        FROM keys GROUP BY basis,k HAVING count(DISTINCT evidence_id)=2""",
        ids,
    )
    skipped = db.execute(
        "SELECT count(*) FROM match_keys WHERE pairs>10000 AND (?='all' OR basis=?)",
        [q.kind, "hash" if q.kind == "hash" else "name"],
    ).fetchone()[0]

    def side(alias):
        return f"""struct_pack(evidence_id:={alias}.evidence_id,partition_id:={alias}.partition_id,
            name:={alias}.name,inode:={alias}.inode,size_bytes:={alias}.size_bytes,
            modified_utc:=strftime({alias}.modified,'%Y-%m-%dT%H:%M:%SZ'),
            created_utc:=strftime({alias}.created,'%Y-%m-%dT%H:%M:%SZ'),
            sha256:={alias}.sha256,scan_id:={alias}.scan_id)"""

    branches = []
    for basis, key in [("hash", "sha256"), ("name", "basename")]:
        if q.kind != "all" and (q.kind == "hash") != (basis == "hash"):
            continue
        if basis == "hash":
            classification = "'hash'"
            condition = "a.size_bytes=b.size_bytes"
        else:
            classification = """CASE WHEN a.size_bytes<>b.size_bytes OR a.sha256<>b.sha256
                THEN 'different' ELSE 'candidate' END"""
            condition = "(a.sha256 IS NULL OR b.sha256 IS NULL OR a.sha256<>b.sha256 OR a.size_bytes<>b.size_bytes)"
        branches.append(f"""SELECT {classification} AS kind,{side("a")} AS first_file,{side("b")} AS second_file,
            date_diff('second',a.modified,b.modified) AS modified_delta_seconds
            FROM match_keys k JOIN comparable a ON k.k=a.{key}
            JOIN comparable b ON k.k=b.{key}
            WHERE k.basis='{basis}' AND k.pairs<=10000 AND a.evidence_id=? AND b.evidence_id=? AND {condition}""")
    rows = db.execute(
        f"""SELECT * FROM ({" UNION ALL ".join(branches)}) hits
        WHERE (?='all' OR kind=?) AND (contains(lower(first_file.name),lower(?))
            OR contains(lower(second_file.name),lower(?)))
        ORDER BY CASE kind WHEN 'hash' THEN 0 WHEN 'candidate' THEN 1 ELSE 2 END,
            abs(modified_delta_seconds) NULLS LAST, first_file,second_file
        LIMIT ? OFFSET ?""",
        ids * len(branches)
        + [q.kind, q.kind, q.search, q.search, q.limit + 1, q.offset],
    ).fetchall()
    # The other referenced tables are internal to this connection.
    db.tables.difference_update({"checked", "volumes", "comparable", "match_keys"})
    db.tables.add("filesystem_entries")
    return dict(
        coverage=counts,
        volume_links=links,
        invalid_signatures=invalid,
        skipped_keys=skipped,
        partial_sources=sorted(r[0] for r in sources if r[1] == "partial"),
        truncated=len(rows) > q.limit,
        pairs=[
            dict(kind=k, left=a, right=b, modified_delta_seconds=delta)
            for k, a, b, delta in rows[: q.limit]
        ],
    )
