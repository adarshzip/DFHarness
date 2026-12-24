"""Compare removable-media references with independently recorded boot metadata."""

import hashlib
import json
import re
from collections import Counter


def verified_volumes(sql):
    """Bind the derived identifier to its intake read and original partition."""
    volumes = {}
    records = sql.execute("""SELECT id, evidence_id, args_json, output_sha256 FROM audit_log
        WHERE tool_name='volume_metadata' AND initiator='intake' AND exit_code=0 ORDER BY id""")
    for row in records:
        aid, eid, raw, digest = row
        if hashlib.sha256(raw.encode()).hexdigest() != digest:
            continue
        info = json.loads(raw)
        if info["evidence_id"] != eid or not re.fullmatch(
            "[A-F0-9]{8}", info["volume_serial"]
        ):
            continue
        if not sql.execute(
            """SELECT 1 FROM partitions p JOIN audit_log a ON a.evidence_id=p.evidence_id
            AND a.case_id=p.case_id WHERE p.id=? AND p.evidence_id=? AND p.start_sector=? AND p.fs_type=?
            AND a.id=? AND a.tool_name='img_cat' AND a.initiator='intake' AND a.output_sha256=? AND a.exit_code=0""",
            (
                info["partition_id"],
                eid,
                info["start_sector"],
                info["fs_type"],
                info["read_audit_id"],
                info["read_sha256"],
            ),
        ).fetchone():
            continue
        volumes[info["partition_id"]] = dict(info, audit_id=aid)
    return volumes


def compare(db, sql, ids):
    volumes = verified_volumes(sql)
    frequency = Counter(v["volume_serial"] for v in volumes.values())
    selected = [v for v in volumes.values() if v["evidence_id"] in ids]
    result = dict(
        checked_volumes=len(selected),
        usable_references=0,
        missing_metadata=[
            dict(evidence_id=e, partition_id=p)
            for e, p in sql.execute(
                "SELECT evidence_id,id FROM partitions WHERE evidence_id IN (?,?) AND profile!='unsupported' ORDER BY id",
                ids,
            )
            if p not in volumes
        ],
        sources=[],
        rows=[],
        omitted=0,
        limits="Removable LNK and Jump List references only. Boot labels can be stale. Volume serials can repeat and are separate from USB hardware serials. Hashes compare whole partitions independent of path filters. Shared content may be unrelated to the referenced target. No physical identity, transfer or direction established.",
    )
    if not selected:
        return result
    queries = []
    for table in ("lnk_entries", "jumplist_entries"):
        columns = {
            r[0].lower()
            for r in db.execute(
                """SELECT column_name FROM information_schema.columns
            WHERE table_schema='main' AND table_name=?""",
                [table],
            ).fetchall()
        }
        if (
            not {
                "evidence_id",
                "partition_id",
                "drivetype",
                "volumeserialnumber",
                "sourcefile",
            }
            <= columns
        ):
            continue
        result["sources"].append(table)
        label = (
            "nullif(trim(VolumeLabel::VARCHAR),'')"
            if "volumelabel" in columns
            else "NULL::VARCHAR"
        )
        queries.append(f"""SELECT evidence_id AS host, partition_id AS host_pid, '{table}' AS source,
            SourceFile::VARCHAR AS reference, {label} AS label,
            replace(upper(trim(VolumeSerialNumber::VARCHAR)),'-','') AS serial
            FROM {table} JOIN volumes USING(evidence_id,partition_id)
            WHERE starts_with(lower(trim(DriveType::VARCHAR)),'removable')
              AND regexp_full_match(trim(VolumeSerialNumber::VARCHAR),'[a-fA-F0-9]{{4}}-?[a-fA-F0-9]{{4}}')
              AND SourceFile IS NOT NULL""")
    if not queries:
        return result
    db.execute("""CREATE TEMP TABLE boot_ids(device VARCHAR, device_pid BIGINT, boot_serial VARCHAR,
        boot_label VARCHAR, volume_audit BIGINT, copies INTEGER)""")
    values = [
        (
            v["evidence_id"],
            v["partition_id"],
            v["volume_serial"],
            v["boot_label"],
            v["audit_id"],
            frequency[v["volume_serial"]],
        )
        for v in selected
    ]
    db.execute(
        "INSERT INTO boot_ids SELECT " + ",".join(["unnest(?)"] * 6),
        [list(c) for c in zip(*values)],
    )
    db.execute(
        "CREATE TEMP TABLE removable_refs AS SELECT * FROM ("
        + " UNION ALL ".join(queries)
        + ") WHERE serial NOT IN ('00000000','FFFFFFFF') AND trim(reference)<>''"
    )
    result["usable_references"] = db.execute(
        "SELECT count(*) FROM removable_refs"
    ).fetchone()[0]
    rows = db.execute("""WITH grouped AS (
          SELECT host,host_pid,device,device_pid,source,serial,boot_serial,label,boot_label,
            volume_audit,copies,serial=boot_serial AS serial_match,
            lower(label)=lower(boot_label) AS label_match,
            min(reference) AS example_record,count(*) AS observations
          FROM removable_refs JOIN boot_ids ON host<>device AND
            (serial=boot_serial OR lower(label)=lower(boot_label))
          GROUP BY ALL)
        SELECT struct_pack(host:=host,host_pid:=host_pid,device:=device,device_pid:=device_pid,
           source:=source,serial:=serial,boot_serial:=boot_serial,label:=label,boot_label:=boot_label,
           volume_audit:=volume_audit,copies:=copies,serial_match:=serial_match,label_match:=label_match,
           example_record:=example_record,observations:=observations) AS item, count(*) OVER ()
        FROM grouped ORDER BY serial_match DESC,label_match ASC NULLS LAST,item LIMIT 10""").fetchall()
    db.tables.difference_update({"boot_ids", "removable_refs"})
    db.tables.update(result["sources"])
    result["omitted"] = rows[0][1] - len(rows) if rows else 0

    # Collapse repeats on each partition before joining. File names need not agree.
    def shared(host_pid, device_pid):
        return db.execute(
            """WITH files AS (
            SELECT partition_id,sha256,size_bytes,min(struct_pack(path:=name,audit_id:=scan_id)) AS sample
            FROM comparable WHERE partition_id IN (?,?) AND sha256 IS NOT NULL GROUP BY ALL)
            SELECT count(*),min(struct_pack(sha256:=a.sha256, host:=a.sample,device:=b.sample))
            FROM files a JOIN files b USING(sha256,size_bytes)
            WHERE a.partition_id=? AND b.partition_id=?""",
            [host_pid, device_pid] * 2,
        ).fetchone()

    cache = {}
    for item, _ in rows:
        key = (item["host_pid"], item["device_pid"])
        if key not in cache:
            cache[key] = shared(*key)
        count, example = cache[key]
        item.update(shared_hashes=count, example_hash=example)
        result["rows"].append(item)
    return result
