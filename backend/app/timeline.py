"""Merge case-indexed timestamp observations without inferring transfers."""

from datetime import datetime, timedelta, timezone

from pydantic import BaseModel, Field

from app.task_events import event_sql, timeline_detail

# Only these fixed identifiers enter SQL. Each timestamp is its own observation.
SOURCES = {
    "filesystem_entries": (
        {
            "crtime_utc": "Created",
            "mtime_utc": "Modified",
            "ctime_utc": "Metadata changed",
            "atime_utc": "Accessed",
        },
        ["name"],
        ["inode", "mode"],
    ),
    "mft_entries": (
        {"Created0x10": "MFT created", "LastModified0x10": "MFT modified"},
        ["ParentPath", "FileName"],
        ["EntryNumber", "SequenceNumber"],
    ),
    "usn_journal": (
        {"UpdateTimestamp": "USN change"},
        ["ParentPath", "Name", "UpdateReasons"],
        ["EntryNumber", "USN"],
    ),
    "evtx_records": (
        {"TimeCreated": "Event logged"},
        ["Provider", "EventId", "MapDescription", "UserName"],
        ["Channel", "EventRecordId"],
    ),
    "prefetch_timeline": (
        {"RunTime": "Prefetch run"},
        ["ExecutableName"],
        ["SourceFilename"],
    ),
    "registry_entries": (
        {"LastWriteTimestamp": "Registry key written"},
        ["KeyPath", "ValueName"],
        ["HiveType", "SourceFile"],
    ),
    "lnk_entries": (
        {
            # SourceModified is the extracted copy timestamp in LECmd output.
            "TargetModified": "Target modified (LNK)",
        },
        ["LocalPath", "TargetIDAbsolutePath"],
        ["SourceFile"],
    ),
    "jumplist_entries": (
        {"LastModified": "Jump List modified"},
        ["AppIdDescription", "LocalPath", "Path"],
        ["SourceFile"],
    ),
    "browser_visits": (
        {"visit_utc": "Browser visit"},
        ["url", "title"],
        ["browser", "username", "profile", "visit_id", "source_path", "source_inode"],
    ),
    "outlook_items": (
        {
            "created_utc": "Outlook item created",
            "modified_utc": "Outlook item modified",
        },
        ["item_class", "subject"],
        ["folder", "record_id", "source_path", "source_inode"],
    ),
    "mail_messages": (
        {
            "submit_utc": "Mail submitted",
            "delivery_utc": "Mail delivered",
            "header_date_utc": "Mail header date",
        },
        ["sender", "recipients", "subject"],
        [
            "folder",
            "item_class",
            "record_id",
            "message_id",
            "source_path",
            "source_inode",
        ],
    ),
    "windows_activity": (
        {"start_utc": "Activity start", "end_utc": "Activity end"},
        ["app_id", "activity_type"],
        ["activity_id", "source_path", "source_inode"],
    ),
    "srum_network_usage": (
        {"TimeStamp": "SRUM network sample"},
        ["ExeInfo", "UserSid"],
        ["AutoIncId", "BytesSent", "BytesRecvd", "source_path", "source_inode"],
    ),
    "srum_network_connections": (
        {
            "ConnectStartTime": "SRUM connection start",
            "TimeStamp": "SRUM connection sample",
        },
        ["InterfaceLuid", "L2ProfileId"],
        ["AutoIncId", "ConnectedTime", "source_path", "source_inode"],
    ),
    "srum_app_usage": (
        {"TimeStamp": "SRUM resource sample"},
        ["ExeInfo", "UserSid"],
        ["AutoIncId", "source_path", "source_inode"],
    ),
    "srum_app_timeline": (
        {"TimeStamp": "SRUM activity sample", "EndTime": "SRUM interval end"},
        ["ExeInfo", "UserSid"],
        ["AutoIncId", "source_path", "source_inode"],
    ),
    "browser_history": (
        {"last_visit_utc": "Last visit"},
        ["url", "title"],
        ["browser", "username", "profile", "source_path", "source_inode"],
    ),
    "browser_downloads": (
        {"start_time_utc": "Download started", "end_time_utc": "Download ended"},
        ["target_path", "tab_url"],
        ["browser", "username", "profile", "source_path", "source_inode"],
    ),
}


MAX_OFFSET = 1_000_000


class TimelineQuery(BaseModel):
    start_utc: str = Field("", max_length=40)
    end_utc: str = Field("", max_length=40)
    evidence_id: str = Field("", max_length=64)
    partition_id: int | None = Field(None, gt=0)
    source: str = Field("", max_length=64)
    search: str = Field("", max_length=512)
    newest: bool = False
    offset: int = Field(0, ge=0, le=MAX_OFFSET)
    limit: int = Field(50, ge=1, le=100)


def boundary(value, end=False):
    if not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        if end and len(value) == 10:
            when += timedelta(days=1) - timedelta(microseconds=1)
        return when.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError("Use an ISO date or timestamp for the timeline.") from exc


def run(db, q: TimelineQuery):
    start, end = boundary(q.start_utc), boundary(q.end_utc, True)
    if start and end and start > end:
        raise ValueError("Start is after the end of the timeline.")
    if q.source and q.source not in SOURCES:
        raise ValueError("Unknown timeline source")
    branches, skipped, included, _ = _branches(db, q.source)
    result = dict(events=[], truncated=False, included=included, skipped=skipped)
    if not branches:
        return result
    where = ["isfinite(instant)", "evidence_id IS NOT NULL", "partition_id IS NOT NULL"]
    params = []
    for clause, value in [
        ("instant >= ?", start),
        ("instant <= ?", end),
        ("evidence_id = ?", q.evidence_id),
        ("partition_id = ?", q.partition_id),
        (
            "contains(lower(concat_ws(' ',detail,reference,event)),lower(?))",
            q.search.strip(),
        ),
    ]:
        if value is not None and value != "":
            where.append(clause)
            params.append(value)
    direction = "DESC" if q.newest else "ASC"
    cursor = db.execute(
        f"""SELECT strftime(instant,'%Y-%m-%dT%H:%M:%S.%fZ') AS time_utc,
        evidence_id,partition_id,source,field,event,detail,reference,inode,mode,original
        FROM ({" UNION ALL ".join(branches)}) events
        WHERE {" AND ".join(where)}
        ORDER BY instant {direction}, evidence_id, partition_id, source, field, detail,
            reference, inode, mode, original LIMIT ? OFFSET ?""",
        [*params, q.limit + 1, q.offset],
    )
    # DuckDB table discovery can omit branches with bound parameters.
    db.tables.update(included)
    names = [col[0] for col in cursor.description]
    rows = cursor.fetchall()
    result["events"] = [dict(zip(names, row)) for row in rows[: q.limit]]
    result["truncated"] = len(rows) > q.limit
    return result


def _branches(db, source, lookup_field=None):
    db.execute("SET TimeZone='UTC'")
    catalog = {}
    for (
        table,
        col,
    ) in db.execute("""SELECT table_name, column_name FROM information_schema.columns
        WHERE table_schema='main'""").fetchall():
        catalog.setdefault(table, set()).add(col.lower())
    branches, skipped, included, keys = [], [], [], []
    for table, (times, titles, refs) in SOURCES.items():
        if table not in catalog or (source and table != source):
            continue
        cols = catalog[table]
        fields = [f for f in times if f.lower() in cols]
        if not fields or not {"evidence_id", "partition_id"} <= cols:
            skipped.append(table)
            continue
        included.append(table)

        def text(key):
            return (
                f'CAST("{key}" AS VARCHAR)' if key.lower() in cols else "NULL::VARCHAR"
            )

        def join(keys, labeled=False):
            items = [
                (f"'{k}=' || " if labeled else "") + text(k)
                for k in keys
                if k.lower() in cols
            ]
            return "concat_ws(' · ', " + ", ".join(items) + ")" if items else "''"

        inode, mode = (
            (text("inode"), text("mode"))
            if table == "filesystem_entries"
            else ("NULL::VARCHAR", "NULL::VARCHAR")
        )
        for field in fields:
            extra = ""
            if lookup_field is not None:
                if field != lookup_field:
                    continue
                # Only fixed identifiers. Keep source fields separate, even when
                # the timeline display joined several values into one string.
                names = [
                    "evidence_id",
                    "partition_id",
                    field,
                    *refs,
                    *titles,
                    "SourceFile",
                    "download_id",
                    "record_id",
                    "source_inode",
                ]
                keys = [k for k in dict.fromkeys(names) if k.lower() in cols]
                extra = "".join(
                    f", left({text(k)}, 2049) AS src{i}" for i, k in enumerate(keys)
                )
            detail = join(titles)
            event = f"'{times[field]}'"
            if table == "evtx_records" and {"channel", "eventid"} <= cols:
                event = event_sql(event)
                if "payload" in cols:
                    detail = timeline_detail(detail)
            branches.append(f"""
                SELECT TRY_CAST("{field}" AS TIMESTAMPTZ) AS instant,
                    evidence_id, partition_id, '{table}' AS source, '{field}' AS field,
                    {event} AS event, {detail} AS detail,
                    {join(refs, True)} AS reference, {inode} AS inode, {mode} AS mode,
                    {text(field)} AS original{extra}
                FROM "{table}" WHERE "{field}" IS NOT NULL""")

    return branches, skipped, included, keys


EVENT_FIELDS = (
    "evidence_id",
    "partition_id",
    "source",
    "field",
    "original",
    "time_utc",
    "event",
    "reference",
    "detail",
    "inode",
    "mode",
)


def lookup(db, event):
    """Match the complete saved projection. Row order is never an identifier."""
    table = event["source"]
    if table not in SOURCES or event["field"] not in SOURCES[table][0]:
        raise ValueError("Unknown timeline source or timestamp field")
    branches, _, _, keys = _branches(db, table, event["field"])
    if not branches:
        raise ValueError("Timeline source or timestamp field no longer indexed")
    visible = [k for k in EVENT_FIELDS if k != "time_utc"]
    where = " AND ".join(f'"{k}" IS NOT DISTINCT FROM ?' for k in visible)
    columns = ", ".join(f"src{i}" for i in range(len(keys)))
    rows = db.execute(
        f"""SELECT {columns} FROM ({branches[0]}) AS candidates
            WHERE {where} AND strftime(instant,'%Y-%m-%dT%H:%M:%S.%fZ') = ?
            ORDER BY ALL LIMIT 3""",
        [*[event[k] for k in visible], event["time_utc"]],
    ).fetchall()
    db.tables.add(table)
    return dict(
        source=table,
        field=event["field"],
        columns=keys,
        rows=[[v[:2048] if v is not None else None for v in row] for row in rows[:2]],
        truncated=len(rows) > 2,
        shortened=any(v and len(v) > 2048 for row in rows[:2] for v in row),
    )
