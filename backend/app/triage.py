"""Case-wide leads for examiner review, computed before any prompt sampling."""

from app import task_events
from app.forensic_queries import _fetch_dicts

# Keep the source-specific raw values. Strip only the USBSTOR instance suffix,
# never arbitrary serial punctuation or leading zeroes.
REGISTRY = r"""
    SELECT evidence_id, partition_id, 'registry_entries' AS source,
           KeyPath AS reference,
           regexp_extract(ValueData, '(?i)(?:^|\s)SerialNumber:\s*([^\s]+)', 1) AS raw_serial,
           regexp_extract(ValueData, '(?i)Title:\s*(\S+)', 1) AS model
    FROM registry_entries
    WHERE ends_with(lower(KeyPath), '\usbstor')
"""
PARTITION = """
    SELECT evidence_id, partition_id, 'evtx_records' AS source,
           CAST(EventRecordId AS VARCHAR) AS reference,
           max(field."#text") FILTER (WHERE field."@Name"='SerialNumber') AS raw_serial,
           max(field."#text") FILTER (WHERE field."@Name"='Model') AS model
    FROM (
        SELECT evidence_id, partition_id, EventRecordId, row_number() OVER () AS event_row,
               unnest(try_cast(Payload AS STRUCT(EventData STRUCT(Data STRUCT(
                   "@Name" VARCHAR, "#text" VARCHAR)[]))).EventData.Data) AS field
        FROM evtx_records
        WHERE Channel='Microsoft-Windows-Partition/Diagnostic'
          AND try_cast(EventId AS INTEGER)=1006
    ) GROUP BY evidence_id, partition_id, EventRecordId, event_row
    HAVING max(field."#text") FILTER (WHERE field."@Name"='BusType')='7'
"""
USB = r"""
    WITH observations AS ({observations}), normalized AS (
        SELECT *, upper(CASE WHEN source='registry_entries'
            THEN regexp_replace(trim(raw_serial), '&0$', '')
            ELSE trim(raw_serial) END) AS serial
        FROM observations WHERE evidence_id IS NOT NULL AND partition_id IS NOT NULL
    ), usable AS (
        SELECT * FROM normalized
        WHERE length(serial) BETWEEN 6 AND 128
          AND regexp_full_match(serial, '[A-Z0-9_.-]+')
          AND serial NOT IN ('UNKNOWN','DEFAULT','SERIAL','SERIALNUMBER','123456789','1234567890')
          AND length(replace(serial, left(serial,1), '')) > 0
    ), per_source AS (
        SELECT serial, evidence_id, partition_id, source, raw_serial, model,
               min(reference) AS example_record, count(*) AS observations
        FROM usable GROUP BY ALL
    )
    SELECT serial, count(DISTINCT evidence_id) AS sources,
           count(DISTINCT nullif(regexp_replace(regexp_replace(upper(trim(model)),
              '^PROD_', ''), '[^A-Z0-9]', '', 'g'), '')) > 1 AS differing_models,
           list(struct_pack(evidence_id:=evidence_id, partition_id:=partition_id,
                source:=source, raw_serial:=raw_serial, model:=model,
                example_record:=example_record, observations:=observations)
                ORDER BY evidence_id, partition_id, source, raw_serial, model) AS support
    FROM per_source GROUP BY serial HAVING count(DISTINCT evidence_id)>1
    ORDER BY sources DESC, serial
"""
SECURITY = """
    SELECT evidence_id, partition_id, Channel, EventRecordId, TimeCreated, EventId,
           CASE WHEN try_cast(EventId AS INTEGER)=5001 THEN 'Defender real-time protection off'
                WHEN try_cast(EventId AS INTEGER)=5000 THEN 'Defender real-time protection on'
                ELSE 'Security log cleared' END AS observation
    FROM evtx_records
    WHERE evidence_id IS NOT NULL AND partition_id IS NOT NULL AND (
        (Channel='Microsoft-Windows-Windows Defender/Operational'
         AND try_cast(EventId AS INTEGER) IN (5000,5001))
        OR (Channel='Security' AND try_cast(EventId AS INTEGER)=1102))
    ORDER BY TimeCreated DESC, evidence_id, partition_id, Channel, EventRecordId, EventId
"""
EXECUTIONS = r"""
    SELECT evidence_id, partition_id, ExecutableName, FullPath, LastRun, SourceFilename
    FROM prefetch_entries
    WHERE evidence_id IS NOT NULL AND partition_id IS NOT NULL AND LastRun IS NOT NULL
      AND regexp_matches(lower(replace(FullPath, '\', '/')),
                         '/(downloads|\$recycle\.bin|users/[^/]+/appdata/local/temp)/')
    ORDER BY LastRun DESC, evidence_id, partition_id, ExecutableName, FullPath, SourceFilename
"""


# Shared by intake coverage and the case-wide query planner.
RULE_INPUTS = {
    "task_definitions": (
        "task_definitions",
        "source_path source_inode task_name enabled triggers actions",
    ),
    "task_events": ("evtx_records", "Channel EventId EventRecordId TimeCreated"),
    "usb_registry": ("registry_entries", "KeyPath ValueData"),
    "usb_partition": ("evtx_records", "Channel EventId EventRecordId Payload"),
    "security_events": ("evtx_records", "Channel EventId EventRecordId TimeCreated"),
    "execution_paths": (
        "prefetch_entries",
        "ExecutableName FullPath LastRun SourceFilename",
    ),
}


def run(db, limit):
    if not 1 <= limit <= 50:
        raise ValueError("Lead limit must be between 1 and 50")
    catalog = {}
    for table, col in db.execute("""
        SELECT table_name, column_name FROM information_schema.columns
        WHERE table_schema='main'
    """).fetchall():
        catalog.setdefault(table, set()).add(col.lower())

    skipped = {}
    used = set()

    def available(rule):
        table, fields = RULE_INPUTS[rule]
        required = {"evidence_id", "partition_id", *fields.lower().split()}
        missing = required - catalog.get(table, set())
        if missing:
            skipped[rule] = (
                "missing table"
                if table not in catalog
                else "missing columns " + ", ".join(sorted(missing))
            )
        else:
            used.add(table)
        return not missing

    def group(query):
        # Count after grouping, before limiting. No per-device top-N cut.
        body, order = query.rsplit("ORDER BY", 1)
        rows = _fetch_dicts(
            db,
            f"SELECT *, count(*) OVER () AS match_count FROM ({body}) AS ranked ORDER BY {order} LIMIT ?",
            [limit],
        )
        total = rows[0]["match_count"] if rows else 0
        for row in rows:
            del row["match_count"]
        return {"rows": rows, "total": total, "omitted": total - len(rows)}

    results = {}
    usb = []
    if available("usb_registry"):
        usb.append(REGISTRY)
    if available("usb_partition"):
        usb.append(PARTITION)
    if usb:
        results["shared_usb"] = group(USB.format(observations=" UNION ALL ".join(usb)))
    if available("security_events"):
        results["security_events"] = group(SECURITY)
    if available("execution_paths"):
        results["execution_paths"] = group(EXECUTIONS)
    if available("task_definitions"):
        definitions = results["task_definitions"] = group(task_events.DEFINITIONS)
        for row in definitions["rows"]:
            task_events.summarize_definition(row)
    history = None
    if available("task_events"):
        history = _fetch_dicts(
            db,
            """SELECT evidence_id, partition_id,
             count(*) FILTER (WHERE Channel=?) AS operational_records,
             count(*) FILTER (WHERE Channel='Security') AS security_records
             FROM evtx_records WHERE evidence_id IS NOT NULL AND partition_id IS NOT NULL
             GROUP BY evidence_id,partition_id ORDER BY evidence_id,partition_id""",
            [task_events.CHANNEL],
        )
        events = results["task_events"] = group(
            task_events.event_query(catalog["evtx_records"])
        )
        for row in events["rows"]:
            task_events.event_fields(row)
    db.tables.update(used)
    return {
        "leads": results,
        "task_log_coverage": history,
        "skipped": skipped,
        "limits": (
            "Indexed records only. Check differing_models for possible serial reuse or naming differences. Shared serials are leads, not proof of physical identity, transfer or direction. "
            "USB checks use parsed USBSTOR serials and Partition/Diagnostic 1006. Short or generic identifiers may be excluded. "
            "Review both protection state transitions. Execution paths can reflect routine software. "
            "Task definitions, registration and trigger boundaries do not show execution. Only convert trigger times with explicit offsets to UTC. "
            "Event TimeCreated follows the EVTX export UTC convention. Zero operational_records means no indexed Task Scheduler Operational history for that partition. A missing run record leaves execution unknown."
        ),
    }
