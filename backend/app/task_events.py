"""Classify Task Scheduler records by channel and event ID, independently of XML plans."""

import json

CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"
EVENTS = {
    CHANNEL: {
        106: "Task registered",
        140: "Task registration updated",
        200: "Task action started",
        201: "Task action completed",
    },
    "Security": {4698: "Task registered", 4702: "Task registration updated"},
}


def event_sql(default="NULL"):
    clauses = [
        f"WHEN Channel='{channel}' AND try_cast(EventId AS BIGINT)={eid} THEN '{label}'"
        for channel, events in EVENTS.items()
        for eid, label in events.items()
    ]
    return "CASE " + " ".join(clauses) + " ELSE " + default + " END"


def timeline_detail(original):
    # Only surface identity and result fields, never the embedded task XML.
    return f"""CASE WHEN ({event_sql()}) IS NULL THEN {original}
        ELSE concat_ws(' · ', {original}, array_to_string(
            [f."@Name" || '=' || left(f."#text",512)
             FOR f IN try_cast(Payload AS STRUCT(EventData STRUCT(Data STRUCT(
               "@Name" VARCHAR, "#text" VARCHAR)[]))).EventData.Data
             IF f."@Name" IN ('TaskName','ActionName','TaskInstanceId','ResultCode')], ' · '))
        END"""


def event_query(cols):
    payload = "Payload" if "payload" in cols else "NULL AS Payload"
    file = "SourceFile" if "sourcefile" in cols else "NULL AS SourceFile"
    return f"""
        SELECT evidence_id, partition_id, Channel, EventId, EventRecordId, TimeCreated,
               {file}, {payload}, {event_sql()} AS observation
        FROM evtx_records
        WHERE evidence_id IS NOT NULL AND partition_id IS NOT NULL
          AND EventRecordId IS NOT NULL AND ({event_sql()}) IS NOT NULL
        ORDER BY TimeCreated DESC NULLS LAST,evidence_id,partition_id,Channel,
                 EventRecordId,EventId,SourceFile,Payload
    """


def event_fields(row):
    raw = row.pop("Payload")
    try:
        data = json.loads(raw)["EventData"]["Data"]
    except (ValueError, TypeError, KeyError, RecursionError):
        data = []
    fields = {}
    if isinstance(data, dict):
        data = [data]
    if isinstance(data, list):
        for field in data:
            if not isinstance(field, dict):
                continue
            key = field.get("@Name")
            value = field.get("#text")
            if key in (
                "TaskName",
                "ActionName",
                "TaskInstanceId",
                "ResultCode",
            ) and isinstance(value, (str, int)):
                # Never merge competing values for a field.
                if len(str(value)) > 512:
                    row["truncated_fields"] = True
                fields[key] = None if key in fields else str(value)[:512]
    row.update(fields)
    if not fields.get("TaskName"):
        row["unresolved_task"] = True


DEFINITIONS = """
    SELECT evidence_id, partition_id, source_path, source_inode, task_name, enabled,
           triggers, actions, 'Task definition' AS observation
    FROM task_definitions WHERE evidence_id IS NOT NULL AND partition_id IS NOT NULL
    ORDER BY starts_with(lower(source_path),'/windows/system32/tasks/microsoft/'),
             evidence_id, partition_id, source_path, source_inode, triggers, actions, enabled
"""


def summarize_definition(row):
    for key in ("triggers", "actions"):
        raw = row.pop(key)
        try:
            values = json.loads(raw)
            if not isinstance(values, list):
                raise ValueError
        except (TypeError, ValueError, RecursionError):
            row[key + "_unreadable"] = True
            continue
        # Oversized values remain available in the index and original extraction.
        row[key] = []
        for item in values[:2]:
            if len(json.dumps(item)) > 2048:
                break
            row[key].append(item)
        row[key + "_omitted"] = len(values) - len(row[key])
