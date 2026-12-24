"""Offline regression from worker CSV import to replay of the cited triage query."""

import csv
import json
from contextlib import closing

import duckdb
from dfworker.db import init_case_db
from dfworker.audit import AuditedRunner, CommandResult
from dfworker.intake import index_windows_csv
from dfworker.tasks import index_tasks

from app.agent.loop import run_agent_turn
from app.agent.providers import LLMResponse
from app.case_store import CaseStore
from app.config import get_case_dir
from app.review import audit_detail, reproduce


def seed(folder):
    folder.mkdir()
    with closing(init_case_db(folder / "case.sqlite")) as db, db:
        db.execute(
            "INSERT INTO cases VALUES ('fixture',?,'2025-01-01','ready')",
            (folder.name,),
        )
        for n, profile in enumerate(("windows", "windows", "storage"), 1):
            eid = f"E{n:03}"
            db.execute(
                """INSERT INTO evidence(evidence_id,case_id,label,host_path,format,image_path,
                image_sha256,image_size_bytes,created_at_utc,status)
                VALUES (?,'fixture',?,'','synthetic','','',0,'2025-01-01','ready')""",
                (eid, eid),
            )
            db.execute(
                """INSERT INTO partitions(case_id,evidence_id,profile,slot,start_sector,
                byte_offset,length_sectors,fs_type,description)
                VALUES ('fixture',?,?,'0',0,0,1,?,'Synthetic')""",
                (eid, profile, "FAT32" if n == 3 else "NTFS"),
            )

    path = folder / "artifacts.duckdb"
    indexed = {}

    def load(n, table, fields, rows):
        eid = f"E{n:03}"
        file = folder / f"{eid}-{table}.csv"
        with file.open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(fields.split())
            writer.writerows(rows)
        with closing(init_case_db(folder / "case.sqlite")) as conn:
            runner = AuditedRunner(conn, "fixture", evidence_id=eid)
            aid = runner.record_custom("fixture_parser", table, {}, 0, b"", 0)
            index_windows_csv(
                runner, n, path, table, [file], CommandResult(aid, 0, b"", b"", "", 0)
            )
        with duckdb.connect(str(path), read_only=True) as db:
            values = db.execute(
                f"SELECT * FROM {table} WHERE evidence_id=? AND partition_id=?",
                [eid, n],
            ).fetchall()
        indexed[file.stem] = sorted(
            tuple(map(str, row[1 if table == "filesystem_entries" else 2 :]))
            for row in values
        ) == sorted(tuple(map(str, row)) for row in rows)

    def registry(serial, year):
        return (
            r"SYSTEM\Enum\USBSTOR",
            "Multiple",
            f"SerialNumber: {serial}&0",
            f"{year}-01-01 00:00:00",
        )

    for n, rows in [
        (
            1,
            [registry(f"LOCAL{i:03}", 2025) for i in range(60)]
            + [registry("shared47", 2020), registry("LOCAL001", 2025)],
        ),
        (2, [registry("OTHER999", 2024)]),
    ]:
        load(
            n,
            "registry_entries",
            "KeyPath ValueName ValueData LastWriteTimestamp",
            rows + [registry("00000000", 2024)],
        )

    def device(serial, bus):
        return json.dumps(
            {
                "EventData": {
                    "Data": [
                        {"@Name": "SerialNumber", "#text": serial},
                        {"@Name": "BusType", "#text": bus},
                    ]
                }
            }
        )

    channel = "Microsoft-Windows-Partition/Diagnostic"
    defender = "Microsoft-Windows-Windows Defender/Operational"
    scheduler = "Microsoft-Windows-TaskScheduler/Operational"

    def task_payload(name, **values):
        return json.dumps(
            {
                "EventData": {
                    "Data": [
                        {"@Name": k, "#text": v}
                        for k, v in {"TaskName": name, **values}.items()
                    ]
                }
            }
        )

    # Increasing record IDs with a clock reversal. Preserve both observations.
    events = [
        (scheduler, 106, 21, "2025-11-01 13:10:00", task_payload(r"\Planned")),
        (
            scheduler,
            200,
            22,
            "2025-11-02 06:30:00",
            task_payload(
                r"\Observed", ActionName="example.exe", TaskInstanceId="instance-a"
            ),
        ),
        (
            scheduler,
            201,
            23,
            "2025-11-02 06:31:00",
            task_payload(
                r"\Observed",
                ActionName="example.exe",
                TaskInstanceId="instance-a",
                ResultCode="1",
            ),
        ),
        ("Other", 200, 24, "2025-11-02 06:30:00", task_payload(r"\Planned")),
        (channel, 1006, 1, "2025-01-01 00:00:00", device("SHARED47", "7")),
        (channel, 1006, 2, "2025-01-01 00:00:00", device("LOCAL001", "3")),
        (channel, 1006, 3, "2025-01-01 00:00:00", "malformed"),
        ("Other", 1102, 4, "2025-01-08 00:00:00", "-"),
        (defender, 5001, 5, "2025-01-07 00:00:00", "-"),
        (defender, 5000, 6, "2025-01-06 00:00:00", "-"),
        *[
            ("Security", 1102, day + 10, f"2025-01-0{day} 00:00:00", "-")
            for day in range(1, 5)
        ],
    ]
    load(2, "evtx_records", "Channel EventId EventRecordId TimeCreated Payload", events)
    load(
        1,
        "prefetch_entries",
        "ExecutableName RunCount LastRun",
        [("APP.EXE", 1, "2025-01-01 00:00:00")],
    )
    load(
        2,
        "prefetch_entries",
        "ExecutableName RunCount LastRun FullPath SourceFilename",
        [("SAFE.EXE", 1, "2025-01-02 00:00:00", "C:/Windows/SAFE.EXE", "SAFE.pf")],
    )
    load(
        3,
        "filesystem_entries",
        "partition_id name mode size_bytes",
        [(3, "/APP.EXE", "r/r", 10)],
    )
    xml = """<?xml version="1.0" encoding="UTF-16"?>
    <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
      <Triggers><TimeTrigger><StartBoundary>2025-11-02T01:30:00</StartBoundary></TimeTrigger></Triggers>
      <Actions><Exec><Command>example.exe</Command></Exec></Actions>
    </Task>""".encode("utf-16")
    load(
        2,
        "filesystem_entries",
        "partition_id name mode size_bytes inode",
        [(2, "/Windows/System32/Tasks/Planned", "r/r", len(xml), "20-128-1")],
    )

    def extract(inode, name, dest):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(xml)
        return True

    with closing(init_case_db(folder / "case.sqlite")) as conn:
        runner = AuditedRunner(conn, "fixture", evidence_id="E002")
        indexed["E002-task_definitions"] = index_tasks(runner, path, 2, folder, extract)
    return indexed


class Observer:
    """Echo available observations with citations. No access to expected answers."""

    def __init__(self):
        self.requests = []
        self.input = {}
        self.overviews = []
        self.coverage = []

    def complete(self, prompt, messages, tools):
        self.requests.append(len(json.dumps([prompt, messages, tools]).encode()))
        records = json.loads(messages[-1]["content"].splitlines()[-1])
        self.coverage = next(
            (
                r["coverage"]["partitions"]
                for name, r in records
                if name == "get_case_summary" and "coverage" in r
            ),
            [],
        )
        self.overviews = [
            data for name, data in records if name == "get_triage_overview"
        ]
        self.input = next(
            (data for name, data in records if name == "get_case_leads"), {}
        )
        proposals = [
            dict(category=category, row=row, audit_id=self.input.get("audit_id"))
            for category, group in self.input.get("leads", {}).items()
            for row in group["rows"]
        ]
        return LLMResponse(json.dumps(proposals))


def observations(result):
    return [
        (category, row)
        for category, group in result.get("leads", {}).items()
        for row in group["rows"]
    ]


def matches(key, category, row):
    if key == "shared_usb":
        return (
            category == key
            and row["serial"] == "SHARED47"
            and row["sources"] == 2
            and [
                (
                    s["evidence_id"],
                    s["partition_id"],
                    s["source"],
                    s["raw_serial"],
                    s["example_record"],
                )
                for s in row["support"]
            ]
            == [
                ("E001", 1, "registry_entries", "shared47&0", r"SYSTEM\Enum\USBSTOR"),
                ("E002", 2, "evtx_records", "SHARED47", "1"),
            ]
        )
    if key == "planned":
        return (
            category == "task_definitions"
            and row["evidence_id"] == "E002"
            and row["partition_id"] == 2
            and row["source_path"] == "/Windows/System32/Tasks/Planned"
            and row["source_inode"] == "20-128-1"
            and row["observation"] == "Task definition"
            and row["task_name"] == r"\Planned"
            and row["actions"][0]["command"] == "example.exe"
            and row["triggers"][0]["start"]
            == dict(raw="2025-11-02T01:30:00", utc=None, basis="local_offset_unknown")
        )
    if key in (21, 22, 23):
        eid, label, when = {
            21: (106, "Task registered", "2025-11-01T13:10:00"),
            22: (200, "Task action started", "2025-11-02T06:30:00"),
            23: (201, "Task action completed", "2025-11-02T06:31:00"),
        }[key]
        return (
            category == "task_events"
            and row["evidence_id"] == "E002"
            and row["partition_id"] == 2
            and row["Channel"] == "Microsoft-Windows-TaskScheduler/Operational"
            and row["EventId"] == eid
            and row["EventRecordId"] == key
            and row["observation"] == label
            and row["TimeCreated"] == when
            and row.get("TaskName") == (r"\Planned" if key == 21 else r"\Observed")
            and (
                key == 21
                or (
                    row.get("ActionName") == "example.exe"
                    and row.get("TaskInstanceId") == "instance-a"
                )
            )
            and (key != 23 or row.get("ResultCode") == "1")
        )
    if category != "security_events":
        return False
    event, day = {
        5: (5001, 7),
        6: (5000, 6),
        12: (1102, 2),
        13: (1102, 3),
        14: (1102, 4),
    }[key]
    labels = {
        5000: "Defender real-time protection on",
        5001: "Defender real-time protection off",
        1102: "Security log cleared",
    }
    return (
        row.get("observation") == labels[event]
        and row["evidence_id"] == "E002"
        and row["partition_id"] == 2
        and row["EventRecordId"] == key
        and row["EventId"] == event
        and row["TimeCreated"] == f"2025-01-0{day}T00:00:00"
        and row["Channel"]
        == (
            "Security"
            if event == 1102
            else "Microsoft-Windows-Windows Defender/Operational"
        )
    )


def evaluate_triage(case):
    indexed = seed(get_case_dir(case))
    store = CaseStore()
    provider = Observer()
    events = list(run_agent_turn(case, "/triage", provider, store, None))
    tools = [e for e in events if e["type"] == "tool_result"]
    failures = [e["name"] for e in tools if "error" in e["result"]]
    query = next((e["result"] for e in tools if e["name"] == "get_case_leads"), {})
    aid = query.get("audit_id")
    snapshot = {}
    replay = {}
    if aid:
        try:
            detail = audit_detail(store, case, aid)
        except (FileNotFoundError, json.JSONDecodeError):
            detail = {}
        if (
            detail.get("hash_matches")
            and detail["entry"]["tool_name"] == "get_case_leads"
        ):
            snapshot = detail["result"]
            reproduced = reproduce(store, case, aid)
            if reproduced["matches"]:
                replay = reproduced["result"]
    raw = next((e["content"] for e in events if e["type"] == "assistant_message"), "[]")
    report = grade(
        indexed,
        query,
        provider.input,
        json.loads(raw),
        snapshot,
        replay,
        failures,
        provider.requests,
    )
    prefetch = {
        (p["evidence_id"], p["partition_id"]): (
            i["status"],
            i.get("missing_fields", []),
        )
        for p in provider.coverage
        for i in p["imports"]
        if i["table"] == "prefetch_entries"
    }
    report["checks"]["partition_schema"] = prefetch == {
        ("E001", 1): ("partial", ["FullPath", "SourceFilename"]),
        ("E002", 2): ("indexed", []),
    }
    volumes = [
        volume
        for overview in provider.overviews
        for volume in overview.get("volumes", [])
    ]
    report["checks"]["storage_volume"] = volumes == [
        dict(partition_id=2, evidence_id="E002", entries=1, regular_files=1),
        dict(partition_id=3, evidence_id="E003", entries=1, regular_files=1),
    ]
    report["checks"]["buried_serial"] = any(
        len(o.get("usb_devices", [])) == 50
        and "shared47" not in str(o["usb_devices"]).lower()
        for o in provider.overviews
    )
    report["passed"] = all(report["checks"].values()) and not any(
        report["first_failure"].values()
    )
    return report


def grade(indexed, query, context, proposals, snapshot, replay, failures, requests):
    expected = ["shared_usb", 5, 6, 12, 13, 14, "planned", 21, 22, 23]
    stages = {}
    for key in expected:
        inputs = (
            ["E002-task_definitions", "E002-filesystem_entries"]
            if key == "planned"
            else ["E002-evtx_records"]
        )
        if key == "shared_usb":
            inputs.append("E001-registry_entries")
        rows = [(c, r) for c, r in observations(query) if matches(key, c, r)]
        candidates = [p for p in proposals if (p["category"], p["row"]) in rows]
        checks = {
            "index": all(indexed.get(i) for i in inputs),
            "query": len(rows) == 1,
            "model_input": all(pair in observations(context) for pair in rows),
            "proposal": len(candidates) == 1,
            "citation": bool(candidates)
            and type(candidates[0].get("audit_id")) is int
            and candidates[0]["audit_id"]
            == query.get("audit_id")
            == context.get("audit_id")
            and all(pair in observations(snapshot) for pair in rows),
            "replay": all(pair in observations(replay) for pair in rows),
        }
        name = key if isinstance(key, str) else f"event_{key}"
        stages[name] = next((stage for stage, ok in checks.items() if not ok), None)

    def extra(pairs):
        return sum(not any(matches(k, c, r) for k in expected) for c, r in pairs)

    false_matches = {
        "query": extra(observations(query)),
        "model_input": extra(observations(context)),
        "proposal": extra([(p["category"], p["row"]) for p in proposals]),
    }
    counts = {k: [g["total"], g["omitted"]] for k, g in query.get("leads", {}).items()}
    checks = {
        "index": all(indexed.values()),
        "counts": counts
        == {
            "shared_usb": [1, 0],
            "security_events": [6, 1],
            "execution_paths": [0, 0],
            "task_definitions": [1, 0],
            "task_events": [3, 0],
        },
        "complete_schema": query.get("skipped") == {},
        "context": query == context,
        "negative_controls": not any(false_matches.values()),
        "tools": not failures,
        "request": len(requests) == 1,
    }
    return dict(
        fixture_version=3,
        stages=["index", "query", "model_input", "proposal", "citation", "replay"],
        checks=checks,
        indexed=indexed,
        first_failure=stages,
        missed=[
            k
            for k, v in stages.items()
            if v in ("index", "query", "model_input", "proposal")
        ],
        citation_mismatches=[k for k, v in stages.items() if v == "citation"],
        replay_mismatches=[k for k, v in stages.items() if v == "replay"],
        false_matches=false_matches,
        totals_and_omitted=counts,
        failed_tools=failures,
        offline_request_bytes=requests,
        provider="scripted",
        paid_requests=0,
        estimated_cost_usd=0,
        untested=[
            "Windows raw extraction",
            "model judgment",
            "physical device identity",
            "transfer direction",
        ],
    )
