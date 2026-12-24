"""Use real CSV imports, scoped timelines and SQL at a UTC date boundary."""

import json
import sqlite3
from contextlib import closing

import pytest
from dfworker.audit import AuditedRunner
from dfworker.db import init_case_db
from dfworker.intake import index_windows_csv

from app.agent.context import _reference
from app.agent.tools import AgentToolkit
from app.case_store import CaseStore
from app.lab_investigation import seed_visits
from app.review import audit_detail, reproduce


@pytest.fixture
def kit(monkeypatch, tmp_path):
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))
    seed_visits(tmp_path / "visits")
    return AgentToolkit("visits", CaseStore(), None)


def test_midnight_scope_counts_and_titles(kit):
    args = dict(source="browser_visits", start_utc="2025-02-07", end_utc="2025-02-07")
    first = kit.execute("case_timeline", args)
    assert first["minimum_rows"] == 26 and first["next_offset"] == 25
    assert "lacks title" in str(first["evidence_limits"])
    assert "prefetch" not in str(first["evidence_limits"])
    last = kit.execute("case_timeline", dict(args, offset=25))
    assert (
        last["row_count"] == 7 and last["minimum_rows"] == 32 and not last["truncated"]
    )
    assert last["events"][-1]["time_utc"] == "2025-02-07T00:27:01.000000Z"
    scoped = kit.execute("case_timeline", dict(args, evidence_id="E002"))
    assert len(scoped["events"]) == 4 and "evidence_limits" not in scoped
    assert "Archive" in scoped["events"][-1]["detail"]
    empty = kit.execute("case_timeline", dict(args, evidence_id="E003"))
    assert "Coverage unknown" in str(empty["evidence_limits"])
    query = """SELECT evidence_id,partition_id,count(*),count(distinct url),max(visit_utc),
        arg_max(title,visit_utc) FROM browser_visits WHERE visit_utc >= TIMESTAMP '2025-02-07'
        AND visit_utc < TIMESTAMP '2025-02-08' GROUP BY ALL ORDER BY evidence_id"""
    counts = kit.execute("query_artifacts", dict(sql=query, limit=1))
    assert counts["minimum_rows"] == 2
    assert counts["rows"] == [["E001", 1, 28, 2, "2025-02-07T00:27:01+00:00", None]]
    assert "E001 p1" in str(counts["evidence_limits"])
    second = kit.execute("query_artifacts", dict(sql=query, offset=1))
    assert second["rows"] == [["E002", 2, 4, 3, "2025-02-07T00:03:02+00:00", "Archive"]]
    assert (
        kit.execute("query_artifacts", dict(sql=query, offset=20))["minimum_rows"] == 0
    )
    for result in (counts, first, last):
        detail = audit_detail(kit.store, "visits", result["audit_id"])
        assert detail["hash_matches"] and "evidence_limits" not in detail["result"]
        assert reproduce(kit.store, "visits", result["audit_id"])["matches"]
        ref = _reference([dict(name=detail["entry"]["tool_name"], result=result)], 1)
        assert ref["evidence_limits"] == result["evidence_limits"]
        assert ref["minimum_rows"] == result["minimum_rows"]


def test_import_files_with_different_columns(kit, tmp_path):
    folder = tmp_path / "visits"
    files = [tmp_path / "alpha.csv", tmp_path / "beta.csv"]
    files[0].write_text("Employee,Department\nAna,Science\n")
    files[1].write_text("Employee\nAri\n")
    with closing(init_case_db(folder / "case.sqlite")) as db:
        runner = AuditedRunner(db, "fixture", evidence_id="E002")
        index_windows_csv(
            runner, 2, folder / "artifacts.duckdb", "directory_entries", files
        )
    result = kit.execute(
        "query_artifacts",
        dict(sql="SELECT * FROM directory_entries ORDER BY Employee LIMIT 2"),
    )
    assert "lacks department" in str(result["evidence_limits"])
    assert "restricts" in str(result["evidence_limits"])
    assert result["rows"][0][-1] == "Science"
    assert "title" not in str(result["evidence_limits"])


def test_legacy_timezone_replay(kit, tmp_path):
    result = kit.store.query_artifacts(
        "visits", "SELECT current_setting('TimeZone')", utc=False
    )
    with sqlite3.connect(tmp_path / "visits" / "case.sqlite") as db:
        db.execute(
            "UPDATE audit_log SET args_json=json_remove(args_json,'$.utc') WHERE id=?",
            (result["audit_id"],),
        )
    assert reproduce(kit.store, "visits", result["audit_id"])["matches"]
    current = kit.execute(
        "query_artifacts", dict(sql="SELECT current_setting('TimeZone')")
    )
    assert current["rows"] == [["UTC"]]
    entry = audit_detail(kit.store, "visits", current["audit_id"])["entry"]
    assert json.loads(entry["args_json"])["utc"] is True


def test_timeline_preset_context_before_finding(kit):
    from app.agent.loop import run_agent_turn
    from app.agent.providers import LLMResponse, MockProvider, ToolCall
    from app.lab_investigation import QUESTION

    provider = MockProvider(
        [
            LLMResponse(
                "",
                tool_calls=[
                    ToolCall(
                        "more",
                        "case_timeline",
                        dict(start_utc="2025-02-07", end_utc="2025-02-07", offset=25),
                    )
                ],
            ),
            LLMResponse("done"),
        ]
    )
    events = list(
        run_agent_turn(
            "visits",
            "/timeline 2025-02-07 2025-02-07\n" + QUESTION,
            provider,
            kit.store,
            None,
        )
    )
    assert events[-1]["type"] == "done"
    first = provider.recorded_calls[0]["messages"][0]["content"]
    baseline = dict(json.loads(first.splitlines()[-1]))["case_timeline"]
    assert baseline["minimum_rows"] == 26 and baseline["next_offset"] == 25
    assert "lacks title" in str(baseline["evidence_limits"])
    last = json.loads(provider.recorded_calls[1]["messages"][-1]["content"])
    assert last["minimum_rows"] == 32 and not last["truncated"]
    assert baseline["audit_id"] != last["audit_id"]
    visits = baseline["events"] + last["events"]
    assert len({(e["evidence_id"], e["reference"]) for e in visits}) == 32
    assert all(e["time_utc"].startswith("2025-02-07T") for e in visits)
