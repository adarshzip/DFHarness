"""Exercise the scorecard itself, including failures beyond successful tool calls."""

import json

import duckdb
import pytest

from app import lab_triage
from app.agent import presets
from app.config import get_case_dir


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))


def test_clean_regression_is_repeatable():
    first = lab_triage.evaluate_triage("one")
    second = lab_triage.evaluate_triage("two")
    assert first["passed"] and first == second
    assert len(first["first_failure"]) == 10
    assert first["totals_and_omitted"]["security_events"] == [6, 1]
    assert first["paid_requests"] == 0


def test_lost_lead_in_prompt(monkeypatch):
    original = presets.context

    def truncate(batch, trace):
        prefix, data = original(batch, trace).rsplit("\n", 1)
        records = json.loads(data)
        for name, result in records:
            if name == "get_case_leads":
                result["leads"]["shared_usb"]["rows"].clear()
        return prefix + "\n" + json.dumps(records)

    monkeypatch.setattr(presets, "context", truncate)
    report = lab_triage.evaluate_triage("lost")
    assert not report["passed"]
    assert report["first_failure"]["shared_usb"] == "model_input"
    assert report["missed"] == ["shared_usb"]


@pytest.mark.parametrize("fault", ["citation", "proposal", "extra"])
def test_bad_proposal(monkeypatch, fault):
    original = lab_triage.Observer.complete

    def corrupt(self, prompt, messages, tools):
        response = original(self, prompt, messages, tools)
        proposals = json.loads(response.content)
        item = next(p for p in proposals if p["category"] == "shared_usb")
        if fault == "citation":
            item["audit_id"] += 1  # A valid audit from a different tool.
        elif fault == "proposal":
            proposals.remove(item)
        else:
            proposals.append(dict(item, row=dict(item["row"], serial="LOCAL001")))
        return lab_triage.LLMResponse(json.dumps(proposals))

    monkeypatch.setattr(lab_triage.Observer, "complete", corrupt)
    report = lab_triage.evaluate_triage("bad")
    assert not report["passed"]
    if fault == "extra":
        assert report["false_matches"]["proposal"] == 1
    else:
        assert report["first_failure"]["shared_usb"] == fault


def test_index_changes_before_replay(monkeypatch):
    original = lab_triage.reproduce

    def change_index(store, case, aid):
        with duckdb.connect(str(get_case_dir(case) / "artifacts.duckdb")) as db:
            db.execute("DELETE FROM evtx_records WHERE EventRecordId=5")
        return original(store, case, aid)

    monkeypatch.setattr(lab_triage, "reproduce", change_index)
    report = lab_triage.evaluate_triage("drift")
    assert not report["passed"]
    # The one cited audit covers the entire lead set.
    assert len(report["replay_mismatches"]) == 10


def test_partition_import_outcomes_and_export():
    from contextlib import closing
    from dfworker.audit import AuditedRunner, CommandResult
    from dfworker.db import init_case_db
    from dfworker.intake import index_windows_csv
    from app.export.exporter import build_export_bundle, render_markdown_report

    folder = get_case_dir("outcomes")
    lab_triage.seed(folder)
    with closing(init_case_db(folder / "case.sqlite")) as db:
        runner = AuditedRunner(db, "fixture", evidence_id="E001")
        for table, code, text in [
            ("empty_entries", 0, "field\n"),
            ("failed_entries", 1, None),
            ("missing_entries", 0, None),
            ("broken_entries", 0, "field\n1,2\n"),
            ("partial_entries", 2, "field\n1\n"),
            ("blank_entries", 0, ""),
        ]:
            file = folder / (table + ".csv")
            if text is not None:
                file.write_text(text)
            aid = runner.record_custom("test_parser", table, {}, code, b"", 0)
            index_windows_csv(
                runner,
                1,
                folder / "artifacts.duckdb",
                table,
                [file] if text is not None else [],
                CommandResult(aid, code, b"", b"", "", 0),
            )
        runner.record_custom(
            "index_csv",
            "legacy",
            dict(table="evtx_records", partition=1, rows=0, files=["legacy"]),
            0,
            b"",
            0,
        )
        runner.record_custom(
            "index_csv", "other", dict(table="wrong", partition=2, rows=2), 0, b"", 0
        )
        runner.record_custom(
            "application_source",
            "skipped",
            dict(partition=1, reason="unsupported_format"),
            1,
            b"",
            0,
        )
    bundle = build_export_bundle(lab_triage.CaseStore(), "outcomes")
    first, second, storage = bundle["coverage"]["partitions"]
    assert first["application_issues"]["unsupported_format"]["count"] == 1
    assert not second["application_issues"]
    assert all(
        item["table"] != "wrong"
        for part in [first, second, storage]
        for item in part["imports"]
    )
    by_table = {item["table"]: item for item in first["imports"]}
    assert {k: v["status"] for k, v in by_table.items()} == {
        "empty_entries": "empty",
        "failed_entries": "parser_failed",
        "missing_entries": "no_output",
        "broken_entries": "import_failed",
        "partial_entries": "partial",
        "blank_entries": "no_output",
        "evtx_records": "unknown",
        "registry_entries": "indexed",
        "prefetch_entries": "partial",
    }
    assert by_table["partial_entries"]["rows"] == 1
    assert by_table["partial_entries"]["parser_exit"] == 2
    markdown = render_markdown_report(bundle)
    assert "missing FullPath, SourceFilename" in markdown
    assert "failed_entries · parser_failed" in markdown


def test_task_timeline_keeps_plans_out_of_action_history():
    lab_triage.seed(get_case_dir("schedule"))
    store = lab_triage.CaseStore()

    def timeline(search):
        return store.case_timeline("schedule", source="evtx_records", search=search)

    history = store.get_case_leads("schedule")["task_log_coverage"]
    assert history == [
        dict(
            evidence_id="E002",
            partition_id=2,
            operational_records=3,
            security_records=4,
        )
    ]
    planned = timeline("Planned")["events"]
    assert [row["event"] for row in planned] == ["Task registered"]
    page = timeline("Observed")
    start, end = page["events"]
    assert (
        start["event"] == "Task action started"
        and start["time_utc"] == "2025-11-02T06:30:00.000000Z"
    )
    assert "EventRecordId=22" in start["reference"]
    assert end["event"] == "Task action completed" and "ResultCode=1" in end["detail"]
    assert lab_triage.reproduce(store, "schedule", page["audit_id"])["matches"]
    with duckdb.connect(str(get_case_dir("schedule") / "artifacts.duckdb")) as db:
        db.execute("UPDATE evtx_records SET Payload='bad' WHERE EventRecordId=22")
    events = store.get_case_leads("schedule")["leads"]["task_events"]["rows"]
    assert next(e for e in events if e["EventRecordId"] == 22)["unresolved_task"]
    assert not timeline("Observed")["events"][0]["event"] == "Task action started"
