"""Exercise provider sizing and checkpoint boundaries with no network access."""

import json
from types import SimpleNamespace

import pytest

from app.agent.context import encoded_size, read_result, request_size
from app.agent.journal import Journal
from app.agent.limits import Limits, POOLS, Pool
from app.agent.loop import run_agent_turn
from app.agent.providers import (
    AnthropicProvider,
    LLMResponse,
    MockProvider,
    OpenAIProvider,
    ToolCall,
)
from app.agent.runs import RunControl
from app.agent.tools import AgentToolkit
from app.case_store import CaseStore
from app.lab_triage import seed


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))
    monkeypatch.setitem(POOLS, "local", Pool())
    seed(tmp_path / "check")
    return CaseStore()


def turn(case, provider, message="investigate", **kw):
    return list(run_agent_turn("check", message, provider, case, None, **kw))


def call(name, args, identifier="a"):
    return LLMResponse("", tool_calls=[ToolCall(identifier, name, args)])


def test_nested_result_after_context_pause(case):
    provider = MockProvider(
        [
            call(
                "query_artifacts",
                {"sql": "SELECT repeat('x',150000) || 'needle' AS value"},
            ),
            call(
                "read_result",
                dict(result_number=1, path=["rows", "0", "0"], offset=150000),
                "b",
            ),
            LLMResponse("done"),
        ]
    )
    events = turn(case, provider, limits=Limits(requests=1))
    assert events[-1]["type"] == "paused"
    state, _ = Journal(case, "check").read()
    source = state["trace"][0]["result"]
    assert source["rows"][0][0].endswith("needle")
    events = turn(
        case, provider, resume_id=state["id"], limits=Limits(request_bytes=50000)
    )
    assert events[-1]["type"] == "done"
    compact = json.loads(provider.recorded_calls[1]["messages"][-1]["content"])
    assert compact["omitted"] and compact["audit_id"] == source["audit_id"]
    assert compact["result_number"] == 1
    retrieved = json.loads(provider.recorded_calls[2]["messages"][-1]["content"])
    assert (
        retrieved["text"] == "needle"
        and retrieved["source_audit_id"] == source["audit_id"]
    )
    assert [e["name"] for e in events if e["type"] == "tool_result"] == ["read_result"]
    assert all(
        e["context"]["request_bytes"] <= 50000 for e in events if e["type"] == "usage"
    )
    assert case.list_messages("check")[-1]["tool_calls"][0]["result"] == source


def test_large_history_and_preset_preserve_current_input(case, monkeypatch):
    turn(case, MockProvider([LLMResponse("old" * 60000)]), "previous")
    original = AgentToolkit.execute

    def large(self, name, args):
        result = original(self, name, args)
        if name == "get_triage_overview":
            result["usb_devices"] = [["q" * 150000]]
        return result

    monkeypatch.setattr(AgentToolkit, "execute", large)
    provider = MockProvider([LLMResponse("done")])
    events = turn(
        case, provider, "/triage\ncurrent", limits=Limits(request_bytes=60000)
    )
    info = next(e["context"] for e in events if e["type"] == "usage")
    assert info["history_omitted"] == 2 and info["results_omitted"] == 3
    msg = provider.recorded_calls[0]["messages"][0]["content"]
    assert msg.startswith("/triage\ncurrent") and "SHARED47" in msg
    records = json.loads(msg.splitlines()[-1])
    assert [
        v["result_number"] for name, v in records if name == "get_triage_overview"
    ] == [3, 4, 5]
    assert len(case.list_messages("check")[1]["content"]) == 180000


def test_oversize_question_no_dispatch_resume(case):
    provider = MockProvider([LLMResponse("done")])
    question = "x" * 130000
    events = turn(case, provider, question)
    assert events[-1]["type"] == "paused" and not provider.recorded_calls
    state, _ = Journal(case, "check").read()
    assert state["requests"] == 0 and not POOLS["local"].calls
    events = turn(case, provider, resume_id=state["id"], limits=Limits(request_bytes=0))
    assert events[-1]["type"] == "done"
    assert provider.recorded_calls[0]["messages"][0]["content"] == question


def test_retry_rechecks_steering_before_dispatch(case, monkeypatch):
    class Throttled(Exception):
        status_code = 429

    class Provider(MockProvider):
        attempts = 0

        def complete(self, *args):
            self.attempts += 1
            if self.attempts == 1:
                raise Throttled()
            return super().complete(*args)

    provider = Provider([LLMResponse("ok")])
    control = RunControl("wait", "check")

    def wait(seconds):
        POOLS["local"].cooldown = 0
        control.add_steering("y" * 150000)

    monkeypatch.setattr(control, "wait", wait)
    events = turn(case, provider, control=control)
    assert events[-1]["type"] == "paused" and provider.attempts == 1
    assert Journal(case, "check").info()["requests"] == 1


def test_repeat_failure_summarizes_without_tool_retry(case, monkeypatch):
    attempts = []

    def fail(self, name, args):
        attempts.append(name)
        raise ValueError("bad column")

    monkeypatch.setattr(AgentToolkit, "execute", fail)
    provider = MockProvider(
        [call("query_artifacts", {"sql": "SELECT nope"}, i) for i in ("a", "b")]
        + [LLMResponse("incomplete")]
    )
    events = turn(case, provider)
    assert attempts == ["query_artifacts"]
    assert provider.recorded_calls[-1]["tools"] == []
    assert any(e.get("result", {}).get("reused_failure") for e in events)


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_provider_body_matches_dispatched_kwargs(kind):
    seen = []

    def create(**kwargs):
        seen.append(kwargs)
        return SimpleNamespace(
            choices=[
                SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=[]))
            ],
            usage=None,
            content=[],
        )

    if kind == "openai":
        provider = OpenAIProvider("test", "fake", enable_gemini_thoughts=True)
        provider.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=create))
        )
    else:
        provider = AnthropicProvider("test", "fake")
        provider.client = SimpleNamespace(messages=SimpleNamespace(create=create))
    messages = [
        dict(role="user", content="hello"),
        dict(
            role="assistant",
            content="",
            tool_calls=[dict(name="check", arguments={"nested": ["abc"]}, id="a")],
        ),
        dict(role="tool", content="{}", tool_call_id="a"),
        dict(
            role="user",
            content=[
                dict(type="image_url", image_url={"url": "data:image/png;base64,AA=="})
            ],
        ),
    ]
    tools = [
        dict(name="check", description="description", parameters={"type": "object"})
    ]
    size = request_size(provider, "system", messages, tools)
    provider.complete("system", messages, tools)
    assert size == encoded_size(seen[0])


def test_result_paging_bounds():
    trace = [dict(name="query_artifacts", result={"rows": [["x" * 5000], ["y"]]})]
    assert (
        read_result(trace, dict(result_number=1, path=["rows"], limit=1))["next_offset"]
        == 1
    )
    for args in (
        dict(result_number=0),
        dict(result_number=2),
        dict(result_number=1, path=["rows", "-1"]),
        dict(result_number=1, offset=-1),
    ):
        with pytest.raises(ValueError):
            read_result(trace, args)


@pytest.mark.parametrize("where", ["request", "tool"])
def test_pause_during_reservation_does_not_dispatch(case, monkeypatch, where):
    control = RunControl("reserving", "check")
    provider = MockProvider(
        [call("query_artifacts", {"sql": "SELECT 1"}), LLMResponse("done")]
    )
    original = Journal.save

    def save(self, state, *args, **kwargs):
        original(self, state, *args, **kwargs)
        if state.get("inflight") if where == "tool" else state["requests"] == 1:
            control.request_pause()

    monkeypatch.setattr(Journal, "save", save)
    events = turn(case, provider, control=control)
    assert events[-1]["type"] == "paused"
    state, _ = Journal(case, "check").read()
    count = int(where == "tool")
    assert (
        state["requests"]
        == len(provider.recorded_calls)
        == len(POOLS["local"].calls)
        == count
    )
    assert not state["trace"] and not state["inflight"]
    monkeypatch.setattr(Journal, "save", original)
    resumed = turn(case, provider, resume_id=state["id"])
    assert resumed[-1]["type"] == "done"
    assert sum(e["type"] == "tool_result" for e in resumed) == 1


def test_tpm_compacts_before_pause(case):
    provider = MockProvider(
        [
            call("query_artifacts", {"sql": "SELECT repeat('z',90000)"}),
            LLMResponse("done"),
        ]
    )
    events = turn(
        case,
        provider,
        limits=Limits(tpm=30000, utilization=100, request_bytes=0, wait_seconds=0),
    )
    assert events[-1]["type"] == "done"
    last = [e["context"] for e in events if e["type"] == "usage"][-1]
    assert last["original_bytes"] > 90000 > last["request_bytes"]
    assert last["results_omitted"] == 1


def test_schema_repair_and_page_replay(case):
    from app.review import reproduce

    class Repair:
        def complete(self, prompt, messages, tools):
            if messages[-1]["role"] == "user":
                return call(
                    "query_artifacts", dict(sql="SELECT FilePath FROM prefetch_entries")
                )
            result = json.loads(messages[-1]["content"])
            if "error" in result:
                assert "audit_id" not in result
                fields = result["available_columns"]["prefetch_entries"]
                path = next(name for name in fields if name.endswith("Path"))
                self.sql = f"SELECT evidence_id,partition_id,{path} FROM prefetch_entries ORDER BY evidence_id,partition_id,ExecutableName"
                return call("query_artifacts", dict(sql=self.sql, limit=1), "b")
            if result["truncated"]:
                assert result["rows"] == [["E001", 1, None]]
                self.first = result["audit_id"]
                return call(
                    "query_artifacts",
                    dict(sql=self.sql, limit=1, offset=result["next_offset"]),
                    "c",
                )
            assert result["rows"] == [["E002", 2, "C:/Windows/SAFE.EXE"]]
            assert result["offset"] == 1 and "next_offset" not in result
            self.second = result["audit_id"]
            return LLMResponse(
                f"Missing on E001 [#{self.first}], available on E002 [#{self.second}]"
            )

    provider = Repair()
    events = turn(case, provider, limits=Limits(requests=4, request_bytes=48000))
    assert events[-1]["type"] == "done"
    assert provider.first != provider.second
    for aid in [provider.first, provider.second]:
        assert reproduce(case, "check", aid)["matches"]


def test_query_limit_distinct_from_prompt_omission(case):
    sql = "SELECT i,repeat('x',120000) AS detail FROM range(3) t(i) ORDER BY i"
    provider = MockProvider(
        [
            call("query_artifacts", dict(sql=sql, limit=1)),
            call("read_result", dict(result_number=1, path=["rows"], offset=1), "b"),
            call("query_artifacts", dict(sql=sql, limit=1, offset=1), "c"),
            LLMResponse("done"),
        ]
    )
    assert (
        turn(case, provider, limits=Limits(request_bytes=48000))[-1]["type"] == "done"
    )
    first, within, second = [
        json.loads(c["messages"][-1]["content"]) for c in provider.recorded_calls[1:]
    ]
    assert first["omitted"] and first["truncated"] and first["next_offset"] == 1
    assert within["total"] == 1 and not within["items"]
    assert second["offset"] == 1 and second["next_offset"] == 2
    assert first["audit_id"] != second["audit_id"]


def test_paging_guards_and_legacy_snapshot(case):
    from app.review import reproduce

    def page(sql, offset=1):
        return case.query_artifacts(
            "check", sql, limit=2, offset=offset, initiator="agent"
        )

    for sql in [
        "SELECT 'ORDER BY' -- order by x",
        "WITH x AS (SELECT 1 ORDER BY 1) SELECT * FROM x",
        "SELECT row_number() OVER (ORDER BY 1)",
        "SELECT 1 ORDER BY 1 LIMIT 1",
        "SELECT 1 ORDER BY 1 OFFSET 0",
        "SELECT 1 ORDER BY 1 FETCH FIRST ROW ONLY",
    ]:
        with pytest.raises(ValueError, match="ORDER BY|Remove"):
            page(sql)
    sql = "SELECT 'é',i FROM range(131) t(i) ORDER /*ok*/ BY i -- limit 1"
    for invalid in [-1, True, 1.5, 100001]:
        with pytest.raises(ValueError, match="offset"):
            page(sql, invalid)
    assert page(sql, 129)["rows"] == [["é", 129], ["é", 130]]
    assert page(sql, 131)["rows"] == []
    assert "paging_hint" in page("SELECT 1 LIMIT 1", 0)
    assert "paging_hint" in page("SELECT * FROM range(5)", 0)
    typo = page("SELECT * FROM prefetch_entrie", 0)
    assert "prefetch_entries" in typo["similar_tables"]["prefetch_entrie"]
    legacy = case.query_artifacts("check", sql, limit=2)
    assert (
        "offset" not in legacy
        and reproduce(case, "check", legacy["audit_id"])["matches"]
    )


def test_export_reproduces_ordered_page(case):
    import shlex
    import duckdb
    from app.export.exporter import render_reproduce_script
    from app.review import audit_detail

    sql = "SELECT i FROM range(10) t(i) ORDER BY i DESC -- trailing comment"
    page = case.query_artifacts("check", sql, limit=2, offset=3)
    entry = audit_detail(case, "check", page["audit_id"])["entry"]
    script = render_reproduce_script(
        dict(
            case=dict(name="check", id="fixture"),
            evidence=[],
            exported_at_utc="",
            command_manifest=[entry],
        )
    )
    command = shlex.split(script, comments=True)
    assert command[-2] == "-c"
    with duckdb.connect() as db:
        assert db.execute(command[-1]).fetchall() == [(6,), (5,)]


def test_provider_cannot_dispatch_unavailable_tools(case, monkeypatch):
    from app.agent import loop

    monkeypatch.setattr(loop, "AGENT_TOOLS", [
        t for t in loop.AGENT_TOOLS if t["name"] != "create_finding"
    ])
    original = AgentToolkit.execute
    executed = []

    def track(self, name, arguments):
        executed.append(name)
        return original(self, name, arguments)

    monkeypatch.setattr(AgentToolkit, "execute", track)
    provider = MockProvider([
        LLMResponse("", tool_calls=[
            ToolCall("a", "create_finding", {}),
            ToolCall("b", "review_finding", {"finding_id": 2}),
            ToolCall("c", "query_artifacts", {"sql": "SELECT 1"}),
        ]),
        LLMResponse("done"),
    ])
    events = turn(case, provider)
    results = [e["result"] for e in events if e["type"] == "tool_result"]
    assert executed == ["query_artifacts"]
    assert all("unavailable" in r["error"] for r in results[:2])
    assert results[2]["rows"] == [[1]]
    assert "Saving findings is unavailable" in provider.recorded_calls[0]["system_prompt"]


def test_analyst_verify_can_use_internal_review_tool(case):
    audit = case.query_artifacts("check", "SELECT 1")["audit_id"]
    finding = case.create_finding("check", "Lead", "Observed", "Check", {}, [audit])
    events = turn(case, MockProvider([LLMResponse("done")]), f"/verify {finding['id']}")
    (result,) = [
        e["result"] for e in events
        if e["type"] == "tool_result" and e["name"] == "review_finding"
    ]
    assert result["finding"]["id"] == finding["id"]
    assert [c["audit_id"] for c in result["citations"]] == [audit]
