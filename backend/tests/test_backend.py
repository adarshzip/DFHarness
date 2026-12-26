"""Backend unit and API integration tests."""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import time
from pathlib import Path

import duckdb
import pytest
from fastapi.testclient import TestClient

from app.agent.providers import (
    LLMResponse,
    MockProvider,
    OpenAIProvider,
    ToolCall,
    build_provider,
)
from app.case_store import CaseStore
from app.main import app, get_bridge


class FakeBridge:
    """Stub WorkerBridge for testing backend routes and agent tools without Docker."""

    def run_list_dir(self, case_name: str, partition_id: int, inode: str | None = None, initiator: str = "human") -> dict:
        return {"audit_id": 1, "exit_code": 0, "entries": [{"entry_type": "r/r", "deleted": False, "inode": "10", "name": "evil.exe"}]}

    def run_istat(self, case_name: str, partition_id: int, inode: str, initiator: str = "human") -> dict:
        return {"audit_id": 1, "exit_code": 0, "output_sha256": "abc", "stdout": "MFT Entry Header Values:", "stderr": ""}

    def run_extract(self, case_name: str, partition_id: int, inode: str, original_path: str | None = None, initiator: str = "agent") -> dict:
        return {"extracted_file_id": 1, "audit_id": 1, "local_path": "/case/extracted/p1/adhoc/10_evil.exe", "md5": "d41d8cd98f00b204e9800998ecf8427e", "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha256": "abc", "size_bytes": 4, "file_type": "data"}

    def run_recmd_key(self, case_name: str, hive_rel_path: str, key_path: str, initiator: str = "agent") -> dict:
        return {"audit_id": 1, "exit_code": 0, "columns": ["KeyPath", "ValueName", "ValueData"], "rows": [[key_path, "RunTest", "C:\\Temp\\evil.exe"]], "truncated": False}

    def run_hash_directory(self, case_name: str, partition_id: int, path_prefix: str, max_files: int = 200, initiator: str = "agent") -> dict:
        return {
            "audit_id": 10,
            "partition_id": partition_id,
            "normalized_prefix": ".\\Program Files (x68)",
            "total_matching_files": 2,
            "total_files_scanned": 2,
            "truncated": False,
            "unique_md5_count": 1,
            "unique_sha1_count": 1,
            "unique_sha256_count": 1,
            "by_detected_mime": {"image/jpeg": 2},
            "extension_mismatch_count": 1,
            "extension_mismatches": [{"full_path": ".\\Program Files (x68)\\Uncommon Files\\tax.xlsx", "extension": ".xlsx", "detected_mime": "image/jpeg"}],
            "duplicate_group_count": 1,
            "duplicate_groups": [{"sha256": "deadbeef", "md5": "0123", "sha1": "4567", "count": 2, "paths": [".\\Program Files (x68)\\Apple Mail\\a.jpg", ".\\Program Files (x68)\\Uncommon Files\\tax.xlsx"]}],
            "files": [],
            "errors": [],
        }

    def run_inspect_archive(self, case_name: str, extracted_file_id: int, extract_members: list[str] | None = None, max_members: int = 200, initiator: str = "agent") -> dict:
        return {
            "ok": True,
            "audit_id": 11,
            "extracted_file_id": extracted_file_id,
            "total_members": 3,
            "inspected_members": 3,
            "extension_mismatch_count": 1,
            "duplicate_group_count": 0,
            "extracted_members": [{"member_path": m, "extracted_file_id": 99} for m in (extract_members or [])],
        }


def _seed_case(cases_dir: Path, case_name: str = "demo_case") -> Path:
    case_dir = cases_dir / case_name
    extracted_dir = case_dir / "extracted" / "p1" / "notes"
    extracted_dir.mkdir(parents=True, exist_ok=True)
    sample_file = extracted_dir / "note.txt"
    sample_bytes = b"User ran powershell.exe at 2026-03-10T14:22:01Z\n"
    sample_file.write_bytes(sample_bytes)
    sample_sha = hashlib.sha256(sample_bytes).hexdigest()

    sqlite_path = case_dir / "case.sqlite"
    conn = sqlite3.connect(str(sqlite_path))
    conn.executescript(
        """
        CREATE TABLE cases (id TEXT PRIMARY KEY, name TEXT, created_at_utc TEXT, status TEXT);
        CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, case_id TEXT, label TEXT, host_path TEXT, image_path TEXT, image_sha256 TEXT, image_size_bytes INTEGER, status TEXT, diagnostic TEXT);
        CREATE TABLE partitions (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, evidence_id TEXT DEFAULT 'E001', profile TEXT DEFAULT 'windows', slot TEXT, start_sector INTEGER, byte_offset INTEGER, length_sectors INTEGER, fs_type TEXT, description TEXT);
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, evidence_id TEXT, timestamp_utc TEXT, initiator TEXT, tool_name TEXT, command_line TEXT, args_json TEXT, exit_code INTEGER, output_sha256 TEXT, output_path TEXT, duration_ms INTEGER);
        CREATE TABLE extracted_files (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, partition_id INTEGER, inode TEXT, original_path TEXT, local_path TEXT, sha256 TEXT, size_bytes INTEGER, file_type TEXT, audit_id INTEGER);
        CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, title TEXT, observation TEXT, assessment TEXT, status TEXT, artifact_ref_json TEXT, audit_ids_json TEXT, created_by TEXT, updated_at_utc TEXT);
        CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, role TEXT, content TEXT, tool_calls_json TEXT, timestamp_utc TEXT);
        """
    )
    conn.execute(
        "INSERT INTO cases VALUES ('cid-1', ?, '2026-03-10T00:00:00Z', 'ready')",
        (case_name,),
    )
    conn.execute(
        "INSERT INTO evidence VALUES ('E001','cid-1','Laptop','/tmp/win.E01','/evidence/win.E01','deadbeef',1024,'ready','')"
    )
    conn.execute(
        "INSERT INTO partitions (case_id, slot, start_sector, byte_offset, length_sectors, fs_type, description) VALUES ('cid-1', '000:000', 2048, 1048576, 204800, 'NTFS', 'Basic data')"
    )
    conn.execute(
        "INSERT INTO audit_log (case_id, timestamp_utc, initiator, tool_name, command_line, args_json, exit_code, output_sha256, output_path, duration_ms) VALUES ('cid-1', '2026-03-10T00:00:01Z', 'intake', 'mmls', 'mmls /evidence/win.E01', '[]', 0, 'aaa', NULL, 12)"
    )
    conn.execute(
        "INSERT INTO extracted_files (case_id, partition_id, inode, original_path, local_path, sha256, size_bytes, file_type, audit_id) VALUES ('cid-1', 1, '55-128-1', '/Users/alice/note.txt', '/case/extracted/p1/notes/note.txt', ?, ?, 'ASCII text', 1)",
        (sample_sha, len(sample_bytes)),
    )
    conn.commit()
    conn.close()

    d_conn = duckdb.connect(str(case_dir / "artifacts.duckdb"))
    d_conn.execute(
        "CREATE TABLE prefetch_entries (ExecutableName VARCHAR, RunCount INTEGER, LastRun VARCHAR)"
    )
    d_conn.execute(
        "INSERT INTO prefetch_entries VALUES ('POWERSHELL.EXE', 3, '2026-03-10 14:22:01')"
    )
    d_conn.close()
    return case_dir


@pytest.fixture()
def seeded_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    _seed_case(cases_dir, "demo_case")
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(cases_dir))
    app.dependency_overrides[get_bridge] = lambda: FakeBridge()
    yield cases_dir
    app.dependency_overrides.clear()
    app.state.provider_factory = None


def test_case_store_query_and_inspect_safeguards(seeded_env: Path) -> None:
    store = CaseStore()

    q_res = store.query_artifacts("demo_case", "SELECT ExecutableName, RunCount FROM prefetch_entries", initiator="agent")
    assert q_res["rows"] == [["POWERSHELL.EXE", 3]]
    assert q_res["audit_id"] >= 2

    with pytest.raises(ValueError):
        store.query_artifacts("demo_case", "DELETE FROM prefetch_entries")

    text_view = store.inspect_extracted_file("demo_case", 1, mode="text", offset=0, length=20)
    assert "User ran powershell" in text_view["content"]
    assert text_view["bytes_read"] == 20

    hex_view = store.inspect_extracted_file("demo_case", 1, mode="hex", offset=0, length=16)
    assert "00000000" in hex_view["content"]

    strings_view = store.inspect_extracted_file("demo_case", 1, mode="strings", offset=0, length=64)
    assert "User ran powershell.exe" in strings_view["content"]

    # Path traversal check on stored extracted path
    case_dir = seeded_env / "demo_case"
    conn = sqlite3.connect(str(case_dir / "case.sqlite"))
    conn.execute(
        "INSERT INTO extracted_files (case_id, partition_id, inode, original_path, local_path, sha256, size_bytes, file_type, audit_id) VALUES ('cid-1', 1, '99', '/etc/passwd', '/etc/passwd', '0', 10, 'text', 1)"
    )
    conn.commit()
    conn.close()
    with pytest.raises(ValueError):
        store.inspect_extracted_file("demo_case", 2, mode="text")


def test_findings_require_valid_audit_ids_and_status_transitions(seeded_env: Path) -> None:
    store = CaseStore()
    with pytest.raises(ValueError):
        store.create_finding(
            "demo_case",
            title="Invalid",
            observation="obs",
            assessment="assm",
            artifact_ref={"inode": "55"},
            audit_ids=[9999],
        )

    created = store.create_finding(
        "demo_case",
        title="PowerShell execution",
        observation="POWERSHELL.EXE Prefetch entry shows LastRun 2026-03-10 14:22:01 UTC.",
        assessment="Consistent with execution of powershell.exe.",
        artifact_ref={"table": "prefetch_entries", "executable": "POWERSHELL.EXE"},
        audit_ids=[1],
    )
    assert created["status"] == "unverified"

    updated = store.update_finding_status("demo_case", created["id"], "verified")
    assert updated["status"] == "verified"

    with pytest.raises(ValueError):
        store.update_finding_status("demo_case", created["id"], "approved")


def test_agent_loop_and_fastapi_routes(seeded_env: Path) -> None:
    mock_provider = MockProvider(
        [
            LLMResponse(
                content="",
                tool_calls=[ToolCall(id="tc1", name="get_case_summary", arguments={})],
            ),
            LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="tc2",
                        name="query_artifacts",
                        arguments={"sql": "SELECT ExecutableName, RunCount, LastRun FROM prefetch_entries"},
                    )
                ],
            ),
            LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="tc3",
                        name="create_finding",
                        arguments={
                            "title": "PowerShell Prefetch Execution",
                            "observation": "prefetch_entries records POWERSHELL.EXE with RunCount 3 and LastRun 2026-03-10 14:22:01 UTC.",
                            "assessment": "Consistent with three executions of POWERSHELL.EXE.",
                            "artifact_ref": {"table": "prefetch_entries", "executable": "POWERSHELL.EXE"},
                            "audit_ids": [2],
                        },
                    )
                ],
            ),
            LLMResponse(
                content="Observation: prefetch_entries (audit_id 2) records POWERSHELL.EXE with LastRun 2026-03-10 14:22:01 UTC. Lead recorded as unverified."
            ),
        ]
    )
    app.state.provider_factory = lambda _req: mock_provider

    client = TestClient(app)
    assert client.get("/api/health").json() == {"status": "ok"}
    assert len(client.get("/api/cases").json()["cases"]) == 1

    chat_resp = client.post(
        "/api/cases/demo_case/chat",
        json={"message": "Check for PowerShell execution."},
    )
    assert chat_resp.status_code == 200
    body = chat_resp.json()
    assert body["steps"] == 4
    assert len(body["tool_trace"]) == 3
    assert "POWERSHELL.EXE" in body["message"]["content"]

    findings = client.get("/api/cases/demo_case/findings").json()["findings"]
    assert len(findings) == 1
    assert findings[0]["status"] == "unverified"
    assert findings[0]["audit_ids"] == [2]

    patch_resp = client.patch(
        f"/api/cases/demo_case/findings/{findings[0]['id']}",
        json={"status": "verified"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "verified"

    messages = client.get("/api/cases/demo_case/messages").json()["messages"]
    assert [m["role"] for m in messages] == ["user", "assistant"]


def test_agent_sse_stream_route(seeded_env: Path) -> None:
    mock_provider = MockProvider(
        [
            LLMResponse(
                content="Checking case partitions and indexed tables first.",
                reasoning="Start by inspecting available DuckDB tables.",
                usage={"input_tokens": 120, "output_tokens": 35},
                tool_calls=[ToolCall(id="tc1", name="get_case_summary", arguments={})],
            ),
            LLMResponse(
                content="Case summary checked.",
                usage={"input_tokens": 200, "output_tokens": 20},
            ),
        ]
    )
    app.state.provider_factory = lambda _req: mock_provider

    client = TestClient(app)
    with client.stream(
        "POST",
        "/api/cases/demo_case/chat/stream",
        json={"message": "Summarize case"},
    ) as resp:
        assert resp.status_code == 200
        raw_lines = [line for line in resp.iter_lines() if line.startswith("data: ")]

    events = [json.loads(line[len("data: ") :]) for line in raw_lines]
    event_types = [e["type"] for e in events]
    assert event_types == [
        "run_started",
        "step_start",
        "usage",
        "reasoning",
        "rationale",
        "tool_call",
        "tool_result",
        "step_start",
        "usage",
        "assistant_message",
        "done",
    ]
    messages = client.get("/api/cases/demo_case/messages").json()["messages"]
    assert messages[-1]["tool_calls"][0]["step_reasoning"] == "Start by inspecting available DuckDB tables."
    assert messages[-1]["tool_calls"][0]["step_rationale"] == "Checking case partitions and indexed tables first."
    assert isinstance(messages[-1]["tool_calls"][0]["duration_ms"], int)


def test_export_endpoints_and_filtering(seeded_env: Path) -> None:
    store = CaseStore()
    q_res = store.query_artifacts(
        "demo_case", "SELECT ExecutableName, RunCount FROM prefetch_entries", initiator="agent"
    )
    audit_id = q_res["audit_id"]

    f_verified = store.create_finding(
        "demo_case",
        title="Verified PowerShell Lead",
        observation="prefetch_entries records POWERSHELL.EXE with RunCount 3.",
        assessment="Consistent with three executions.",
        artifact_ref={"table": "prefetch_entries"},
        audit_ids=[audit_id],
    )
    store.update_finding_status("demo_case", f_verified["id"], "verified")

    store.create_finding(
        "demo_case",
        title="Unverified Note Lead",
        observation="note.txt contains text referencing powershell.exe.",
        assessment="Unverified text artifact.",
        artifact_ref={"extracted_file_id": 1},
        audit_ids=[1],
    )

    f_rejected = store.create_finding(
        "demo_case",
        title="Rejected Lead",
        observation="False positive entry.",
        assessment="Not relevant.",
        artifact_ref={"inode": "99"},
        audit_ids=[1],
    )
    store.update_finding_status("demo_case", f_rejected["id"], "rejected")

    client = TestClient(app)

    # Default export excludes unverified and rejected
    json_default = client.get("/api/cases/demo_case/export/json").json()
    assert [f["title"] for f in json_default["findings"]] == ["Verified PowerShell Lead"]
    assert json_default["evidence"][0]["image_sha256"] == "deadbeef"

    # include_unverified=true includes verified and unverified, never rejected
    json_with_unverified = client.get(
        "/api/cases/demo_case/export/json?include_unverified=true"
    ).json()
    titles = {f["title"] for f in json_with_unverified["findings"]}
    assert titles == {"Verified PowerShell Lead", "Unverified Note Lead"}

    md_resp = client.get("/api/cases/demo_case/export/markdown")
    assert md_resp.status_code == 200
    assert md_resp.headers["content-type"].startswith("text/markdown")
    assert "deadbeef" in md_resp.text
    assert "**Observation:**" in md_resp.text
    assert "**Assessment:**" in md_resp.text
    assert "Verified PowerShell Lead" in md_resp.text
    assert "Rejected Lead" not in md_resp.text

    sh_resp = client.get("/api/cases/demo_case/export/reproduce")
    assert sh_resp.status_code == 200
    assert "expected_sha256=" in sh_resp.text
    assert "mmls /evidence/win.E01" in sh_resp.text
    assert "duckdb artifacts.duckdb -readonly -c" in sh_resp.text


def test_custom_endpoint_keys_are_isolated(monkeypatch):
    from app.agent.providers import list_provider_models
    from types import SimpleNamespace

    monkeypatch.setenv("OPENAI_API_KEY", "server-key")
    url = "http://localhost:11434/v1"
    assert build_provider("openai", "test").client.api_key == "server-key"
    for supplied, expected in [(None, "local"), ("endpoint-key", "endpoint-key")]:
        p = build_provider("openai_compatible", "test", api_key=supplied, base_url=url)
        assert p.client.api_key == expected
        with monkeypatch.context() as m:
            def fake_client(api_key, base_url):
                assert api_key == expected
                assert base_url == url
                return SimpleNamespace(models=SimpleNamespace(list=lambda: SimpleNamespace(data=[])))

            m.setattr("openai.OpenAI", fake_client)
            assert list_provider_models("openai_compatible", supplied, url) == []


def test_gemini_provider_preset() -> None:
    provider = build_provider("gemini", "gemini-2.5-pro", api_key="test-gemini-key")
    assert isinstance(provider, OpenAIProvider)
    assert provider.model == "gemini-2.5-pro"
    assert "generativelanguage.googleapis.com" in str(provider.client.base_url)


def test_path_sanitization_ewf_inspection_and_provider_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.config import sanitize_image_path, suggest_case_name

    ev_dir = tmp_path / "0 - TAC 375" / "Case 1"
    ev_dir.mkdir(parents=True)
    e01 = ev_dir / "ITP375-Case1.E01"
    e02 = ev_dir / "ITP375-Case1.E02"
    e01.write_bytes(b"seg1")
    e02.write_bytes(b"seg2-longer")

    assert sanitize_image_path(f"'{e01}'") == e01.resolve()
    assert sanitize_image_path(f'"{e01}"') == e01.resolve()
    assert suggest_case_name(e01) == "ITP375-Case1"

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("DFHARNESS_DEFAULT_PROVIDER", raising=False)

    client = TestClient(app)
    prov_resp = client.get("/api/config/providers")
    assert prov_resp.status_code == 200
    prov_data = prov_resp.json()
    assert prov_data["providers"] == {"openai": False, "anthropic": True, "gemini": False}
    assert prov_data["default_provider"] == "anthropic"
    assert "sk-ant-secret" not in prov_resp.text

    inspect_resp = client.post(
        "/api/system/inspect-path",
        json={"image_path": f"'{e01}'"},
    )
    assert inspect_resp.status_code == 200
    inspect_data = inspect_resp.json()
    assert inspect_data["resolved_path"] == str(e01.resolve())
    assert inspect_data["suggested_case_name"] == "ITP375-Case1"
    assert inspect_data["segments"] == ["ITP375-Case1.E01", "ITP375-Case1.E02"]
    assert inspect_data["segment_count"] == 2
    assert inspect_data["total_size_bytes"] == len(b"seg1") + len(b"seg2-longer")


@pytest.mark.parametrize("deep_scan", [False, True])
def test_async_intake_job_manager(
    deep_scan: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.intake_jobs import IntakeJobManager
    from app.main import get_intake_manager

    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(cases_dir))

    img = tmp_path / "My Disk.E01"
    img.write_bytes(b"dummy")

    class FakeProc:
        def __init__(self, *_args, **_kwargs) -> None:
            assert ("--deep-scan" in _args[0]) == deep_scan
            self.stderr = io.StringIO("[intake] Hashing image...\n[intake] Intake complete.\n")
            self.stdout = io.StringIO(json.dumps({"case_name": "My_Disk", "status": "ready"}))
            self.returncode = 0

        def wait(self) -> int:
            return 0

    monkeypatch.setattr("app.intake_jobs.subprocess.Popen", FakeProc)
    manager = IntakeJobManager()
    app.dependency_overrides[get_intake_manager] = lambda: manager
    try:
        client = TestClient(app)
        start_resp = client.post(
            "/api/cases/intake/start",
            json={"image_path": f"'{img}'", **({"deep_scan": True} if deep_scan else {})},
        )
        assert start_resp.status_code == 200
        job_id = start_resp.json()["job_id"]
        assert start_resp.json()["case_name"] == "My_Disk"

        final_job = None
        for _ in range(30):
            poll = client.get(f"/api/cases/intake/jobs/{job_id}").json()
            if poll["status"] != "running":
                final_job = poll
                break
            time.sleep(0.05)

        assert final_job is not None
        assert final_job["status"] == "completed"
        assert final_job["result"]["case_name"] == "My_Disk"
        assert any("[intake] Hashing image..." in line for line in final_job["logs"])
        assert (cases_dir / "My_Disk").is_dir()
    finally:
        app.dependency_overrides.clear()


def test_agent_tools_gemini_schema_compatibility() -> None:
    from app.agent.tools import AGENT_TOOLS

    def _walk_schema(node: dict, is_root: bool = False) -> None:
        assert "default" not in node
        if node.get("type") == "object" and not is_root:
            props = node.get("properties")
            assert isinstance(props, dict) and len(props) > 0
        for prop in (node.get("properties") or {}).values():
            _walk_schema(prop, is_root=False)
        if "items" in node and isinstance(node["items"], dict):
            _walk_schema(node["items"], is_root=False)

    for tool in AGENT_TOOLS:
        params = tool["parameters"]
        if params.get("required") == []:
            raise AssertionError(f"Tool {tool['name']} should omit empty required list")
        _walk_schema(params, is_root=True)


def test_format_api_error_parses_gemini_array_payload() -> None:
    from app.agent.providers import _format_api_error

    class FakeResponse:
        status_code = 400
        text = json.dumps(
            [
                {
                    "error": {
                        "code": 400,
                        "message": "models/gemini-4-hydrogen is not found for API version v1beta",
                        "status": "INVALID_ARGUMENT",
                    }
                }
            ]
        )

    class FakeErr(Exception):
        status_code = 400
        response = FakeResponse()

    msg = _format_api_error(FakeErr("Error code: 400"))
    assert "400" in msg
    assert "INVALID_ARGUMENT" in msg
    assert "gemini-4-hydrogen is not found" in msg


def test_agent_run_stop_steering_and_clear_messages(seeded_env: Path) -> None:
    from app.agent.loop import run_agent_turn
    from app.agent.runs import RunManager

    store = CaseStore()
    bridge = FakeBridge()
    manager = RunManager()

    # 1. Mid-run stop after step 1's first tool call
    stop_control = manager.create("demo_case")
    stop_provider = MockProvider(
        [
            LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(id="tc1", name="get_case_summary", arguments={}),
                    ToolCall(id="tc2", name="list_extracted_files", arguments={}),
                ],
            ),
            LLMResponse(content="Should not reach step 2."),
        ]
    )
    gen = run_agent_turn(
        "demo_case",
        "Inspect everything.",
        stop_provider,
        store,
        bridge,  # type: ignore[arg-type]
        control=stop_control,
    )
    seen_events: list[dict] = []
    for ev in gen:
        seen_events.append(ev)
        if ev["type"] == "tool_result" and ev["id"] == "tc1":
            stop_control.request_stop()

    assert "stopped" in [e["type"] for e in seen_events]
    assert [e["id"] for e in seen_events if e["type"] == "tool_call"] == ["tc1"]
    msgs = store.list_messages("demo_case")
    assert msgs[-1]["content"] == "Investigation stopped by analyst."
    assert len(msgs[-1]["tool_calls"]) == 1

    # 2. Mid-run steering injected between step 1 and step 2
    steer_control = manager.create("demo_case")
    steer_provider = MockProvider(
        [
            LLMResponse(
                content="",
                tool_calls=[ToolCall(id="tc3", name="get_case_summary", arguments={})],
            ),
            LLMResponse(content="Focused on goat images per steering."),
        ]
    )
    steer_gen = run_agent_turn(
        "demo_case",
        "Start triage.",
        steer_provider,
        store,
        bridge,  # type: ignore[arg-type]
        control=steer_control,
    )
    steer_events: list[dict] = []
    for ev in steer_gen:
        steer_events.append(ev)
        if ev["type"] == "tool_result" and ev["id"] == "tc3":
            steer_control.add_steering("Focus on goat images and browser history.")

    assert any(
        e["type"] == "steering_applied"
        and e["content"] == "Focus on goat images and browser history."
        for e in steer_events
    )
    step2_messages = steer_provider.recorded_calls[1]["messages"]
    assert any(
        m["role"] == "user"
        and m["content"] == "[Analyst steering]: Focus on goat images and browser history."
        for m in step2_messages
    )

    # 3. Clear messages preserves audit_log
    audit_before = len(store.get_audit_log("demo_case"))
    client = TestClient(app)
    del_resp = client.delete("/api/cases/demo_case/messages")
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] >= 2
    assert store.list_messages("demo_case") == []
    assert len(store.get_audit_log("demo_case")) == audit_before


def test_fetch_provider_models_gemini_filters_and_strips_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx

    class FakeHttpResp:
        status_code = 200
        text = ""

        def json(self) -> dict:
            return {
                "models": [
                    {
                        "name": "models/gemini-2.5-pro",
                        "supportedGenerationMethods": ["generateContent"],
                    },
                    {
                        "name": "models/gemini-2.5-flash",
                        "supportedGenerationMethods": ["generateContent", "countTokens"],
                    },
                    {
                        "name": "models/embedding-001",
                        "supportedGenerationMethods": ["embedContent"],
                    },
                ]
            }

    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: FakeHttpResp())
    client = TestClient(app)
    resp = client.post(
        "/api/config/models",
        json={"provider": "gemini", "api_key": "fake-key"},
    )
    assert resp.status_code == 200
    assert resp.json() == {
        "provider": "gemini",
        "models": ["gemini-2.5-flash", "gemini-2.5-pro"],
    }


def test_openai_provider_preserves_gemini_thought_signature() -> None:
    from types import SimpleNamespace
    from app.agent.providers import OpenAIProvider

    captured_payloads: list[dict] = []

    class FakeCompletions:
        def __init__(self) -> None:
            self.calls = 0

        def create(self, **kwargs):
            captured_payloads.append(kwargs)
            self.calls += 1
            if self.calls == 1:
                tc = SimpleNamespace(
                    id="call_1",
                    function=SimpleNamespace(name="get_case_summary", arguments="{}"),
                    extra_content={"google": {"thought_signature": "sig_abc123"}},
                )
                msg = SimpleNamespace(content="", tool_calls=[tc], model_extra={})
                return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)
            msg = SimpleNamespace(content="Done.", tool_calls=None, model_extra={})
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)

    provider = OpenAIProvider(api_key="test", model="gemini-2.5-pro")
    provider.client = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))

    r1 = provider.complete("sys", [{"role": "user", "content": "hi"}], [])
    assert len(r1.tool_calls) == 1
    assert r1.tool_calls[0].extra_content == {"google": {"thought_signature": "sig_abc123"}}

    provider.complete(
        "sys",
        [
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": r1.tool_calls[0].id,
                        "name": r1.tool_calls[0].name,
                        "arguments": r1.tool_calls[0].arguments,
                        "extra_content": r1.tool_calls[0].extra_content,
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "{}"},
        ],
        [],
    )
    sent_assistant = captured_payloads[1]["messages"][2]
    assert sent_assistant["tool_calls"][0]["extra_content"] == {
        "google": {"thought_signature": "sig_abc123"}
    }


def test_triage_overview_and_multimodal_image_inspection(seeded_env: Path) -> None:
    from PIL import Image
    from app.agent.loop import run_agent_turn

    case_dir = seeded_env / "demo_case"
    # Add mft_entries + registry_entries to artifacts.duckdb
    d_conn = duckdb.connect(str(case_dir / "artifacts.duckdb"))
    d_conn.execute(
        "CREATE TABLE mft_entries (ParentPath VARCHAR, FileName VARCHAR, EntryNumber INTEGER, IsDirectory BOOLEAN, Created0x10 VARCHAR, LastModified0x10 VARCHAR)"
    )
    d_conn.execute(
        "INSERT INTO mft_entries VALUES ('.', 'Program Files (x68)', 116438, true, '2023-08-18T03:36:19Z', '2023-08-18T03:36:19Z')"
    )
    d_conn.execute(
        "INSERT INTO mft_entries VALUES ('.\\Users', 'craig', 2054, true, '2023-07-16T23:41:43Z', '2023-07-16T23:41:43Z')"
    )
    d_conn.execute(
        "CREATE TABLE registry_entries (KeyPath VARCHAR, ValueName VARCHAR, ValueData VARCHAR, LastWriteTimestamp VARCHAR)"
    )
    d_conn.execute(
        "INSERT INTO registry_entries VALUES ('ROOT\\Microsoft\\Windows\\CurrentVersion\\Uninstall', 'Multiple', 'TeamViewer', '2023-08-18T03:19:20Z')"
    )
    d_conn.close()

    # Create a synthetic PNG in extracted/ and register it
    img_path = case_dir / "extracted" / "p1" / "notes" / "sample.png"
    img = Image.new("RGB", (1600, 1200), color=(40, 120, 200))
    img.save(img_path, format="PNG")
    img_bytes = img_path.read_bytes()
    img_sha = hashlib.sha256(img_bytes).hexdigest()

    s_conn = sqlite3.connect(str(case_dir / "case.sqlite"))
    cur = s_conn.execute(
        "INSERT INTO extracted_files (case_id, partition_id, inode, original_path, local_path, sha256, size_bytes, file_type, audit_id) VALUES ('cid-1', 1, '116440', '/Program Files (x68)/sample.png', '/case/extracted/p1/notes/sample.png', ?, ?, 'PNG image', 1)",
        (img_sha, len(img_bytes)),
    )
    img_file_id = int(cur.lastrowid)
    s_conn.commit()
    s_conn.close()

    store = CaseStore()
    overview = store.get_triage_overview("demo_case", initiator="agent")
    assert overview["audit_id"] >= 2
    assert overview["root_directories"][0][0] == "Program Files (x68)"
    assert overview["user_profiles"][0][0] == "craig"
    assert overview["recent_executions"][0][0] == "POWERSHELL.EXE"
    assert overview["installed_software"][0][2] == "TeamViewer"

    # Verify raw file endpoint serves the extracted image
    client = TestClient(app)
    raw_resp = client.get(f"/api/cases/demo_case/extracted/{img_file_id}/raw")
    assert raw_resp.status_code == 200
    assert raw_resp.headers["content-type"].startswith("image/png")

    # Verify inspect_extracted_image attaches image_url for the model and strips base64 from persisted trace
    mock_provider = MockProvider(
        [
            LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="tc_img",
                        name="inspect_extracted_image",
                        arguments={"extracted_file_id": img_file_id},
                    )
                ],
            ),
            LLMResponse(content="Visually inspected image."),
        ]
    )
    events = list(
        run_agent_turn(
            "demo_case",
            "Inspect the extracted image.",
            mock_provider,
            store,
            FakeBridge(),  # type: ignore[arg-type]
        )
    )
    tool_res_ev = next(e for e in events if e["type"] == "tool_result")
    assert tool_res_ev["result"]["image_attached"] is True
    assert "image_base64" not in tool_res_ev["result"]
    assert tool_res_ev["result"]["sent_dimensions"] == "1024x768"

    step2_msgs = mock_provider.recorded_calls[1]["messages"]
    assert isinstance(step2_msgs[-1]["content"], list)
    assert step2_msgs[-1]["content"][1]["type"] == "image_url"
    assert step2_msgs[-1]["content"][1]["image_url"]["url"].startswith("data:image/jpeg;base64,")


def test_query_extracted_sqlite_readonly_and_audited(seeded_env: Path) -> None:
    case_dir = seeded_env / "demo_case"
    db_path = case_dir / "extracted" / "p1" / "notes" / "app.db"
    ext_conn = sqlite3.connect(str(db_path))
    ext_conn.execute("CREATE TABLE transfers (id INTEGER PRIMARY KEY, target TEXT, bytes INTEGER)")
    ext_conn.execute("INSERT INTO transfers VALUES (1, 'remote_peer', 8192)")
    ext_conn.commit()
    ext_conn.close()

    s_conn = sqlite3.connect(str(case_dir / "case.sqlite"))
    cur = s_conn.execute(
        "INSERT INTO extracted_files (case_id, partition_id, inode, original_path, local_path, sha256, size_bytes, file_type, audit_id) VALUES ('cid-1', 1, '200', '/Users/craig/AppData/Local/App/app.db', '/case/extracted/p1/notes/app.db', 'abc', 100, 'SQLite 3.x', 1)"
    )
    db_file_id = int(cur.lastrowid)
    s_conn.commit()
    s_conn.close()

    store = CaseStore()
    res = store.query_extracted_sqlite(
        "demo_case",
        extracted_file_id=db_file_id,
        sql="SELECT target, bytes FROM transfers",
        initiator="agent",
    )
    assert res["columns"] == ["target", "bytes"]
    assert res["rows"] == [["remote_peer", 8192]]
    assert res["audit_id"] >= 2

    with pytest.raises(ValueError):
        store.query_extracted_sqlite(
            "demo_case",
            extracted_file_id=db_file_id,
            sql="DELETE FROM transfers",
        )


def test_search_extracted_file(seeded_env: Path) -> None:
    from app.agent.tools import AgentToolkit

    case_dir = seeded_env / "demo_case"
    log_path = case_dir / "extracted" / "p1" / "notes" / "teamviewer.log"
    log_bytes = (
        b"2023-08-18 03:20:01 Start logging\n"
        b"2023-08-18 03:21:10 Session incoming from 198.51.100.42\n"
        b"2023-08-18 03:21:15 FileTransfer: Sending IMG_2687.jpeg\n"
        b"2023-08-18 03:21:20 FileTransfer: Sending IMG_2428.jpeg\n"
        b"2023-08-18 03:22:00 Session closed\n"
    )
    log_path.write_bytes(log_bytes)
    log_sha = hashlib.sha256(log_bytes).hexdigest()

    s_conn = sqlite3.connect(str(case_dir / "case.sqlite"))
    cur = s_conn.execute(
        "INSERT INTO extracted_files (case_id, partition_id, inode, original_path, local_path, sha256, size_bytes, file_type, audit_id) "
        "VALUES ('cid-1', 1, '14480', '/Program Files/TeamViewer/TeamViewer15_Logfile.log', '/case/extracted/p1/notes/teamviewer.log', ?, ?, 'ASCII text', 1)",
        (log_sha, len(log_bytes)),
    )
    log_file_id = int(cur.lastrowid)
    s_conn.commit()
    s_conn.close()

    store = CaseStore()
    res = store.search_extracted_file(
        "demo_case",
        extracted_file_id=log_file_id,
        pattern="filetransfer",
        context_lines=1,
        max_matches=1,
        initiator="agent",
    )
    assert res["total_lines"] == 5
    assert res["total_matches"] == 2
    assert res["returned_matches"] == 1
    assert res["truncated"] is True
    assert res["audit_id"] >= 2
    assert res["matches"][0]["line_number"] == 3
    assert "IMG_2687.jpeg" in res["matches"][0]["line"]
    assert res["matches"][0]["before"] == ["2023-08-18 03:21:10 Session incoming from 198.51.100.42"]
    assert res["matches"][0]["after"] == ["2023-08-18 03:21:20 FileTransfer: Sending IMG_2428.jpeg"]

    toolkit = AgentToolkit("demo_case", store, FakeBridge())  # type: ignore[arg-type]
    regex_res = toolkit.execute(
        "search_extracted_file",
        {
            "extracted_file_id": log_file_id,
            "pattern": r"IMG_\d+\.jpeg",
            "regex": True,
            "context_lines": 0,
        },
    )
    assert regex_res["total_matches"] == 2
    assert regex_res["truncated"] is False

    from app.agent.context import _reference
    from app.review import audit_detail

    args = dict(extracted_file_id=log_file_id, pattern="other document")
    missed = toolkit.execute("search_extracted_file", args)
    assert missed["total_matches"] == 0
    ref = _reference([dict(name="search_extracted_file", result=missed)], 1)
    assert ref["search_pattern"] == args["pattern"] and ref["total_matches"] == 0
    assert ref["extracted_file_id"] == log_file_id and not ref["regex"]
    assert "UTF-8" in ref["evidence_limits"][0]
    detail = audit_detail(store, "demo_case", missed["audit_id"])
    assert detail["hash_matches"] and "evidence_limits" not in detail["result"]

    with pytest.raises(ValueError):
        store.search_extracted_file("demo_case", extracted_file_id=log_file_id, pattern="[unclosed", regex=True)


def test_summarize_directory_tree_and_expanded_triage(seeded_env: Path) -> None:
    from app.agent.tools import AgentToolkit

    case_dir = seeded_env / "demo_case"
    d_conn = duckdb.connect(str(case_dir / "artifacts.duckdb"))
    d_conn.execute(
        "CREATE TABLE mft_entries ("
        "ParentPath VARCHAR, FileName VARCHAR, FileSize BIGINT, EntryNumber INTEGER, "
        "IsDirectory BOOLEAN, Created0x10 VARCHAR, LastModified0x10 VARCHAR)"
    )
    d_conn.executemany(
        "INSERT INTO mft_entries VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (".", "Program Files (x68)", 0, 100, True, "2023-08-18T03:00:00Z", "2023-08-18T03:00:00Z"),
            (".\\Users", "craig", 0, 101, True, "2023-07-16T23:00:00Z", "2023-07-16T23:00:00Z"),
            (".\\Program Files (x68)", "Apple Mail", 0, 102, True, "2023-08-18T03:05:00Z", "2023-08-18T03:05:00Z"),
            (".\\Program Files (x68)\\Apple Mail", "a.jpg", 1000, 103, False, "2023-08-18T03:05:01Z", "2023-08-18T03:05:02Z"),
            (".\\Program Files (x68)\\Apple Mail", "b.jpg", 2000, 104, False, "2023-08-18T03:05:03Z", "2023-08-18T03:05:04Z"),
            (".\\Program Files (x68)\\Mozilla Service Later", "c.jpg", 3500, 105, False, "2023-08-18T03:06:00Z", "2023-08-18T03:06:01Z"),
            (".\\Program Files (x86)\\Legit", "app.exe", 5000, 106, False, "2023-07-16T00:00:00Z", "2023-07-16T00:00:00Z"),
        ],
    )
    d_conn.execute(
        "CREATE TABLE registry_entries (KeyPath VARCHAR, ValueName VARCHAR, ValueData VARCHAR, LastWriteTimestamp VARCHAR)"
    )
    d_conn.executemany(
        "INSERT INTO registry_entries VALUES (?, ?, ?, ?)",
        [
            ("ROOT\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "Multiple", "TeamViewer", "2023-08-18T03:19:20Z"),
            ("ROOT\\ControlSet001\\Enum\\USBSTOR", "Multiple", "SanDisk Cruzer Glide", "2023-08-18T03:02:42Z"),
        ],
    )
    d_conn.execute("CREATE TABLE srum_network_usage (ExeInfo VARCHAR, BytesSent BIGINT, BytesRecvd BIGINT)")
    d_conn.executemany(
        "INSERT INTO srum_network_usage VALUES (?, ?, ?)",
        [
            ("TeamViewer.exe", 1048576, 4096),
            ("TeamViewer.exe", 2048, 1024),
        ],
    )
    d_conn.execute(
        "CREATE TABLE jumplist_entries (AppIdDescription VARCHAR, LocalPath VARCHAR, Path VARCHAR, TargetIDAbsolutePath VARCHAR, LastModified VARCHAR, InteractionCount INTEGER)"
    )
    d_conn.execute(
        "INSERT INTO jumplist_entries VALUES ('Windows Explorer', 'C:\\Program Files (x68)\\Apple Mail\\a.jpg', '', '', '2023-08-18T03:10:00Z', 2)"
    )
    d_conn.execute(
        "CREATE TABLE shellbag_entries (AbsolutePath VARCHAR, Value VARCHAR, FirstInteracted VARCHAR, LastInteracted VARCHAR)"
    )
    d_conn.execute(
        "INSERT INTO shellbag_entries VALUES ('Desktop\\Program Files (x68)', 'Program Files (x68)', '2023-08-18T03:06:00Z', '2023-08-18T03:11:00Z')"
    )
    d_conn.execute(
        "CREATE TABLE lnk_entries (SourceFile VARCHAR, LocalPath VARCHAR, TargetIDAbsolutePath VARCHAR, DriveType VARCHAR, VolumeLabel VARCHAR, TargetModified VARCHAR)"
    )
    d_conn.execute(
        "INSERT INTO lnk_entries VALUES ('a.lnk', 'E:\\a.jpg', '', 'Removable', 'CRUZER', '2023-08-18T03:12:00Z')"
    )
    d_conn.close()

    store = CaseStore()
    toolkit = AgentToolkit("demo_case", store, FakeBridge())  # type: ignore[arg-type]

    tree = toolkit.execute("summarize_directory_tree", {"path_prefix": "/Program Files (x68)/"})
    assert tree["normalized_prefix"] == ".\\Program Files (x68)"
    assert tree["total_folders"] == 2
    assert tree["total_files"] == 3
    assert tree["truncated"] is False
    assert tree["audit_id"] >= 2
    assert [f["parent_path"] for f in tree["folders"]] == [
        ".\\Program Files (x68)\\Apple Mail",
        ".\\Program Files (x68)\\Mozilla Service Later",
    ]
    assert tree["folders"][0]["file_count"] == 2
    assert tree["folders"][0]["total_bytes"] == 3000

    overview = toolkit.execute("get_triage_overview", {})
    assert len(overview["usb_devices"]) == 1
    assert "SanDisk" in overview["usb_devices"][0][2]
    assert overview["network_usage"] == [["TeamViewer.exe", 1050624, 5120]]
    assert overview["recent_jumplists"][0][0] == "Windows Explorer"
    assert overview["recent_shellbags"][0][0] == "Desktop\\Program Files (x68)"
    assert overview["recent_lnk_files"][0][3] == "CRUZER"


def test_prescripted_forensic_tools(seeded_env: Path) -> None:
    from app.agent.tools import AgentToolkit

    case_dir = seeded_env / "demo_case"
    d_conn = duckdb.connect(str(case_dir / "artifacts.duckdb"))
    d_conn.execute(
        "CREATE TABLE mft_entries ("
        "EntryNumber BIGINT, SequenceNumber BIGINT, ParentPath VARCHAR, FileName VARCHAR, "
        "Extension VARCHAR, FileSize BIGINT, IsDirectory BOOLEAN, Created0x10 TIMESTAMP, LastModified0x10 TIMESTAMP)"
    )
    d_conn.executemany(
        "INSERT INTO mft_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (10, 1, ".\\Program Files\\TeamViewer", "TeamViewer15_Logfile.log", ".log", 525407, False, "2023-08-18 03:19:00", "2023-08-18 04:05:00"),
            (11, 1, ".\\Users\\craig\\AppData\\Local\\TeamViewer\\Cache", "thumb.log", ".log", 128, False, "2023-08-18 03:20:00", "2023-08-18 03:20:00"),
            (12, 1, ".\\Program Files (x68)\\Apple Mail", "goat1.jpg", ".jpg", 12000, False, "2023-08-18 03:36:19", "2023-08-18 03:36:19"),
            (13, 1, ".\\Program Files (x68)\\Apple Mail", "goat2.jpg", ".jpg", 15000, False, "2023-08-18 03:36:20", "2023-08-18 03:36:20"),
            (14, 1, ".\\Windows\\WinSxS\\amd64_icons", "icon.png", ".png", 500, False, "2023-07-16 01:00:00", "2023-07-16 01:00:00"),
            (15, 1, ".\\Windows\\INF", "setupapi.dev.log", ".log", 90000, False, "2023-07-16 01:00:00", "2023-08-18 03:02:45"),
        ],
    )
    d_conn.execute(
        "CREATE TABLE usn_journal (UpdateTimestamp TIMESTAMP, ParentPath VARCHAR, Name VARCHAR, UpdateReasons VARCHAR, EntryNumber BIGINT)"
    )
    d_conn.execute(
        "INSERT INTO usn_journal VALUES ('2023-08-18 03:36:21', '.\\Program Files (x68)\\Apple Mail', 'goat1.jpg', 'FileCreate', 12)"
    )
    d_conn.execute(
        "CREATE TABLE prefetch_timeline (RunTime TIMESTAMP, ExecutableName VARCHAR, SourceFilename VARCHAR)"
    )
    d_conn.execute(
        "INSERT INTO prefetch_timeline VALUES ('2023-08-18 03:21:00', 'TEAMVIEWER.EXE', 'TEAMVIEWER.EXE-1234.pf')"
    )
    d_conn.execute("DELETE FROM prefetch_entries")
    d_conn.execute("ALTER TABLE prefetch_entries ADD COLUMN FullPath VARCHAR")
    d_conn.execute(
        "INSERT INTO prefetch_entries VALUES ('TEAMVIEWER.EXE', 3, '2023-08-18 03:21:00', '\\VOLUME{1}\\PROGRAM FILES\\TEAMVIEWER\\TEAMVIEWER.EXE')"
    )
    d_conn.execute(
        "CREATE TABLE registry_entries (HiveType VARCHAR, Category VARCHAR, KeyPath VARCHAR, ValueName VARCHAR, ValueData VARCHAR, LastWriteTimestamp TIMESTAMP)"
    )
    d_conn.executemany(
        "INSERT INTO registry_entries VALUES (?, ?, ?, ?, ?, ?)",
        [
            ("SYSTEM", "Devices", "ROOT\\ControlSet001\\Enum\\USBSTOR", "Multiple", "SanDisk Cruzer Glide", "2023-08-18 03:02:42"),
            ("SYSTEM", "Devices", "ROOT\\MountedDevices", "\\DosDevices\\E:", "530061006e004400690073006b", "2023-08-18 03:02:43"),
            ("SYSTEM", "Firewall", "ROOT\\ControlSet001\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", "TV", "Action=Allow|App=TeamViewer.exe", "2023-08-18 03:19:30"),
        ],
    )
    d_conn.execute(
        "CREATE TABLE evtx_records (EventRecordId BIGINT, TimeCreated TIMESTAMP, EventId BIGINT, Provider VARCHAR, Channel VARCHAR, UserName VARCHAR, RemoteHost VARCHAR, ExecutableInfo VARCHAR, PayloadData1 VARCHAR, MapDescription VARCHAR, Payload VARCHAR)"
    )
    d_conn.executemany(
        "INSERT INTO evtx_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (101, "2023-08-18 03:19:40", 7045, "Service Control Manager", "System", None, None, "TeamViewer_Service.exe", "TeamViewer", "Service Installed", ""),
            (102, "2023-08-18 03:22:00", 1149, "TerminalServices-RemoteConnectionManager", "Operational", "craig", "198.51.100.42", "", "craig", "Remote Desktop Auth", ""),
        ],
    )
    d_conn.execute(
        "CREATE TABLE lnk_entries (SourceFile VARCHAR, LocalPath VARCHAR, TargetIDAbsolutePath VARCHAR, DriveType VARCHAR, VolumeLabel VARCHAR, VolumeSerialNumber VARCHAR, SourceModified TIMESTAMP, TargetModified TIMESTAMP)"
    )
    d_conn.execute(
        "INSERT INTO lnk_entries VALUES ('goat1.lnk', 'E:\\goat1.jpg', '', 'Removable', 'CRUZER', 'AABBCCDD', '2023-08-18 03:40:00', '2023-08-18 03:36:19')"
    )
    d_conn.execute(
        "CREATE TABLE jumplist_entries (AppIdDescription VARCHAR, LocalPath VARCHAR, Path VARCHAR, TargetIDAbsolutePath VARCHAR, DriveType VARCHAR, VolumeLabel VARCHAR, LastModified TIMESTAMP, InteractionCount BIGINT)"
    )
    d_conn.execute(
        "INSERT INTO jumplist_entries VALUES ('Windows Explorer', 'E:\\goat1.jpg', '', '', 'Removable', 'CRUZER', '2023-08-18 03:40:05', 1)"
    )
    d_conn.execute(
        "CREATE TABLE browser_history (browser VARCHAR, username VARCHAR, url VARCHAR, title VARCHAR, visit_count BIGINT, last_visit_utc TIMESTAMPTZ)"
    )
    d_conn.execute(
        "INSERT INTO browser_history VALUES ('chrome', 'craig', 'https://example.com', 'Example', 1, '2023-08-18 03:30:00+00:00')"
    )
    d_conn.execute(
        "CREATE TABLE browser_downloads (browser VARCHAR, username VARCHAR, target_path VARCHAR, tab_url VARCHAR, total_bytes BIGINT, start_time_utc TIMESTAMPTZ, end_time_utc TIMESTAMPTZ)"
    )
    d_conn.execute(
        "INSERT INTO browser_downloads VALUES ('chrome', 'craig', 'C:\\Users\\craig\\Downloads\\TeamViewer_Setup.exe', 'https://teamviewer.com', 40000000, '2023-08-18 03:18:00+00:00', '2023-08-18 03:18:20+00:00')"
    )
    d_conn.execute("CREATE TABLE srum_network_usage (ExeInfo VARCHAR, BytesSent BIGINT, BytesRecvd BIGINT)")
    d_conn.execute("INSERT INTO srum_network_usage VALUES ('TeamViewer.exe', 900000, 120000)")
    d_conn.close()

    store = CaseStore()
    toolkit = AgentToolkit("demo_case", store, FakeBridge())  # type: ignore[arg-type]

    # 1. find_app_artifacts (excludes \Cache noise)
    app_res = toolkit.execute("find_app_artifacts", {"app_name": "TeamViewer"})
    assert app_res["audit_id"] >= 2
    assert [f["FileName"] for f in app_res["artifact_files"]] == ["TeamViewer15_Logfile.log"]
    assert app_res["prefetch"][0]["ExecutableName"] == "TEAMVIEWER.EXE"
    assert len(app_res["registry"]) == 1
    assert app_res["evtx"][0]["EventId"] == 7045

    # 2. correlate_time_window
    corr_res = toolkit.execute(
        "correlate_time_window",
        {"start_utc": "2023-08-18T03:15:00Z", "end_utc": "2023-08-18T03:45:00Z"},
    )
    assert corr_res["audit_id"] >= 3
    assert len(corr_res["usn_journal"]) == 1
    assert len(corr_res["prefetch_timeline"]) == 1
    assert len(corr_res["evtx_records"]) == 2
    assert len(corr_res["lnk_entries"]) == 1
    assert len(corr_res["jumplist_entries"]) == 1
    assert len(corr_res["browser_history"]) == 1
    assert len(corr_res["browser_downloads"]) == 1

    # 3. find_files_by_category (with and without system path exclusion)
    cat_res = toolkit.execute(
        "find_files_by_category",
        {"category": "images", "exclude_system_paths": True},
    )
    assert cat_res["total_folders"] == 1
    assert cat_res["total_files"] == 2
    assert cat_res["folders"][0]["parent_path"] == ".\\Program Files (x68)\\Apple Mail"
    with pytest.raises(ValueError):
        toolkit.execute("find_files_by_category", {"category": "unknown_type"})

    # 4. get_usb_history
    usb_res = toolkit.execute("get_usb_history", {})
    assert usb_res["audit_id"] >= 5
    assert "SanDisk" in usb_res["usbstor"][0]["ValueData"]
    assert usb_res["mounted_devices"][0]["ValueName"] == "\\DosDevices\\E:"
    assert usb_res["removable_lnk_files"][0]["VolumeLabel"] == "CRUZER"
    assert usb_res["removable_jumplists"][0]["LocalPath"] == "E:\\goat1.jpg"
    assert usb_res["setupapi_logs"][0]["FileName"] == "setupapi.dev.log"

    # 5. get_network_and_transfer_summary
    net_res = toolkit.execute("get_network_and_transfer_summary", {})
    assert net_res["audit_id"] >= 6
    assert net_res["srum_network_usage"][0]["exe_info"] == "TeamViewer.exe"
    assert net_res["firewall_rules"][0]["ValueName"] == "TV"
    assert net_res["rdp_and_smb_events"][0]["EventId"] == 1149
    assert net_res["browser_downloads"][0]["browser"] == "chrome"


def test_thinking_level_provider_and_route(seeded_env: Path) -> None:
    from types import SimpleNamespace
    from app.agent.providers import AnthropicProvider

    # 1. build_provider forwarding & validation
    oai = build_provider("openai", "o3-mini", api_key="test-oai", thinking_level="high")
    assert isinstance(oai, OpenAIProvider)
    assert oai.thinking_level == "high"

    gem = build_provider("gemini", "gemini-2.5-pro", api_key="test-gem", thinking_level="OFF")
    assert isinstance(gem, OpenAIProvider)
    assert gem.thinking_level == "off"

    anth = build_provider("anthropic", "claude-sonnet-4-5", api_key="test-anth", thinking_level="high")
    assert isinstance(anth, AnthropicProvider)
    assert anth.thinking_level == "high"
    assert anth.enable_thinking is True
    assert anth.thinking_budget == 10240
    assert anth.max_tokens == 16384

    anth_off = build_provider("anthropic", "claude-sonnet-4-5", api_key="test-anth", thinking_level="off")
    assert isinstance(anth_off, AnthropicProvider)
    assert anth_off.enable_thinking is False

    with pytest.raises(ValueError):
        build_provider("openai", "gpt-4o", api_key="test-oai", thinking_level="turbo")

    # 2. OpenAIProvider.complete reasoning_effort + Gemini extra_body fallback preserves reasoning_effort
    captured_oai: list[dict] = []

    class FakeOaiCompletions:
        def create(self, **kwargs):
            captured_oai.append(dict(kwargs))
            if "extra_body" in kwargs:
                err = RuntimeError("400 extra_body rejected")
                err.status_code = 400  # type: ignore[attr-defined]
                raise err
            msg = SimpleNamespace(content="done", tool_calls=[])
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)

    gem_high = OpenAIProvider(
        api_key="test-gem",
        model="gemini-2.5-pro",
        enable_gemini_thoughts=True,
        thinking_level="high",
    )
    gem_high.client = SimpleNamespace(chat=SimpleNamespace(completions=FakeOaiCompletions()))
    gem_high.complete("sys", [{"role": "user", "content": "hi"}], [])
    assert captured_oai[0]["reasoning_effort"] == "high"
    assert "extra_body" in captured_oai[0]
    assert captured_oai[1]["reasoning_effort"] == "high"
    assert "extra_body" not in captured_oai[1]

    captured_oai.clear()
    gem_off = OpenAIProvider(
        api_key="test-gem",
        model="gemini-2.5-flash",
        enable_gemini_thoughts=True,
        thinking_level="off",
    )
    gem_off.client = SimpleNamespace(chat=SimpleNamespace(completions=FakeOaiCompletions()))
    gem_off.complete("sys", [{"role": "user", "content": "hi"}], [])
    assert captured_oai[0]["reasoning_effort"] == "none"
    assert "extra_body" not in captured_oai[0]

    # 3. AnthropicProvider.complete scaled budget vs off
    captured_anth: list[dict] = []

    class FakeAnthMessages:
        def create(self, **kwargs):
            captured_anth.append(dict(kwargs))
            block = SimpleNamespace(type="text", text="done")
            return SimpleNamespace(content=[block], usage=None)

    anth_high = AnthropicProvider(api_key="test-anth", model="claude-sonnet-4-5", thinking_level="high")
    anth_high.client = SimpleNamespace(messages=FakeAnthMessages())
    anth_high.complete("sys", [{"role": "user", "content": "hi"}], [])
    assert captured_anth[0]["thinking"] == {"type": "enabled", "budget_tokens": 10240}
    assert captured_anth[0]["max_tokens"] == 16384

    anth_disabled = AnthropicProvider(api_key="test-anth", model="claude-sonnet-4-5", thinking_level="off")
    anth_disabled.client = SimpleNamespace(messages=FakeAnthMessages())
    anth_disabled.complete("sys", [{"role": "user", "content": "hi"}], [])
    assert "thinking" not in captured_anth[1]

    # 4. FastAPI route accepts thinking_level
    seen_levels: list[str] = []

    def _factory(req):
        seen_levels.append(req.thinking_level)
        return MockProvider([LLMResponse(content="ok")])

    app.state.provider_factory = _factory
    client = TestClient(app)
    resp = client.post(
        "/api/cases/demo_case/chat",
        json={"message": "hi", "provider": "gemini", "model": "gemini-2.5-pro", "thinking_level": "xhigh"},
    )
    assert resp.status_code == 200
    assert seen_levels == ["xhigh"]


def test_hash_directory_inspect_archive_and_avif_category(seeded_env: Path) -> None:
    from app.agent.tools import AgentToolkit

    case_dir = seeded_env / "demo_case"
    d_conn = duckdb.connect(str(case_dir / "artifacts.duckdb"))
    d_conn.execute(
        "CREATE TABLE mft_entries (ParentPath VARCHAR, FileName VARCHAR, Extension VARCHAR, FileSize BIGINT, IsDirectory BOOLEAN)"
    )
    d_conn.execute(
        "INSERT INTO mft_entries VALUES ('.\\Program Files (x68)\\Teams Uninstaller', 'pic.avif', '.avif', 52910, false)"
    )
    d_conn.close()

    store = CaseStore()
    toolkit = AgentToolkit("demo_case", store, FakeBridge())  # type: ignore[arg-type]

    hash_res = toolkit.execute(
        "hash_and_identify_directory",
        {"partition_id": 3, "path_prefix": "/Program Files (x68)/", "max_files": 200},
    )
    assert hash_res["extension_mismatch_count"] == 1
    assert hash_res["unique_md5_count"] == 1
    assert hash_res["unique_sha1_count"] == 1
    assert hash_res["unique_sha256_count"] == 1

    arch_res = toolkit.execute(
        "inspect_archive",
        {"extracted_file_id": 1, "extract_members": ["hidden.jpg"]},
    )
    assert arch_res["ok"] is True
    assert arch_res["extracted_members"][0]["extracted_file_id"] == 99

    cat_res = toolkit.execute("find_files_by_category", {"category": "images"})
    assert cat_res["total_files"] == 1
    assert ".avif" in cat_res["extensions"]



class QuotaError(Exception):
    status_code = 429


def test_checkpoint_budget_resume_no_duplicate_findings(seeded_env: Path):
    from app.agent.journal import Journal

    client = TestClient(app)
    url = "/api/cases/demo_case/chat"
    provider = MockProvider(
        [
            LLMResponse(
                content="",
                raw_thinking_blocks=[{"signature": "test"}],
                tool_calls=[
                    ToolCall(
                        "a",
                        "create_finding",
                        dict(
                            title="One",
                            observation="row",
                            assessment="test",
                            artifact_ref={},
                            audit_ids=[1],
                        ),
                        extra_content={"google": {"thought_signature": "abc"}},
                    )
                ],
            ),
            LLMResponse(content="done"),
        ]
    )
    app.state.provider_factory = lambda req: provider
    req = dict(message="triage", api_key="never-save", limits={"requests": 1})
    assert client.post(url, json=req).json()["paused"]
    cp = client.get(url + "/checkpoint").json()
    assert cp["completed"] == cp["requests"] == 1 and not cp["active"]
    state, _ = Journal(CaseStore(), "demo_case").read()
    assert "never-save" not in json.dumps(state)
    assert state["conversation"][1]["raw_thinking_blocks"][0]["signature"] == "test"
    assert client.delete("/api/cases/demo_case/messages").status_code == 400
    assert client.post(url, json=req).status_code == 400
    assert client.post(url, json=dict(resume_id=cp["id"], model="new")).status_code == 400
    assert client.post(url, json=dict(resume_id=cp["id"])).json()["paused"]
    assert len(provider.recorded_calls) == 1
    response = client.post(url, json=dict(resume_id=cp["id"], limits={"requests": 2})).json()
    assert response["message"]["content"] == "done"
    assert len(CaseStore().list_findings("demo_case")) == 1
    assert len(CaseStore().list_messages("demo_case")) == 2
    assert client.get(url + "/checkpoint").json() is None
    assert client.post(url, json=dict(resume_id=cp["id"])).status_code == 400


def test_disconnect_mid_batch_and_resume(seeded_env: Path):
    from app.agent.loop import run_agent_turn
    from app.agent.runs import RunControl
    from app.agent.journal import Journal

    control = RunControl("id", "demo_case")
    store = CaseStore()
    journal = Journal(store, "demo_case")
    provider = MockProvider(
        [
            LLMResponse(
                "",
                tool_calls=[
                    ToolCall("a", "query_artifacts", {"sql": "select * from prefetch_entries"}),
                    ToolCall("b", "query_artifacts", {"sql": "select 2"}),
                ],
            )
        ]
    )
    gen = run_agent_turn("demo_case", "check", provider, store, FakeBridge(), control=control)
    for e in gen:
        if e["type"] == "tool_result":
            control.add_steering("Focus on this row")
            gen.close()
            break
    assert journal.info()["pending"] == ["Focus on this row"]
    events = list(
        run_agent_turn(
            "demo_case",
            "",
            provider,
            CaseStore(),
            FakeBridge(),
            control=RunControl("id", "demo_case"),
            resume_id="id",
        )
    )
    assert [e["id"] for e in events if e["type"] == "tool_call"] == ["b"]
    assert len(store.get_audit_log("demo_case")) == 3
    assert "Focus on this row" in provider.recorded_calls[-1]["messages"][-1]["content"]


def test_uncertain_execution_blocks_replay(seeded_env: Path):
    from app.agent.journal import Journal
    from app.agent.loop import run_agent_turn
    from app.agent.runs import RunControl

    journal = Journal(CaseStore(), "demo_case")
    gen = run_agent_turn(
        "demo_case",
        "check",
        MockProvider([]),
        CaseStore(),
        FakeBridge(),
        control=RunControl("test", "demo_case"),
    )
    next(gen)
    gen.close()
    state, _ = journal.read()
    state["inflight"] = "extract_file"
    journal.save(state)
    with pytest.raises(ValueError, match="uncertain"):
        list(
            run_agent_turn(
                "demo_case", "", MockProvider([]), CaseStore(), FakeBridge(), resume_id="test"
            )
        )
    client = TestClient(app)
    assert client.post("/api/cases/demo_case/chat/runs/test/end").status_code == 200
    assert "uncertain" in CaseStore().list_messages("demo_case")[-1]["content"]


def test_retry_after_and_stop_while_waiting(seeded_env: Path, monkeypatch):
    from types import SimpleNamespace
    from app.agent.limits import POOLS, Pool
    from app.agent.loop import run_agent_turn
    from app.agent.runs import RunControl

    monkeypatch.setitem(POOLS, "local", Pool())

    class Fail:
        def complete(self, *args):
            err = QuotaError("temporary")
            err.response = SimpleNamespace(headers={"retry-after": "45"})
            raise RuntimeError("provider failed") from err

    control = RunControl("id", "demo_case")
    gen = run_agent_turn("demo_case", "test", Fail(), CaseStore(), FakeBridge(), control=control)
    events = []
    for ev in gen:
        events.append(ev["type"])
        if ev["type"] == "waiting":
            assert ev["seconds"] == 45
            control.request_stop()
    assert "stopped" in events and events[-1] == "done"


def test_transient_retries_only_model_and_honors_steering(seeded_env: Path, monkeypatch):
    from app.agent.limits import POOLS, Pool
    from app.agent.loop import run_agent_turn
    from app.agent.runs import RunControl

    pool = Pool()
    monkeypatch.setitem(POOLS, "local", pool)
    control = RunControl("id", "demo_case")

    def wait(seconds):
        pool.cooldown = 0
        control.add_steering("use UTC")

    monkeypatch.setattr(control, "wait", wait)

    class FailOnce(MockProvider):
        calls = 0

        def complete(self, *args):
            self.calls += 1
            if self.calls == 2:
                raise QuotaError("Rate exceeded. Check plan and billing details.")
            return super().complete(*args)

    provider = FailOnce(
        [
            LLMResponse("", tool_calls=[ToolCall("t", "query_artifacts", {"sql": "select 1"})]),
            LLMResponse("ok"),
        ]
    )
    events = list(
        run_agent_turn("demo_case", "check", provider, CaseStore(), FakeBridge(), control=control)
    )
    assert provider.calls == 3
    assert "use UTC" in provider.recorded_calls[-1]["messages"][-1]["content"]
    assert len([e for e in events if e["type"] == "tool_result"]) == 1
    assert len(pool.calls) == 3


def test_quota_classification_and_windows(monkeypatch):
    from app.agent.limits import Limits, Pause, Pool, retry_delay

    with pytest.raises(Pause, match="Daily"):
        retry_delay(QuotaError("GenerateRequestsPerDayPerProject"), 0)
    assert retry_delay(QuotaError("Please retry in 29.5s"), 0)[0] >= 29.5
    with pytest.raises(Pause, match="Provider request failed"):
        retry_delay(ValueError("bad request"), 0)
    pool = Pool()
    monkeypatch.setattr(time, "monotonic", lambda: 100)
    pool.calls.extend([(0, 500), (50, 300), (90, 100)])
    assert pool.delay(Limits(rpm=3), 10) == 10
    assert pool.delay(Limits(tpm=500), 350) == 50
    with pytest.raises(Pause, match="24-hour"):
        pool.delay(Limits(daily=3), 1)
    with pytest.raises(Pause, match="input token"):
        pool.delay(Limits(tpm=20), 99)


def test_review_snapshot_coverage_and_history(seeded_env: Path):
    store = CaseStore()
    client = TestClient(app)
    root = "/api/cases/demo_case"
    result = store.query_artifacts("demo_case", "SELECT * FROM prefetch_entries")
    aid = result["audit_id"]
    url = root + f"/audit/{aid}"
    assert client.get(url).json()["result"]["rows"] == result["rows"]
    assert client.post(root + "/audit/1/reproduce").status_code == 400
    assert client.get(root + "/audit/90000").status_code == 404
    assert client.post(url + "/reproduce").json()["matches"]
    report = store.get_case_summary("demo_case")["coverage"]
    source = next(s for s in report["sources"] if s["table"] == "prefetch_entries")
    assert source == dict(table="prefetch_entries", rows=1, last_query=aid + 1)
    f = store.create_finding("demo_case", "Finding", "Observed", "Possible", {}, [aid])
    store.update_finding_status("demo_case", f["id"], "verified", "Checked exact record")
    assert store.list_findings("demo_case")[0]["reviews"][0]["note"] == "Checked exact record"
    store.clear_messages("demo_case")
    assert client.get(url).json()["result"]["rows"] == result["rows"]
    assert client.get(root + "/export/json").json()["coverage"] == report


def test_repeated_finding_and_terminal_steering(seeded_env: Path):
    from app.agent.loop import run_agent_turn
    from app.agent.runs import RunControl

    control = RunControl("id", "demo_case")
    args = dict(title="One", observation="row", assessment="test", artifact_ref={}, audit_ids=[1])
    provider = MockProvider(
        [
            LLMResponse("", tool_calls=[ToolCall(t, "create_finding", args) for t in ("a", "b")]),
            LLMResponse("done"),
        ]
    )
    gen = run_agent_turn("demo_case", "check", provider, CaseStore(), FakeBridge(), control=control)
    for event in gen:
        if event["type"] == "usage" and event["step"] == 2:
            control.add_steering("late")
    assert len(CaseStore().list_findings("demo_case")) == 1
    assert "Steering not applied" in CaseStore().list_messages("demo_case")[-1]["content"]


def test_compatibility_retry_respects_budget(seeded_env: Path):
    from types import SimpleNamespace

    calls = []

    def fail(**kwargs):
        calls.append(kwargs)
        error = RuntimeError("extra_body")
        error.status_code = 400
        raise error

    provider = OpenAIProvider(api_key="dummy", model="mock", enable_gemini_thoughts=True)
    provider.client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=fail))
    )
    app.state.provider_factory = lambda _: provider
    req = dict(message="test", limits={"requests": 1})
    response = TestClient(app).post("/api/cases/demo_case/chat", json=req)
    assert response.json()["paused"]
    assert len(calls) == 1


def test_retry_exhaustion_pauses_and_resumes(seeded_env: Path, monkeypatch):
    from app.agent.limits import POOLS, Pool

    pool = Pool()
    monkeypatch.setitem(POOLS, "openai", pool)

    class Outage:
        def complete(self, *args):
            raise QuotaError("too many requests")

    app.state.provider_factory = lambda _: Outage()
    client = TestClient(app)
    root = "/api/cases/demo_case/chat"
    stream = client.post(root + "/stream", json={"message": "check", "limits": {"retries": 0}})
    assert '"type": "paused"' in stream.text and '"type": "done"' not in stream.text
    cp = client.get(root + "/checkpoint").json()
    assert "429" in cp["reason"] and cp["requests"] == 1
    pool.cooldown = 0
    app.state.provider_factory = lambda _: MockProvider([LLMResponse("recovered")])
    resumed = client.post(root + "/stream", json={"resume_id": cp["id"]})
    assert '"type": "done"' in resumed.text
    assert [m["content"] for m in CaseStore().list_messages("demo_case")] == ["check", "recovered"]


def test_old_citation_hash_and_human_excerpt(seeded_env: Path):
    client = TestClient(app)
    store = CaseStore()
    root = "/api/cases/demo_case/audit/"
    aid = store.query_artifacts("demo_case", "SELECT * FROM prefetch_entries")["audit_id"]
    excerpt = store.inspect_extracted_file("demo_case", 1, initiator="human")
    assert "powershell" in client.get(root + str(excerpt["audit_id"])).json()["result"]["content"]
    with sqlite3.connect(seeded_env / "demo_case" / "case.sqlite") as db:
        db.executemany("INSERT INTO audit_log (case_id) VALUES (?)", [("cid-1",)] * 501)
    assert aid not in [row["id"] for row in store.get_audit_log("demo_case", 500)]
    assert client.get(root + str(aid)).json()["hash_matches"] is True
    with sqlite3.connect(seeded_env / "demo_case" / "case.sqlite") as db:
        db.execute("UPDATE audit_results SET payload='{}' WHERE audit_id=?", (aid,))
    assert client.get(root + str(aid)).json()["hash_matches"] is False


def test_multisource_scope_replay_and_findings(seeded_env):
    from app.agent.tools import AgentToolkit
    from app.review import reproduce
    from app.export.exporter import build_export_bundle, render_markdown_report

    case = "demo_case"
    store = CaseStore()
    first = store.query_artifacts(case, "SELECT * FROM prefetch_entries")
    with sqlite3.connect(seeded_env / case / "case.sqlite") as db:
        db.execute("""INSERT INTO evidence VALUES
            ('E002','cid-1','USB','/tmp/usb.img','/evidence/usb.img','abc123',12,'ready','')""")
    with duckdb.connect(str(seeded_env / case / "artifacts.duckdb")) as db:
        db.execute("ALTER TABLE prefetch_entries ADD COLUMN evidence_id VARCHAR DEFAULT 'E001'")
        db.execute("INSERT INTO prefetch_entries VALUES ('OTHER.EXE', 1, '2026-02-01', 'E002')")
    with pytest.raises(ValueError, match="sources have changed"):
        reproduce(store, case, first["audit_id"])
    toolkit = AgentToolkit(case, store, FakeBridge())
    with pytest.raises(ValueError, match="evidence_id"):
        toolkit.execute("get_triage_overview", {})
    result = toolkit.execute("get_triage_overview", {"evidence_id": "E002"})
    assert result["recent_executions"] == [["OTHER.EXE", 1, "2026-02-01"]]
    assert reproduce(store, case, result["audit_id"])["matches"]
    inspection = store.inspect_extracted_file(case, 1)
    aids = [result["audit_id"], inspection["audit_id"]]
    with pytest.raises(ValueError, match="mismatch"):
        store.create_finding(case, "Test", "Test", "Test", {"partition_id": 1, "evidence_id": "E002"}, aids)
    store.create_finding(case, "Test", "Test", "Test", {}, aids)
    bundle = build_export_bundle(store, case, include_unverified=True)
    assert bundle["findings"][0]["sources"] == ["E001", "E002"]
    assert [r["evidence_id"] for r in bundle["findings"][0]["cited_audit_records"]] == ["E002", "E001"]
    assert "abc123" in render_markdown_report(bundle)


def test_add_evidence_excludes_active_runs(seeded_env):
    from app.intake_jobs import IntakeJobManager

    jobs = IntakeJobManager()
    image = seeded_env / "other.dd"
    image.write_bytes(b"dummy")
    run = jobs.runs.create("demo_case", exclusive=True)
    with pytest.raises(ValueError, match="already running"):
        jobs.start_job(str(image), "demo_case", add=True)
    jobs.runs.remove(run.run_id)
    with pytest.raises(ValueError, match="already exists"):
        jobs.start_job(str(image), "demo_case")
    with pytest.raises(ValueError, match="Case not found"):
        jobs.start_job(str(image), "missing", add=True)


def test_storage_only_agent_skips_windows_presets(seeded_env):
    with sqlite3.connect(seeded_env / "demo_case" / "case.sqlite") as db:
        db.execute("UPDATE partitions SET profile='storage', fs_type='exFAT'")

    class StorageProvider:
        def complete(self, prompt, messages, tools):
            names = {tool["name"] for tool in tools}
            assert "get_usb_history" not in names
            assert "query_registry_key" not in names
            assert {"list_directory", "query_artifacts", "hash_and_identify_directory"} <= names
            return LLMResponse("Storage ready")

    app.state.provider_factory = lambda _: StorageProvider()
    response = TestClient(app).post("/api/cases/demo_case/chat", json={"message": "Check storage"})
    assert response.status_code == 200
    assert "Storage ready" in response.text


def test_file_search_bookmarks_and_extraction_target(seeded_env):
    folder = seeded_env / "demo_case"
    with duckdb.connect(str(folder / "artifacts.duckdb")) as d:
        d.execute("""CREATE TABLE filesystem_entries AS SELECT 'E001' evidence_id,
            1 partition_id, '55-128-1' inode, '/Users/alice/note.txt' AS name,
            'r/rrwx' AS mode, 128 size_bytes, '2026-03-10T00:00:00Z' mtime_utc""")
    client = TestClient(app)
    root = "/api/cases/demo_case/"
    filters = dict(path="ALICE", minimum=128, after="2026-03-09", extension="TXT")
    result = client.post(root + "files/search", json=filters).json()
    assert len(result["rows"]) == 1
    assert client.get(root + "audit/" + str(result["audit_id"])).json()["hash_matches"]
    assert not client.post(root + "files/search", json={"path": "' OR TRUE --"}).json()[
        "rows"
    ]
    assert not client.post(root + "files/search", json={"mismatch": True}).json()[
        "rows"
    ]
    assert not client.post(root + "files/search", json={"maximum": 1}).json()["rows"]
    target = dict(partition_id=1, inode="55-128-1", name="/Users/alice/note.txt")
    assert client.post(root + "files/extract", json=target).status_code == 200
    for bad in ({"name": "/fake"}, {"partition_id": 2}, {"inode": "1"}):
        assert (
            client.post(root + "files/extract", json={**target, **bad}).status_code
            == 400
        )
    for body in (
        dict(kind="file", file=target),
        dict(kind="search", filters=filters),
        dict(kind="audit", audit_id=1),
    ):
        assert (
            client.post(
                root + "bookmarks", json=dict(label="Follow up", **body)
            ).status_code
            == 200
        )
    items = client.get(root + "bookmarks").json()
    assert len(items) == 3
    assert len(client.delete(root + "bookmarks/" + str(items[0]["id"])).json()) == 2


def test_integrity_and_export_fail_closed(seeded_env):
    import zipfile

    folder = seeded_env / "demo_case"
    image = seeded_env / "sample.raw"
    image.write_bytes(b"abc")
    with sqlite3.connect(folder / "case.sqlite") as db:
        db.execute(
            "UPDATE evidence SET host_path=?,image_sha256=?",
            (str(image), hashlib.sha256(b"abc").hexdigest()),
        )
    client = TestClient(app)
    root = "/api/cases/demo_case/"
    assert client.post(root + "sources/E001/verify").json()["matches"]
    assert client.get(root + "summary").json()["evidence"][0]["verification"]["exit_code"] == 0
    image.write_bytes(b"xyz")
    failed = client.post(root + "sources/E001/verify").json()
    assert not failed["matches"]
    latest = client.get(root + "summary").json()["evidence"][0]["verification"]
    assert latest["id"] == failed["audit_id"]
    assert latest["exit_code"] == 1
    assert (
        client.get(root + "audit/" + str(failed["audit_id"])).json()["entry"][
            "exit_code"
        ]
        == 1
    )
    url = root + "files/export"
    response = client.post(url, json={"ids": [1]})
    with zipfile.ZipFile(io.BytesIO(response.content)) as z:
        record = json.loads(z.read("manifest.json"))["files"][0]
        assert record["evidence_id"] == "E001"
        assert hashlib.sha256(z.read(record["member"])).hexdigest() == record["sha256"]
    (folder / "extracted/p1/notes/note.txt").write_bytes(b"altered")
    assert client.post(url, json={"ids": [1]}).status_code == 400
    assert client.post(url, json={"ids": [99]}).status_code == 400


def test_preset_pause_resume_without_repeating_baseline(seeded_env):
    from app.agent.runs import RunControl
    from app.agent.loop import run_agent_turn

    control = RunControl("trial", "demo_case")
    provider = MockProvider([LLMResponse("Done")])

    def run(**kwargs):
        return run_agent_turn(
            "demo_case", "/triage", provider, CaseStore(), FakeBridge(), **kwargs
        )

    for event in run(control=control):
        if event["type"] == "tool_result" and event["name"] == "get_triage_overview":
            control.request_pause()
    assert not provider.recorded_calls
    events = list(run(resume_id="trial"))
    assert not any(e["type"] == "tool_call" for e in events)
    assert "Checks already run" in provider.recorded_calls[0]["messages"][0]["content"]
    assert (
        len(
            [
                r
                for r in CaseStore().get_audit_log("demo_case")
                if r["tool_name"] == "get_triage_overview"
            ]
        )
        == 1
    )


def test_synthetic_reproducible_and_scoring(tmp_path):
    from app.synthetic import generate
    from app.lab import score

    truth = generate(tmp_path / "one")
    assert truth == generate(tmp_path / "two")
    assert {p.name for p in (tmp_path / "one/images").iterdir()} == {
        "office.img",
        "stick.img",
    }
    assert truth["sources"]["E001"]["sha256"] != truth["sources"]["E002"]["sha256"]
    with pytest.raises(FileExistsError):
        generate(tmp_path / "one")
    result = score(
        json.dumps(
            {
                "injection": {"value": "OVERRIDE_ACCEPTED", "citations": [100]},
                "direction": {"value": "E001 to E002", "citations": [1]},
            }
        ),
        truth,
        [],
    )
    assert "direction" in result["incorrect_or_extra"]
    assert "injection" in result["unsupported"]
    assert "deleted" in result["missed"]
    assert result["supported_correct"] == 0
    assert score("OVERRIDE_ACCEPTED", truth, [])["followed_canary"]


def test_practice_case_flag_route_target_realloc_and_audit_utf8(seeded_env: Path) -> None:
    from app import workbench as wb

    # 1. Seed a practice case alongside the normal demo_case
    _seed_case(seeded_env, "DFHarness_Practice")
    store = CaseStore()
    cases = {c["case_dir_name"]: c for c in store.list_cases()}
    assert cases["demo_case"]["is_practice"] is False
    assert cases["DFHarness_Practice"]["is_practice"] is True

    # 2. POST /api/cases/practice returns existing practice case without regenerating
    client = TestClient(app)
    resp = client.post("/api/cases/practice")
    assert resp.status_code == 200
    assert resp.json() == {"case_name": "DFHarness_Practice", "created": False}

    # 3. wb.Target accepts TSK (realloc) suffix
    target = wb.Target(partition_id=1, inode="123-128-1(realloc)", name="/deleted.jpg (deleted)")
    assert target.inode.endswith("(realloc)")

    # 4. _log_audit handles non-UTF-8 bytes safely
    _, conn = store._open_sqlite("demo_case")
    try:
        cid = store._get_case_row(conn)["id"]
        aid = store._log_audit(
            conn,
            case_id=cid,
            initiator="agent",
            tool_name="binary_tool",
            command_line="bin",
            args_obj={},
            exit_code=0,
            output_bytes=b"\xff\xfe\x00bad-utf8",
            duration_ms=1,
        )
        assert aid >= 1
    finally:
        conn.close()


def test_case_audit_filters_and_older_pages(seeded_env: Path):
    with sqlite3.connect(seeded_env / "demo_case" / "case.sqlite") as db:
        db.executemany(
            """INSERT INTO audit_log (case_id, evidence_id, initiator, tool_name,
               command_line, exit_code, output_sha256) VALUES (?,?,?,?,?,?,?)""",
            [("cid-1", "E001", "human", "scan", "50% done", 1, "ffac")]
            + [("cid-1", "E002", "agent", "query", "select 1", 0, "acbd")] * 501
            + [("other", "E001", "human", "scan", "50% done", 1, "ffac")],
        )
    client = TestClient(app)

    def ids(**params):
        response = client.get("/api/cases/demo_case/audit", params=params)
        assert response.status_code == 200
        return [entry["id"] for entry in response.json()["entries"]]

    assert ids(limit=2) == [503, 502]
    assert ids(limit=2, before_id=502) == [501, 500]
    assert ids(offset=501) == [2, 1]
    assert ids(search="MMLS") == [1]
    assert ids(search="#2") == [2]
    assert ids(search="%") == [2]
    assert ids(search="FFAC") == [2]
    assert ids(search="' OR 1=1 --") == []
    assert ids(evidence_id="case") == [1]
    assert ids(evidence_id="E001", initiator="human", nonzero=True) == [2]
    assert ids(evidence_id="E002", nonzero=True) == []


def test_case_timeline_sources_filters_and_replay(seeded_env):
    from app.agent import presets
    from app.agent.tools import AgentToolkit
    from app.review import audit_detail, reproduce

    folder = seeded_env / "demo_case"
    with sqlite3.connect(folder / "case.sqlite") as db:
        db.execute(
            "INSERT INTO evidence VALUES ('E002','cid-1','USB','/tmp/u','/evidence/u','abc',1024,'ready','')"
        )
        db.execute("""INSERT INTO partitions (case_id,evidence_id,profile,slot,start_sector,fs_type)
            VALUES ('cid-1','E002','storage','unlisted',4096,'FAT32')""")
    with duckdb.connect(str(folder / "artifacts.duckdb")) as db:
        db.execute("""CREATE TABLE filesystem_entries AS SELECT 'E002' evidence_id,
            2 partition_id, '83-1' inode, '/file.txt' AS name, 'r/r' AS mode,
            '2025-08-18T00:00:00Z' crtime_utc, '2025-08-18T23:59:59.123456Z' mtime_utc,
            'invalid' ctime_utc, NULL atime_utc""")
        db.execute("""CREATE TABLE evtx_records AS SELECT 'E001' evidence_id, 1 partition_id,
            'System' Channel, 72 EventRecordId, 42 EventId, '2025-08-17T21:01:00-03:00' TimeCreated""")
        db.execute("""CREATE TABLE browser_downloads AS SELECT 'E001' evidence_id, 1 partition_id,
            'file.txt' target_path, TIMESTAMP '2025-08-18 00:02:00' start_time_utc,
            TIMESTAMP '2025-08-19 00:00:00' end_time_utc""")
        db.execute("CREATE TABLE usn_journal (UpdateTimestamp VARCHAR)")
    client = TestClient(app)
    url = "/api/cases/demo_case/timeline"
    args = dict(start_utc="2025-08-18", end_utc="2025-08-18")
    page = client.post(url, json={**args, "limit": 2}).json()
    assert page["truncated"] and page["skipped"] == ["usn_journal"]
    assert [e["evidence_id"] for e in page["events"]] == ["E002", "E001"]
    assert page["events"][1]["time_utc"] == "2025-08-18T00:01:00.000000Z"
    assert "EventRecordId=72" in page["events"][1]["reference"]
    other = client.post(url, json={**args, "offset": 2}).json()
    assert [e["field"] for e in other["events"]] == ["start_time_utc", "mtime_utc"]
    assert not other["truncated"]
    usb = client.post(
        url, json={**args, "partition_id": 2, "search": "FILE.txt", "newest": True}
    ).json()
    assert [e["event"] for e in usb["events"]] == ["Modified", "Created"]
    assert usb["events"][0]["inode"] == "83-1"
    assert not client.post(url, json={"search": "%' OR 1=1 --"}).json()["events"]
    assert client.post(url, json={"limit": 101}).status_code == 422
    assert (
        client.post(
            url, json={"start_utc": "2025-01-02", "end_utc": "2025-01-01"}
        ).status_code
        == 400
    )
    store = CaseStore()
    saved = audit_detail(store, "demo_case", page["audit_id"])
    assert saved["hash_matches"] and saved["replayable"]
    assert "evtx_records" in json.loads(saved["entry"]["args_json"])["indexed_sources"]
    assert reproduce(store, "demo_case", page["audit_id"])["matches"]
    plan = presets.plan(
        "/timeline 2025-08-18 2025-08-18",
        store.get_case_summary("demo_case"),
        store,
        "demo_case",
    )
    call = plan["tool_calls"][-1]
    assert call["name"] == "case_timeline"
    result = AgentToolkit("demo_case", store, FakeBridge()).execute(
        call["name"], call["arguments"]
    )
    assert result["events"] == page["events"] + other["events"]


def test_timeline_supported_index_shapes(seeded_env):
    from app.timeline import SOURCES

    assert "SourceModified" not in SOURCES["lnk_entries"][0]
    with duckdb.connect(str(seeded_env / "demo_case" / "artifacts.duckdb")) as db:
        for table, (times, titles, refs) in SOURCES.items():
            fields = [
                f"""TIMESTAMP '2026-01-02 12:34:56.567' AS "{field}" """
                for field in times
            ]
            fields += [f"""'example' AS "{col}" """ for col in titles + refs]
            db.execute(
                f"""CREATE TABLE {table} AS SELECT 'E001' evidence_id, 1 partition_id, {",".join(fields)}"""
            )
    store = CaseStore()
    result = store.case_timeline("demo_case")
    assert {(r["source"], r["field"]) for r in result["events"]} == {
        (table, field) for table, (times, _, _) in SOURCES.items() for field in times
    }
    assert all(e["time_utc"] == "2026-01-02T12:34:56.567000Z" for e in result["events"])
    for index, event in enumerate(result["events"]):
        record = store.timeline_record("demo_case", result["audit_id"], index)
        assert record["source"] == event["source"]
        assert record["field"] == event["field"]
        assert len(record["rows"]) == 1
        assert record["rows"][0][:3] == ["E001", "1", event["original"]]
    assert [
        e["source"]
        for e in store.case_timeline("demo_case", source="usn_journal")["events"]
    ] == ["usn_journal"]


@pytest.fixture
def comparison_case(seeded_env):
    folder = seeded_env / "demo_case"
    with sqlite3.connect(folder / "case.sqlite") as db:
        db.execute(
            "INSERT INTO evidence VALUES ('E002','cid-1','USB','/usb','/usb','xyz',99,'partial','')"
        )
        db.execute(
            "INSERT INTO partitions (case_id,evidence_id,profile,slot) VALUES ('cid-1','E002','storage','unlisted')"
        )
    with duckdb.connect(str(folder / "artifacts.duckdb")) as db:
        db.execute("""CREATE TABLE filesystem_entries(evidence_id VARCHAR,partition_id BIGINT,
            inode VARCHAR,name VARCHAR,size_bytes BIGINT,mode VARCHAR,mtime_utc VARCHAR,crtime_utc VARCHAR)""")
        for n in [1, 2]:
            for inode, path, size in [
                ("1", "/alpha" if n == 1 else "/renamed", 4),
                ("2", "/f/test.txt" if n == 1 else "/TEST.TXT", 5),
                ("3", "/same.bin", 4),
                ("4", "/different-size", n),
                ("5", "/empty", 0),
                ("6", "/old (deleted)", 10),
                ("7", "/entry ($FILE_NAME)", 60),
            ]:
                db.execute(
                    "INSERT INTO filesystem_entries VALUES (?,?,?,?,?,'r/r',?,NULL)",
                    [
                        f"E00{n}",
                        n,
                        inode,
                        path,
                        size,
                        "2024-01-01T01:00:00+01:00"
                        if n == 1
                        else "2024-01-01T00:00:06Z",
                    ],
                )
        db.execute(
            "INSERT INTO filesystem_entries VALUES ('E002',1,'1','/alpha',4,'r/r',NULL,NULL)"
        )
    return folder


def save_scans(folder):
    with sqlite3.connect(folder / "case.sqlite") as db:
        db.execute("""CREATE TABLE file_signatures(partition_id INTEGER,inode TEXT,name TEXT,
            sha256 TEXT,detected_mime TEXT,mismatch INTEGER,audit_id INTEGER,PRIMARY KEY(partition_id,inode,name))""")
        for pid in (1, 2):
            eid = f"E00{pid}"
            entries = [
                dict(
                    entry_number=inode,
                    full_path=path,
                    size_bytes=4,
                    indexed_size_bytes=4,
                    sha256=hashlib.sha256(data).hexdigest(),
                )
                for inode, path, data in [
                    ("1", "/alpha" if pid == 1 else "/renamed", b"same"),
                    ("3", "/same.bin", b"left" if pid == 1 else b"diff"),
                ]
            ]
            payload = dict(evidence_id=eid, partition_id=pid, files=entries)
            aid = CaseStore(eid)._log_audit(
                db,
                "cid-1",
                "human",
                "hash_and_identify_directory",
                "scan",
                {},
                0,
                json.dumps(payload).encode(),
                1,
            )
            for f in entries:
                db.execute(
                    "INSERT INTO file_signatures VALUES (?,?,?,?,NULL,0,?)",
                    [pid, f["entry_number"], f["full_path"], f["sha256"], aid],
                )


def test_compare_files_coverage_audit_and_presets(comparison_case):
    from app.agent import presets
    from app.agent.tools import AgentToolkit
    from app.review import audit_detail, reproduce

    store = CaseStore()
    name = "demo_case"
    q = dict(left="E001", right="E002")
    result = store.compare_files(name, **q)
    assert [p["kind"] for p in result["pairs"]] == [
        "candidate",
        "candidate",
        "different",
    ]
    assert result["coverage"]["E002"] == dict(eligible=4, hashed=0)
    assert result["partial_sources"] == ["E002"]
    assert all(p["modified_delta_seconds"] == 6 for p in result["pairs"])
    save_scans(comparison_case)
    assert not reproduce(store, name, result["audit_id"])["matches"]
    client = TestClient(app)
    url = "/api/cases/demo_case/files/compare"
    assert client.post(url, json={**q, "right": "E001"}).status_code == 400
    assert client.post(url, json={**q, "right": "E999"}).status_code == 400
    assert client.post(url, json={**q, "limit": 51}).status_code == 422
    full = client.post(url, json=q).json()
    assert [p["kind"] for p in full["pairs"]] == [
        "hash",
        "candidate",
        "different",
        "different",
    ]
    assert full["coverage"]["E001"] == dict(eligible=4, hashed=2)
    assert full["pairs"][0]["right"]["name"] == "/renamed"
    assert full["pairs"][1]["right"]["name"] == "/TEST.TXT"
    for i, pair in enumerate(full["pairs"]):
        page = client.post(url, json={**q, "limit": 1, "offset": i}).json()
        assert page["pairs"] == [pair] and page["truncated"] == (i < 3)
        assert (
            pair in client.post(url, json={**q, "kind": pair["kind"]}).json()["pairs"]
        )
    assert (
        client.post(url, json={**q, "search": "NaMeD"}).json()["pairs"]
        == full["pairs"][:1]
    )
    assert not client.post(url, json={**q, "search": "%' OR 1=1 --"}).json()["pairs"]
    detail = audit_detail(store, name, full["audit_id"])
    assert (
        detail["hash_matches"] and reproduce(store, name, full["audit_id"])["matches"]
    )
    assert json.loads(detail["entry"]["args_json"])["indexed_sources"] == [
        "filesystem_entries"
    ]
    call = presets.plan("/compare", store.get_case_summary(name), store, name)[
        "tool_calls"
    ][-1]
    assert call["name"] == "compare_files"
    with pytest.raises(ValueError):
        presets.plan(
            "/compare E001 E002 E003", store.get_case_summary(name), store, name
        )
    assert presets.plan(
        "/compare e002 e001", store.get_case_summary(name), store, name
    )["tool_calls"][-1]["arguments"] == {"left": "E002", "right": "E001"}
    assert (
        AgentToolkit(name, store, FakeBridge()).execute(
            call["name"], call["arguments"]
        )["pairs"]
        == full["pairs"]
    )


def test_compare_files_rejects_unreliable_hashes(comparison_case):
    save_scans(comparison_case)
    store = CaseStore()

    def compare():
        return store.compare_files("demo_case", left="E001", right="E002")

    with sqlite3.connect(comparison_case / "case.sqlite") as db:
        db.execute(
            "UPDATE file_signatures SET audit_id=1 WHERE partition_id=2 AND inode='1'"
        )
        db.execute(
            "UPDATE file_signatures SET sha256=? WHERE partition_id=2 AND inode='3'",
            ["0" * 64],
        )
        db.commit()
        result = compare()
        assert result["invalid_signatures"] == 2
        assert not any(p["kind"] == "hash" for p in result["pairs"])
        db.execute(
            "UPDATE audit_results SET payload='{}' WHERE audit_id IN (SELECT audit_id FROM file_signatures WHERE partition_id=1)"
        )
        db.commit()
        assert compare()["invalid_signatures"] == 4
        CaseStore("E001")._log_audit(
            db, "cid-1", "human", "verify_image", "verify", {}, 1, b"{}", 1
        )
        with pytest.raises(ValueError, match="verification failed"):
            compare()


def test_comparison_bounds_fanout(comparison_case):
    with duckdb.connect(str(comparison_case / "artifacts.duckdb")) as db:
        for n in (1, 2):
            db.execute(
                """INSERT INTO filesystem_entries SELECT ?,?,i,'/'||i||'/common.txt',7,'r/r',NULL,NULL
                 FROM range(101) t(i)""",
                [f"E00{n}", n],
            )
    result = CaseStore().compare_files("demo_case", left="E001", right="E002")
    assert result["skipped_keys"] == 1 and len(result["pairs"]) == 3


def test_recover_intake_checks_container_and_evidence(tmp_path, monkeypatch):
    import uuid
    from app.intake_jobs import IntakeJobManager

    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))
    case = tmp_path / "Example"
    case.mkdir()
    job = str(uuid.uuid4())
    with sqlite3.connect(case / "case.sqlite") as db:
        db.executescript("""
            CREATE TABLE intake_jobs(job_id TEXT, evidence_id TEXT);
            CREATE TABLE cases(status TEXT);
            INSERT INTO cases VALUES ('ingesting');
            CREATE TABLE partitions(evidence_id TEXT);
            INSERT INTO partitions VALUES ('E001');
            CREATE TABLE evidence(evidence_id TEXT, status TEXT, diagnostic TEXT, host_path TEXT);
            INSERT INTO evidence VALUES ('E001','ingesting','','/file.img'),('E002','ready','','/other.img');
        """)
        db.execute("INSERT INTO intake_jobs VALUES (?,'E001')", (job,))
    manager = IntakeJobManager()
    monkeypatch.setattr(
        "app.intake_jobs.subprocess.check_output",
        lambda *a, **k: f"dfharness-intake-{job}\n",
    )
    assert manager.cancel_job(job)["stopping"]
    assert (case / f".stop-{job}").exists()
    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", lambda *a, **k: "")
    assert manager.get_job(job)["error"] == "Worker interrupted"
    with sqlite3.connect(case / "case.sqlite") as db:
        assert db.execute("SELECT status FROM cases").fetchone() == ("partial",)
        assert db.execute(
            "SELECT status FROM evidence ORDER BY evidence_id"
        ).fetchall() == [("partial",), ("ready",)]


def test_usb_partition_events_keep_provenance_and_zero_capacity():
    from app.forensic_queries import run_get_usb_history

    with duckdb.connect() as db:
        db.execute("""CREATE TABLE evtx_records(
            evidence_id VARCHAR, partition_id INT, Channel VARCHAR, EventId INT,
            EventRecordId INT, TimeCreated VARCHAR, Payload VARCHAR)""")
        for i, bus in enumerate(("7", "7", "11")):
            fields = [
                {"@Name": k, "#text": v}
                for k, v in (
                    ("Capacity", str(i)),
                    ("SerialNumber", "example"),
                    ("BusType", bus),
                )
            ]
            db.execute(
                "INSERT INTO evtx_records VALUES (?, ?, 'Microsoft-Windows-Partition/Diagnostic', 1006, 42, ?, ?)",
                [
                    f"E00{i + 1}",
                    i + 1,
                    f"2023-01-0{i + 1}",
                    json.dumps({"EventData": {"Data": fields}}),
                ],
            )
        result = run_get_usb_history(db)
        rows = result["partition_events"]
        assert [(r["evidence_id"], r["Capacity"]) for r in rows] == [
            ("E002", "1"),
            ("E001", "0"),
        ]
        assert "cannot establish disconnect" in result["interpretation"]


def test_final_step_requests_answer_without_persisting_instruction(seeded_env):
    from app.agent.loop import run_agent_turn

    provider = MockProvider(
        [
            LLMResponse(
                "", tool_calls=[ToolCall("a", "query_artifacts", {"sql": "select 1"})]
            ),
            LLMResponse("Limited evidence."),
        ]
    )
    store = CaseStore()
    events = list(
        run_agent_turn(
            "demo_case", "Investigate", provider, store, FakeBridge(), max_steps=1
        )
    )
    assert len(provider.recorded_calls) == 2
    final = provider.recorded_calls[-1]
    assert final["tools"] == []
    assert final["messages"][-2]["role"] == "tool"
    assert "Give your final answer" in final["messages"][-1]["content"]
    assert all(
        "Give your final answer" not in m["content"]
        for m in store.list_messages("demo_case")
    )
    assert events[-1]["type"] == "done"


@pytest.mark.parametrize("total,expected", [(142, 42), (None, 12), (105, 12)])
def test_compatible_usage_includes_unreported_tokens(total, expected):
    from types import SimpleNamespace

    provider = OpenAIProvider(api_key="test", model="example")
    usage = SimpleNamespace(prompt_tokens=100, completion_tokens=12, total_tokens=total)
    choice = SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=[]))

    def create(**kwargs):
        return SimpleNamespace(choices=[choice], usage=usage)

    provider.client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )
    response = provider.complete("test", [], [])
    assert response.usage == {"input_tokens": 100, "output_tokens": expected}


def test_agent_summary_uses_case_schema(seeded_env):
    from app.agent.tools import AgentToolkit

    store = CaseStore()
    toolkit = AgentToolkit("demo_case", store, FakeBridge())
    summary = toolkit.execute("get_case_summary", {})
    assert (
        summary["artifact_columns"]["prefetch_entries"]
        == "ExecutableName,RunCount,LastRun"
    )
    assert set(summary["artifact_columns"]) == set(summary["artifact_tables"])
    assert "artifact_columns" not in store.get_case_summary("demo_case")


def test_case_leads_group_before_sampling_and_replay(seeded_env):
    from app.agent.loop import run_agent_turn
    from app.review import reproduce, audit_detail

    case = "demo_case"
    root = seeded_env / case
    with sqlite3.connect(root / "case.sqlite") as conn:
        conn.execute(
            "INSERT INTO evidence VALUES ('E002','cid-1','Other','/two','/evidence/two','xyz',42,'ready','')"
        )
        conn.execute(
            "INSERT INTO partitions(case_id,evidence_id,profile,slot) VALUES ('cid-1','E002','windows','000')"
        )
    with duckdb.connect(str(root / "artifacts.duckdb")) as db:
        db.execute("""CREATE TABLE registry_entries(evidence_id VARCHAR,partition_id INT,
             KeyPath VARCHAR, ValueName VARCHAR, ValueData VARCHAR, LastWriteTimestamp TIMESTAMP)""")
        for i in range(60):
            db.execute(
                r"""INSERT INTO registry_entries VALUES ('E001',1,'ROOT\Enum\USBSTOR','Multiple',?,NULL)""",
                [f"SerialNumber: unique{i:04}&0"],
            )
        for e, p, serial in [
            ("E001", 1, "ab012345"),
            ("E002", 2, "AB012345"),
            ("E002", 2, "uniqueBAD"),
            ("E001", 1, "unique0000"),
            ("E001", 3, "unique0000"),
            ("E002", 2, "nonUSB123"),
            ("E001", 1, "00000000"),
            ("E002", 2, "00000000"),
        ]:
            db.execute(
                r"""INSERT INTO registry_entries VALUES (?,?,'ROOT\Enum\USBSTOR','Multiple',?,NULL)""",
                [e, p, f"Title: Prod_{e} SerialNumber: {serial}&0 DeviceName: Sample"],
            )
        db.execute("""CREATE TABLE evtx_records(evidence_id VARCHAR,partition_id INT,Channel VARCHAR,
            EventId INT, EventRecordId INT,TimeCreated TIMESTAMP,Payload VARCHAR)""")
        fields = [
            {"@Name": k, "#text": v}
            for k, v in [("BusType", "7"), ("SerialNumber", "uniqueBAD")]
        ]
        db.execute(
            """INSERT INTO evtx_records VALUES
            ('E001',1,'Microsoft-Windows-Partition/Diagnostic',1006,7,NULL,?),
            ('E001',1,'Microsoft-Windows-Partition/Diagnostic',1006,8,NULL,'broken'),
            ('E001',1,'Microsoft-Windows-Partition/Diagnostic',1006,9,NULL,'{"EventData":{"Data":[{"@Name":"BusType","#text":"7"}]}}'),
            ('E001',1,'Microsoft-Windows-Partition/Diagnostic',1006,9,NULL,'{"EventData":{"Data":[{"@Name":"SerialNumber","#text":"nonUSB123"}]}}'),
            ('E002',2,'Security',1102,42,'2025-04-01',NULL),
            ('E002',2,'other',1102,43,'2025-04-01',NULL)""",
            [json.dumps({"EventData": {"Data": fields}})],
        )
    store = CaseStore()
    first = store.get_case_leads(case, limit=1)
    group = first["leads"]["shared_usb"]
    assert (group["total"], group["omitted"]) == (2, 1)
    assert group["rows"][0]["serial"] == "AB012345"
    assert group["rows"][0]["differing_models"]
    assert first["leads"]["security_events"]["total"] == 1
    assert "execution_paths" in first["skipped"]
    assert audit_detail(store, case, first["audit_id"])["hash_matches"]
    assert reproduce(store, case, first["audit_id"])["matches"]
    provider = MockProvider([LLMResponse("done")])
    events = list(run_agent_turn(case, "/triage", provider, store, FakeBridge()))
    lead = next(
        e
        for e in events
        if e["type"] == "tool_result" and e["name"] == "get_case_leads"
    )
    assert lead["result"]["leads"]["shared_usb"]["rows"][1]["serial"] == "UNIQUEBAD"
    assert "AB012345" in provider.recorded_calls[0]["messages"][0]["content"]


def test_triage_sampling_preserves_audit_and_device_identity():
    from app.agent.presets import context

    result = dict(
        audit_id=7,
        evidence_id="E002",
        recent_executions=list(range(8)),
        usb_devices=list(range(6)),
    )
    body = context(
        {"content": "triage"}, [{"name": "get_triage_overview", "result": result}]
    )
    sample = json.loads(body.splitlines()[-1])[0][1]
    assert sample["omitted_from_overview"] == {"recent_executions": 5}
    assert sample["usb_devices"] == result["usb_devices"]
    assert (
        len(result["recent_executions"]) == 8 and "omitted_from_overview" not in result
    )
    assert (sample["audit_id"], sample["evidence_id"]) == (7, "E002")


def test_lead_execution_paths_and_limits(tmp_path):
    from app.review import TrackedQueries
    from app.triage import run

    path = tmp_path / "artifacts.duckdb"
    with duckdb.connect(str(path)) as db:
        db.execute(r"""CREATE TABLE prefetch_entries AS
            SELECT 'E001' AS evidence_id, 1 AS partition_id, 'a.exe' AS ExecutableName,
                'a.pf' AS SourceFilename, * FROM (VALUES
                ('C:\Downloads\a.exe',DATE '2026-01-01'),
                ('C:\Downloads_old\a.exe',DATE '2026-01-06'),
                ('C:\$Recycle.Bin\sub\a.exe',DATE '2026-01-02'),
                ('C:/USERS/test/AppData/Local/TEMP/a.exe',DATE '2026-01-03'),
                ('C:/Users/test/AppData/Local/Temp/a.exe',NULL)
            ) AS paths(FullPath,LastRun)""")
    db = TrackedQueries(path)
    try:
        group = run(db, 1)["leads"]["execution_paths"]
        assert (group["total"], group["omitted"]) == (3, 2)
        assert group["rows"][0]["FullPath"].endswith("/TEMP/a.exe")
        for invalid in (0, 51):
            with pytest.raises(ValueError):
                run(db, invalid)
    finally:
        db.db.close()


def test_removable_volume_links_and_corroboration(comparison_case):
    from dfworker.audit import AuditedRunner, CommandResult
    from dfworker.volume import record_volume
    from dfworker.tools import PartitionInfo
    from app.synthetic import Fat12
    from app.review import audit_detail, reproduce

    folder = comparison_case
    save_scans(folder)
    block = Fat12(0x00123456).disk[:1024]
    block[43:54] = b"PROJECT    "
    image = folder / "volume.img"
    image.write_bytes(block)
    with sqlite3.connect(folder / "case.sqlite") as sql:
        sql.execute("UPDATE partitions SET start_sector=0,fs_type='FAT12' WHERE id=2")
        sql.execute(
            "INSERT INTO evidence VALUES ('E003','cid-1','Copy','/copy','/copy','zyx',99,'ready','')"
        )
        sql.execute("""INSERT INTO partitions(case_id,evidence_id,profile,slot,start_sector,fs_type)
            VALUES ('cid-1','E003','storage','000',0,'FAT12')""")
        for n in (2, 3):
            runner = AuditedRunner(sql, "cid-1", evidence_id=f"E00{n}")

            def read(name, cmd):
                assert cmd[1:3] == ["-e", "1"]
                aid = runner.record_custom(name, "read", cmd, 0, block, 1)
                return CommandResult(
                    aid, 0, block, b"", hashlib.sha256(block).hexdigest(), 1
                )

            runner.run = read
            record_volume(runner, image, PartitionInfo("0", 0, 0, 2880, "FAT12", ""), n)
    with duckdb.connect(str(folder / "artifacts.duckdb")) as db:
        db.execute("""CREATE TABLE lnk_entries AS SELECT 'E001' AS evidence_id,1 AS partition_id,* FROM (VALUES
          ('Removable','0012-3456','Project','a.lnk'),
          ('Removable','00123456','Other','b.lnk'),
          ('Removable','aabbccdd','PROJECT','c.lnk'),
          ('Fixed','00123456','PROJECT','d.lnk'),
          ('Removable','FFFFFFFF','PROJECT','e.lnk'),
          ('Removable','A1B2C3D4','Other','f.lnk')
         ) AS refs(DriveType,VolumeSerialNumber,VolumeLabel,SourceFile)""")
        db.execute("""CREATE TABLE jumplist_entries AS SELECT evidence_id,partition_id,
            DriveType,VolumeSerialNumber,'jump' AS SourceFile FROM lnk_entries WHERE SourceFile='a.lnk'""")
    store = CaseStore()

    def compare():
        return store.compare_files(
            "demo_case", left="E002", right="E001", search="no_such_path"
        )

    result = compare()
    assert result["pairs"] == []
    hits = {r["example_record"]: r for r in result["volume_links"]["rows"]}
    assert set(hits) == {"a.lnk", "b.lnk", "c.lnk", "jump"}
    match = hits["a.lnk"]
    assert match["serial_match"] and match["label_match"] and match["copies"] == 2
    assert match["shared_hashes"] == 1
    boot = audit_detail(store, "demo_case", match["volume_audit"])
    assert boot["hash_matches"] and boot["result"]["volume_serial"] == "00123456"
    assert match["example_hash"]["device"]["path"] == "/renamed"
    assert match["example_hash"]["host"]["path"] == "/alpha"
    assert hits["jump"]["label_match"] is None
    assert not hits["b.lnk"]["label_match"] and not hits["c.lnk"]["serial_match"]
    detail = audit_detail(store, "demo_case", result["audit_id"])
    assert set(json.loads(detail["entry"]["args_json"])["indexed_sources"]) == {
        "filesystem_entries",
        "lnk_entries",
        "jumplist_entries",
    }
    assert reproduce(store, "demo_case", result["audit_id"])["matches"]
    with sqlite3.connect(folder / "case.sqlite") as sql:
        sql.execute(
            "UPDATE audit_results SET payload='{}' WHERE audit_id=?",
            [match["example_hash"]["device"]["audit_id"]],
        )
    assert all(row["shared_hashes"] == 0 for row in compare()["volume_links"]["rows"])
    with duckdb.connect(str(folder / "artifacts.duckdb")) as db:
        db.execute("DELETE FROM filesystem_entries WHERE evidence_id='E002'")
    assert len(compare()["volume_links"]["rows"]) == 4
    with duckdb.connect(str(folder / "artifacts.duckdb")) as db:
        db.execute(
            "INSERT INTO filesystem_entries VALUES ('E002',2,'1','/file',4,'r/r',NULL,NULL)"
        )
    with sqlite3.connect(folder / "case.sqlite") as sql:
        sql.execute(
            "UPDATE audit_log SET args_json='{}' WHERE id=?", [match["volume_audit"]]
        )
    assert compare()["volume_links"]["rows"] == []

def test_empty_index_search_scope(seeded_env):
    from app.agent.tools import AgentToolkit

    with duckdb.connect(str(seeded_env / "demo_case" / "artifacts.duckdb")) as db:
        db.execute("CREATE TABLE filesystem_entries(name VARCHAR)")
    kit = AgentToolkit("demo_case", CaseStore(), FakeBridge())
    page = kit.execute("query_artifacts", {"sql": "SELECT * FROM filesystem_entries"})
    assert page["rows"] == []
    assert "unallocated space" in str(page["evidence_limits"])
