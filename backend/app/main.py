"""FastAPI application for DFHarness."""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from typing import Any

from anyio.to_thread import run_sync
from app import query_help, workbench as wb
from app.timeline import TimelineQuery
from app.comparison import Comparison
from app.agent.journal import Journal
from app.agent.limits import Limits
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, StreamingResponse
from starlette.background import BackgroundTask
from pydantic import BaseModel, Field, StrictInt

from app.agent.loop import run_agent_turn
from app.agent.providers import LLMProvider, build_provider, list_provider_models
from app.agent.runs import RunManager
from app.review import audit_detail, check_citation, reproduce, saved_comparison
from app.case_store import CaseStore
from app.config import (
    get_provider_status,
    inspect_image_path,
)
from app.export.exporter import (
    build_export_bundle,
    render_markdown_report,
    render_reproduce_script,
)
from app.intake_jobs import IntakeJobManager
from app.worker_bridge import DiskSearch, WorkerBridge, WorkerError

app = FastAPI(title="DFHarness API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


_run_manager = RunManager()
_intake_manager = IntakeJobManager(runs=_run_manager)


def get_store() -> CaseStore:
    return CaseStore()


def get_bridge() -> WorkerBridge:
    return WorkerBridge()


def get_intake_manager() -> IntakeJobManager:
    return _intake_manager


def get_run_manager() -> RunManager:
    return _run_manager


def resolve_provider(req: "ChatRequest") -> LLMProvider:
    factory = getattr(app.state, "provider_factory", None)
    if factory is not None:
        return factory(req)
    return build_provider(
        provider_name=req.provider,
        model=req.model,
        api_key=req.api_key,
        base_url=req.base_url,
        thinking_level=req.thinking_level,
    )


class IntakeRequest(BaseModel):
    image_path: str
    case_name: str | None = None
    add: bool = False
    label: str = Field(default="", max_length=160)
    notes: str = Field(default="", max_length=2000)
    deep_scan: bool = False
    acquired_at: str = Field(default="", max_length=80)


class InspectPathRequest(BaseModel):
    image_path: str


class QueryRequest(BaseModel):
    sql: str
    offset: int | None = Field(default=None, ge=0, le=query_help.MAX_OFFSET, strict=True)
    limit: int = Field(default=100, ge=1, le=1000)


class FindingStatusRequest(BaseModel):
    replay_ids: list[StrictInt] = Field(default_factory=list)
    note: str = ""
    status: str


class SteerRequest(BaseModel):
    instruction: str


class FetchModelsRequest(BaseModel):
    provider: str
    api_key: str | None = None
    base_url: str | None = None


class ChatRequest(BaseModel):
    message: str = ""
    resume_id: str | None = None
    limits: Limits | None = None
    provider: str = "openai"
    model: str = "gpt-4o"
    api_key: str | None = None
    base_url: str | None = None
    max_steps: int = Field(default=50, ge=1, le=200)
    thinking_level: str = "default"


def _handle_error(exc: Exception) -> HTTPException:
    if isinstance(exc, FileNotFoundError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, WorkerError):
        return HTTPException(status_code=500, detail=str(exc))
    return HTTPException(status_code=500, detail=str(exc))


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/config/providers")
def provider_config_status() -> dict[str, Any]:
    return get_provider_status()


@app.post("/api/config/models")
def list_models_for_provider(req: FetchModelsRequest) -> dict[str, Any]:
    try:
        models = list_provider_models(
            provider_name=req.provider,
            api_key=req.api_key,
            base_url=req.base_url,
        )
        return {"provider": req.provider, "models": models}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/system/inspect-path")
def inspect_system_path(req: InspectPathRequest) -> dict[str, Any]:
    try:
        return inspect_image_path(req.image_path)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/system/pick-image")
def pick_image_dialog() -> dict[str, Any]:
    if sys.platform != "darwin":
        raise HTTPException(
            status_code=400,
            detail="Native file dialog is only supported on macOS; paste the image path manually.",
        )
    proc = subprocess.run(
        [
            "osascript",
            "-e",
            'POSIX path of (choose file with prompt "Select disk image (.E01, .dd, .raw)")',
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip()
        if "User canceled" in err or "-128" in err:
            return {"cancelled": True}
        raise HTTPException(status_code=500, detail=err or "File picker failed")
    chosen = proc.stdout.strip()
    try:
        info = inspect_image_path(chosen)
        return {"cancelled": False, **info}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases")
def list_cases(store: CaseStore = Depends(get_store)) -> dict[str, list[dict]]:
    return {"cases": store.list_cases()}


@app.post("/api/cases/practice")
def open_practice_case(
    manager: IntakeJobManager = Depends(get_intake_manager),
) -> dict[str, Any]:
    from app.config import REPO_ROOT, get_case_dir
    from app.synthetic import generate

    case_name = "DFHarness_Practice"
    if (get_case_dir(case_name) / "case.sqlite").is_file():
        return {"case_name": case_name, "created": False}

    lab_root = REPO_ROOT / "lab" / case_name
    images_dir = lab_root / "images"
    try:
        if not all((images_dir / img).is_file() for img in ("office.img", "stick.img")):
            generate(lab_root)
        for n, image in enumerate(("office.img", "stick.img")):
            manager.start_job(
                str(images_dir / image),
                case_name,
                add=bool(n),
                sync=True,
            )
        return {"case_name": case_name, "created": True}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/intake")
def run_case_intake(
    req: IntakeRequest,
    manager: IntakeJobManager = Depends(get_intake_manager),
) -> dict[str, Any]:
    try:
        return manager.start_job(req.image_path, req.case_name, sync=True, **req.model_dump(exclude={"case_name", "image_path"}))
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/intake/start")
def start_case_intake(
    req: IntakeRequest,
    manager: IntakeJobManager = Depends(get_intake_manager),
) -> dict[str, Any]:
    try:
        return manager.start_job(req.image_path, req.case_name, **req.model_dump(exclude={"case_name", "image_path"}))
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/intake/jobs/{job_id}/stop")
def stop_case_intake_job(
    job_id: uuid.UUID,
    manager: IntakeJobManager = Depends(get_intake_manager),
) -> dict[str, Any]:
    try:
        return manager.cancel_job(str(job_id))
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/intake/jobs/{job_id}")
def get_case_intake_job(
    job_id: str,
    manager: IntakeJobManager = Depends(get_intake_manager),
) -> dict[str, Any]:
    try:
        return manager.get_job(job_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/summary")
def case_summary(
    case_name: str,
    store: CaseStore = Depends(get_store),
    manager: IntakeJobManager = Depends(get_intake_manager),
) -> dict[str, Any]:
    try:
        summary = store.get_case_summary(case_name)
        if summary["case"]["status"] == "ingesting":
            ticket = manager.reconnect(case_name)
            if ticket:
                summary["active_intake"] = ticket
            else:
                summary = store.get_case_summary(case_name)
        return summary
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/audit")
def case_audit_log(
    case_name: str,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    search: str = Query(default="", max_length=1024),
    initiator: str = "",
    evidence_id: str = "",
    nonzero: bool = False,
    before_id: int | None = Query(default=None, ge=1),
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        entries = store.get_audit_log(
            case_name, limit=limit, offset=offset, search=search,
            initiator=initiator, evidence_id=evidence_id, nonzero=nonzero, before_id=before_id,
        )
        return {"entries": entries}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/extracted")
def case_extracted_files(
    case_name: str,
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        return {"files": store.list_extracted_files(case_name)}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/extracted/{extracted_file_id}/inspect")
def inspect_extracted_file(
    case_name: str,
    extracted_file_id: int,
    mode: str = Query(default="text"),
    offset: int = Query(default=0, ge=0),
    length: int = Query(default=4096, ge=1, le=65536),
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        return store.inspect_extracted_file(
            case_name,
            extracted_file_id=extracted_file_id,
            mode=mode,
            offset=offset,
            length=length,
            initiator="human",
        )
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/extracted/{extracted_file_id}/raw")
def raw_extracted_file(
    case_name: str,
    extracted_file_id: int,
    store: CaseStore = Depends(get_store),
) -> FileResponse:
    try:
        host_path, mime_type = store.get_extracted_file_raw(case_name, extracted_file_id)
        return FileResponse(path=str(host_path), media_type=mime_type)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/findings")
def list_findings(
    case_name: str,
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        return {"findings": store.list_findings(case_name)}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/findings/{finding_id}/replays/{replay_id}")
def review_comparison(case_name: str, finding_id: int, replay_id: int, store: CaseStore = Depends(get_store)):
    try:
        return saved_comparison(store, case_name, finding_id, replay_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.patch("/api/cases/{case_name}/findings/{finding_id}")
def update_finding(
    case_name: str,
    finding_id: int,
    req: FindingStatusRequest,
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        return store.update_finding_status(case_name, finding_id, req.status, req.note, req.replay_ids)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/query")
def query_case_artifacts(
    case_name: str,
    req: QueryRequest,
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        return store.query_artifacts(case_name, sql=req.sql, limit=req.limit, initiator="human", offset=req.offset)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/files/search-disk")
def search_disk(case_name: str, req: DiskSearch, bridge: WorkerBridge = Depends(get_bridge)):
    try:
        return bridge.search_disk(case_name, req)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/partitions/{partition_id}/dir")
def list_partition_dir(
    case_name: str,
    partition_id: int,
    inode: str | None = Query(default=None),
    bridge: WorkerBridge = Depends(get_bridge),
) -> dict[str, Any]:
    try:
        return bridge.run_list_dir(case_name, partition_id=partition_id, inode=inode, initiator="human")
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/partitions/{partition_id}/inode/{inode}")
def inspect_inode(
    case_name: str,
    partition_id: int,
    inode: str,
    bridge: WorkerBridge = Depends(get_bridge),
) -> dict[str, Any]:
    try:
        return bridge.run_istat(case_name, partition_id=partition_id, inode=inode, initiator="human")
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/messages")
def list_chat_messages(
    case_name: str,
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        return {"messages": store.list_messages(case_name)}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.delete("/api/cases/{case_name}/messages")
def clear_chat_messages(
    case_name: str,
    store: CaseStore = Depends(get_store),
) -> dict[str, int]:
    try:
        manager = get_run_manager()
        control = manager.create(case_name, exclusive=True)
        try:
            if Journal(store, case_name).info():
                raise ValueError("End the current investigation before clearing chat")
            return {"deleted": store.clear_messages(case_name)}
        finally:
            manager.remove(control.run_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/chat/runs/{run_id}/stop")
def stop_chat_run(
    case_name: str,
    run_id: str,
    run_manager: RunManager = Depends(get_run_manager),
) -> dict[str, str]:
    try:
        control = run_manager.get(run_id, case_name)
        control.request_stop()
        return {"status": "stopping", "run_id": run_id}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/chat/runs/{run_id}/steer")
def steer_chat_run(
    case_name: str,
    run_id: str,
    req: SteerRequest,
    run_manager: RunManager = Depends(get_run_manager),
) -> dict[str, str]:
    try:
        control = run_manager.get(run_id, case_name)
        control.add_steering(req.instruction)
        return {"status": "queued", "run_id": run_id}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/chat/checkpoint")
def checkpoint(
    case_name: str,
    store: CaseStore = Depends(get_store),
    manager: RunManager = Depends(get_run_manager),
):
    try:
        info = Journal(store, case_name).info()
        if info:
            try:
                manager.get(info["id"], case_name)
                info["active"] = True
            except FileNotFoundError:
                info["active"] = False
        return info
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/chat/runs/{run_id}/pause")
def pause_run(case_name: str, run_id: str, manager: RunManager = Depends(get_run_manager)):
    try:
        manager.get(run_id, case_name).request_pause()
        return {"status": "pausing"}
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/chat/runs/{run_id}/end")
def end_run(
    case_name: str,
    run_id: str,
    store: CaseStore = Depends(get_store),
    manager: RunManager = Depends(get_run_manager),
):
    try:
        control = manager.create(case_name, exclusive=True)
        try:
            journal = Journal(store, case_name)
            state, _ = journal.read()
            if not state or state["id"] != run_id:
                raise ValueError("Checkpoint no longer exists")
            text = "Incomplete investigation ended by analyst."
            if state["inflight"]:
                text += f" Outcome uncertain for {state['inflight']}. Review the audit log."
            return journal.finish(state, text, "abandoned")
        finally:
            manager.remove(control.run_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


def _turn(case_name, req, store, bridge, manager):
    store.get_case_summary(case_name)
    provider = resolve_provider(req)
    control = manager.create(case_name, req.resume_id, exclusive=True)
    gen = run_agent_turn(
        case_name,
        req.message,
        provider,
        store,
        bridge,
        req.max_steps,
        control,
        {
            **req.model_dump(include={"model", "base_url", "thinking_level"}),
            "provider": req.provider.strip().lower(),
        },
        req.resume_id,
        req.limits,
    )
    return control, gen


@app.post("/api/cases/{case_name}/chat")
def chat_turn(
    case_name: str,
    req: ChatRequest,
    store: CaseStore = Depends(get_store),
    bridge: WorkerBridge = Depends(get_bridge),
    manager: RunManager = Depends(get_run_manager),
):
    try:
        control, gen = _turn(case_name, req, store, bridge, manager)
        try:
            events = []
            while True:
                events.append(next(gen))
        except StopIteration as stop:
            return {**stop.value, "events": events}
        finally:
            manager.remove(control.run_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/chat/stream")
def chat_stream(
    case_name: str,
    req: ChatRequest,
    store: CaseStore = Depends(get_store),
    bridge: WorkerBridge = Depends(get_bridge),
    manager: RunManager = Depends(get_run_manager),
):
    try:
        control, gen = _turn(case_name, req, store, bridge, manager)
    except Exception as exc:
        raise _handle_error(exc) from exc

    async def event_stream():
        try:
            while (event := await run_sync(next, gen, None)) is not None:
                yield f"data: {json.dumps(event, default=str)}\n\n"
        except Exception as exc:
            yield f"data: {json.dumps({'type': 'error', 'detail': str(exc)})}\n\n"
        finally:
            gen.close()
            manager.remove(control.run_id)

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.get("/api/cases/{case_name}/export/json")
def export_case_json(
    case_name: str,
    include_unverified: bool = Query(default=False),
    store: CaseStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        return build_export_bundle(store, case_name, include_unverified=include_unverified)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/export/markdown")
def export_case_markdown(
    case_name: str,
    include_unverified: bool = Query(default=False),
    store: CaseStore = Depends(get_store),
) -> Response:
    try:
        bundle = build_export_bundle(store, case_name, include_unverified=include_unverified)
        md = render_markdown_report(bundle)
        return Response(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{case_name}_report.md"'},
        )
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/export/reproduce")
def export_case_reproduce_script(
    case_name: str,
    include_unverified: bool = Query(default=False),
    store: CaseStore = Depends(get_store),
) -> Response:
    try:
        bundle = build_export_bundle(store, case_name, include_unverified=include_unverified)
        script = render_reproduce_script(bundle)
        return Response(
            content=script,
            media_type="text/x-shellscript; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{case_name}_reproduce.sh"'},
        )
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/audit/{audit_id}")
def citation(case_name: str, audit_id: int, store: CaseStore = Depends(get_store)):
    try:
        return audit_detail(store, case_name, audit_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/audit/{audit_id}/events/{index}/record")
def timeline_record(case_name: str, audit_id: int, index: int, store: CaseStore = Depends(get_store)):
    try:
        return store.timeline_record(case_name, audit_id, index)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/audit/{audit_id}/check")
def check_finding_citation(case_name: str, audit_id: int, store: CaseStore = Depends(get_store)):
    try:
        return check_citation(store, case_name, audit_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/audit/{audit_id}/reproduce")
def reproduce_citation(case_name: str, audit_id: int, store: CaseStore = Depends(get_store)):
    try:
        return reproduce(store, case_name, audit_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/files/compare")
def compare_files(case_name: str, req: Comparison, store: CaseStore = Depends(get_store)):
    try:
        return store.compare_files(case_name, initiator="human", **req.model_dump())
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/timeline")
def case_timeline(case_name: str, req: TimelineQuery, store: CaseStore = Depends(get_store)):
    try:
        return store.case_timeline(case_name, initiator="human", **req.model_dump())
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/files/search")
def file_search(case_name: str, req: wb.Search, store: CaseStore = Depends(get_store)):
    try:
        return wb.search(store, case_name, req)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/extracted/{file_id}/image-preview")
def preview_image(case_name: str, file_id: int, store: CaseStore = Depends(get_store)):
    try:
        path, _ = store.get_extracted_file_raw(case_name, file_id)
        if path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError(
                "Image preview is limited to 32 MiB. Use the hex viewer or export."
            )
        return store.get_extracted_image_payload(case_name, file_id, initiator="human")
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/files/extract")
def manual_extract(
    case_name: str, req: wb.Target, bridge: WorkerBridge = Depends(get_bridge)
):
    from app.config import get_case_dir

    try:
        wb.validate_target(get_case_dir(case_name), req)
        inode = req.inode.removesuffix("(realloc)")
        return bridge.run_extract(
            case_name, req.partition_id, inode, req.name, initiator="human"
        )
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/partitions/{partition_id}/scan")
def scan_files(
    case_name: str,
    partition_id: int,
    prefix: str = "/",
    limit: int = Query(200, ge=1, le=500),
    bridge: WorkerBridge = Depends(get_bridge),
):
    try:
        return bridge.run_hash_directory(
            case_name, partition_id, prefix, limit, initiator="human"
        )
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/sources/{eid}/verify")
def verify_source(case_name: str, eid: str, store: CaseStore = Depends(get_store)):
    try:
        return wb.verify(store, case_name, eid)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.get("/api/cases/{case_name}/bookmarks")
def bookmarks(case_name: str, store: CaseStore = Depends(get_store)):
    try:
        return wb.notes(store, case_name)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/bookmarks")
def add_bookmark(
    case_name: str, req: wb.Annotation, store: CaseStore = Depends(get_store)
):
    try:
        return wb.notes(store, case_name, req)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.delete("/api/cases/{case_name}/bookmarks/{item_id}")
def delete_bookmark(
    case_name: str, item_id: int, store: CaseStore = Depends(get_store)
):
    try:
        return wb.notes(store, case_name, remove=item_id)
    except Exception as exc:
        raise _handle_error(exc) from exc


@app.post("/api/cases/{case_name}/files/export")
def export_selected(
    case_name: str, req: wb.Selection, store: CaseStore = Depends(get_store)
):
    try:
        tmp, aid = wb.export_files(store, case_name, req)
        return StreamingResponse(
            iter(lambda: tmp.read(1024 * 1024), b""),
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="evidence-{aid}.zip"',
                "X-Audit-ID": str(aid),
            },
            background=BackgroundTask(tmp.close),
        )
    except Exception as exc:
        raise _handle_error(exc) from exc
