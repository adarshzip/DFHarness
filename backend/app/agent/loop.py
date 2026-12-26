"""Bounded, resumable turns. Only model requests can be retried automatically."""

import hashlib
import json
import time
import uuid
from dataclasses import asdict

from app.agent import presets
from app.agent.context import read_result
from app.agent.journal import Journal
from app.agent.limits import Limits, Pause, complete
from app.agent.prompt import FORENSIC_SYSTEM_PROMPT
from app.agent.runs import RunControl
from app.agent.tools import AGENT_TOOLS, PRESETS, AgentToolkit


def _prepare(journal, control, message, max_steps, config, resume_id):
    summary = journal.store.get_case_summary(journal.case)
    case = summary["case"]
    if case["status"] == "ingesting":
        raise ValueError("Wait for intake to finish")
    identity = dict(
        case_id=case["id"],
        image=[
            [e["evidence_id"], e["image_sha256"], e["status"]]
            for e in summary["evidence"]
        ],
        status=case["status"],
        volumes=[
            [p["evidence_id"], p["id"], p["fs_type"], p["profile"]]
            for p in summary["partitions"]
        ],
        provider=config.get("provider", "local"),
        model=config.get("model", ""),
        thinking_level=config.get("thinking_level", "default"),
        endpoint=hashlib.sha256((config.get("base_url") or "").encode()).hexdigest(),
    )
    state, _ = journal.read()
    if resume_id:
        if not state or state["id"] != resume_id:
            raise ValueError("Checkpoint no longer exists")
        if any(state[k] != v for k, v in identity.items()):
            raise ValueError(
                "Case, image metadata, provider, endpoint or model settings changed"
            )
        if state["inflight"]:
            raise ValueError(
                "Tool outcome uncertain. Review the audit log and end this run before continuing."
            )
        state["reason"] = ""
        journal.save(state, "resumed")
    else:
        if state:
            raise ValueError("Resume or end the current investigation first")
        if not message.strip():
            raise ValueError("Enter an investigation request")
        history = [
            dict(role=m["role"], content=m["content"])
            for m in journal.store.list_messages(journal.case)
            if m["role"] in ("user", "assistant")
        ]
        state = dict(
            **identity,
            id=control.run_id,
            message=message,
            step=1,
            max_steps=max_steps,
            requests=0,
            input=0,
            output=0,
            trace=[],
            pending=presets.plan(message, summary, journal.store, journal.case),
            images=[],
            inflight=None,
            reason="",
            history_count=len(history),
            conversation=history + [dict(role="user", content=message)],
        )
        journal.start(state)
    control.persist_steering = lambda text: journal.queue(state["id"], text)
    for instruction in control.drain_steering():
        control.persist_steering(instruction)
    return state


def _tool(state, toolkit, journal, control, available_names):
    batch = state["pending"]
    index = batch["index"]
    call = batch["tool_calls"][index]
    step = state["step"]
    fields = dict(step=step, id=call["id"], name=call["name"])
    yield dict(type="tool_call", **fields, arguments=call["arguments"])
    if control.interrupted():
        return
    # Never create an identical finding twice in one investigation, even if
    # the model emits the same call under a new provider-generated ID.
    existing = next(
        (
            t
            for t in state["trace"]
            if call["name"] == "create_finding"
            and t["name"] == call["name"]
            and t["arguments"] == call["arguments"]
            and "id" in t["result"]
        ),
        None,
    )
    failed = next(
        (
            t
            for t in reversed(state["trace"])
            if t["step"] >= step - 1
            and t["name"] == call["name"]
            and t["arguments"] == call["arguments"]
            and "error" in t["result"]
        ),
        None,
    )
    state["inflight"] = call["name"]
    journal.save(state)
    if control.interrupted():
        state["inflight"] = None
        journal.save(state)
        return
    start = time.monotonic()
    try:
        if existing and call["name"] in available_names:
            result = {**existing["result"], "reused": True}
        elif failed:
            result = dict(
                error="Identical failed call skipped. Change the arguments or use another check.",
                reused_failure=True,
            )
        elif not batch.get("preset") and call["name"] not in available_names:
            result = dict(error="Tool unavailable in this investigation. Use a listed tool or report the limitation.")
        elif call["name"] == "read_result":
            result = read_result(state["trace"], call["arguments"])
        else:
            result = toolkit.execute(call["name"], call["arguments"])
    except Exception as exc:
        result = {"error": str(exc)}
    duration = int((time.monotonic() - start) * 1000)
    audit_id = result.get("audit_id") if isinstance(result, dict) else None
    if isinstance(result, dict) and result.get("image_base64"):
        data = result.pop("image_base64")
        mime = result.get("mime_type") or "image/jpeg"
        result["image_attached"] = True
        state["images"].append(
            {
                "role": "user",
                "content": [
                    {
                        "type": "text",
                        "text": f"Visual evidence for extracted_file_id={result.get('extracted_file_id')} "
                        f"({result.get('original_path')}, audit_id={audit_id}):",
                    },
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime};base64,{data}"},
                    },
                ],
            }
        )
    entry = dict(**fields, audit_id=audit_id, result=result, duration_ms=duration)
    trace = dict(**entry, arguments=call["arguments"])
    if index == 0:
        trace.update(step_reasoning=batch["reasoning"], step_rationale=batch["content"])
    state["trace"].append(trace)
    if batch.get("preset"):
        if index + 1 == len(batch["tool_calls"]):
            state["preset_count"] = len(state["trace"])
            state["conversation"][-1]["content"] += "\n" + presets.context(
                batch, state["trace"]
            )
    else:
        state["conversation"].append(
            dict(
                role="tool",
                tool_call_id=call["id"],
                name=call["name"],
                content=json.dumps(result, default=str),
            )
        )
    batch["index"] += 1
    if batch["index"] == len(batch["tool_calls"]):
        state["conversation"].extend(state["images"])
        state["images"] = []
        state["pending"] = None
        if not batch.get("preset"):
            recent = state["trace"][-len(batch["tool_calls"]) :]
            if all(t["result"].get("reused_failure") for t in recent):
                state["repeated_failures"] = True
            state["step"] += 1
    state["inflight"] = None
    journal.save(state, result=result if audit_id else None)
    yield dict(type="tool_result", **entry)


def run_agent_turn(
    case_name,
    user_message,
    provider,
    store,
    bridge,
    max_steps=50,
    control=None,
    config=None,
    resume_id=None,
    limits=None,
):
    stream = control is not None
    control = control or RunControl(str(uuid.uuid4()), case_name)
    journal = Journal(store, case_name)
    state = _prepare(journal, control, user_message, max_steps, config or {}, resume_id)
    if limits is None:
        limits = Limits(**state.get("limits", {}))
    state["limits"] = limits.model_dump()
    journal.save(state)
    max_steps = state["max_steps"]
    toolkit = AgentToolkit(case_name=case_name, store=store, bridge=bridge)
    toolkit.interrupted = control.interrupted
    prompt = FORENSIC_SYSTEM_PROMPT
    available = AGENT_TOOLS
    if not any(p[3] == "windows" for p in state["volumes"]):
        prompt += "\nNo Windows installation was confirmed. Use filesystem tools and SQL. Skip Windows checks."
        windows_only = (PRESETS - {"get_triage_overview"}) | {
            "query_registry_key",
            "get_case_leads",
        }
        available = [t for t in AGENT_TOOLS if t["name"] not in windows_only]
    available_names = {tool["name"] for tool in available}
    if "create_finding" not in available_names:
        prompt += "\nSaving findings is unavailable. Report conclusions and citations in your answer only."
    reasoning_trace = []
    if stream:
        yield dict(
            type="run_started", run_id=control.run_id, trace=state["trace"].copy()
        )
    try:
        while not control.interrupted():
            if "final" in state:
                content = state["final"]
                break
            if state["pending"]:
                yield from _tool(state, toolkit, journal, control, available_names)
                continue
            step = min(state["step"], max_steps)
            summary = state["step"] > max_steps or state.get("repeated_failures",False)
            yield dict(type="step_start", step=step, max_steps=max_steps)
            response = yield from complete(
                provider,
                prompt,
                state["conversation"],
                [] if summary else available,
                control,
                state,
                journal,
                limits,
                finalize=summary,
            )
            if response is None:
                break
            if response.tool_calls and not summary:
                batch = asdict(response)
                batch["index"] = 0
                state["pending"] = batch
                state["conversation"].append(
                    dict(
                        role="assistant",
                        content=response.content,
                        tool_calls=[
                            {k: v for k, v in tc.items() if v is not None}
                            for tc in batch["tool_calls"]
                        ],
                        raw_thinking_blocks=response.raw_thinking_blocks,
                    )
                )
            else:
                state["final"] = (
                    response.content
                    or "The model returned no conclusion. Investigation incomplete."
                )
            journal.save(state)
            yield dict(
                type="usage",
                step=step,
                usage=response.usage or {},
                context=state["context"],
                cumulative=dict(
                    requests=state["requests"], tokens=state["input"] + state["output"]
                ),
            )
            if response.reasoning:
                reasoning_trace.append(dict(step=step, content=response.reasoning))
                yield dict(type="reasoning", step=step, content=response.reasoning)
            if not state["pending"]:
                content = state["final"]
                break
            if response.content:
                yield dict(type="rationale", step=step, content=response.content)
        if control.interrupted() and not control.is_stopped():
            raise Pause("Paused by analyst")
    except Pause as exc:
        state["reason"] = str(exc)
        journal.save(state, "paused")
        yield dict(type="paused", detail=str(exc), run_id=state["id"])
        return dict(
            steps=state["step"],
            tool_trace=state["trace"],
            paused=True,
            requests=state["requests"],
            pause_reason=state["reason"],
        )

    steps = min(state["step"], max_steps)
    if control.is_stopped():
        content = "Investigation stopped by analyst."
        yield dict(type="stopped", steps=steps)
    saved = journal.finish(
        state, content, "stopped" if control.is_stopped() else "completed"
    )
    yield dict(
        type="assistant_message", content=saved["content"], message_id=saved["id"]
    )
    yield dict(type="done", steps=steps)
    return dict(
        message=saved,
        requests=state["requests"],
        tool_trace=state["trace"],
        reasoning_trace=reasoning_trace,
        steps=steps,
        stopped=control.is_stopped(),
    )
