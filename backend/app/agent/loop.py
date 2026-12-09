"""Bounded forensic agent loop with live event streaming, stop, and steering."""

from __future__ import annotations

import json
import time
from collections.abc import Generator
from typing import Any

from app.agent.prompt import FORENSIC_SYSTEM_PROMPT
from app.agent.providers import LLMProvider
from app.agent.runs import RunControl
from app.agent.tools import AGENT_TOOLS, AgentToolkit
from app.case_store import CaseStore
from app.worker_bridge import WorkerBridge


def run_agent_turn(
    case_name: str,
    user_message: str,
    provider: LLMProvider,
    store: CaseStore,
    bridge: WorkerBridge,
    max_steps: int = 50,
    control: RunControl | None = None,
) -> Generator[dict[str, Any], None, dict[str, Any]]:
    """Run one user turn through the tool-calling loop, yielding progress events."""
    prior_messages = store.list_messages(case_name)

    conversation: list[dict[str, Any]] = [
        {"role": m["role"], "content": m["content"]}
        for m in prior_messages
        if m["role"] in {"user", "assistant"}
    ]
    conversation.append({"role": "user", "content": user_message})

    toolkit = AgentToolkit(case_name=case_name, store=store, bridge=bridge)
    recorded_tool_trace: list[dict[str, Any]] = []
    reasoning_trace: list[dict[str, Any]] = []
    final_content = ""
    steps_taken = 0
    user_persisted = False
    stopped = False

    if control is not None:
        yield {"type": "run_started", "run_id": control.run_id}

    for step in range(1, max_steps + 1):
        if control is not None and control.is_stopped():
            stopped = True
            break

        if control is not None and step > 1:
            for instr in control.drain_steering():
                steered_text = f"[Analyst steering]: {instr}"
                conversation.append({"role": "user", "content": steered_text})
                if not user_persisted:
                    store.append_message(case_name, role="user", content=user_message)
                    user_persisted = True
                store.append_message(case_name, role="user", content=steered_text)
                yield {"type": "steering_applied", "step": step, "content": instr}

        steps_taken = step
        yield {"type": "step_start", "step": step, "max_steps": max_steps}
        response = provider.complete(FORENSIC_SYSTEM_PROMPT, conversation, AGENT_TOOLS)
        if not user_persisted:
            store.append_message(case_name, role="user", content=user_message)
            user_persisted = True

        if response.usage:
            yield {"type": "usage", "step": step, "usage": response.usage}
        if response.reasoning:
            reasoning_trace.append({"step": step, "content": response.reasoning})
            yield {"type": "reasoning", "step": step, "content": response.reasoning}

        if not response.tool_calls:
            final_content = response.content
            break

        if response.content:
            yield {"type": "rationale", "step": step, "content": response.content}

        assistant_tool_calls = [
            {
                "id": tc.id,
                "name": tc.name,
                "arguments": tc.arguments,
                **({"extra_content": tc.extra_content} if tc.extra_content is not None else {}),
            }
            for tc in response.tool_calls
        ]
        conversation.append(
            {
                "role": "assistant",
                "content": response.content,
                "tool_calls": assistant_tool_calls,
                "raw_thinking_blocks": response.raw_thinking_blocks,
            }
        )

        pending_image_messages: list[dict[str, Any]] = []
        for tc_idx, tc in enumerate(response.tool_calls):
            if control is not None and control.is_stopped():
                stopped = True
                break

            yield {
                "type": "tool_call",
                "step": step,
                "id": tc.id,
                "name": tc.name,
                "arguments": tc.arguments,
            }
            started = time.monotonic()
            try:
                result = toolkit.execute(tc.name, tc.arguments)
            except Exception as exc:
                result = {"error": str(exc)}
            duration_ms = int((time.monotonic() - started) * 1000)

            if isinstance(result, dict) and result.get("image_base64"):
                b64_data = str(result.pop("image_base64"))
                mime_type = str(result.get("mime_type") or "image/jpeg")
                result["image_attached"] = True
                pending_image_messages.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"Visual evidence for extracted_file_id={result.get('extracted_file_id')} "
                                    f"({result.get('original_path')}, audit_id={result.get('audit_id')}):"
                                ),
                            },
                            {
                                "type": "image_url",
                                "image_url": {"url": f"data:{mime_type};base64,{b64_data}"},
                            },
                        ],
                    }
                )

            audit_id = result.get("audit_id") if isinstance(result, dict) else None
            trace_entry: dict[str, Any] = {
                "id": tc.id,
                "step": step,
                "name": tc.name,
                "arguments": tc.arguments,
                "audit_id": audit_id,
                "duration_ms": duration_ms,
                "result": result,
            }
            if tc_idx == 0:
                if response.reasoning:
                    trace_entry["step_reasoning"] = response.reasoning
                if response.content:
                    trace_entry["step_rationale"] = response.content
            recorded_tool_trace.append(trace_entry)

            yield {
                "type": "tool_result",
                "step": step,
                "id": tc.id,
                "name": tc.name,
                "audit_id": audit_id,
                "duration_ms": duration_ms,
                "result": result,
            }
            conversation.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "name": tc.name,
                    "content": json.dumps(result, default=str),
                }
            )

        if stopped:
            break

        for img_msg in pending_image_messages:
            conversation.append(img_msg)
    else:
        if control is not None and control.is_stopped():
            stopped = True
        else:
            yield {"type": "step_start", "step": max_steps, "max_steps": max_steps}
            summary_resp = provider.complete(FORENSIC_SYSTEM_PROMPT, conversation, [])
            if summary_resp.usage:
                yield {"type": "usage", "step": max_steps, "usage": summary_resp.usage}
            if summary_resp.reasoning:
                reasoning_trace.append({"step": max_steps, "content": summary_resp.reasoning})
                yield {"type": "reasoning", "step": max_steps, "content": summary_resp.reasoning}
            final_content = summary_resp.content or (
                f"Stopped after reaching the {max_steps}-step tool limit."
            )

    if stopped:
        final_content = "Investigation stopped by analyst."
        yield {"type": "stopped", "steps": steps_taken}

    if not user_persisted:
        store.append_message(case_name, role="user", content=user_message)

    saved = store.append_message(
        case_name,
        role="assistant",
        content=final_content,
        tool_calls=recorded_tool_trace,
    )
    yield {"type": "assistant_message", "content": final_content, "message_id": saved["id"]}
    yield {"type": "done", "steps": steps_taken}
    return {
        "message": saved,
        "tool_trace": recorded_tool_trace,
        "reasoning_trace": reasoning_trace,
        "steps": steps_taken,
        "stopped": stopped,
    }
