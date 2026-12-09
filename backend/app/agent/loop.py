"""Bounded forensic agent loop with live event streaming and message persistence."""

from __future__ import annotations

import json
from collections.abc import Generator
from typing import Any

from app.agent.prompt import FORENSIC_SYSTEM_PROMPT
from app.agent.providers import LLMProvider
from app.agent.tools import AGENT_TOOLS, AgentToolkit
from app.case_store import CaseStore
from app.worker_bridge import WorkerBridge


def run_agent_turn(
    case_name: str,
    user_message: str,
    provider: LLMProvider,
    store: CaseStore,
    bridge: WorkerBridge,
    max_steps: int = 12,
) -> Generator[dict[str, Any], None, dict[str, Any]]:
    """Run one user turn through the tool-calling loop, yielding progress events."""
    prior_messages = store.list_messages(case_name)
    store.append_message(case_name, role="user", content=user_message)

    conversation: list[dict[str, Any]] = [
        {"role": m["role"], "content": m["content"]}
        for m in prior_messages
        if m["role"] in {"user", "assistant"}
    ]
    conversation.append({"role": "user", "content": user_message})

    toolkit = AgentToolkit(case_name=case_name, store=store, bridge=bridge)
    recorded_tool_trace: list[dict[str, Any]] = []
    final_content = ""
    steps_taken = 0

    for step in range(1, max_steps + 1):
        steps_taken = step
        response = provider.complete(FORENSIC_SYSTEM_PROMPT, conversation, AGENT_TOOLS)

        if not response.tool_calls:
            final_content = response.content
            break

        assistant_tool_calls = [
            {"id": tc.id, "name": tc.name, "arguments": tc.arguments}
            for tc in response.tool_calls
        ]
        conversation.append(
            {
                "role": "assistant",
                "content": response.content,
                "tool_calls": assistant_tool_calls,
            }
        )

        for tc in response.tool_calls:
            yield {
                "type": "tool_call",
                "id": tc.id,
                "name": tc.name,
                "arguments": tc.arguments,
            }
            try:
                result = toolkit.execute(tc.name, tc.arguments)
            except Exception as exc:
                result = {"error": str(exc)}

            audit_id = result.get("audit_id") if isinstance(result, dict) else None
            trace_entry = {
                "id": tc.id,
                "name": tc.name,
                "arguments": tc.arguments,
                "audit_id": audit_id,
                "result": result,
            }
            recorded_tool_trace.append(trace_entry)

            yield {
                "type": "tool_result",
                "id": tc.id,
                "name": tc.name,
                "audit_id": audit_id,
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
    else:
        summary_resp = provider.complete(FORENSIC_SYSTEM_PROMPT, conversation, [])
        final_content = summary_resp.content or (
            f"Stopped after reaching the {max_steps}-step tool limit."
        )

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
        "steps": steps_taken,
    }
