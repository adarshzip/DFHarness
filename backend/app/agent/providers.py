"""LLM provider adapters for OpenAI, OpenAI-compatible endpoints, Anthropic, and tests."""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ToolCall:
    """Normalized tool invocation emitted by an LLM provider."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class LLMResponse:
    """Normalized model completion."""

    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)


def _format_api_error(exc: Exception) -> str:
    """Extract a readable message from OpenAI, Anthropic, or Gemini error responses."""
    response = getattr(exc, "response", None)
    status_code = getattr(exc, "status_code", None) or (
        getattr(response, "status_code", None) if response is not None else None
    )
    if response is not None:
        raw_text = getattr(response, "text", "") or ""
        if raw_text:
            try:
                parsed = json.loads(raw_text)
                if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                    parsed = parsed[0]
                if isinstance(parsed, dict):
                    err = parsed.get("error")
                    if isinstance(err, dict):
                        msg = err.get("message") or str(err)
                        status_txt = err.get("status")
                        prefix = f"Provider error ({status_code}" + (f" {status_txt}" if status_txt else "") + ")"
                        return f"{prefix}: {msg}"
                    if parsed.get("message"):
                        return f"Provider error ({status_code}): {parsed['message']}"
            except json.JSONDecodeError:
                pass
            return f"Provider error ({status_code}): {raw_text[:400]}"
    return str(exc)


class LLMProvider(ABC):
    """Base interface for cloud and test LLM providers."""

    @abstractmethod
    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        """Run one completion turn and return normalized text and tool calls."""


class OpenAIProvider(LLMProvider):
    """Adapter for OpenAI and OpenAI-compatible chat completion APIs."""

    def __init__(self, api_key: str, model: str, base_url: str | None = None) -> None:
        from openai import OpenAI

        self.model = model
        self.client = OpenAI(api_key=api_key, base_url=base_url)

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        oai_messages: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        for msg in messages:
            role = msg["role"]
            if role == "user":
                oai_messages.append({"role": "user", "content": msg["content"]})
            elif role == "assistant":
                entry: dict[str, Any] = {"role": "assistant", "content": msg.get("content") or ""}
                tcs = msg.get("tool_calls") or []
                if tcs:
                    entry["tool_calls"] = [
                        {
                            "id": tc["id"],
                            "type": "function",
                            "function": {
                                "name": tc["name"],
                                "arguments": json.dumps(tc["arguments"]),
                            },
                        }
                        for tc in tcs
                    ]
                oai_messages.append(entry)
            elif role == "tool":
                oai_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": msg["tool_call_id"],
                        "content": msg["content"],
                    }
                )

        kwargs: dict[str, Any] = {"model": self.model, "messages": oai_messages}
        if tools:
            kwargs["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t["description"],
                        "parameters": t["parameters"],
                    },
                }
                for t in tools
            ]

        try:
            resp = self.client.chat.completions.create(**kwargs)
        except Exception as exc:
            raise RuntimeError(_format_api_error(exc)) from exc
        choice = resp.choices[0].message
        parsed_calls: list[ToolCall] = []
        for tc in choice.tool_calls or []:
            raw_args = tc.function.arguments or "{}"
            args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            parsed_calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))
        return LLMResponse(content=choice.content or "", tool_calls=parsed_calls)


class AnthropicProvider(LLMProvider):
    """Adapter for Anthropic Messages API."""

    def __init__(self, api_key: str, model: str, max_tokens: int = 4096) -> None:
        from anthropic import Anthropic

        self.model = model
        self.max_tokens = max_tokens
        self.client = Anthropic(api_key=api_key)

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        anth_messages: list[dict[str, Any]] = []
        pending_tool_results: list[dict[str, Any]] = []

        def _flush_tool_results() -> None:
            nonlocal pending_tool_results
            if pending_tool_results:
                anth_messages.append({"role": "user", "content": pending_tool_results})
                pending_tool_results = []

        for msg in messages:
            role = msg["role"]
            if role == "tool":
                pending_tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": msg["tool_call_id"],
                        "content": msg["content"],
                    }
                )
                continue

            _flush_tool_results()
            if role == "user":
                anth_messages.append({"role": "user", "content": msg["content"]})
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                if msg.get("content"):
                    blocks.append({"type": "text", "text": msg["content"]})
                for tc in msg.get("tool_calls") or []:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc["id"],
                            "name": tc["name"],
                            "input": tc["arguments"],
                        }
                    )
                if blocks:
                    anth_messages.append({"role": "assistant", "content": blocks})

        _flush_tool_results()

        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system_prompt,
            "messages": anth_messages,
        }
        if tools:
            kwargs["tools"] = [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "input_schema": t["parameters"],
                }
                for t in tools
            ]

        try:
            resp = self.client.messages.create(**kwargs)
        except Exception as exc:
            raise RuntimeError(_format_api_error(exc)) from exc
        text_parts: list[str] = []
        parsed_calls: list[ToolCall] = []
        for block in resp.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                parsed_calls.append(
                    ToolCall(id=block.id, name=block.name, arguments=dict(block.input))
                )
        return LLMResponse(content="\n".join(text_parts), tool_calls=parsed_calls)


class MockProvider(LLMProvider):
    """Scripted deterministic provider for testing without network calls."""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.recorded_calls: list[dict[str, Any]] = []

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        self.recorded_calls.append(
            {
                "system_prompt": system_prompt,
                "messages": list(messages),
                "tools": [t["name"] for t in tools],
            }
        )
        if not self._responses:
            return LLMResponse(content="Investigation complete.")
        return self._responses.pop(0)


def build_provider(
    provider_name: str,
    model: str,
    api_key: str | None = None,
    base_url: str | None = None,
) -> LLMProvider:
    """Construct an LLMProvider from request parameters and environment fallback."""
    name = provider_name.strip().lower()
    if name in {"openai", "openai_compatible"}:
        resolved_key = api_key or os.environ.get("OPENAI_API_KEY")
        if not resolved_key:
            raise ValueError("OpenAI API key is required (pass api_key or set OPENAI_API_KEY)")
        return OpenAIProvider(api_key=resolved_key, model=model, base_url=base_url)

    if name == "gemini":
        resolved_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not resolved_key:
            raise ValueError("Gemini API key is required (pass api_key or set GEMINI_API_KEY)")
        resolved_base = base_url or "https://generativelanguage.googleapis.com/v1beta/openai/"
        return OpenAIProvider(api_key=resolved_key, model=model, base_url=resolved_base)

    if name == "anthropic":
        resolved_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not resolved_key:
            raise ValueError("Anthropic API key is required (pass api_key or set ANTHROPIC_API_KEY)")
        return AnthropicProvider(api_key=resolved_key, model=model)

    raise ValueError(f"Unsupported provider: {provider_name!r}")
