"""LLM provider adapters for OpenAI, OpenAI-compatible endpoints, Anthropic, and tests."""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


VALID_THINKING_LEVELS: tuple[str, ...] = (
    "default",
    "off",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
)

_ANTHROPIC_THINKING_PRESETS: dict[str, tuple[bool, int, int]] = {
    "default": (True, 2048, 6144),
    "off": (False, 0, 4096),
    "minimal": (True, 1024, 6144),
    "low": (True, 1024, 6144),
    "medium": (True, 4096, 8192),
    "high": (True, 10240, 16384),
    "xhigh": (True, 24576, 32768),
}


def normalize_thinking_level(level: str | None) -> str:
    """Validate and normalize a user-supplied thinking level string."""
    if level is None:
        return "default"
    cleaned = level.strip().lower()
    if not cleaned:
        return "default"
    if cleaned not in VALID_THINKING_LEVELS:
        raise ValueError(
            f"Unsupported thinking_level {level!r}; expected one of: {', '.join(VALID_THINKING_LEVELS)}"
        )
    return cleaned


@dataclass(frozen=True)
class ToolCall:
    """Normalized tool invocation emitted by an LLM provider."""

    id: str
    name: str
    arguments: dict[str, Any]
    extra_content: dict[str, Any] | None = None


@dataclass(frozen=True)
class LLMResponse:
    """Normalized model completion."""

    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    reasoning: str = ""
    usage: dict[str, int] | None = None
    raw_thinking_blocks: list[dict[str, Any]] = field(default_factory=list)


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


class RetryWithoutThoughts(Exception):
    """Retry a rejected optional provider parameter through the request budget."""


class LLMProvider(ABC):
    """Base interface for cloud and test LLM providers."""

    managed_retries = False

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

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str | None = None,
        enable_gemini_thoughts: bool = False,
        thinking_level: str = "default",
    ) -> None:
        from openai import OpenAI

        self.model = model
        self.enable_gemini_thoughts = enable_gemini_thoughts
        self.thinking_level = normalize_thinking_level(thinking_level)
        self.client = OpenAI(api_key=api_key, base_url=base_url, max_retries=0, timeout=120)

    def request_payload(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        oai_messages: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        for msg in messages:
            role = msg["role"]
            if role == "user":
                oai_messages.append({"role": "user", "content": msg["content"]})
            elif role == "assistant":
                entry: dict[str, Any] = {"role": "assistant", "content": msg.get("content") or ""}
                tcs = msg.get("tool_calls") or []
                if tcs:
                    serialized_calls: list[dict[str, Any]] = []
                    for tc in tcs:
                        tc_dict: dict[str, Any] = {
                            "id": tc["id"],
                            "type": "function",
                            "function": {
                                "name": tc["name"],
                                "arguments": json.dumps(tc["arguments"]),
                            },
                        }
                        if tc.get("extra_content"):
                            tc_dict["extra_content"] = tc["extra_content"]
                        serialized_calls.append(tc_dict)
                    entry["tool_calls"] = serialized_calls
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
        if self.thinking_level != "default":
            kwargs["reasoning_effort"] = (
                "none" if self.thinking_level == "off" else self.thinking_level
            )
        if self.enable_gemini_thoughts and self.thinking_level != "off":
            kwargs["extra_body"] = {
                "extra_body": {"google": {"thinking_config": {"include_thoughts": True}}}
            }

        return kwargs

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        kwargs = self.request_payload(system_prompt, messages, tools)

        def _raise_openai_error(err_exc: Exception) -> None:
            msg = _format_api_error(err_exc)
            err_status = getattr(err_exc, "status_code", None)
            if "reasoning_effort" in kwargs and (err_status == 400 or "400" in msg):
                msg = (
                    f"{msg} (try changing Thinking Level to 'default' or "
                    f"another level supported by {self.model})"
                )
            raise RuntimeError(msg) from err_exc

        try:
            resp = self.client.chat.completions.create(**kwargs)
        except Exception as exc:
            status_code = getattr(exc, "status_code", None)
            if self.enable_gemini_thoughts and "extra_body" in kwargs and status_code == 400:
                self.enable_gemini_thoughts = False
                if self.managed_retries:
                    raise RetryWithoutThoughts from exc
                kwargs.pop("extra_body", None)
                try:
                    resp = self.client.chat.completions.create(**kwargs)
                except Exception as retry_exc:
                    _raise_openai_error(retry_exc)
            else:
                _raise_openai_error(exc)

        choice = resp.choices[0].message
        extra = getattr(choice, "model_extra", None) or {}
        reasoning_text = (
            getattr(choice, "reasoning_content", None)
            or getattr(choice, "reasoning", None)
            or extra.get("reasoning_content")
            or extra.get("reasoning")
            or extra.get("thought")
            or ""
        )
        raw_usage = getattr(resp, "usage", None)
        usage = None
        if raw_usage is not None:
            inputs = int(getattr(raw_usage, "prompt_tokens", 0) or 0)
            outputs = int(getattr(raw_usage, "completion_tokens", 0) or 0)
            # Some compatible providers count reasoning only in the total.
            total = int(getattr(raw_usage, "total_tokens", 0) or 0)
            usage = {"input_tokens": inputs, "output_tokens": max(outputs, total - inputs)}

        parsed_calls: list[ToolCall] = []
        for tc in choice.tool_calls or []:
            raw_args = tc.function.arguments or "{}"
            args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            tc_extra = getattr(tc, "extra_content", None) or (
                getattr(tc, "model_extra", None) or {}
            ).get("extra_content")
            parsed_calls.append(
                ToolCall(
                    id=tc.id,
                    name=tc.function.name,
                    arguments=args,
                    extra_content=tc_extra,
                )
            )
        return LLMResponse(
            content=choice.content or "",
            tool_calls=parsed_calls,
            reasoning=str(reasoning_text) if reasoning_text else "",
            usage=usage,
        )


class AnthropicProvider(LLMProvider):
    """Adapter for Anthropic Messages API."""

    def __init__(
        self,
        api_key: str,
        model: str,
        max_tokens: int = 6144,
        enable_thinking: bool = True,
        thinking_budget: int = 2048,
        thinking_level: str = "default",
    ) -> None:
        from anthropic import Anthropic

        self.model = model
        self.thinking_level = normalize_thinking_level(thinking_level)
        if self.thinking_level != "default":
            preset_enable, preset_budget, preset_max = _ANTHROPIC_THINKING_PRESETS[self.thinking_level]
            self.enable_thinking = preset_enable
            self.thinking_budget = preset_budget
            self.max_tokens = preset_max
        else:
            self.max_tokens = max_tokens
            self.enable_thinking = enable_thinking
            self.thinking_budget = thinking_budget
        self.client = Anthropic(api_key=api_key, max_retries=0, timeout=120)

    def request_payload(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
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
                content = msg["content"]
                if isinstance(content, list):
                    anth_blocks: list[dict[str, Any]] = []
                    for part in content:
                        if part.get("type") == "text":
                            anth_blocks.append({"type": "text", "text": part["text"]})
                        elif part.get("type") == "image_url":
                            url = str((part.get("image_url") or {}).get("url") or "")
                            if url.startswith("data:") and ";base64," in url:
                                header, b64 = url.split(";base64,", 1)
                                media_type = header[len("data:") :]
                                anth_blocks.append(
                                    {
                                        "type": "image",
                                        "source": {
                                            "type": "base64",
                                            "media_type": media_type,
                                            "data": b64,
                                        },
                                    }
                                )
                    anth_messages.append({"role": "user", "content": anth_blocks})
                else:
                    anth_messages.append({"role": "user", "content": content})
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                for tb in msg.get("raw_thinking_blocks") or []:
                    blocks.append(tb)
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
        if self.enable_thinking and self.max_tokens > self.thinking_budget:
            kwargs["thinking"] = {"type": "enabled", "budget_tokens": self.thinking_budget}

        return kwargs

    def complete(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        kwargs = self.request_payload(system_prompt, messages, tools)
        try:
            resp = self.client.messages.create(**kwargs)
        except Exception as exc:
            formatted = _format_api_error(exc)
            if getattr(exc, "status_code", None) == 400 and "thinking" in kwargs and "thinking" in formatted.lower():
                if self.thinking_level == "default":
                    self.enable_thinking = False
                    if self.managed_retries:
                        raise RetryWithoutThoughts from exc
                    kwargs.pop("thinking", None)
                    try:
                        resp = self.client.messages.create(**kwargs)
                    except Exception as retry_exc:
                        raise RuntimeError(_format_api_error(retry_exc)) from retry_exc
                else:
                    raise RuntimeError(
                        f"{formatted} (try setting Thinking Level to 'off' or 'default' for {self.model})"
                    ) from exc
            else:
                raise RuntimeError(formatted) from exc

        text_parts: list[str] = []
        reasoning_parts: list[str] = []
        raw_thinking_blocks: list[dict[str, Any]] = []
        parsed_calls: list[ToolCall] = []
        for block in resp.content:
            if block.type == "thinking":
                thinking_txt = getattr(block, "thinking", "") or ""
                if thinking_txt:
                    reasoning_parts.append(thinking_txt)
                raw_thinking_blocks.append(
                    {
                        "type": "thinking",
                        "thinking": thinking_txt,
                        "signature": getattr(block, "signature", ""),
                    }
                )
            elif block.type == "redacted_thinking":
                raw_thinking_blocks.append(
                    {
                        "type": "redacted_thinking",
                        "data": getattr(block, "data", ""),
                    }
                )
            elif block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                parsed_calls.append(
                    ToolCall(id=block.id, name=block.name, arguments=dict(block.input))
                )

        raw_usage = getattr(resp, "usage", None)
        usage = (
            {
                "input_tokens": int(getattr(raw_usage, "input_tokens", 0) or 0),
                "output_tokens": int(getattr(raw_usage, "output_tokens", 0) or 0),
            }
            if raw_usage is not None
            else None
        )
        return LLMResponse(
            content="\n".join(text_parts),
            tool_calls=parsed_calls,
            reasoning="\n".join(reasoning_parts),
            usage=usage,
            raw_thinking_blocks=raw_thinking_blocks,
        )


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


def _openai_key(name: str, api_key: str | None, base_url: str | None) -> str:
    if api_key:
        return api_key
    # A separate endpoint must never inherit credentials for the default service.
    if name == "openai_compatible" or base_url:
        return "local"
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        raise ValueError("OpenAI API key is required (pass api_key or set OPENAI_API_KEY)")
    return key


def build_provider(
    provider_name: str,
    model: str,
    api_key: str | None = None,
    base_url: str | None = None,
    thinking_level: str = "default",
) -> LLMProvider:
    """Construct an LLMProvider from request parameters and environment fallback."""
    normalized_level = normalize_thinking_level(thinking_level)
    name = provider_name.strip().lower()
    if name in {"openai", "openai_compatible"}:
        resolved_key = _openai_key(name, api_key, base_url)
        return OpenAIProvider(
            api_key=resolved_key,
            model=model,
            base_url=base_url,
            thinking_level=normalized_level,
        )

    if name == "gemini":
        resolved_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not resolved_key:
            raise ValueError("Gemini API key is required (pass api_key or set GEMINI_API_KEY)")
        resolved_base = base_url or "https://generativelanguage.googleapis.com/v1beta/openai/"
        return OpenAIProvider(
            api_key=resolved_key,
            model=model,
            base_url=resolved_base,
            enable_gemini_thoughts=True,
            thinking_level=normalized_level,
        )

    if name == "anthropic":
        resolved_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not resolved_key:
            raise ValueError("Anthropic API key is required (pass api_key or set ANTHROPIC_API_KEY)")
        return AnthropicProvider(
            api_key=resolved_key,
            model=model,
            thinking_level=normalized_level,
        )

    raise ValueError(f"Unsupported provider: {provider_name!r}")


def list_provider_models(
    provider_name: str,
    api_key: str | None = None,
    base_url: str | None = None,
) -> list[str]:
    """Query the provider's model listing endpoint and return sorted model IDs."""
    import httpx

    name = provider_name.strip().lower()
    if name == "gemini":
        resolved_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not resolved_key:
            raise ValueError("Gemini API key is required (pass api_key or set GEMINI_API_KEY)")
        resp = httpx.get(
            "https://generativelanguage.googleapis.com/v1beta/models",
            params={"key": resolved_key, "pageSize": 200},
            timeout=15.0,
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"Failed to list Gemini models ({resp.status_code}): {resp.text[:300]}")
        payload = resp.json()
        models: list[str] = []
        for item in payload.get("models") or []:
            methods = item.get("supportedGenerationMethods") or []
            if "generateContent" not in methods:
                continue
            raw_name = str(item.get("name") or "")
            model_id = raw_name[len("models/") :] if raw_name.startswith("models/") else raw_name
            if model_id:
                models.append(model_id)
        return sorted(set(models))

    if name in {"openai", "openai_compatible"}:
        from openai import OpenAI

        resolved_key = _openai_key(name, api_key, base_url)
        client = OpenAI(api_key=resolved_key, base_url=base_url or None)
        try:
            page = client.models.list()
        except Exception as exc:
            raise RuntimeError(_format_api_error(exc)) from exc
        return sorted({str(m.id) for m in page.data if getattr(m, "id", None)})

    if name == "anthropic":
        from anthropic import Anthropic

        resolved_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not resolved_key:
            raise ValueError("Anthropic API key is required (pass api_key or set ANTHROPIC_API_KEY)")
        client = Anthropic(api_key=resolved_key)
        try:
            page = client.models.list()
        except Exception as exc:
            raise RuntimeError(_format_api_error(exc)) from exc
        return sorted({str(m.id) for m in page.data if getattr(m, "id", None)})

    raise ValueError(f"Unsupported provider: {provider_name!r}")
