"""One request at a time per provider, shared across cases in this server."""

from __future__ import annotations

import math
import random
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx
from pydantic import BaseModel, Field

from app.agent.context import fit
from app.agent.providers import LLMProvider, RetryWithoutThoughts


class Limits(BaseModel):
    rpm: int = Field(0, ge=0)
    tpm: int = Field(0, ge=0)
    daily: int = Field(0, ge=0)
    requests: int = Field(0, ge=0)
    tokens: int = Field(0, ge=0)
    request_bytes: int = Field(128000, ge=0)
    retries: int = Field(5, ge=0, le=10)
    wait_seconds: int = Field(300, ge=0, le=3600)
    utilization: int = Field(80, ge=1, le=100)


class Pause(Exception):
    """Safe to resume at the current model request."""


class Pool:
    def __init__(self):
        self.lock = threading.Lock()
        self.calls = deque()
        self.cooldown = 0.0

    def delay(self, limits, estimate):
        now = time.monotonic()
        while self.calls and now - self.calls[0][0] >= 86400:
            self.calls.popleft()

        def capacity(n):
            return max(1, n * limits.utilization // 100) if n else 0

        rpm, tpm, daily = map(capacity, (limits.rpm, limits.tpm, limits.daily))
        if daily and len(self.calls) >= daily:
            raise Pause("Local 24-hour request allowance exhausted.")
        if tpm and estimate > tpm:
            raise Pause("This request exceeds the estimated input token allowance per minute.")
        delay = max(0, self.cooldown - now)
        count, tokens = 0, estimate
        for stamp, size in reversed(self.calls):
            if now - stamp >= 60:
                break
            count += 1
            tokens += size
            if (rpm and count >= rpm) or (tpm and tokens > tpm):
                return max(delay, stamp + 60 - now)
        return delay


POOLS = defaultdict(Pool)


def retry_delay(exc, attempt):
    cause = exc.__cause__ or exc
    response = getattr(cause, "response", None)
    status = getattr(cause, "status_code", None) or getattr(response, "status_code", None)
    detail = (str(exc) + " " + str(getattr(cause, "body", ""))).lower()
    if status == 429 and re.search(
        r"per[_ ]?day|daily|insufficient_quota|billing[_ ]hard[_ ]limit|requests/day", detail
    ):
        raise Pause("Daily quota or billing limit reached. Check provider usage before resuming.")
    transient = isinstance(cause, (TimeoutError, ConnectionError, httpx.TransportError)) or (
        type(cause).__name__ in {"APITimeoutError", "APIConnectionError"}
    )
    if status not in {408, 429, 500, 502, 503, 504} and not transient:
        raise Pause(
            f"Provider request failed ({status or type(cause).__name__}). Check model, credentials and context size."
        )
    delays = [random.uniform(0.5, 1) * min(60, 2 ** (attempt + 1))]
    header = getattr(response, "headers", {}).get("retry-after")
    if header:
        try:
            delays.append(float(header))
        except ValueError:
            try:
                delays.append(
                    (parsedate_to_datetime(header) - datetime.now(timezone.utc)).total_seconds()
                )
            except (ValueError, TypeError, OverflowError):
                pass
    for match in re.findall(r"retry(?:delay| in)['\":\s]+([\d.]+)s", detail):
        try:
            delays.append(float(match))
        except ValueError:
            pass
    return max(delays), str(status or "network")


def complete(
    provider,
    prompt,
    messages,
    tools,
    control,
    state,
    journal,
    limits,
    *,
    finalize=False,
):
    """Reserve attempts before dispatch. Never wrap forensic tools in a retry."""
    pool = POOLS[state["provider"]]
    if isinstance(provider, LLMProvider):
        provider.managed_retries = True
        if state.get("disable_thoughts"):
            provider.enable_thinking = False
            provider.enable_gemini_thoughts = False
    attempt = 0
    waited = 0.0
    reason = "Waiting for API capacity"
    while not control.interrupted():
        for text in journal.apply_steering(state):
            yield dict(
                type="steering_applied",
                step=min(state["step"], state["max_steps"]),
                content=text,
            )
        if control.interrupted():
            return None
        # Add after any steering, without persisting a synthetic analyst turn.
        outgoing = messages
        if finalize:
            outgoing = [
                *messages,
                dict(
                    role="user",
                    content=(
                        (
                            "Repeated identical tool failures. "
                            if state.get("repeated_failures")
                            else "The tool step limit has been reached. "
                        )
                        + "No more tools are available. "
                        "Give your final answer now using only observed results. Cite audit IDs, "
                        "identify gaps and explicitly say if evidence is insufficient."
                    ),
                ),
            ]
        if limits.requests and state["requests"] >= limits.requests:
            raise Pause("Request budget reached. Increase the run budget to resume.")
        caps = [limits.request_bytes]
        if limits.tpm:
            caps.append(3 * max(1, limits.tpm * limits.utilization // 100))
        if limits.tokens:
            caps.append(max(1, 3 * (limits.tokens - state["input"] - state["output"])))
        cap = min(filter(None, caps), default=0)
        try:
            request_prompt, outgoing, stats = fit(
                provider, prompt, outgoing, tools, state, cap
            )
        except (KeyError, ValueError, TypeError, RecursionError) as exc:
            raise Pause("Could not prepare the provider request. Review the checkpoint and tool trace.") from exc
        state["context"] = stats
        if control.interrupted():
            return None
        size = stats["request_bytes"]
        if limits.request_bytes and size > limits.request_bytes:
            raise Pause(
                f"Request needs {size:,} bytes after trimming. Set Bytes per request to at least {size:,} to resume."
            )
        estimate = math.ceil(size / 3)
        if (
            limits.tokens
            and state["input"] + state["output"] + estimate > limits.tokens
        ):
            raise Pause(
                "Estimated token budget reached. Increase the run budget to resume."
            )
        if not pool.lock.acquire(blocking=False):
            delay = 1
        else:
            try:
                delay = pool.delay(limits, estimate)
                if not delay:
                    state["requests"] += 1
                    journal.save(state)
                    if control.interrupted():
                        state["requests"] -= 1
                        journal.save(state)
                        return None
                    pool.calls.append((time.monotonic(), estimate))
                    try:
                        result = provider.complete(request_prompt, outgoing, tools)
                    except RetryWithoutThoughts:
                        state["disable_thoughts"] = True
                        journal.save(state)
                        continue
                    except Exception as exc:
                        if control.interrupted():
                            return None
                        delay, code = retry_delay(exc, attempt)
                        pool.cooldown = time.monotonic() + delay
                        if attempt >= limits.retries:
                            raise Pause(f"Retry limit reached ({code}).")
                        attempt += 1
                        reason = f"Provider {code} · retry {attempt}/{limits.retries}"
                    else:
                        usage = result.usage or {}
                        size = usage.get("input_tokens") or estimate
                        pool.calls[-1] = (pool.calls[-1][0], size)
                        state["input"] += size
                        state["output"] += usage.get("output_tokens", 0)
                        return result
            finally:
                pool.lock.release()
        if waited + delay > limits.wait_seconds:
            raise Pause(f"{reason}. Automatic wait limit exceeded.")
        waited += delay
        yield {"type": "waiting", "seconds": math.ceil(delay), "reason": reason}
        control.wait(delay)
        if not control.interrupted():
            yield dict(type="request_ready")
    return None
