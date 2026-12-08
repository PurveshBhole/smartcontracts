"""Model access for the pilot: the pre-registered model (Gemma4 31B on Ollama Cloud), the per-case-per-arm budget,
and a scripted model for tests.

The Ollama Cloud key: on your own machine, set ``OLLAMA_API_KEY`` (an API key from ollama.com/settings/keys); it
is sent only in the Authorization header of requests to the model endpoint and is never written to any record. In a
cloud session whose HTTPS proxy injects the key, leave it unset: requests then carry the placeholder
``Authorization: Bearer proxy-injected``, which the proxy replaces. Every call is recorded (options, seed, timings,
token counts, the reply and the model's separate thinking text when the server returns one).

Failures that are not the model's doing (no access, rate limit, server error, server unreachable) raise
:class:`InfrastructureError`; the runner discards that case's attempt and re-runs it from the start. A reply that
is cut off, empty or unusable is the model's outcome and is kept.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from patchwarden.repair.llm.ollama import (InferenceBudgetExhausted, InferenceDeadline, OllamaClient, OllamaError,
                                       OllamaHTTPError, OllamaModelNotFound, OllamaResponseError, OllamaTimeout,
                                       OllamaUnavailable, usage_from)

ROOT = Path(__file__).resolve().parents[3]
PREREG = ROOT / "bench" / "pilot_v2" / "preregistration.json"
PLACEHOLDER_AUTH = "Bearer proxy-injected"
API_KEY_ENV = "OLLAMA_API_KEY"
USER_AGENT = "research-client/1.0"


def auth_mode() -> str:
    """Which credential requests carry (never the key itself)."""
    return f"{API_KEY_ENV} (set)" if os.environ.get(API_KEY_ENV, "").strip() else "proxy placeholder"


def _authorization() -> str:
    key = os.environ.get(API_KEY_ENV, "").strip()
    return f"Bearer {key}" if key else PLACEHOLDER_AUTH


class BudgetExhausted(Exception):
    """The case's model-call or wall-time budget is spent: no further call (or tool run) is started."""


class InfrastructureError(Exception):
    """No model reply for a reason outside the model: the attempt on this case is discarded and re-run."""

    def __init__(self, message: str, *, retryable: bool, status: int | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.status = status


class Budget:
    """Pre-registered per case per arm: at most ``max_calls`` model calls and ``wall_s`` seconds of wall time.
    Call n (1-based) uses seed n-1."""

    def __init__(self, max_calls: int = 12, wall_s: float = 1200.0, clock: Callable[[], float] = time.monotonic):
        self.max_calls = max_calls
        self.calls = 0
        self.deadline = InferenceDeadline(wall_s, clock)

    def remaining(self) -> float:
        return self.deadline.remaining()

    def need_time(self, what: str) -> float:
        left = self.remaining()
        if left <= 0:
            raise BudgetExhausted(f"wall-time budget spent before {what}")
        return left

    def take_call(self, purpose: str) -> int:
        if self.calls >= self.max_calls:
            raise BudgetExhausted(f"model-call budget ({self.max_calls}) spent before {purpose}")
        self.need_time(purpose)
        self.calls += 1
        return self.calls - 1

    def as_dict(self) -> dict:
        return {"max_calls": self.max_calls, "calls": self.calls, **self.deadline.as_dict()}


@dataclass
class Reply:
    content: str
    thinking: str
    done_reason: str | None
    record: dict = field(default_factory=dict)

    @property
    def truncated(self) -> bool:
        return self.done_reason == "length"


class Model(Protocol):
    name: str

    def ask(self, messages: list[dict], *, budget: Budget, purpose: str) -> Reply: ...


def _sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def proxy_transport(opener: urllib.request.OpenerDirector | None = None):
    """urllib transport (environment proxies honoured). Authorization: ``Bearer $OLLAMA_API_KEY`` when that is set,
    otherwise the placeholder a key-injecting proxy replaces."""
    opener = opener or urllib.request.build_opener()

    def transport(method: str, url: str, body: bytes | None, timeout_s: float) -> tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, method=method,
                                     headers={"Content-Type": "application/json", "Accept": "application/json",
                                              "User-Agent": USER_AGENT, "Authorization": _authorization()})
        try:
            with opener.open(req, timeout=timeout_s) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() or b""
    return transport


def prereg_model() -> dict:
    return json.loads(PREREG.read_text())["model"]


class CloudModel:
    """The pre-registered model on Ollama Cloud. Options come from the pre-registration; the seed is the call's
    index within the case's budget."""

    def __init__(self, spec: dict | None = None, *, transport=None, request_timeout_s: float = 600.0,
                 sleep: Callable[[float], None] = time.sleep):
        spec = spec or prereg_model()
        self.spec = spec
        self.name = spec["name"]
        self.base_url = spec["base_url"].rstrip("/")
        self.options = dict(spec["options"])
        self.request_timeout_s = request_timeout_s
        # transient transport failures (connection reset, HTTP 5xx, malformed body) are retried twice inside one
        # call; anything still failing after that is an infrastructure error
        self.client = OllamaClient(self.base_url, retries=2, backoff_s=5.0, use_env_proxy=True,
                                   transport=transport or proxy_transport(), sleep=sleep)

    def describe(self) -> dict:
        """The served model's details (``/api/show``); raises InfrastructureError when the service refuses."""
        try:
            info = self.client.show(self.name)
        except OllamaError as exc:
            raise _infra(exc) from exc
        return info

    def ask(self, messages: list[dict], *, budget: Budget, purpose: str) -> Reply:
        seed = budget.take_call(purpose)
        options = {**self.options, "seed": seed}
        payload = {"model": self.name, "messages": messages, "stream": False, "options": options}
        rec = {"purpose": purpose, "call": budget.calls, "seed": seed, "model": self.name, "base_url": self.base_url,
               "options": options, "think": "not set (model default)", "messages_sha256": _sha(messages),
               "started_utc": _utc(), "attempts": []}
        t0 = time.monotonic()
        timeout = min(self.request_timeout_s, budget.need_time(purpose))
        try:
            data = self.client._request("POST", "/api/chat", payload, timeout_s=timeout, attempts_log=rec["attempts"],
                                        deadline=budget.deadline)
        except InferenceBudgetExhausted as exc:
            rec.update(wall_s=round(time.monotonic() - t0, 3), outcome="budget_exhausted", error=str(exc))
            raise BudgetExhausted(f"{purpose}: {exc}") from exc
        except OllamaTimeout as exc:  # the model did not answer in time: the model's outcome, the call is spent
            rec.update(wall_s=round(time.monotonic() - t0, 3), outcome="timeout", error=str(exc))
            return Reply("", "", None, rec)
        except OllamaHTTPError as exc:
            rec.update(wall_s=round(time.monotonic() - t0, 3), outcome="http_error", error=str(exc))
            if exc.status == 400:  # the request itself was refused (e.g. too long): the call is spent
                return Reply("", "", None, rec)
            raise _infra(exc) from exc
        except OllamaError as exc:
            rec.update(wall_s=round(time.monotonic() - t0, 3), outcome="infrastructure", error=str(exc))
            raise _infra(exc) from exc
        msg = data.get("message") if isinstance(data.get("message"), dict) else {}
        content = msg.get("content") if isinstance(msg.get("content"), str) else ""
        thinking = msg.get("thinking") if isinstance(msg.get("thinking"), str) else ""
        rec.update(wall_s=round(time.monotonic() - t0, 3), server_model=data.get("model"),
                   done_reason=data.get("done_reason"), usage=usage_from(data), content_chars=len(content),
                   thinking_chars=len(thinking), content_sha256=hashlib.sha256(content.encode()).hexdigest(),
                   outcome="length" if data.get("done_reason") == "length" else ("ok" if content.strip() else "empty"))
        return Reply(content, thinking, data.get("done_reason"), rec)


def _infra(exc: Exception) -> InfrastructureError:
    if isinstance(exc, OllamaHTTPError):
        retry = exc.status == 429 or exc.status >= 500
        return InfrastructureError(f"HTTP {exc.status}: {exc.message}", retryable=retry, status=exc.status)
    if isinstance(exc, OllamaModelNotFound):
        return InfrastructureError(str(exc), retryable=False, status=404)
    if isinstance(exc, (OllamaUnavailable, OllamaResponseError)):
        return InfrastructureError(str(exc), retryable=True)
    return InfrastructureError(str(exc), retryable=False)


class ScriptedModel:
    """Test double: replies come from a list (strings, or callables taking the messages). Budget rules and seeds
    are the same as for the real model."""

    def __init__(self, replies: list, name: str = "scripted"):
        self.replies = list(replies)
        self.name = name
        self.seen: list[dict] = []

    def ask(self, messages: list[dict], *, budget: Budget, purpose: str) -> Reply:
        seed = budget.take_call(purpose)
        if not self.replies:
            raise AssertionError(f"ScriptedModel: no reply left for {purpose}")
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        content = r(messages) if callable(r) else r
        self.seen.append({"purpose": purpose, "seed": seed, "messages": messages})
        done = "length" if content is None else "stop"
        content = content or ""
        rec = {"purpose": purpose, "call": budget.calls, "seed": seed, "model": self.name, "outcome": "ok",
               "done_reason": done, "usage": {}, "wall_s": 0.0, "content_chars": len(content), "thinking_chars": 0}
        return Reply(content, "", done, rec)


class CallLog:
    """Writes every model call of one (arm, case) to ``<dir>/<NN>-<purpose>.json`` and keeps a summary."""

    def __init__(self, directory: Path | None):
        self.dir = directory
        self.summary: list[dict] = []
        if directory is not None:
            directory.mkdir(parents=True, exist_ok=True)

    def add(self, messages: list[dict], reply: Reply) -> None:
        r = reply.record
        self.summary.append({k: r.get(k) for k in ("call", "purpose", "seed", "outcome", "done_reason", "wall_s",
                                                    "content_chars", "thinking_chars")} |
                            {"prompt_tokens": (r.get("usage") or {}).get("prompt_tokens"),
                             "output_tokens": (r.get("usage") or {}).get("output_tokens")})
        if self.dir is not None:
            f = self.dir / f"{int(r.get('call') or len(self.summary)):02d}-{r.get('purpose')}.json"
            f.write_text(json.dumps({"record": r, "messages": messages, "content": reply.content,
                                     "thinking": reply.thinking}, indent=1, ensure_ascii=False) + "\n")

    def totals(self) -> dict:
        tok = lambda k: sum(int(c.get(k) or 0) for c in self.summary)  # noqa: E731
        return {"model_calls": len(self.summary), "prompt_tokens": tok("prompt_tokens"),
                "output_tokens": tok("output_tokens"),
                "model_wall_s": round(sum(float(c.get("wall_s") or 0) for c in self.summary), 1),
                "truncated_replies": sum(1 for c in self.summary if c.get("done_reason") == "length")}
