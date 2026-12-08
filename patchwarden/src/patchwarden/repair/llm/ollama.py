"""A small, dependency-free client for an Ollama server.

Only the documented REST API is used:

* ``GET  /api/version`` -- connectivity and server version;
* ``GET  /api/tags``    -- the models installed on the server (name, digest, size, details);
* ``POST /api/show``    -- details of one installed model;
* ``POST /api/chat``    -- one non-streaming chat completion, optionally constrained by a JSON schema
  (``format``).

The client never pulls, creates, copies or deletes a model: it cannot change what is installed. It knows
nothing about repair; prompts and schemas are supplied by the caller.

Every chat call returns a :class:`ChatRecord` with the exact model name and digest, the inference options
sent, the server's timing and token counts, and every attempt (including failed ones).

Environment proxies are bypassed by default: an Ollama server is a local or LAN service, and a corporate
HTTP proxy would otherwise intercept requests to it (``use_env_proxy=True`` restores urllib's behaviour).
"""

from __future__ import annotations

import hashlib
import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from patchwarden.errors import PatchWardenError

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
CHAT_RECORD_SCHEMA = "patchwarden.llm_chat_record/1"


class OllamaError(PatchWardenError):
    """Base class of every Ollama client error."""


class OllamaUnavailable(OllamaError):
    """The server could not be reached (connection refused, DNS failure, connect timeout)."""


class OllamaHTTPError(OllamaError):
    def __init__(self, status: int, message: str, path: str):
        super().__init__(f"{path}: HTTP {status}: {message}")
        self.status = status
        self.message = message
        self.path = path


class OllamaModelNotFound(OllamaError):
    def __init__(self, model: str, installed: list[str]):
        listing = ", ".join(installed) if installed else "(none)"
        super().__init__(f"model {model!r} is not installed on the Ollama server; installed models: {listing}. "
                         "patchwarden never downloads models: install it yourself with `ollama pull`, then retry")
        self.model = model
        self.installed = installed


class OllamaResponseError(OllamaError):
    """The server answered, but not with the expected JSON document."""


class OllamaTimeout(OllamaError):
    """The server did not answer within the inference timeout."""


class InferenceBudgetExhausted(OllamaError):
    """The run's absolute inference deadline was reached: no further model request (or retry) is started, and a
    request in flight is cut at the deadline. ``records`` holds the chat records made so far (for cost accounting)."""

    def __init__(self, message: str, records: list | None = None):
        super().__init__(message)
        self.records = records or []


class InferenceDeadline:
    """ONE absolute deadline shared by every model request of a repair run (Phase 4.1, Task 3): SLM reranking,
    patch generation, structured-output retries, transport retries and their backoff sleeps. It is fixed when the
    run starts (``start + budget_s`` on the monotonic clock) and never extended. Each request's socket timeout is
    capped at the time left; no request or retry starts after the deadline. ``events`` records every cap/refusal."""

    def __init__(self, budget_s: float, clock: Callable[[], float] = time.monotonic):
        self.budget_s = float(budget_s)
        self._clock = clock
        self.started = clock()
        self.at = self.started + self.budget_s
        self.started_utc = _utc()
        self.events: list[dict] = []

    def remaining(self) -> float:
        return max(0.0, self.at - self._clock())

    def expired(self) -> bool:
        return self.remaining() <= 0.0

    def elapsed(self) -> float:
        return self._clock() - self.started

    def note(self, kind: str, **kw) -> None:
        self.events.append({"event": kind, "at_elapsed_s": round(self.elapsed(), 3), **kw})

    def as_dict(self) -> dict:
        return {"budget_s": self.budget_s, "started_utc": self.started_utc, "elapsed_s": round(self.elapsed(), 3),
                "remaining_s": round(self.remaining(), 3), "expired": self.expired(), "events": list(self.events)}


class StructuredOutputError(OllamaError):
    """The model's reply could not be parsed/validated against the requested schema after all retries."""

    def __init__(self, message: str, records: list["ChatRecord"]):
        super().__init__(message)
        self.records = records


@dataclass
class InferenceOptions:
    """Per-request inference settings. ``None`` means "use the model's own default"."""

    temperature: float | None = 0.2
    num_ctx: int | None = 8192
    seed: int | None = 0  # deterministic sampling where the model/runtime supports it
    num_predict: int | None = 2048  # output token limit
    top_p: float | None = None
    top_k: int | None = None
    timeout_s: float = 600.0  # whole-request inference timeout (socket read timeout)
    keep_alive: str | None = None  # e.g. "5m"; None leaves the server default

    def ollama_options(self) -> dict:
        keys = ("temperature", "num_ctx", "seed", "num_predict", "top_p", "top_k")
        return {k: getattr(self, k) for k in keys if getattr(self, k) is not None}

    def as_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict | None) -> "InferenceOptions":
        d = dict(d or {})
        known = {f for f in cls.__dataclass_fields__}
        unknown = sorted(set(d) - known)
        if unknown:
            raise PatchWardenError(f"unknown inference option(s) {unknown}; known: {sorted(known)}")
        return cls(**d)

    def merged(self, overrides: dict | None) -> "InferenceOptions":
        d = self.as_dict()
        for k, v in (overrides or {}).items():
            if k not in d:
                raise PatchWardenError(f"unknown inference option {k!r}; known: {sorted(d)}")
            d[k] = v
        return InferenceOptions(**d)


@dataclass
class ModelInfo:
    name: str
    model: str
    digest: str | None
    size: int | None
    modified_at: str | None
    details: dict = field(default_factory=dict)

    @property
    def parameter_size(self) -> str | None:
        return self.details.get("parameter_size")

    @property
    def quantization(self) -> str | None:
        return self.details.get("quantization_level")

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class ChatRecord:
    """Everything needed to reproduce and audit one chat call."""

    schema: str
    model: str
    model_digest: str | None
    base_url: str
    options: dict
    format: str | None  # "json-schema:<sha256 prefix>" | "json" | None
    messages_sha256: str
    started_utc: str
    wall_s: float | None = None
    attempts: list[dict] = field(default_factory=list)
    ok: bool = False
    content: str | None = None
    done_reason: str | None = None
    usage: dict = field(default_factory=dict)  # token counts and server durations (seconds)
    server_model: str | None = None
    error: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


def _sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _ns_to_s(v: Any) -> float | None:
    try:
        return round(int(v) / 1e9, 4)
    except (TypeError, ValueError):
        return None


def usage_from(resp: dict) -> dict:
    """Token counts and server-side durations reported by ``/api/chat`` (absent fields stay None)."""
    return {"prompt_tokens": resp.get("prompt_eval_count"), "output_tokens": resp.get("eval_count"),
            "total_duration_s": _ns_to_s(resp.get("total_duration")),
            "load_duration_s": _ns_to_s(resp.get("load_duration")),
            "prompt_eval_duration_s": _ns_to_s(resp.get("prompt_eval_duration")),
            "eval_duration_s": _ns_to_s(resp.get("eval_duration"))}


Transport = Callable[[str, str, bytes | None, float], tuple[int, bytes]]


class OllamaClient:
    """Thin client for one Ollama server.

    ``retries`` re-sends a request after a *transient* failure (connection refused or reset, HTTP 5xx, a
    malformed JSON body), with exponential backoff starting at ``backoff_s``. Inference timeouts are not
    retried unless ``retry_timeouts`` is set, because a retry doubles the cost of a slow model.
    """

    def __init__(self, base_url: str = DEFAULT_BASE_URL, *, connect_timeout_s: float = 5.0, retries: int = 2,
                 backoff_s: float = 1.0, retry_timeouts: bool = False, use_env_proxy: bool = False,
                 transport: Transport | None = None, sleep: Callable[[float], None] = time.sleep):
        self.base_url = base_url.rstrip("/")
        self.connect_timeout_s = connect_timeout_s
        self.retries = max(0, int(retries))
        self.backoff_s = backoff_s
        self.retry_timeouts = retry_timeouts
        self._sleep = sleep
        self._transport = transport or self._urllib_transport
        self._opener = urllib.request.build_opener() if use_env_proxy else \
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._digests: dict[str, str | None] = {}

    # ------------------------------------------------------------------ transport
    def _urllib_transport(self, method: str, url: str, body: bytes | None, timeout_s: float) -> tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, method=method,
                                     headers={"Content-Type": "application/json", "Accept": "application/json",
                                              "User-Agent": "patchwarden-repair"})
        try:
            with self._opener.open(req, timeout=timeout_s) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() or b""

    def _request(self, method: str, path: str, payload: dict | None = None, *, timeout_s: float | None = None,
                 attempts_log: list[dict] | None = None, deadline: InferenceDeadline | None = None) -> dict:
        url = self.base_url + path
        body = json.dumps(payload).encode() if payload is not None else None
        base_timeout = timeout_s if timeout_s is not None else self.connect_timeout_s
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            t0 = time.monotonic()
            entry = {"attempt": attempt + 1, "path": path, "started_utc": _utc()}
            timeout, capped = base_timeout, False
            if deadline is not None:
                left = deadline.remaining()
                if left <= 0.0:
                    entry.update(outcome="deadline_reached", error="inference deadline reached; request not sent",
                                 wall_s=0.0)
                    if attempts_log is not None:
                        attempts_log.append(entry)
                    deadline.note("request_refused", path=path, attempt=attempt + 1)
                    raise InferenceBudgetExhausted(f"{path}: the inference deadline was reached before attempt "
                                                   f"{attempt + 1}" + (f" (last error: {last})" if last else ""))
                if left < timeout:
                    timeout, capped = left, True
                    deadline.note("timeout_capped", path=path, attempt=attempt + 1, timeout_s=round(left, 3))
            entry["timeout_s"] = round(timeout, 3)
            try:
                status, raw = self._transport(method, url, body, timeout)
            except (socket.timeout, TimeoutError) as exc:
                last = OllamaTimeout(f"{path}: no answer within {timeout:.0f} s ({exc})")
                entry.update(outcome="deadline_cut" if capped else "timeout", error=str(last))
                retry = self.retry_timeouts and not capped
            except urllib.error.URLError as exc:
                reason = exc.reason
                if isinstance(reason, (socket.timeout, TimeoutError)):
                    last = OllamaTimeout(f"{path}: no answer within {timeout:.0f} s ({reason})")
                    entry.update(outcome="deadline_cut" if capped else "timeout", error=str(last))
                    retry = self.retry_timeouts and not capped
                else:
                    last = OllamaUnavailable(f"cannot reach the Ollama server at {self.base_url}: {reason}")
                    entry.update(outcome="unreachable", error=str(last))
                    retry = True
            except (ConnectionError, OSError) as exc:  # reset / refused below urllib
                last = OllamaUnavailable(f"cannot reach the Ollama server at {self.base_url}: {exc}")
                entry.update(outcome="unreachable", error=str(last))
                retry = True
            else:
                entry["http_status"] = status
                text = raw.decode("utf-8", errors="replace")
                if status >= 400:
                    try:
                        msg = json.loads(text).get("error") or text
                    except (ValueError, AttributeError):
                        msg = text
                    msg = str(msg)[:500]
                    if status == 404 and "not found" in msg.lower() and "model" in msg.lower():
                        entry.update(outcome="model_not_found", error=msg, wall_s=round(time.monotonic() - t0, 3))
                        if attempts_log is not None:
                            attempts_log.append(entry)
                        raise OllamaModelNotFound(str((payload or {}).get("model")), self._installed_names_quiet())
                    last = OllamaHTTPError(status, msg, path)
                    entry.update(outcome="http_error", error=str(last))
                    retry = status >= 500
                else:
                    try:
                        data = json.loads(text)
                        if not isinstance(data, dict):
                            raise ValueError("top-level JSON value is not an object")
                    except ValueError as exc:
                        last = OllamaResponseError(f"{path}: malformed JSON from the server ({exc}): {text[:200]!r}")
                        entry.update(outcome="malformed_response", error=str(last))
                        retry = True
                    else:
                        entry.update(outcome="ok", wall_s=round(time.monotonic() - t0, 3))
                        if attempts_log is not None:
                            attempts_log.append(entry)
                        return data
            entry["wall_s"] = round(time.monotonic() - t0, 3)
            if attempts_log is not None:
                attempts_log.append(entry)
            if entry.get("outcome") == "deadline_cut":
                deadline.note("request_cut", path=path, attempt=attempt + 1)
                raise InferenceBudgetExhausted(f"{path}: the request was cut at the inference deadline ({last})")
            if not retry or attempt == self.retries:
                break
            pause = self.backoff_s * (2 ** attempt)
            if deadline is not None and deadline.remaining() <= pause:
                deadline.note("retry_refused", path=path, attempt=attempt + 2, backoff_s=pause)
                raise InferenceBudgetExhausted(f"{path}: no time left for retry {attempt + 2} before the inference "
                                               f"deadline (last error: {last})")
            entry["backoff_s"] = pause
            self._sleep(pause)
        assert last is not None
        raise last

    def _installed_names_quiet(self) -> list[str]:
        try:
            return [m.name for m in self.list_models()]
        except OllamaError:
            return []

    # ------------------------------------------------------------------ server and models
    def version(self) -> str:
        return str(self._request("GET", "/api/version").get("version"))

    def check(self) -> dict:
        """Connectivity report; never raises for an unreachable server."""
        t0 = time.monotonic()
        try:
            v = self.version()
            return {"base_url": self.base_url, "reachable": True, "version": v,
                    "latency_s": round(time.monotonic() - t0, 3), "error": None}
        except OllamaError as exc:
            return {"base_url": self.base_url, "reachable": False, "version": None,
                    "latency_s": round(time.monotonic() - t0, 3), "error": str(exc)}

    def list_models(self) -> list[ModelInfo]:
        data = self._request("GET", "/api/tags")
        models = data.get("models")
        if not isinstance(models, list):
            raise OllamaResponseError("/api/tags: no 'models' list in the response")
        out = []
        for m in models:
            if not isinstance(m, dict) or not m.get("name"):
                raise OllamaResponseError(f"/api/tags: malformed model entry {m!r}"[:300])
            out.append(ModelInfo(name=m["name"], model=m.get("model") or m["name"], digest=m.get("digest"),
                                 size=m.get("size"), modified_at=m.get("modified_at"), details=m.get("details") or {}))
        for m in out:
            self._digests[m.name] = m.digest
        return sorted(out, key=lambda m: m.name)

    def find_model(self, name: str, models: list[ModelInfo] | None = None) -> ModelInfo | None:
        """Exact match on the installed name; ``name`` without a tag also matches ``name:latest``."""
        models = self.list_models() if models is None else models
        for m in models:
            if m.name == name or m.model == name:
                return m
        if ":" not in name:
            for m in models:
                if m.name == f"{name}:latest":
                    return m
        return None

    def require_model(self, name: str) -> ModelInfo:
        models = self.list_models()
        m = self.find_model(name, models)
        if m is None:
            raise OllamaModelNotFound(name, [x.name for x in models])
        return m

    def show(self, name: str) -> dict:
        data = self._request("POST", "/api/show", {"model": name})
        keep = ("details", "capabilities", "modified_at", "parameters", "license")
        out = {k: data.get(k) for k in keep if k in data}
        info = data.get("model_info") or {}
        out["model_info"] = {k: v for k, v in info.items() if isinstance(v, (int, float, str)) and
                             (k.endswith("context_length") or k.endswith("parameter_count") or k == "general.architecture")}
        out["template_sha256"] = hashlib.sha256(str(data.get("template", "")).encode()).hexdigest()
        return out

    # ------------------------------------------------------------------ chat
    def chat(self, model: str, messages: list[dict], *, options: InferenceOptions | None = None,
             format: dict | str | None = None, deadline: InferenceDeadline | None = None) -> ChatRecord:
        """One non-streaming chat completion. Never raises for a model reply; raises only when no reply was
        obtained (unreachable server, model not installed, HTTP error, timeout, inference deadline). The raised
        error carries the failed call's :class:`ChatRecord` as ``record`` (its transport attempts and costs)."""
        options = options or InferenceOptions()
        fmt_tag = None if format is None else ("json" if format == "json" else f"json-schema:{_sha(format)[:16]}")
        rec = ChatRecord(schema=CHAT_RECORD_SCHEMA, model=model, model_digest=self._digests.get(model),
                         base_url=self.base_url, options=options.as_dict(), format=fmt_tag,
                         messages_sha256=_sha(messages), started_utc=_utc())
        payload: dict = {"model": model, "messages": messages, "stream": False, "options": options.ollama_options()}
        if format is not None:
            payload["format"] = format
        if options.keep_alive is not None:
            payload["keep_alive"] = options.keep_alive
        t0 = time.monotonic()
        try:
            data = self._request("POST", "/api/chat", payload, timeout_s=options.timeout_s, attempts_log=rec.attempts,
                                 deadline=deadline)
        except OllamaError as exc:
            rec.wall_s = round(time.monotonic() - t0, 3)
            rec.error = str(exc)
            exc.record = rec
            raise
        rec.wall_s = round(time.monotonic() - t0, 3)
        msg = data.get("message")
        if not isinstance(msg, dict) or not isinstance(msg.get("content"), str):
            rec.error = "the chat response has no message.content"
            raise OllamaResponseError(f"/api/chat: {rec.error}: {json.dumps(data)[:300]}")
        rec.ok = True
        rec.content = msg["content"]
        rec.done_reason = data.get("done_reason")
        rec.server_model = data.get("model")
        rec.usage = usage_from(data)
        return rec

    def chat_structured(self, model: str, messages: list[dict], validate: Callable[[Any], Any], schema: dict, *,
                        options: InferenceOptions | None = None, max_attempts: int = 3,
                        deadline: InferenceDeadline | None = None) -> tuple[Any, list[ChatRecord]]:
        """Chat constrained by ``schema`` (Ollama structured outputs). ``validate`` turns the decoded JSON into a
        validated object or raises. A reply that is not valid JSON or fails validation is retried up to
        ``max_attempts`` times; each retry tells the model what was wrong. Returns (object, all records).
        With a ``deadline``, no attempt starts after it and each request is capped at the time left; any error
        raised carries every record made so far as ``records``."""
        records: list[ChatRecord] = []
        convo = list(messages)
        last_error = ""
        for k in range(max(1, max_attempts)):
            if deadline is not None and deadline.expired():
                deadline.note("structured_attempt_refused", attempt=k + 1)
                raise InferenceBudgetExhausted(f"the inference deadline was reached before structured-output attempt "
                                               f"{k + 1}" + (f" (last error: {last_error})" if last_error else ""),
                                               records)
            try:
                rec = self.chat(model, convo, options=options, format=schema, deadline=deadline)
            except OllamaError as exc:
                if getattr(exc, "record", None) is not None:
                    records.append(exc.record)
                exc.records = records
                raise
            records.append(rec)
            try:
                decoded = json.loads(rec.content or "")
            except ValueError as exc:
                last_error = f"the reply is not valid JSON ({exc})"
            else:
                try:
                    return validate(decoded), records
                except Exception as exc:  # pydantic ValidationError or a semantic check
                    last_error = f"the reply does not satisfy the schema: {str(exc)[:1500]}"
            rec.error = last_error
            convo = list(messages) + [{"role": "assistant", "content": (rec.content or "")[:4000]},
                                      {"role": "user", "content": "Your previous reply was rejected: " + last_error +
                                       ". Reply again with one JSON object that follows the schema exactly."}]
        raise StructuredOutputError(f"no schema-valid reply after {len(records)} attempt(s): {last_error}", records)
