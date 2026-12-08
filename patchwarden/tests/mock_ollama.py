"""A scriptable in-process mock of the Ollama REST API (``/api/version``, ``/api/tags``, ``/api/show``,
``/api/chat``) for tests. It records every request and never implements ``/api/pull``: a client that tried
to download a model would get a 404 and the attempt would be visible in ``requests``.

Chat replies are taken from ``chat_script`` (a list consumed in order) or produced by ``chat_fn(payload)``.
Each scripted entry is a dict with one of::

    {"content": "<message content>"}         normal reply (usage fields filled in)
    {"raw": b"<bytes>"}                       a 200 reply with an arbitrary (e.g. malformed) body
    {"status": 500, "error": "boom"}          an HTTP error with an Ollama-style error body
    {"drop": True}                            close the connection without answering
    {"delay": 1.5, ...}                       sleep before answering (combine with any of the above)
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

DEFAULT_MODELS = [
    {"name": "mock-coder:1.5b", "model": "mock-coder:1.5b", "size": 986_000_000,
     "digest": "a" * 64, "modified_at": "2026-11-01T00:00:00Z",
     "details": {"format": "gguf", "family": "qwen2", "parameter_size": "1.5B", "quantization_level": "Q4_K_M"}},
    {"name": "mock-small:latest", "model": "mock-small:latest", "size": 398_000_000,
     "digest": "b" * 64, "modified_at": "2026-11-01T00:00:00Z",
     "details": {"format": "gguf", "family": "qwen2", "parameter_size": "0.5B", "quantization_level": "Q4_K_M"}},
]


class MockOllama:
    def __init__(self, models: list[dict] | None = None, chat_script: list[dict] | None = None,
                 chat_fn: Callable[[dict], dict] | None = None, version: str = "0.12.0-mock"):
        self.models = list(DEFAULT_MODELS if models is None else models)
        self.chat_script = list(chat_script or [])
        self.chat_fn = chat_fn
        self.version = version
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _send(self, status: int, body: bytes):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, obj):
                self._send(status, json.dumps(obj).encode())

            def do_GET(self):
                with mock._lock:
                    mock.requests.append({"method": "GET", "path": self.path, "payload": None})
                if self.path == "/api/version":
                    return self._json(200, {"version": mock.version})
                if self.path == "/api/tags":
                    return self._json(200, {"models": mock.models})
                return self._json(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    payload = json.loads(raw or b"{}")
                except ValueError:
                    payload = {"_unparseable": raw.decode(errors="replace")}
                with mock._lock:
                    mock.requests.append({"method": "POST", "path": self.path, "payload": payload})
                names = {m["name"] for m in mock.models}
                if self.path == "/api/show":
                    if payload.get("model") not in names:
                        return self._json(404, {"error": f"model '{payload.get('model')}' not found"})
                    m = next(m for m in mock.models if m["name"] == payload["model"])
                    return self._json(200, {"details": m["details"], "parameters": "temperature 0.7",
                                            "template": "{{ .Prompt }}", "capabilities": ["completion"],
                                            "model_info": {"general.architecture": "qwen2",
                                                           "qwen2.context_length": 32768,
                                                           "general.parameter_count": 1_540_000_000}})
                if self.path == "/api/chat":
                    if payload.get("model") not in names:
                        return self._json(404, {"error": f"model '{payload.get('model')}' not found, try pulling it first"})
                    with mock._lock:
                        entry = mock.chat_script.pop(0) if mock.chat_script else None
                    if entry is None:
                        entry = mock.chat_fn(payload) if mock.chat_fn else {"content": "{}"}
                    if entry.get("delay"):
                        time.sleep(entry["delay"])
                    if entry.get("drop"):
                        self.close_connection = True
                        try:
                            self.connection.shutdown(2)
                        except OSError:
                            pass
                        return
                    if "status" in entry and entry["status"] >= 400:
                        return self._json(entry["status"], {"error": entry.get("error", "error")})
                    if "raw" in entry:
                        return self._send(200, entry["raw"])
                    content = entry.get("content", "")
                    return self._json(200, {
                        "model": payload["model"], "created_at": "2026-11-04T00:00:00Z",
                        "message": {"role": "assistant", "content": content}, "done": True, "done_reason": "stop",
                        "total_duration": 2_500_000_000, "load_duration": 100_000_000,
                        "prompt_eval_count": 321, "prompt_eval_duration": 1_000_000_000,
                        "eval_count": max(1, len(content) // 4), "eval_duration": 1_400_000_000})
                return self._json(404, {"error": f"unknown endpoint {self.path}"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def chat_requests(self) -> list[dict]:
        return [r["payload"] for r in self.requests if r["path"] == "/api/chat"]

    def __enter__(self) -> "MockOllama":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def closed_port_url() -> str:
    """A localhost URL on which nothing listens (for connection-failure tests)."""
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"
