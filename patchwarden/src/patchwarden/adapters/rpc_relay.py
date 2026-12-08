"""A local JSON-RPC relay for forked exploit replays: one localhost URL per chain, several upstream archive endpoints
behind it, and a disk cache of historical answers.

Free public archive endpoints rate-limit a fork within seconds, and a single endpoint may lack the state of very old
blocks. The relay sends each call to one upstream at a time, moves to the next on a rate limit, a missing-state error
or a transport failure, rests an upstream that rate-limited, and backs off when every upstream is resting. Answers
about a fixed past block (state at a numbered block, blocks, transactions, receipts, logs over a closed range) cannot
change, so they are cached in SQLite and served from there on reruns; nothing about ``latest``/``pending`` is cached.

Read-only: the relay forwards only the read methods a fork needs and refuses anything that would send a transaction.

    python -m patchwarden.adapters.rpc_relay --config bench/acfix/rpc.json --cache DIR/rpc_cache.sqlite --port 8547

Then point Foundry at ``http://127.0.0.1:8547/<chain>``.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

USER_AGENT = "research-client/1.0"

READ_METHODS = {
    "eth_chainId", "net_version", "web3_clientVersion", "eth_blockNumber", "eth_gasPrice", "eth_feeHistory",
    "eth_maxPriorityFeePerGas", "eth_getBalance", "eth_getCode", "eth_getStorageAt", "eth_getTransactionCount",
    "eth_getProof", "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getTransactionByHash",
    "eth_getTransactionReceipt", "eth_getTransactionByBlockNumberAndIndex", "eth_getBlockReceipts", "eth_getLogs",
    "eth_call", "eth_estimateGas", "debug_traceTransaction", "trace_transaction",
}
# state queries whose last parameter is the block
STATE_AT_BLOCK = {"eth_getBalance", "eth_getCode", "eth_getStorageAt", "eth_getTransactionCount", "eth_getProof",
                  "eth_call"}
BY_HASH = {"eth_getBlockByHash", "eth_getTransactionByHash", "eth_getTransactionReceipt", "debug_traceTransaction",
           "trace_transaction"}
CONSTANT = {"eth_chainId", "net_version"}

RETRY_MARKERS = ("rate limit", "too many requests", "limit exceeded", "usage limit", "exceeded", "missing trie node",
                 "historical state", "header not found", "pruned", "unknown state", "not available",
                 "no state found", "upgrade", "temporary", "internal error", "timeout", "try again", "busy",
                 "unauthorized", "apikey", "api key", "not supported", "does not exist/is not available",
                 "method not found", "capacity", "only blocks from", "range", "over limit", "limit of",
                 "query returned more than", "too many", "response size", "max results", "logs")


def _is_number(tag) -> bool:
    return isinstance(tag, str) and tag.startswith("0x")


def cacheable(method: str, params: list) -> bool:
    if method in CONSTANT or method in BY_HASH:
        return True
    if method in STATE_AT_BLOCK:
        return bool(params) and _is_number(params[-1])
    if method in ("eth_getBlockByNumber", "eth_getTransactionByBlockNumberAndIndex", "eth_getBlockReceipts"):
        return bool(params) and _is_number(params[0])
    if method == "eth_getLogs":
        f = params[0] if params else {}
        return isinstance(f, dict) and ("blockHash" in f or (_is_number(f.get("fromBlock"))
                                                             and _is_number(f.get("toBlock"))))
    return False


def retryable(error: dict | None) -> bool:
    if not error:
        return False
    text = (str(error.get("message", "")) + " " + json.dumps(error.get("data", ""))).lower()
    code = error.get("code")
    return code in (15, 19, 27, 429, -32005, -32029, -32001, -32050, 100021) or any(m in text for m in RETRY_MARKERS)


class Cache:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS rpc (chain TEXT, k TEXT, v TEXT, PRIMARY KEY(chain, k))")
        self.lock = threading.Lock()

    @staticmethod
    def key(method: str, params: list) -> str:
        return json.dumps([method, params], sort_keys=True, separators=(",", ":"))

    def get(self, chain: str, method: str, params: list):
        with self.lock:
            row = self.db.execute("SELECT v FROM rpc WHERE chain=? AND k=?", (chain, self.key(method, params))).fetchone()
        return None if row is None else json.loads(row[0])

    def put(self, chain: str, method: str, params: list, result) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO rpc VALUES (?,?,?)",
                            (chain, self.key(method, params), json.dumps(result, separators=(",", ":"))))


class Upstreams:
    """Round-robin over a chain's endpoints with a rest period after a rate limit."""

    def __init__(self, urls: list[str], rest_s: float = 20.0):
        self.urls = list(urls)
        self.rest_s = rest_s
        self.resting_until = {u: 0.0 for u in urls}
        self.next = 0
        self.lock = threading.Lock()
        self.stats = {u: {"ok": 0, "retry": 0, "fail": 0} for u in urls}

    def order(self) -> list[str]:
        with self.lock:
            start = self.next
            self.next = (self.next + 1) % len(self.urls)
        now = time.monotonic()
        ranked = self.urls[start:] + self.urls[:start]
        awake = [u for u in ranked if self.resting_until[u] <= now]
        return awake or sorted(ranked, key=lambda u: self.resting_until[u])

    def rest(self, url: str, seconds: float | None = None) -> None:
        with self.lock:
            self.resting_until[url] = time.monotonic() + (seconds or self.rest_s)


def post(url: str, payload: dict, timeout: float) -> tuple[int, dict | None, str]:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"content-type": "application/json", "user-agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        status = e.code
    except Exception as e:  # transport failure
        return 0, None, f"{type(e).__name__}: {e}"
    try:
        return status, json.loads(body), body
    except ValueError:
        return status, None, body[:300]


class Relay:
    def __init__(self, config: dict, cache: Cache, *, timeout: float = 30.0, give_up_s: float = 240.0,
                 log=sys.stderr):
        self.chains = {c: Upstreams(urls) for c, urls in config["chains"].items()}
        self.cache = cache
        self.timeout = timeout
        self.give_up_s = give_up_s
        self.log = log
        self.counts = {"cache": 0, "upstream": 0, "error": 0}

    def call(self, chain: str, req: dict) -> dict:
        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") or []
        if method not in READ_METHODS:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"relay: {method} not relayed"}}
        use_cache = cacheable(method, params)
        if use_cache:
            hit = self.cache.get(chain, method, params)
            if hit is not None:
                self.counts["cache"] += 1
                return {"jsonrpc": "2.0", "id": rid, "result": hit}
        ups = self.chains[chain]
        deadline = time.monotonic() + self.give_up_s
        last = {"code": -32000, "message": "relay: no upstream answered"}
        delay = 1.0
        while time.monotonic() < deadline:
            for url in ups.order():
                status, body, raw = post(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                                         self.timeout)
                if status == 200 and isinstance(body, dict) and "result" in body:
                    result = body["result"]
                    if result is None and (method in BY_HASH or method.startswith("eth_getBlockBy")):
                        ups.stats[url]["retry"] += 1      # another upstream may know it
                        last = {"code": -32000, "message": f"relay: null {method} from upstream"}
                        continue
                    ups.stats[url]["ok"] += 1
                    self.counts["upstream"] += 1
                    if use_cache:
                        self.cache.put(chain, method, params, result)
                    return {"jsonrpc": "2.0", "id": rid, "result": result}
                err = body.get("error") if isinstance(body, dict) else None
                if status == 200 and err and not retryable(err):
                    ups.stats[url]["fail"] += 1
                    self.counts["error"] += 1
                    return {"jsonrpc": "2.0", "id": rid, "error": err}
                ups.stats[url]["retry"] += 1
                if status == 429 or (err and "limit" in str(err).lower()):
                    ups.rest(url)
                last = err or {"code": -32000, "message": f"relay: upstream HTTP {status}: {raw[:200]}"}
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
        self.counts["error"] += 1
        print(f"[relay] {chain} {method} gave up: {last}", file=self.log, flush=True)
        return {"jsonrpc": "2.0", "id": rid, "error": last}


def make_handler(relay: Relay):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def do_POST(self):
            chain = self.path.strip("/").split("/")[0]
            if chain not in relay.chains:
                self.send_error(404, f"unknown chain {chain}")
                return
            raw = self.rfile.read(int(self.headers.get("content-length", "0") or 0))
            try:
                req = json.loads(raw)
            except ValueError:
                self.send_error(400, "bad json")
                return
            if isinstance(req, list):
                out = [relay.call(chain, r) for r in req]
            else:
                out = relay.call(chain, req)
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.strip("/") == "stats":
                data = json.dumps({"counts": relay.counts,
                                   "upstreams": {c: u.stats for c, u in relay.chains.items()}}, indent=1).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(404)

    return Handler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", required=True, help="JSON: {\"chains\": {name: [upstream urls]}}")
    ap.add_argument("--cache", required=True, help="SQLite cache file")
    ap.add_argument("--port", type=int, default=8547)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args(argv)
    config = json.loads(Path(a.config).read_text())
    relay = Relay(config, Cache(Path(a.cache)))
    server = ThreadingHTTPServer((a.host, a.port), make_handler(relay))
    server.daemon_threads = True
    print(f"[relay] listening on http://{a.host}:{a.port}/<chain> for {sorted(relay.chains)}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
