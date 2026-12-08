"""Deviation V4-D2: the streamed transport of scripts/pgpt_v4.py (``propose ... --transport stream``)."""
import importlib.util
import json
import socket
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load():
    spec = importlib.util.spec_from_file_location("pgpt_v4_under_test", ROOT / "scripts" / "pgpt_v4.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


V4 = _load()
CHAT = "https://ollama.com/api/chat"


class Resp:
    def __init__(self, lines=(), body=b"", status=200, fail_at=None):
        self.lines, self.body, self.status, self.fail_at = list(lines), body, status, fail_at

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __iter__(self):
        for i, line in enumerate(self.lines):
            if self.fail_at == i:
                raise socket.timeout("timed out")
            yield line

    def read(self):
        return self.body


class Opener:
    def __init__(self, resp):
        self.resp, self.seen = resp, []

    def open(self, req, timeout=None):
        self.seen.append({"url": req.full_url, "method": req.get_method(), "timeout": timeout,
                          "body": json.loads(req.data) if req.data else None, "accept": req.get_header("Accept")})
        if isinstance(self.resp, Exception):
            raise self.resp
        return self.resp


class Clock:
    def __init__(self, step=1.0):
        self.t, self.step = 0.0, step

    def __call__(self):
        self.t += self.step
        return self.t


def _pieces(*ds):
    return [(json.dumps(d) + "\n").encode() for d in ds]


def _body(**kw):
    return json.dumps({"model": "glm-5.3-flash", "messages": [{"role": "user", "content": "hi"}], "stream": False,
                       "options": {"temperature": 0.2, "seed": 3}, **kw}).encode()


DONE = {"model": "glm-5.3-flash", "done": True, "done_reason": "stop", "eval_count": 3, "prompt_eval_count": 5,
        "total_duration": 2_000_000_000, "message": {"role": "assistant", "content": ""}}


def test_streamed_pieces_are_joined_into_one_reply_and_the_request_is_otherwise_unchanged():
    op = Opener(Resp(_pieces({"message": {"role": "assistant", "content": "", "thinking": "a"}},
                             {"message": {"content": "Hel", "thinking": "b"}}, {"message": {"content": "lo"}}, DONE)))
    tr = V4._streamed_transport(opener=op, clock=Clock())
    status, raw = tr("POST", CHAT, _body(), 1200.0)
    data = json.loads(raw)
    assert status == 200
    assert data["message"] == {"role": "assistant", "content": "Hello", "thinking": "ab"}
    assert (data["done_reason"], data["eval_count"], data["prompt_eval_count"]) == ("stop", 3, 5)
    sent = op.seen[0]["body"]
    assert sent.pop("stream") is True and json.loads(_body()) == {**sent, "stream": False}
    assert op.seen[0]["accept"] == "application/x-ndjson" and op.seen[0]["timeout"] == V4.STREAM_STALL_S
    assert tr.log[0]["outcome"] == "complete" and tr.log[0]["pieces"] == 4


def test_other_requests_go_out_as_before():
    op = Opener(Resp(body=b'{"models": []}'))
    tr = V4._streamed_transport(opener=op, clock=Clock())
    assert tr("GET", "https://ollama.com/api/tags", None, 5.0) == (200, b'{"models": []}')
    assert op.seen[0]["body"] is None and tr.log == []


def test_an_error_piece_is_a_server_error_and_an_unfinished_stream_a_dropped_connection():
    tr = V4._streamed_transport(opener=Opener(Resp(_pieces({"message": {"content": "x"}}, {"error": "boom"}))),
                                clock=Clock())
    status, raw = tr("POST", CHAT, _body(), 1200.0)
    assert status == 500 and "boom" in json.loads(raw)["error"]
    tr = V4._streamed_transport(opener=Opener(Resp(_pieces({"message": {"content": "x"}}))), clock=Clock())
    with pytest.raises(ConnectionResetError):
        tr("POST", CHAT, _body(), 1200.0)
    assert tr.log[0]["outcome"] == "ended_early"


def test_the_whole_reply_is_bounded_by_the_call_timeout():
    tr = V4._streamed_transport(opener=Opener(Resp(_pieces({"message": {"content": "x"}}, DONE))),
                                clock=Clock(step=700.0))
    with pytest.raises(TimeoutError):
        tr("POST", CHAT, _body(), 1200.0)
    assert tr.log[0]["outcome"] == "timeout"


def test_a_stall_before_the_timeout_is_an_infrastructure_failure_after_it_a_timeout():
    tr = V4._streamed_transport(opener=Opener(Resp(_pieces({"message": {"content": "x"}}, DONE), fail_at=1)),
                                clock=Clock(step=10.0))
    with pytest.raises(ConnectionResetError):
        tr("POST", CHAT, _body(), 1200.0)
    assert tr.log[0]["outcome"] == "stalled"
    tr = V4._streamed_transport(opener=Opener(urllib.error.URLError(socket.timeout("timed out"))),
                                clock=Clock(step=1300.0))
    with pytest.raises(TimeoutError):
        tr("POST", CHAT, _body(), 1200.0)


def test_http_errors_pass_through_as_before():
    err = urllib.error.HTTPError(CHAT, 502, "Bad Gateway", {}, None)
    err.read = lambda: b'{"error": "upstream request failed"}'
    tr = V4._streamed_transport(opener=Opener(err), clock=Clock())
    assert tr("POST", CHAT, _body(), 1200.0) == (502, b'{"error": "upstream request failed"}')


def test_cloud_model_reads_a_streamed_reply_like_a_plain_one():
    from patchwarden.pilot_v2.model import Budget, CloudModel

    op = Opener(Resp(_pieces({"message": {"role": "assistant", "content": "", "thinking": "t"}},
                             {"message": {"content": "{\"ok\": 1}"}}, DONE)))
    spec = {"name": "glm-5.3-flash", "base_url": "https://ollama.com", "options": {"temperature": 0.2}}
    m = CloudModel(spec, transport=V4._streamed_transport(opener=op, clock=Clock()), request_timeout_s=1200.0)
    r = m.ask([{"role": "user", "content": "hi"}], budget=Budget(max_calls=2, wall_s=2400.0), purpose="propose")
    assert (r.content, r.thinking, r.done_reason) == ('{"ok": 1}', "t", "stop")
    assert r.record["outcome"] == "ok" and r.record["seed"] == 0 and op.seen[0]["body"]["options"]["seed"] == 0


def test_the_flag_is_optional_for_the_child_and_off_by_default():
    import argparse
    import sys

    argv = sys.argv
    try:
        for extra, want in (([], "plain"), (["--transport", "stream"], "stream")):
            sys.argv = ["pgpt_v4.py", "propose-one", "--unit", "u", "--out", "o", "--mat", "m", *extra]
            seen = {}
            V4.cmd_propose_one = lambda a: seen.setdefault("a", a) and 0
            V4.main()
            assert isinstance(seen["a"], argparse.Namespace) and seen["a"].transport == want
    finally:
        sys.argv = argv
