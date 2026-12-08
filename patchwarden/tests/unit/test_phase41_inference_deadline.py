"""Phase 4.1, Task 3: one absolute inference deadline across SLM reranking, patch generation, structured-output
retries, transport retries and backoff sleeps; actual model and retry costs are recorded; the run stops cleanly."""

from __future__ import annotations

import json
import socket
import time

import pytest

import patchwarden.repair.validate as V
import patchwarden.repair.workspace as W
from patchwarden.repair.llm.ollama import InferenceBudgetExhausted, InferenceDeadline, OllamaClient
from patchwarden.repair.llm.select import SelectedModel
from patchwarden.repair.loop import RepairBudget, RepairLoop, _usage
from patchwarden.repair.patch import OllamaPatchGenerator, make_reranker
from tests.unit.phase4_fixtures import owned_vault_facts, owned_vault_sdg, owned_vault_task
from tests.unit.test_phase4_loop import FakeValidator


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def chat_body(content: str) -> bytes:
    return json.dumps({"model": "m:1b", "message": {"role": "assistant", "content": content}, "done": True,
                       "done_reason": "stop", "prompt_eval_count": 100, "eval_count": 20,
                       "total_duration": 2_000_000_000}).encode()


class FakeTransport:
    """Each request 'takes' ``delay`` seconds on the fake clock; a request longer than its timeout times out at
    the timeout. ``fail`` makes every request a refused connection."""

    def __init__(self, clock, delay, content="not json", fail=False):
        self.clock, self.delay, self.content, self.fail = clock, delay, content, fail
        self.timeouts: list[float] = []

    def __call__(self, method, url, body, timeout_s):
        self.timeouts.append(round(timeout_s, 3))
        if self.fail:
            self.clock.t += self.delay
            raise ConnectionRefusedError("refused")
        if self.delay > timeout_s:
            self.clock.t += timeout_s
            raise socket.timeout("timed out")
        self.clock.t += self.delay
        return 200, chat_body(self.content)


def _client(transport, clock, **kw):
    return OllamaClient("http://ollama.invalid:11434", transport=transport, sleep=lambda s: setattr(clock, "t", clock.t + s),
                        **kw)


def test_each_request_is_capped_at_the_time_left_and_none_starts_after_the_deadline():
    clock = Clock()
    dl = InferenceDeadline(5.0, clock=clock)
    tr = FakeTransport(clock, delay=3.0, content="{}")
    c = _client(tr, clock, retries=0)
    c.chat("m:1b", [{"role": "user", "content": "x"}], deadline=dl)  # 600 s option timeout capped at 5 s
    with pytest.raises(InferenceBudgetExhausted) as e:
        c.chat("m:1b", [{"role": "user", "content": "x"}], deadline=dl)  # capped at 2 s, takes 3 s: cut
    assert tr.timeouts == [5.0, 2.0] and dl.expired() and clock.t == 1005.0
    assert e.value.record.attempts[0]["outcome"] == "deadline_cut"
    with pytest.raises(InferenceBudgetExhausted, match="before attempt 1"):
        c.chat("m:1b", [{"role": "user", "content": "x"}], deadline=dl)
    assert len(tr.timeouts) == 2  # nothing was sent after the deadline
    assert [ev["event"] for ev in dl.events] == ["timeout_capped", "timeout_capped", "request_cut", "request_refused"]


def test_transport_retries_and_backoff_spend_from_the_same_deadline():
    clock = Clock()
    dl = InferenceDeadline(4.0, clock=clock)
    tr = FakeTransport(clock, delay=1.0, fail=True)
    c = _client(tr, clock, retries=5, backoff_s=1.0)
    with pytest.raises(InferenceBudgetExhausted, match="no time left for retry 3") as e:
        c.chat("m:1b", [{"role": "user", "content": "x"}], deadline=dl)
    # attempt 1 (1 s) + backoff 1 s + attempt 2 (1 s); backoff 2 s would end at the deadline: no third attempt
    assert len(tr.timeouts) == 2 and clock.t == 1003.0
    assert [a["outcome"] for a in e.value.record.attempts] == ["unreachable", "unreachable"]
    assert e.value.record.attempts[0]["backoff_s"] == 1.0


def test_structured_output_retries_spend_from_the_same_deadline():
    clock = Clock()
    dl = InferenceDeadline(5.0, clock=clock)
    tr = FakeTransport(clock, delay=3.0, content="definitely not json")
    c = _client(tr, clock, retries=0)
    with pytest.raises(InferenceBudgetExhausted) as e:
        c.chat_structured("m:1b", [{"role": "user", "content": "x"}], lambda o: o, {"type": "object"},
                          max_attempts=4, deadline=dl)
    recs = e.value.records
    assert len(recs) == 2 and recs[0].ok and "not valid JSON" in recs[0].error
    assert recs[1].attempts[0]["outcome"] == "deadline_cut" and tr.timeouts == [5.0, 2.0]
    u = _usage([r.as_dict() for r in recs])
    assert (u["chat_calls"], u["ok_calls"], u["deadline_cuts"], u["structured_retries"]) == (2, 1, 1, 1)
    assert u["prompt_tokens"] == 100 and u["server_total_s"] == 2.0 and u["client_wall_s"] >= 0


SEL = SelectedModel("s", "ollama", "http://ollama.invalid:11434", "x", "m:1b", "d" * 64, 1, {}, {},
                    {"timeout_s": 60, "seed": 0}, "flag", "t")


class SleepingTransport:
    """Real-time transport for the loop tests (the loop's deadline uses the real monotonic clock)."""

    def __init__(self, delay, content="not json"):
        self.delay, self.content, self.calls = delay, content, []

    def __call__(self, method, url, body, timeout_s):
        self.calls.append((json.loads(body or b"{}").get("messages") or [{}])[0].get("content", "")[:40])
        if self.delay > timeout_s:
            time.sleep(timeout_s)
            raise socket.timeout("timed out")
        time.sleep(self.delay)
        return 200, chat_body(self.content)


@pytest.fixture
def fakes(monkeypatch):
    FakeValidator.calls = []
    monkeypatch.setattr(W, "analyze_text", lambda *a, **k: (owned_vault_facts(), owned_vault_sdg(), None, None))
    monkeypatch.setattr(V, "Validator", FakeValidator)


def test_the_loop_stops_cleanly_when_generation_reaches_the_deadline(tmp_path, fakes):
    tr = SleepingTransport(delay=0.6)
    gen = OllamaPatchGenerator(OllamaClient("http://ollama.invalid:11434", transport=tr, retries=0), SEL,
                               structured_retries=5)
    t0 = time.monotonic()
    res = RepairLoop(None, owned_vault_task(), gen, tmp_path, budget=RepairBudget(max_attempts=4, inference_s=1.0)).run()
    wall = time.monotonic() - t0
    assert res["stop_reason"] == "inference deadline reached" and res["final_status"] == "not_repaired"
    att = res["attempts"]
    assert len(att) == 1 and att[0]["status"] == "stopped_by_inference_deadline"
    assert att[0]["usage"]["chat_calls"] == 2 and att[0]["usage"]["deadline_cuts"] == 1
    inf = res["inference"]
    assert inf["deadline"]["budget_s"] == 1.0 and inf["deadline"]["expired"]
    assert inf["total"]["chat_calls"] == 2 and inf["generation"]["deadline_cuts"] == 1
    assert len(tr.calls) == 2 and wall < 6  # the deadline, not the 60 s request timeout, ended the run


def test_reranking_spends_from_the_same_deadline_as_generation(tmp_path, fakes):
    tr = SleepingTransport(delay=0.7)
    client = OllamaClient("http://ollama.invalid:11434", transport=tr, retries=0)
    gen = OllamaPatchGenerator(client, SEL)
    res = RepairLoop(None, owned_vault_task(), gen, tmp_path, localization_mode="combined_rerank",
                     budget=RepairBudget(max_attempts=3, inference_s=1.0),
                     reranker_factory=lambda recs, deadline=None: make_reranker(client, SEL, recs,
                                                                                deadline=deadline)).run()
    # rerank: attempt 1 (0.7 s, invalid JSON) + attempt 2 cut at the deadline; no generation request was sent
    assert res["stop_reason"] == "inference deadline reached" and res["attempts"] == []
    assert res["inference"]["rerank"]["chat_calls"] == 2 and res["inference"]["rerank"]["deadline_cuts"] == 1
    assert all("rank suspicious" in c or "You rank" in c for c in tr.calls) and len(tr.calls) == 2
    assert res["inference"]["generation"]["chat_calls"] == 0
    from patchwarden.util.jsonio import read_json

    loc = read_json(tmp_path / res["run_id"] / "localization.json")
    assert any("heuristic order kept" in n and "inference deadline" in n for n in loc["notes"])
    assert len(loc["rerank_records"]) == 2


def test_scripted_runs_are_not_stopped_by_the_inference_deadline(tmp_path, fakes):
    from patchwarden.repair.patch import ScriptedPatchGenerator
    from tests.unit.test_phase4_loop import GUARD, _edit

    res = RepairLoop(None, owned_vault_task(), ScriptedPatchGenerator([_edit(GUARD)]), tmp_path,
                     budget=RepairBudget(inference_s=0.0)).run()
    assert res["final_status"] == "provisionally_repaired" and res["inference"]["total"]["chat_calls"] == 0


def test_reranker_factories_with_and_without_a_deadline_parameter():
    from patchwarden.repair.loop import _make_reranker

    seen = []
    old = _make_reranker(lambda recs: seen.append(("old", recs)) or "r1", [1], "DL")
    new = _make_reranker(lambda recs, deadline=None: seen.append(("new", deadline)) or "r2", [], "DL")
    kw = _make_reranker(lambda recs, **kw: seen.append(("kw", kw.get("deadline"))) or "r3", [], "DL")
    assert (old, new, kw) == ("r1", "r2", "r3") and seen == [("old", [1]), ("new", "DL"), ("kw", "DL")]
