"""Phase 4, Task 1: the Ollama client, settings and explicit model selection, against a mock server."""

from __future__ import annotations

import json

import pytest

from patchwarden.errors import ConfigError
from patchwarden.repair.llm import (
    InferenceOptions,
    ModelSelectionError,
    OllamaClient,
    OllamaModelNotFound,
    OllamaResponseError,
    OllamaSettings,
    OllamaTimeout,
    OllamaUnavailable,
    StructuredOutputError,
    establish_model,
    load_settings,
    save_settings,
)
from tests.mock_ollama import MockOllama, closed_port_url


def _client(url: str, **kw) -> OllamaClient:
    kw.setdefault("backoff_s", 0.0)
    return OllamaClient(url, **kw)


def test_lists_installed_models_and_matches_tags_exactly():
    with MockOllama() as m:
        c = _client(m.base_url)
        models = c.list_models()
        assert [x.name for x in models] == ["mock-coder:1.5b", "mock-small:latest"]
        assert models[0].digest == "a" * 64 and models[0].parameter_size == "1.5B"
        assert c.find_model("mock-small").name == "mock-small:latest"  # untagged -> :latest
        assert c.find_model("mock-coder") is None  # no silent fallback to another tag
        with pytest.raises(OllamaModelNotFound) as e:
            c.require_model("other:7b")
        assert "mock-coder:1.5b" in str(e.value) and "never downloads" in str(e.value)
        assert c.check()["reachable"] and c.check()["version"] == "0.12.0-mock"


def test_selection_is_explicit_and_never_downloads():
    with MockOllama() as m:
        s = OllamaSettings(base_url=m.base_url, default_model="mock-small:latest")
        sel = establish_model(s, "mock-coder:1.5b", interactive=False, client=_client(m.base_url))
        assert sel.name == "mock-coder:1.5b" and sel.selected_by == "flag" and sel.digest == "a" * 64
        assert sel.show["details"]["parameter_size"] == "1.5B" and sel.server_version == "0.12.0-mock"
        sel = establish_model(s, "default", interactive=False, client=_client(m.base_url))
        assert sel.name == "mock-small:latest" and sel.selected_by == "saved_default_requested"
        # no flag, non-interactive: refused even though a default is saved (no silent choice)
        with pytest.raises(ModelSelectionError, match="no model selected"):
            establish_model(s, None, interactive=False, client=_client(m.base_url))
        with pytest.raises(ModelSelectionError, match="not installed"):
            establish_model(s, "llama3:70b", interactive=False, client=_client(m.base_url))
        assert not any("pull" in r["path"] for r in m.requests)


def test_interactive_selection_requires_a_valid_choice():
    with MockOllama() as m:
        s = OllamaSettings(base_url=m.base_url, default_model="mock-small:latest")
        answers = iter(["", "7", "2"])
        printed: list[str] = []
        sel = establish_model(s, None, interactive=True, client=_client(m.base_url),
                              input_fn=lambda _: next(answers), print_fn=printed.append)
        assert sel.name == "mock-small:latest" and sel.selected_by == "interactive"
        assert any("(saved default)" in p for p in printed)
        with pytest.raises(ModelSelectionError, match="aborted"):
            establish_model(s, None, interactive=True, client=_client(m.base_url),
                            input_fn=lambda _: "q", print_fn=lambda _: None)


def test_empty_server_and_unreachable_server_are_errors():
    with MockOllama(models=[]) as m:
        with pytest.raises(ModelSelectionError, match="no installed models"):
            establish_model(OllamaSettings(base_url=m.base_url), "x", interactive=False, client=_client(m.base_url))
    url = closed_port_url()
    c = _client(url, retries=1)
    assert c.check()["reachable"] is False
    with pytest.raises(OllamaUnavailable):
        establish_model(OllamaSettings(base_url=url), "x", interactive=False, client=c)
    with pytest.raises(OllamaUnavailable):
        c.chat("x", [{"role": "user", "content": "hi"}])


def test_chat_sends_options_and_schema_and_records_usage():
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
    with MockOllama(chat_script=[{"content": '{"ok": true}'}]) as m:
        c = _client(m.base_url)
        c.list_models()
        opts = InferenceOptions(temperature=0.0, num_ctx=4096, seed=7, num_predict=256, timeout_s=30)
        rec = c.chat("mock-coder:1.5b", [{"role": "user", "content": "hi"}], options=opts, format=schema)
        sent = m.chat_requests()[0]
        assert sent["options"] == {"temperature": 0.0, "num_ctx": 4096, "seed": 7, "num_predict": 256}
        assert sent["format"] == schema and sent["stream"] is False
        assert rec.ok and json.loads(rec.content) == {"ok": True} and rec.model_digest == "a" * 64
        assert rec.usage["prompt_tokens"] == 321 and rec.usage["total_duration_s"] == 2.5
        assert rec.format.startswith("json-schema:") and rec.attempts[-1]["outcome"] == "ok"


def test_transient_failures_are_retried_and_recorded():
    script = [{"raw": b"<html>proxy error</html>"}, {"status": 503, "error": "busy"}, {"content": "fine"}]
    with MockOllama(chat_script=script) as m:
        rec = _client(m.base_url, retries=2).chat("mock-coder:1.5b", [{"role": "user", "content": "x"}])
        assert rec.content == "fine"
        assert [a["outcome"] for a in rec.attempts] == ["malformed_response", "http_error", "ok"]
    with MockOllama(chat_script=[{"raw": b"not json"}] * 3) as m:
        with pytest.raises(OllamaResponseError, match="malformed JSON"):
            _client(m.base_url, retries=2).chat("mock-coder:1.5b", [{"role": "user", "content": "x"}])
    with MockOllama(chat_script=[{"drop": True}, {"content": "after drop"}]) as m:
        assert _client(m.base_url, retries=1).chat("mock-coder:1.5b", [{"role": "user", "content": "x"}]).content \
            == "after drop"
    with MockOllama(chat_script=[{"status": 400, "error": "bad request"}, {"content": "never"}]) as m:
        with pytest.raises(Exception, match="HTTP 400"):  # client errors are not retried
            _client(m.base_url, retries=3).chat("mock-coder:1.5b", [{"role": "user", "content": "x"}])
        assert len(m.chat_requests()) == 1


def test_missing_model_and_timeouts():
    with MockOllama() as m:
        with pytest.raises(OllamaModelNotFound):
            _client(m.base_url).chat("ghost:1b", [{"role": "user", "content": "x"}])
    with MockOllama(chat_script=[{"delay": 1.5, "content": "late"}]) as m:
        with pytest.raises(OllamaTimeout):
            _client(m.base_url, retries=2).chat("mock-coder:1.5b", [{"role": "user", "content": "x"}],
                                                options=InferenceOptions(timeout_s=0.5))
        assert len(m.chat_requests()) == 1  # a timeout is not retried by default


def test_structured_replies_are_validated_and_retried_with_feedback():
    def validate(obj):
        if not isinstance(obj, dict) or obj.get("ok") is not True:
            raise ValueError("ok must be true")
        return obj

    schema = {"type": "object"}
    with MockOllama(chat_script=[{"content": "not json"}, {"content": '{"ok": false}'}, {"content": '{"ok": true}'}]) as m:
        obj, recs = _client(m.base_url).chat_structured("mock-coder:1.5b", [{"role": "user", "content": "go"}],
                                                        validate, schema, max_attempts=3)
        assert obj == {"ok": True} and len(recs) == 3
        assert "not valid JSON" in recs[0].error and "ok must be true" in recs[1].error
        third = m.chat_requests()[2]["messages"]
        assert third[-1]["role"] == "user" and "rejected" in third[-1]["content"]
    with MockOllama(chat_script=[{"content": "nope"}] * 2) as m:
        with pytest.raises(StructuredOutputError) as e:
            _client(m.base_url).chat_structured("mock-coder:1.5b", [{"role": "user", "content": "go"}],
                                                validate, schema, max_attempts=2)
        assert len(e.value.records) == 2


def test_identical_requests_are_sent_identically():
    with MockOllama(chat_fn=lambda p: {"content": json.dumps({"n": len(p["messages"])})}) as m:
        c = _client(m.base_url)
        msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
        a = c.chat("mock-coder:1.5b", msgs, options=InferenceOptions(seed=1, temperature=0))
        b = c.chat("mock-coder:1.5b", msgs, options=InferenceOptions(seed=1, temperature=0))
        r = m.chat_requests()
        assert r[0] == r[1] and a.messages_sha256 == b.messages_sha256 and a.content == b.content


def test_settings_roundtrip_and_validation(tmp_path, monkeypatch):
    p = tmp_path / "repair.toml"
    s = OllamaSettings(base_url="http://10.0.0.5:11434", default_model="qwen2.5-coder:7b")
    s.options = s.options.merged({"temperature": 0.1, "num_ctx": 16384})
    s.models = {"qwen2.5-coder:7b": {"num_predict": 1024, "seed": 3}}
    save_settings(s, p)
    t = load_settings(p)
    assert t.base_url == "http://10.0.0.5:11434" and t.default_model == "qwen2.5-coder:7b"
    o = t.options_for("qwen2.5-coder:7b")
    assert (o.temperature, o.num_ctx, o.num_predict, o.seed) == (0.1, 16384, 1024, 3)
    assert t.options_for("other").num_predict == 2048
    monkeypatch.setenv("patchwarden_REPAIR_CONFIG", str(p))
    assert load_settings().default_model == "qwen2.5-coder:7b"
    bad = tmp_path / "bad.toml"
    bad.write_text("[ollama]\nbase_url = 'x'\ntemprature = 1\n")
    with pytest.raises(ConfigError, match="unknown"):
        load_settings(bad)
    bad.write_text("[ollama.options]\ntemprature = 1\n")
    with pytest.raises(ConfigError, match="unknown inference option"):
        load_settings(bad)
    with pytest.raises(ConfigError, match="not found"):
        load_settings(tmp_path / "missing.toml")


def test_cli_configure_status_and_models(tmp_path, capsys):
    from patchwarden.cli import main

    settings = tmp_path / "repair.toml"
    with MockOllama() as m:
        assert main(["repair", "configure", "--settings", str(settings), "--base-url", m.base_url,
                     "--default-model", "mock-small", "--num-ctx", "4096"]) == 0
        saved = load_settings(settings)
        assert saved.default_model == "mock-small:latest" and saved.options.num_ctx == 4096
        assert main(["repair", "configure", "--settings", str(settings), "--for-model", "mock-coder:1.5b",
                     "--temperature", "0.0"]) == 0
        assert load_settings(settings).options_for("mock-coder:1.5b").temperature == 0.0
        assert main(["repair", "configure", "--settings", str(settings), "--default-model", "absent:7b"]) == 2
        capsys.readouterr()
        assert main(["repair", "status", "--settings", str(settings)]) == 0
        st = json.loads(capsys.readouterr().out)
        assert st["connectivity"]["reachable"] and st["settings"]["default_model"] == "mock-small:latest"
        assert main(["repair", "models", "--settings", str(settings), "--json"]) == 0
        listed = json.loads(capsys.readouterr().out)
        assert [x["name"] for x in listed["models"]] == ["mock-coder:1.5b", "mock-small:latest"]
        assert not any("pull" in r["path"] for r in m.requests)
    assert main(["repair", "models", "--settings", str(settings), "--base-url", closed_port_url()]) == 3
