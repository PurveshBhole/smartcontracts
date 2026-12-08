"""Repair/LLM settings: Ollama base URL, a saved default model, and inference options per model.

Settings live in their own TOML file, never in ``patchwarden.toml`` (whose hash is part of the frozen Phase 3.1
record). Resolution order for the file: an explicit path, ``$patchwarden_REPAIR_CONFIG``, then
``~/.config/patchwarden/repair.toml``. A missing file means built-in defaults.

Example (``examples/phase4/repair.toml``)::

    [ollama]
    base_url = "http://127.0.0.1:11434"
    default_model = "qwen2.5-coder:7b"     # used only when explicitly requested (--model default)
    connect_timeout_s = 5.0
    request_retries = 2
    structured_retries = 2

    [ollama.options]                       # defaults for every model
    temperature = 0.2
    num_ctx = 8192
    seed = 0
    num_predict = 2048
    timeout_s = 600.0

    [ollama.models."qwen2.5-coder:7b"]     # per-model overrides
    num_ctx = 16384
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from patchwarden.errors import ConfigError
from patchwarden.repair.llm.ollama import DEFAULT_BASE_URL, InferenceOptions

SETTINGS_ENV = "patchwarden_REPAIR_CONFIG"


def default_settings_path() -> Path:
    env = os.environ.get(SETTINGS_ENV)
    if env:
        return Path(env).expanduser()
    return Path("~/.config/patchwarden/repair.toml").expanduser()


@dataclass
class OllamaSettings:
    base_url: str = DEFAULT_BASE_URL
    default_model: str | None = None
    connect_timeout_s: float = 5.0
    request_retries: int = 2
    structured_retries: int = 2
    use_env_proxy: bool = False
    options: InferenceOptions = field(default_factory=InferenceOptions)
    models: dict[str, dict] = field(default_factory=dict)  # per-model overrides of ``options``
    path: Path | None = None  # file the settings were read from (None: defaults)

    def options_for(self, model: str) -> InferenceOptions:
        return self.options.merged(self.models.get(model))

    def as_dict(self) -> dict:
        return {"base_url": self.base_url, "default_model": self.default_model,
                "connect_timeout_s": self.connect_timeout_s, "request_retries": self.request_retries,
                "structured_retries": self.structured_retries, "use_env_proxy": self.use_env_proxy,
                "options": self.options.as_dict(), "models": self.models,
                "path": str(self.path) if self.path else None}

    def client(self):
        from patchwarden.repair.llm.ollama import OllamaClient

        return OllamaClient(self.base_url, connect_timeout_s=self.connect_timeout_s, retries=self.request_retries,
                            use_env_proxy=self.use_env_proxy)


def load_settings(path: str | Path | None = None, must_exist: bool = True) -> OllamaSettings:
    """Settings from ``path`` (or the default location). An explicitly named file must exist unless
    ``must_exist`` is False (``repair configure`` creating a new file)."""
    p = Path(path).expanduser() if path else default_settings_path()
    s = OllamaSettings()
    if not p.is_file():
        if path and must_exist:
            raise ConfigError(f"repair settings file not found: {p}")
        return s
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{p}: invalid TOML: {exc}") from exc
    o = data.get("ollama") or {}
    unknown = sorted(set(o) - {"base_url", "default_model", "connect_timeout_s", "request_retries",
                               "structured_retries", "use_env_proxy", "options", "models"})
    if unknown:
        raise ConfigError(f"{p}: unknown [ollama] key(s) {unknown}")
    s.base_url = str(o.get("base_url", s.base_url))
    s.default_model = o.get("default_model") or None
    s.connect_timeout_s = float(o.get("connect_timeout_s", s.connect_timeout_s))
    s.request_retries = int(o.get("request_retries", s.request_retries))
    s.structured_retries = int(o.get("structured_retries", s.structured_retries))
    s.use_env_proxy = bool(o.get("use_env_proxy", s.use_env_proxy))
    try:
        s.options = InferenceOptions().merged(o.get("options") or {})
        s.models = {str(k): dict(v) for k, v in (o.get("models") or {}).items()}
        for m, ov in s.models.items():  # validate overrides early
            s.options.merged(ov)
    except Exception as exc:
        raise ConfigError(f"{p}: {exc}") from exc
    s.path = p
    return s


def _toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    s = str(v).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def _toml_key(k: str) -> str:
    return k if k.replace("_", "").replace("-", "").isalnum() else _toml_value(k)


def dump_settings(s: OllamaSettings) -> str:
    lines = ["# patchwarden repair settings (written by `patchwarden repair configure`)", "[ollama]",
             f"base_url = {_toml_value(s.base_url)}"]
    if s.default_model:
        lines.append(f"default_model = {_toml_value(s.default_model)}")
    lines += [f"connect_timeout_s = {_toml_value(float(s.connect_timeout_s))}",
              f"request_retries = {int(s.request_retries)}", f"structured_retries = {int(s.structured_retries)}",
              f"use_env_proxy = {_toml_value(bool(s.use_env_proxy))}", "", "[ollama.options]"]
    lines += [f"{k} = {_toml_value(v)}" for k, v in s.options.as_dict().items() if v is not None]
    for m, ov in sorted(s.models.items()):
        if ov:
            lines += ["", f"[ollama.models.{_toml_key(m)}]"] + [f"{k} = {_toml_value(v)}" for k, v in ov.items()
                                                                 if v is not None]
    return "\n".join(lines) + "\n"


def save_settings(s: OllamaSettings, path: str | Path | None = None) -> Path:
    p = Path(path).expanduser() if path else (s.path or default_settings_path())
    p.parent.mkdir(parents=True, exist_ok=True)
    text = dump_settings(s)
    tomllib.loads(text)  # never write a file we cannot read back
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(p)
    s.path = p
    return p
