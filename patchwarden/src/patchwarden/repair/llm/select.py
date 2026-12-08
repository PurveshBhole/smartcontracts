"""Explicit model selection. A model is never chosen silently and never downloaded.

A model is *established* (before any patch generation starts) by exactly one of:

* ``--model TAG``: the tag must be installed on the server (exact name; ``name`` also matches
  ``name:latest``);
* ``--model default``: the user explicitly asks for the default saved by ``repair configure``;
* an interactive choice from the installed models (only when a terminal is attached).

Anything else (no flag in a non-interactive run, an unknown tag, an empty server) is an error.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Callable

from patchwarden.errors import PatchWardenError
from patchwarden.repair.llm.ollama import InferenceOptions, ModelInfo, OllamaClient, OllamaUnavailable
from patchwarden.repair.llm.settings import OllamaSettings

SELECTION_SCHEMA = "patchwarden.llm_selection/1"


class ModelSelectionError(PatchWardenError):
    pass


@dataclass
class SelectedModel:
    schema: str
    provider: str
    base_url: str
    server_version: str | None
    name: str
    digest: str | None
    size: int | None
    details: dict
    show: dict
    options: dict
    selected_by: str  # "flag" | "saved_default_requested" | "interactive"
    selected_utc: str
    installed_models: list[str] = field(default_factory=list)

    def inference_options(self) -> InferenceOptions:
        return InferenceOptions.from_dict(self.options)

    def as_dict(self) -> dict:
        return asdict(self)


def describe(m: ModelInfo) -> str:
    size = f"{m.size / 1e9:.1f} GB" if m.size else "? GB"
    return (f"{m.name:<36} {m.parameter_size or '?':>8} {m.quantization or '?':>8} {size:>8}  "
            f"{(m.digest or '')[:12]}")


def choose_interactively(models: list[ModelInfo], default: str | None, input_fn: Callable[[str], str],
                         print_fn: Callable[[str], None], max_prompts: int = 5) -> ModelInfo:
    print_fn("Installed Ollama models:")
    for i, m in enumerate(models, 1):
        mark = "  (saved default)" if default and m.name == default else ""
        print_fn(f"  [{i}] {describe(m)}{mark}")
    for _ in range(max_prompts):
        ans = input_fn(f"Select the model to use for repair [1-{len(models)}] (or q to abort): ").strip()
        if ans.lower() in ("q", "quit", "abort"):
            raise ModelSelectionError("model selection aborted by the user")
        if ans.isdigit() and 1 <= int(ans) <= len(models):
            return models[int(ans) - 1]
        for m in models:  # typing the exact name is accepted too
            if ans and ans == m.name:
                return m
        print_fn("  please enter one of the numbers shown (an empty answer selects nothing)")
    raise ModelSelectionError("no valid model selection was made")


def establish_model(settings: OllamaSettings, requested: str | None, *, interactive: bool,
                    client: OllamaClient | None = None, input_fn: Callable[[str], str] = input,
                    print_fn: Callable[[str], None] = print) -> SelectedModel:
    """Check connectivity, list installed models and establish the model (see module docstring)."""
    client = client or settings.client()
    chk = client.check()
    if not chk["reachable"]:
        raise OllamaUnavailable(f"Ollama server not reachable at {settings.base_url}: {chk['error']}. Start it "
                                "(`ollama serve`) or point --base-url / `repair configure --base-url` at it")
    models = client.list_models()
    names = [m.name for m in models]
    if not models:
        raise ModelSelectionError(f"the Ollama server at {settings.base_url} has no installed models; install one "
                                  "yourself (`ollama pull <tag>`). patchwarden never downloads models")
    if requested == "default":
        if not settings.default_model:
            raise ModelSelectionError("--model default was requested but no default model is saved "
                                      "(use `patchwarden repair configure --default-model TAG`)")
        requested, how = settings.default_model, "saved_default_requested"
    else:
        how = "flag"
    if requested:
        m = client.find_model(requested, models)
        if m is None:
            raise ModelSelectionError(f"model {requested!r} is not installed on {settings.base_url}; installed: "
                                      f"{', '.join(names)}. patchwarden never downloads models")
    elif interactive:
        m = choose_interactively(models, settings.default_model, input_fn, print_fn)
        how = "interactive"
    else:
        raise ModelSelectionError("no model selected: pass --model TAG (installed: " + ", ".join(names) +
                                  "), or --model default to use the saved default, or run interactively")
    show = client.show(m.name)
    return SelectedModel(schema=SELECTION_SCHEMA, provider="ollama", base_url=settings.base_url,
                         server_version=chk["version"], name=m.name, digest=m.digest, size=m.size,
                         details=m.details, show=show, options=settings.options_for(m.name).as_dict(),
                         selected_by=how, selected_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                         installed_models=names)
