"""Structured patches and patch generators (Phase 4, Task 3).

A patch is a :class:`PatchProposal`: one or more :class:`SourceEdit` objects, each replacing an *exact
original text* inside an anchored region (contract, function, line hints) with replacement Solidity code,
with a short explanation and the fault-location candidate and requirement it addresses. Free-form line
numbers and explanations are never trusted: :mod:`patchwarden.repair.apply` locates the original text itself
and only inside the allowed regions, and :mod:`patchwarden.repair.validate` decides what the edit achieved.

Generators implement :class:`PatchGenerator`:

* :class:`OllamaPatchGenerator` -- a user-selected local SLM on an Ollama server, prompted with the
  contract, the exact compiler version, the violated requirement, the counterexample and the observed
  state change, the ranked suspicious regions with their dependencies and context, the allowed patch
  locations, and the structured feedback of previous failed attempts; the reply is constrained by the
  JSON schema of :class:`PatchProposal` and validated with Pydantic;
* :class:`ScriptedPatchGenerator` -- replays pre-written proposals (tests and deterministic demos). It is
  not a model and is always recorded as ``provider: scripted``.
"""

from __future__ import annotations

import copy
import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from patchwarden.errors import PatchWardenError
from patchwarden.util.jsonio import read_json

PATCH_SCHEMA = "patchwarden.patch_proposal/1"
PROMPT_VERSION = "patchwarden.repair_prompt/1"


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EditAnchor(_M):
    contract: str = Field(max_length=200)
    function: str = Field(max_length=300, description="function signature from the allowed regions, or '*' for "
                                                      "contract scope when allowed")
    start_line: int | None = Field(default=None, ge=1, description="hint only; the original text decides")
    end_line: int | None = Field(default=None, ge=1, description="hint only; the original text decides")


class SourceEdit(_M):
    file: str = Field(max_length=200)
    location_id: str = Field(max_length=20, description="id of the fault-location candidate this edit addresses")
    anchor: EditAnchor
    original: str = Field(min_length=1, max_length=6000, description="exact text copied from the source (whole "
                                                                     "lines, without the line-number prefixes)")
    original_sha256: str | None = Field(default=None, max_length=64)
    replacement: str = Field(max_length=8000, description="the Solidity code that replaces the original text")
    explanation: str = Field(max_length=600)

    @field_validator("original")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("original must contain existing source text (to insert code, repeat an existing "
                             "line in both original and replacement)")
        return v


class PatchProposal(_M):
    requirement_id: str = Field(max_length=200)
    summary: str = Field(max_length=800)
    edits: list[SourceEdit] = Field(min_length=1, max_length=6)


def inline_refs(schema: dict) -> dict:
    """Self-contained JSON schema (``$ref``/``$defs`` inlined) for servers that need one."""
    s = copy.deepcopy(schema)
    defs = s.pop("$defs", {})

    def walk(x):
        if isinstance(x, dict):
            if "$ref" in x and isinstance(x["$ref"], str) and x["$ref"].startswith("#/$defs/"):
                return walk(copy.deepcopy(defs[x["$ref"].split("/")[-1]]))
            return {k: walk(v) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v) for v in x]
        return x
    return walk(s)


def proposal_schema() -> dict:
    return inline_refs(PatchProposal.model_json_schema())


def proposal_digest(p: PatchProposal) -> str:
    return hashlib.sha256(json.dumps(p.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()


# ------------------------------------------------------------------------------------------ prompt
SYSTEM_PROMPT = """You repair Solidity smart contracts. A formal property of the contract was violated, and the
violation was reproduced by concrete replay. Fix the ROOT CAUSE of that violation with the SMALLEST change.

Rules:
1. Reply with ONE JSON object that follows the given schema. No prose outside JSON.
2. Every edit replaces `original` with `replacement`. `original` must be copied EXACTLY from the source
   (whole lines, same spacing, WITHOUT the "NNN| " line-number prefixes). To insert code, put an existing
   line in `original` and repeat it in `replacement` together with the new code.
3. Edit only inside the allowed patch locations. Never edit the pragma, imports or unrelated functions.
4. Keep the external interface: do not remove or rename functions, parameters, events or state variables.
5. Do not disable legitimate functionality: no function may always revert, and authorized callers must
   still be able to do everything the requirement allows.
6. Use only syntax valid for the stated compiler version. Prefer existing variables and modifiers.
7. Explanations are short and concrete. Set `location_id` to the suspicious-region id you fix."""


def _numbered(text: str, lo: int | None = None, hi: int | None = None) -> str:
    lines = text.split("\n")
    lo, hi = lo or 1, hi or len(lines)
    return "\n".join(f"{i:4d}| {lines[i - 1]}" for i in range(lo, min(hi, len(lines)) + 1))


def _role(addr: str | None, deployer: str | None) -> str:
    if not addr:
        return "?"
    if deployer and addr.lower().replace("0x", "").lstrip("0") == deployer.lower().replace("0x", "").lstrip("0"):
        return "deployer"
    return "attacker (an arbitrary external account)"


def build_prompt(task, localization, feedback: list[dict] | None = None, top_k: int = 3) -> list[dict]:
    """Chat messages for one patch attempt (see the module docstring for the contents)."""
    w = task.witness
    deployer = (w.get("deployment") or {}).get("deployer_addr")
    req = task.requirement
    lines = [f"## Contract `{task.contract}` in file `{task.source_file}` (solc {task.compiler['version']})",
             "```solidity", _numbered(task.source_text), "```", "",
             "## Violated requirement",
             f"- property {req.get('id')}: {req.get('title')} (template `{req.get('template')}`, params "
             f"{json.dumps(req.get('params') or {})})"]
    for s in req.get("statements") or []:
        lines.append(f"- requirement statement: {s}")
    if task.eligibility.provisional:
        lines.append("- NOTE: this property is an UNREVIEWED hypothesis (research mode); it may not be a real "
                     "requirement")
    lines += ["", "## Counterexample (replayed on Foundry and reproduced on an independent Anvil node)"]
    for s in w.get("steps") or []:
        args = ", ".join(f"{a.get('name')}={a.get('value')}" for a in s.get("args") or [])
        lines.append(f"- step {s.get('index')}: {_role(s.get('caller'), deployer)} calls `{s.get('function')}`"
                     f"({args}) value={s.get('value')}")
    from patchwarden.repair.localize import observed_changes

    ch = observed_changes(task.replay.pre_state, task.replay.post_state)
    for v, c in ch.items():
        lines.append(f"- observed `{v}`: before={c['pre']} after={c['post']}" + (" (CHANGED)" if c["changed"] else ""))
    lines.append(f"- deployer address: {deployer}")
    cands = localization.candidates[:top_k] if localization is not None else []
    if cands:
        lines += ["", "## Suspicious regions (ranked by a heuristic; the ranking may be wrong)"]
        for c in cands:
            r = c.function_region
            lines.append(f"### {c.id} [{c.fault_class}] in `{c.function}` lines {r.start_line}-{r.end_line} "
                         f"(heuristic score {c.score:.2f})")
            lines += [f"- {x}" for x in c.rationale]
            for st in c.statements[:6]:
                lines.append(f"- statement line {st.get('line')}: `{st.get('code')}`")
            for d in c.dependencies[:4]:
                lines.append(f"- dependency: `{d['from']}` {d['edge']} `{d['to']}` via {', '.join(d['variables'])}")
    if localization is not None and localization.contract_context:
        cc = localization.contract_context
        lines += ["", "## Context"]
        lines.append("- state variables: " + ", ".join(f"`{v['type']} {v['name']}`" for v in cc.get("state_variables") or []))
        if cc.get("modifiers_used"):
            lines.append("- modifiers used: " + ", ".join(f"`{m}`" for m in cc["modifiers_used"]))
        if cc.get("inheritance"):
            lines.append("- inherits: " + ", ".join(cc["inheritance"]))
        lines.append("- pragma / imports (do not change): " + " ".join(cc.get("pragma", []) + cc.get("imports", [])))
        for c in cands:
            x = c.context or {}
            if x:
                lines.append(f"- `{c.function}`: {x.get('visibility')} {x.get('mutability')}; reads "
                             f"{', '.join(x.get('reads') or []) or '-'}; writes {', '.join(x.get('writes') or []) or '-'}; "
                             f"modifiers {', '.join(x.get('modifiers') or []) or '-'}; calls "
                             f"{', '.join(x.get('callees') or []) or '-'}; called by {', '.join(x.get('callers') or []) or '-'}")
    allowed = localization.allowed_regions if localization is not None else []
    lines += ["", "## Allowed patch locations"]
    if allowed:
        for r in allowed:
            scope = "anywhere in the contract" if r.function == "*" else f"function `{r.function}`"
            lines.append(f"- file `{r.file}`, {scope}, lines {r.start_line}-{r.end_line}")
    else:
        lines.append(f"- file `{task.source_file}`, contract `{task.contract}`")
    if feedback:
        lines += ["", "## Previous attempts were rejected. Use this feedback:"]
        for fb in feedback[-3:]:
            lines.append(f"### attempt {fb.get('attempt')}: {fb.get('outcome')}")
            for item in fb.get("items") or []:
                lines.append(f"- {item}")
    lines += ["", "## Task",
              f"Return a JSON PatchProposal with requirement_id \"{req.get('id')}\" and the minimal edit(s) that make the "
              "requirement hold for every caller while keeping legitimate behaviour."]
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": "\n".join(lines)}]


# ------------------------------------------------------------------------------------------ generators
@dataclass
class GenerationResult:
    proposal: PatchProposal | None
    provider: str
    model: str | None
    records: list[dict] = field(default_factory=list)  # chat records (Ollama) or script entries
    prompt: list[dict] | None = None
    error: str | None = None
    wall_s: float = 0.0
    budget_exhausted: bool = False  # the run's inference deadline stopped this generation (Phase 4.1)


class PatchGenerator(ABC):
    provider: str = "abstract"

    @abstractmethod
    def generate(self, task, localization, feedback: list[dict], attempt: int) -> GenerationResult:
        """One candidate patch for ``task`` given the localization and previous feedback."""

    def describe(self) -> dict:
        return {"provider": self.provider}


class OllamaPatchGenerator(PatchGenerator):
    provider = "ollama"

    def __init__(self, client, selected, top_k: int = 3, structured_retries: int = 2):
        self.client = client
        self.selected = selected  # patchwarden.repair.llm.select.SelectedModel (established before generation)
        self.top_k = top_k
        self.structured_retries = structured_retries
        self.timeout_cap_s: float | None = None  # optional per-request cap (Phase 4); the deadline supersedes it
        self.deadline = None  # the run's InferenceDeadline (Phase 4.1), set by the repair loop

    def describe(self) -> dict:
        return {"provider": self.provider, "model": self.selected.name, "digest": self.selected.digest,
                "base_url": self.selected.base_url, "options": self.selected.options, "prompt_version": PROMPT_VERSION,
                "top_k_regions": self.top_k, "structured_retries": self.structured_retries,
                "selection": self.selected.as_dict()}

    def generate(self, task, localization, feedback, attempt) -> GenerationResult:
        import time

        from patchwarden.repair.llm.ollama import InferenceBudgetExhausted, OllamaError, StructuredOutputError

        msgs = build_prompt(task, localization, feedback, self.top_k)
        opts = self.selected.inference_options()
        if self.timeout_cap_s is not None:  # never wait longer than the remaining inference budget
            opts.timeout_s = max(1.0, min(opts.timeout_s, self.timeout_cap_s))
        t0 = time.monotonic()
        if self.deadline is not None and self.deadline.expired():
            return GenerationResult(None, self.provider, self.selected.name, [], msgs, budget_exhausted=True,
                                    error="inference deadline reached before the request")
        try:
            prop, recs = self.client.chat_structured(self.selected.name, msgs, PatchProposal.model_validate,
                                                     proposal_schema(), options=opts,
                                                     max_attempts=1 + self.structured_retries, deadline=self.deadline)
            return GenerationResult(prop, self.provider, self.selected.name, [r.as_dict() for r in recs], msgs,
                                    wall_s=round(time.monotonic() - t0, 3))
        except StructuredOutputError as exc:
            return GenerationResult(None, self.provider, self.selected.name, [r.as_dict() for r in exc.records], msgs,
                                    error=f"malformed model output: {exc}", wall_s=round(time.monotonic() - t0, 3))
        except InferenceBudgetExhausted as exc:
            return GenerationResult(None, self.provider, self.selected.name,
                                    [r.as_dict() for r in getattr(exc, "records", None) or []], msgs,
                                    error=f"inference deadline: {exc}", wall_s=round(time.monotonic() - t0, 3),
                                    budget_exhausted=True)
        except OllamaError as exc:  # unreachable / timeout / model missing: recorded, the loop decides
            return GenerationResult(None, self.provider, self.selected.name,
                                    [r.as_dict() for r in getattr(exc, "records", None) or []], msgs,
                                    error=f"ollama: {exc}", wall_s=round(time.monotonic() - t0, 3))


class ScriptedPatchGenerator(PatchGenerator):
    """Pre-written proposals, one per attempt (JSON list of PatchProposal objects or a dict with
    ``proposals``). Not a language model; used for tests and deterministic demonstrations."""

    provider = "scripted"

    def __init__(self, proposals: list[dict], name: str = "script"):
        self.proposals = proposals
        self.name = name

    @classmethod
    def from_file(cls, path: str | Path) -> "ScriptedPatchGenerator":
        data = read_json(path)
        props = data.get("proposals") if isinstance(data, dict) else data
        if not isinstance(props, list):
            raise PatchWardenError(f"{path}: expected a list of patch proposals")
        return cls(props, name=Path(path).name)

    def describe(self) -> dict:
        return {"provider": self.provider, "script": self.name, "proposals": len(self.proposals),
                "note": "pre-written proposals; not a language model"}

    def generate(self, task, localization, feedback, attempt) -> GenerationResult:
        msgs = build_prompt(task, localization, feedback)
        if attempt - 1 >= len(self.proposals):
            return GenerationResult(None, self.provider, None, [], msgs, error="script exhausted")
        raw = self.proposals[attempt - 1]
        try:
            return GenerationResult(PatchProposal.model_validate(raw), self.provider, None, [{"script_entry": attempt}],
                                    msgs)
        except Exception as exc:
            return GenerationResult(None, self.provider, None, [{"script_entry": attempt}], msgs,
                                    error=f"malformed proposal: {str(exc)[:800]}")


# ------------------------------------------------------------------------------------------ SLM reranking
class RerankItem(_M):
    id: str = Field(max_length=20)
    reason: str = Field(max_length=300)


class RerankReply(_M):
    ranking: list[RerankItem] = Field(min_length=1, max_length=12)


def make_reranker(client, selected, records: list[dict], deadline=None):
    """A ``FaultLocalizer`` reranker: asks the selected SLM to order the heuristic candidates and combines
    both rankings (0.5 heuristic score + 0.5 model rank score). Records every chat; on any failure the heuristic
    order is kept and the failure is noted. ``deadline``: the run's shared :class:`InferenceDeadline` (Phase 4.1):
    reranking spends from the same deadline as patch generation."""
    from patchwarden.repair.llm.ollama import OllamaError

    def rerank(loc) -> None:
        cands = loc.candidates
        if deadline is not None and deadline.expired():
            loc.notes.append("SLM reranking not attempted: the inference deadline was reached; heuristic order kept")
            return
        listing = "\n".join(f"- {c.id}: [{c.fault_class}] `{c.function}` lines {c.function_region.start_line}-"
                            f"{c.function_region.end_line}; " + "; ".join(c.rationale[:3]) for c in cands)
        msgs = [{"role": "system", "content": "You rank suspicious code regions by how likely each is the ROOT CAUSE "
                                              "of a confirmed smart-contract property violation. Reply with JSON."},
                {"role": "user", "content": f"Property: {loc.property_id} ({loc.template}).\nViolated variables: "
                                            f"{', '.join(loc.violated_variables)}.\nCandidates:\n{listing}\n"
                                            "Return every candidate id once, most likely root cause first."}]
        try:
            ids = {c.id for c in cands}

            def validate(obj):
                r = RerankReply.model_validate(obj)
                got = [x.id for x in r.ranking]
                if set(got) != ids or len(got) != len(ids):
                    raise ValueError(f"the ranking must contain each of {sorted(ids)} exactly once")
                return r
            reply, recs = client.chat_structured(selected.name, msgs, validate,
                                                 inline_refs(RerankReply.model_json_schema()),
                                                 options=selected.inference_options(), max_attempts=2,
                                                 deadline=deadline)
            records.extend(r.as_dict() for r in recs)
        except OllamaError as exc:
            for r in getattr(exc, "records", None) or []:
                records.append(r.as_dict())
            loc.notes.append(f"SLM reranking failed; heuristic order kept: {str(exc)[:300]}")
            return
        n = len(cands)
        pos = {x.id: i for i, x in enumerate(reply.ranking)}
        reasons = {x.id: x.reason for x in reply.ranking}
        for c in cands:
            model_score = 1 - pos[c.id] / max(1, n - 1) if n > 1 else 1.0
            c.rerank = {"model_rank": pos[c.id] + 1, "model_reason": reasons[c.id], "heuristic_score": c.score,
                        "combined": round(0.5 * c.score + 0.5 * model_score, 4)}
        cands.sort(key=lambda c: -c.rerank["combined"])
        for i, c in enumerate(cands, 1):
            c.rank = i
        loc.notes.append("candidates reranked by the selected SLM (combined = 0.5 heuristic + 0.5 model rank)")
    return rerank
