"""Bounded, counterexample-guided repair loop (Phase 4, Tasks 5 and 7).

One run = one eligible repair task, one patch generator (an established Ollama model, or a script), one
localization mode and one budget. Each attempt:

1. the generator proposes a patch from the task, the localization and the feedback of earlier attempts;
2. the proposal is applied in the run's isolated workspace (anchored edits, allowed regions only);
3. a patch whose normalized text (comments, whitespace and string-literal contents removed) equals an earlier
   attempt's is recorded as a duplicate and not validated again;
4. the patched contract is validated (:mod:`patchwarden.repair.validate`); the failed obligation and its evidence
   become the structured feedback for the next attempt.

Budgets: maximum attempts, inference, total validation (compilation + testing + symbolic) time and total repair
time; validation subprocesses are capped by a hard budget (:mod:`patchwarden.util.budget`). Inference (Phase 4.1) has
ONE absolute deadline, ``run start + inference_s``, shared by SLM reranking, patch generation, structured-output
retries, transport retries and backoff sleeps (:class:`patchwarden.repair.llm.ollama.InferenceDeadline`): no model
request starts after it and a request in flight is cut at it; the run then stops cleanly with the attempts made so
far, and the actual model and retry costs are recorded (``inference``). The best
candidate is tracked by validation status, then progress through the stages, then patch size; it is never
declared verified. Every candidate, its validation and the feedback are written to disk.

Final status: ``provisionally_repaired`` (some candidate passed every required preliminary stage),
``inconclusive`` (the best candidate has no failed stage but some unresolved one), ``not_repaired``,
``ineligible`` or ``aborted`` (e.g. the model server became unreachable). All are provisional.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from patchwarden.config import Config
from patchwarden.logging_utils import add_jsonl_handler, get_logger, remove_handler
from patchwarden.util.jsonio import write_json

log = get_logger("repair")
RUN_SCHEMA = "patchwarden.repair_run/1"
STATUS_RANK = {"provisionally_validated": 2, "inconclusive": 1, "rejected": 0}


@dataclass
class RepairBudget:
    max_attempts: int = 4
    inference_s: float = 1800.0  # absolute: every model request must finish within this many seconds of the run start
    validation_s: float = 2400.0
    total_s: float = 3600.0

    def as_dict(self) -> dict:
        return asdict(self)


def _run_id(task, generator) -> str:
    h = hashlib.sha1(json.dumps([task.candidate_id, generator.describe(), time.time()], sort_keys=True,
                                default=str).encode()).hexdigest()[:6]
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + f"-repair-{h}"


FEEDBACK_POLICIES = ("full", "compiler_tests", "none")
ACCEPTANCE_POLICIES = ("default", "compile", "compile_tests")
_COMPILER_TEST_STAGES = ("anchors", "compile", "regression_tests")


def policy_items(policy: str, verifier_items: list[str], rep, summary: list[str]) -> list[str]:
    """The feedback items the generator receives under ``policy`` (pure)."""
    from patchwarden.repair.validate import feedback_items

    edits = ["your edits were: " + " | ".join(summary)] if summary else []
    if policy == "none":
        return []
    if policy == "compiler_tests":
        return feedback_items([s for s in rep.stages if s.name in _COMPILER_TEST_STAGES]) + edits
    return verifier_items + rep.feedback + edits


class RepairLoop:
    def __init__(self, cfg: Config, task, generator, out_dir: Path, *, localization_mode: str = "combined",
                 budget: RepairBudget | None = None, symbolic: bool = True, reranker_factory=None,
                 stop_on_success: bool = True, label: str | None = None, verifier=None,
                 feedback_policy: str = "full", acceptance: str = "default"):
        self.cfg = cfg
        # Phase 6 (baseline arms): what the generator is told between attempts and when the loop stops on its own.
        # ``full`` (default, patchwarden): verifier + every validation stage; ``compiler_tests``: only compiler, edit and
        # regression-test results (no counterexample, symbolic or verifier feedback); ``none``: nothing (independent
        # attempts). ``acceptance``: ``default`` (the verifier when present, else Phase 4.1), ``compile`` (the first
        # candidate that compiles) or ``compile_tests`` (compiles and the regression-test stage passes). Final
        # correctness is always decided outside the loop by the same independent verifier for every arm.
        if feedback_policy not in FEEDBACK_POLICIES:
            raise ValueError(f"feedback_policy must be one of {FEEDBACK_POLICIES}")
        if acceptance not in ACCEPTANCE_POLICIES:
            raise ValueError(f"acceptance must be one of {ACCEPTANCE_POLICIES}")
        self.feedback_policy = feedback_policy
        self.acceptance = acceptance
        # Phase 5: optional INDEPENDENT verifier, callable(patched_text, label) -> verification record. It receives
        # only the patched source (never the proposal) and decides acceptance; its structured feedback is passed to
        # the SAME generator for the next attempt.
        self.verifier = verifier
        self.task = task
        self.gen = generator
        self.out_dir = Path(out_dir)
        self.mode = localization_mode
        self.budget = budget or RepairBudget()
        self.symbolic = symbolic
        self.reranker_factory = reranker_factory  # callable(records:list) -> reranker, for combined_rerank
        self.stop_on_success = stop_on_success
        self.label = label

    def run(self) -> dict:
        from patchwarden.repair.apply import apply_proposal
        from patchwarden.repair.llm.ollama import InferenceDeadline
        from patchwarden.repair.localize import FaultLocalizer
        from patchwarden.repair.validate import Validator, _public_interface
        from patchwarden.repair.workspace import analyze_text
        from patchwarden.util import budget as B

        t_start = time.monotonic()
        deadline = InferenceDeadline(self.budget.inference_s)
        run_id = _run_id(self.task, self.gen)
        rd = (self.out_dir / run_id).resolve()
        rd.mkdir(parents=True, exist_ok=True)
        handler = add_jsonl_handler(rd / "run.log.jsonl")
        result: dict = {"schema": RUN_SCHEMA, "run_id": run_id, "label": self.label, "run_dir": str(rd),
                        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "task": {"candidate_id": self.task.candidate_id, "task_id": self.task.task_id,
                                 "contract": self.task.contract, "requirement": self.task.requirement,
                                 "source_sha256": self.task.source_sha256, "compiler": self.task.compiler},
                        "eligibility": self.task.eligibility.model_dump(mode="json"),
                        "generator": self.gen.describe(), "localization_mode": self.mode,
                        "feedback_policy": self.feedback_policy, "acceptance_policy": self.acceptance,
                        "budget": self.budget.as_dict(), "symbolic_validation": self.symbolic,
                        "provisional": True, "research_only": self.task.eligibility.research_only,
                        "statement": ("PROVISIONAL: compilation, counterexample replay, bounded symbolic re-checks and "
                                      "tests are not a proof that a repair is correct; independent verification and "
                                      "behavioural-preservation proofs are out of scope for Phase 4")}
        try:
            write_json(rd / "repair_task.json", self.task.dump())
            if not self.task.eligibility.eligible:
                result.update(final_status="ineligible", reason="; ".join(self.task.eligibility.reasons), attempts=[])
                return self._finish(rd, result, t_start)
            # ---- original analysis and localization
            t0 = time.monotonic()
            contract, sdg, _view, _td = analyze_text(self.cfg, rd / "original", self.task.task_id,
                                                     self.task.source_file, self.task.source_text, self.task.contract)
            rerank_records: list[dict] = []
            reranker = _make_reranker(self.reranker_factory, rerank_records, deadline) if (
                self.mode == "combined_rerank" and self.reranker_factory) else None
            t_rr = time.monotonic()
            loc = FaultLocalizer(contract, sdg, self.task.source_text, self.task.source_file,
                                 self.mode).localize(self.task, reranker)
            rerank_wall = round(time.monotonic() - t_rr, 3) if reranker is not None else 0.0
            if self.mode == "combined_rerank" and reranker is None:
                loc.notes.append("combined_rerank requested without an SLM reranker: heuristic order kept")
            write_json(rd / "localization.json", {**loc.as_dict(), "rerank_records": rerank_records})
            result["localization"] = {"runtime_s": round(time.monotonic() - t0, 2), "mode": loc.mode,
                                      "violated_variables": loc.violated_variables,
                                      "candidates": [{"id": c.id, "class": c.fault_class, "function": c.function,
                                                      "lines": [c.function_region.start_line, c.function_region.end_line],
                                                      "focus_lines": c.focus_lines, "score": c.score,
                                                      "rerank": c.rerank} for c in loc.candidates],
                                      "allowed_regions": [{"function": r.function, "lines": [r.start_line, r.end_line]}
                                                          for r in loc.allowed_regions],
                                      "inference": _usage(rerank_records)}
            interface = sorted(_public_interface(contract))
            fn_ranges = [(f.signature or f.name, min(f.lines), max(f.lines)) for f in contract.functions if f.lines]
            # ---- attempts
            attempts: list[dict] = []
            feedback: list[dict] = []
            seen: dict[str, int] = {}
            spent = {"inference_s": rerank_wall, "validation_s": 0.0}
            best = None
            stop_reason = "attempt budget exhausted"
            for k in range(1, self.budget.max_attempts + 1):
                elapsed = time.monotonic() - t_start
                if elapsed >= self.budget.total_s:
                    stop_reason = "total repair time budget exhausted"
                    break
                if hasattr(self.gen, "deadline") and deadline.expired():  # generators that make model requests
                    stop_reason = "inference deadline reached"
                    break
                if 0 < spent["inference_s"] >= self.budget.inference_s:  # reported model time (any generator)
                    stop_reason = "inference time budget exhausted"
                    break
                if spent["validation_s"] >= self.budget.validation_s:
                    stop_reason = "validation time budget exhausted"
                    break
                ad = rd / "attempts" / f"{k:02d}"
                ad.mkdir(parents=True, exist_ok=True)
                if hasattr(self.gen, "deadline"):
                    self.gen.deadline = deadline
                if hasattr(self.gen, "timeout_cap_s"):  # the deadline caps requests; total_s caps the run
                    self.gen.timeout_cap_s = max(1.0, self.budget.total_s - elapsed)
                gen = self.gen.generate(self.task, loc, feedback, k)
                if gen.proposal is None and gen.error == "script exhausted":
                    import shutil

                    shutil.rmtree(ad, ignore_errors=True)
                    stop_reason = "scripted proposals exhausted"
                    break
                spent["inference_s"] += gen.wall_s
                write_json(ad / "prompt.json", {"messages": gen.prompt})
                write_json(ad / "generation.json", {"provider": gen.provider, "model": gen.model, "error": gen.error,
                                                    "wall_s": gen.wall_s, "records": gen.records,
                                                    "usage": _usage(gen.records)})
                att: dict = {"attempt": k, "provider": gen.provider, "model": gen.model, "inference_s": gen.wall_s,
                             "usage": _usage(gen.records)}
                if gen.proposal is None and getattr(gen, "budget_exhausted", False):
                    att.update(status="stopped_by_inference_deadline", error=gen.error)
                    attempts.append(att)
                    write_json(ad / "attempt.json", att)
                    stop_reason = "inference deadline reached"
                    break
                if gen.proposal is None:
                    att.update(status="generation_failed", error=gen.error)
                    attempts.append(att)
                    write_json(ad / "attempt.json", att)
                    if gen.error and gen.error.startswith("ollama:") and ("reach" in gen.error or "not installed" in gen.error):
                        result.update(final_status="aborted", reason=gen.error)
                        stop_reason = "model server error: " + gen.error
                        break
                    feedback.append({"attempt": k, "outcome": "no valid patch proposal",
                                     "items": [f"your reply was not a valid patch proposal: {str(gen.error)[:600]}"]})
                    continue
                write_json(ad / "proposal.json", gen.proposal.model_dump(mode="json"))
                ar = apply_proposal(gen.proposal, self.task.source_text, self.task.allowed_files, loc.allowed_regions)
                write_json(ad / "apply.json", ar.as_dict())
                if ar.ok:
                    (ad / "patch.diff").write_text(ar.diff, encoding="utf-8")
                    (ad / f"patched_{self.task.source_file}").write_text(ar.patched_text, encoding="utf-8")
                    if ar.normalized_sha256 in seen:
                        j = seen[ar.normalized_sha256]
                        att.update(status="duplicate", duplicate_of=j, patch_size=ar.size)
                        attempts.append(att)
                        write_json(ad / "attempt.json", att)
                        prev = next(a for a in attempts if a["attempt"] == j)
                        feedback.append({"attempt": k, "outcome": f"duplicate of attempt {j}",
                                         "items": [f"this patch is the same as attempt {j}, which was "
                                                   f"{prev.get('status')} at stage {prev.get('failed_stage')}; propose a "
                                                   "different fix"] + prev.get("feedback", [])[:3]})
                        continue
                    seen[ar.normalized_sha256] = k
                edited = sorted({name for e in ar.edits for name, a, b in fn_ranges if a <= e.start_line <= b})
                remaining = min(self.budget.validation_s - spent["validation_s"],
                                self.budget.total_s - (time.monotonic() - t_start))
                v = Validator(self.cfg, self.task, ad / "validation", symbolic=self.symbolic, original_interface=interface,
                              fn_ranges=fn_ranges, original_contract=contract)
                with B.activate(B.Budget(max(remaining, 1.0))):
                    rep = v.validate(ar, edited)
                spent["validation_s"] += rep.wall_s
                write_json(ad / "validation.json", rep.as_dict())
                from patchwarden.verification.classify import from_validation_report

                cls = from_validation_report(rep.as_dict(), research=self.task.eligibility.research_only,
                                             requirement_status=(self.task.requirement or {}).get("requirement_status"))
                att.update(status=rep.candidate_status, failed_stage=rep.failed_stage, progress=rep.progress,
                           validation_s=rep.wall_s, patch_size=ar.size, edited_functions=edited,
                           stages={s.name: s.status for s in rep.stages}, feedback=rep.feedback,
                           normalized_sha256=ar.normalized_sha256, classification=cls["label"])
                ver = None
                if self.verifier is not None and ar.ok and rep.candidate_status != "rejected":
                    t_v = time.monotonic()
                    ver = self.verifier(ar.patched_text, f"{self.label or run_id}/attempt{k:02d}")
                    spent["validation_s"] += time.monotonic() - t_v
                    vc = ver.get("classification") or {}
                    att["verification"] = {"label": vc.get("label"), "accepted": vc.get("accepted"),
                                           "acceptance": vc.get("acceptance"),
                                           "verified_correct_repair": (vc.get("correct_repair_evaluation") or {})
                                           .get("verified_correct_repair"),
                                           "reason": vc.get("reason"), "record": ver.get("_path"),
                                           "failed": [o["id"] for o in ver.get("obligations") or [] if o["status"] == "FAIL"]}
                    att["classification"] = vc.get("label")
                attempts.append(att)
                write_json(ad / "attempt.json", att)
                accepted_v = bool(ver and (ver.get("classification") or {}).get("accepted"))
                key = (accepted_v, STATUS_RANK[rep.candidate_status], rep.progress,
                       -((ar.size or {}).get("lines_added", 0) + (ar.size or {}).get("lines_removed", 0)))
                if best is None or key > best[0]:
                    best = (key, k)
                summary = [f"edit {e.index} ({e.location_id}, lines {e.start_line}-{e.end_line}): "
                           f"{e.original.strip()[:120]!r} -> {e.replacement.strip()[:160]!r}" for e in ar.edits]
                from patchwarden.verification.feedback import as_prompt_items

                v_items = as_prompt_items(ver.get("feedback") or []) if ver else []
                outcome = (f"independent verification: {(ver.get('classification') or {}).get('label')}" if ver else
                           f"{rep.candidate_status}" + (f" at stage {rep.failed_stage}" if rep.failed_stage else ""))
                fb = {"attempt": k, "outcome": outcome,
                      "items": policy_items(self.feedback_policy, v_items, rep, summary),
                      "verification_feedback": (ver.get("feedback") if ver else None)}
                write_json(ad / "feedback.json", fb)
                if self.acceptance != "default":
                    st = {x.name: x.status for x in rep.stages}
                    done = st.get("compile") == "PASS" and (self.acceptance == "compile" or
                                                            st.get("regression_tests") in ("PASS", "SKIPPED"))
                else:
                    done = accepted_v if self.verifier is not None else rep.candidate_status == "provisionally_validated"
                if done and self.stop_on_success:
                    prov = (ver or {}).get("classification", {}).get("acceptance") == "provisional_research_only"
                    stop_reason = (("the independent verifier PROVISIONALLY accepted a candidate (research mode: the "
                                    "requirement is an unreviewed hypothesis; not an independently validated correct "
                                    "repair)" if prov else "the independent verifier accepted a candidate (all "
                                    "configured bounded obligations satisfied)") if self.verifier is not None else
                                   "a candidate passed every required preliminary stage")
                    break
                feedback.append({k2: v2 for k2, v2 in fb.items() if k2 != "verification_feedback"})
            result["attempts"] = attempts
            result["stop_reason"] = stop_reason
            result["spent"] = {k2: round(v2, 2) for k2, v2 in spent.items()}
            if "final_status" not in result:
                if best is None:
                    result["final_status"] = "not_repaired"
                else:
                    b = next(a for a in attempts if a["attempt"] == best[1])
                    result["best_candidate"] = {"attempt": b["attempt"], "status": b["status"],
                                                "failed_stage": b.get("failed_stage"), "stages": b.get("stages"),
                                                "patch_size": b.get("patch_size"),
                                                "diff_file": f"attempts/{b['attempt']:02d}/patch.diff",
                                                "patched_file": f"attempts/{b['attempt']:02d}/patched_{self.task.source_file}"}
                    result["final_status"] = {"provisionally_validated": "provisionally_repaired",
                                              "inconclusive": "inconclusive"}.get(b["status"], "not_repaired")
                    # Phase 5 (Task 1): the label that never reads an unexecuted preservation check as preserved
                    result["final_classification"] = b.get("classification")
                    result["best_candidate"]["classification"] = b.get("classification")
                    if b.get("verification"):
                        result["best_candidate"]["verification"] = b["verification"]
            result["inference_usage_total"] = _usage_total(attempts)
            result["inference"] = {"deadline": deadline.as_dict(), "model_wall_s": round(spent["inference_s"], 3),
                                   "rerank": {"wall_s": rerank_wall, **_usage(rerank_records)},
                                   "generation": _usage_total(attempts),
                                   "total": _sum_usage(_usage(rerank_records), _usage_total(attempts))}
            return self._finish(rd, result, t_start)
        except Exception as exc:  # recorded, never hidden
            result.update(final_status="error", error=f"{type(exc).__name__}: {exc}")
            log.exception("repair run failed")
            return self._finish(rd, result, t_start)
        finally:
            remove_handler(handler)

    def _finish(self, rd: Path, result: dict, t_start: float) -> dict:
        result["wall_s"] = round(time.monotonic() - t_start, 2)
        result["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_json(rd / "repair_result.json", result)
        result["_path"] = str(rd / "repair_result.json")
        return result


_USAGE_KEYS = ("chat_calls", "ok_calls", "prompt_tokens", "output_tokens", "server_total_s", "client_wall_s",
               "transport_attempts", "transport_retries", "timeouts", "deadline_cuts", "deadline_refusals",
               "backoff_s", "structured_retries")


def _usage(records: list[dict]) -> dict:
    """Actual model and retry costs of a list of chat records: calls (each structured-output attempt is one call),
    tokens, server time, client wall time, transport attempts/retries, timeouts, deadline cuts/refusals and backoff
    sleep time. ``structured_retries`` = calls after the first of the list (one list per generation/rerank)."""
    tot = dict.fromkeys(_USAGE_KEYS, 0)
    for k in ("server_total_s", "client_wall_s", "backoff_s"):
        tot[k] = 0.0
    for r in records or []:
        if not isinstance(r, dict) or "usage" not in r:
            continue
        tot["chat_calls"] += 1
        tot["ok_calls"] += 1 if r.get("ok") else 0
        u = r.get("usage") or {}
        tot["prompt_tokens"] += u.get("prompt_tokens") or 0
        tot["output_tokens"] += u.get("output_tokens") or 0
        tot["server_total_s"] = round(tot["server_total_s"] + (u.get("total_duration_s") or 0), 3)
        tot["client_wall_s"] = round(tot["client_wall_s"] + (r.get("wall_s") or 0), 3)
        att = r.get("attempts") or []
        tot["transport_attempts"] += len(att)
        tot["transport_retries"] += max(0, len(att) - 1)
        tot["timeouts"] += sum(1 for a in att if a.get("outcome") == "timeout")
        tot["deadline_cuts"] += sum(1 for a in att if a.get("outcome") == "deadline_cut")
        tot["deadline_refusals"] += sum(1 for a in att if a.get("outcome") == "deadline_reached")
        tot["backoff_s"] = round(tot["backoff_s"] + sum(a.get("backoff_s") or 0 for a in att), 3)
    tot["structured_retries"] = max(0, tot["chat_calls"] - 1)
    return tot


def _sum_usage(*us: dict) -> dict:
    out = dict.fromkeys(_USAGE_KEYS, 0)
    for u in us:
        for k in _USAGE_KEYS:
            v = (u or {}).get(k) or 0
            out[k] = round(out[k] + v, 3) if isinstance(v, float) or isinstance(out[k], float) else out[k] + v
    return out


def _make_reranker(factory, records: list, deadline):
    """Call a reranker factory with the run's deadline when it accepts one (Phase 4.1 factories do)."""
    import inspect

    try:
        params = inspect.signature(factory).parameters
    except (TypeError, ValueError):
        params = {}
    if "deadline" in params or any(p.kind == p.VAR_KEYWORD for p in params.values()):
        return factory(records, deadline=deadline)
    return factory(records)


def _usage_total(attempts: list[dict]) -> dict:
    return _sum_usage(*[a.get("usage") or {} for a in attempts])
