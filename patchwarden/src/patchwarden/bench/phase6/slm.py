"""The researcher-selected Ollama SLM under one Phase 6 arm (shared by the Part B experiment and the pilot).

Every arm uses the SAME generator object for one (server, model, seed): :func:`generator` resolves the model once
with the existing model-selection system (exact name, digest, details, generation options; nothing is pulled,
downloaded or substituted) and caches the generator, so all arms of a process share it. :func:`run_arm` runs the
existing repair loop with the arm's localization mode, feedback policy and acceptance rule, then scores the submitted
candidate with the independent verifier and the task's obligation manifest. Model output is never replaced by a
scripted proposal or a reference patch.
"""

from __future__ import annotations

from pathlib import Path

# arm -> (fault localization, feedback to the model, the loop stops on)
ARM_POLICIES = {"direct": ("none", "none", "compile"), "compiler_tests": ("none", "compiler_tests", "compile_tests"),
                "none": ("none", "full", "default"), "static": ("static", "full", "default"),
                "counterexample": ("counterexample", "full", "default"), "combined": ("combined", "full", "default")}
ARMS = ("patchwarden_none", "patchwarden_static", "patchwarden_counterexample", "patchwarden_combined", "ollama_direct",
        "ollama_compiler_tests")

_GENERATORS: dict = {}


def arm_key(arm: str) -> str:
    key = arm.removeprefix("patchwarden_").removeprefix("ollama_")
    if key not in ARM_POLICIES:
        raise ValueError(f"unknown arm {arm!r}")
    return key


def arm_config(arm: str) -> dict:
    """Loop settings of an arm (pure)."""
    loc, fb, acc = ARM_POLICIES[arm_key(arm)]
    return {"localization_mode": loc, "feedback_policy": fb, "acceptance": acc, "verifier_in_loop": fb == "full"}


def generator(model: str, *, base_url: str | None = None, seed: int = 0, settings: str | None = None):
    """``(generator, selection)`` for the named model, created once per (server, model, seed, settings file) and
    shared by every arm of this process. Raises the model-selection errors unchanged."""
    from patchwarden.repair.llm.select import establish_model
    from patchwarden.repair.llm.settings import load_settings
    from patchwarden.repair.patch import OllamaPatchGenerator

    key = (model, base_url, seed, settings)
    if key not in _GENERATORS:
        s = load_settings(settings, must_exist=bool(settings))
        if base_url:
            s.base_url = base_url
        sel = establish_model(s, model, interactive=False)
        sel.options = {**sel.options, "seed": seed}
        _GENERATORS[key] = (OllamaPatchGenerator(s.client(), sel, structured_retries=s.structured_retries), sel)
    return _GENERATORS[key]


def run_arm(cfg, task, gen, sel, arm: str, out: Path, budget, manifest, *, final_verify: bool = True) -> dict:
    """Run one arm on one repair task and verify its submitted candidate (the loop's best candidate, the same rule
    for every arm) with the independent verifier and the task's obligation manifest. Returns one result row; the
    submitted source is in ``patched_text`` (None when the loop produced no candidate). ``final_verify=False``
    leaves the final verification to a caller that verifies every tool's patch the same way (the pilot)."""
    from patchwarden.repair.loop import RepairLoop
    from patchwarden.verification.verifier import IndependentVerifier, VerifierOptions

    ac = arm_config(arm)
    out = Path(out)
    v = IndependentVerifier(cfg, task, out / "verification" / arm / task.task_id, VerifierOptions(),
                            obligation_manifest=manifest)
    in_loop = ((lambda text, label: v.verify(text, provenance=f"patchwarden:ollama:{sel.name}", label=label))
               if ac["verifier_in_loop"] else None)
    res = RepairLoop(cfg, task, gen, out / "runs" / arm / task.task_id, budget=budget,
                     localization_mode=ac["localization_mode"], verifier=in_loop,
                     feedback_policy=ac["feedback_policy"], acceptance=ac["acceptance"],
                     label=f"phase6/{arm}/{task.task_id}").run()
    final = (res.get("best_candidate") or {}).get("patched_file")
    patched, rec = None, None
    if final and res.get("run_dir") and (Path(res["run_dir"]) / final).is_file():
        patched = (Path(res["run_dir"]) / final).read_text()
        if final_verify:
            rec = v.verify(patched, provenance=f"{arm}:{sel.name}", label=f"phase6/{arm}/{task.task_id}/final")
    cl = (rec or {}).get("classification") or {}
    return {"arm": arm, "task": task.task_id, **ac, "run_dir": res.get("run_dir"),
            "final_status": res.get("final_status"), "stop_reason": res.get("stop_reason"),
            "error": res.get("error"), "attempts": len(res.get("attempts") or []), "inference": res.get("inference"),
            "repair_result": res.get("_path"), "patched_text": patched, "final_label": cl.get("label"),
            "verified_correct_repair": (cl.get("correct_repair_evaluation") or {}).get("verified_correct_repair"),
            "verification_record": (rec or {}).get("_path")}
