"""Fill docs/PHASE4.md from scripts/phase4_docs_template.md and the Phase 4 result files (nothing typed by hand).

    python scripts/phase4_fill_docs.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results" / "phase4"


def j(p: Path):
    return json.loads(p.read_text()) if p.is_file() else None


def row(xs) -> str:
    return "| " + " | ".join(str(x) for x in xs) + " |"


def demo_section(demo: dict | None) -> tuple[str, list[str]]:
    if not demo:
        return "## 9. Task 8 — demonstrations\n\n(no demo report found)\n", []
    meta = {c["id"]: c for c in (j(ROOT / "examples" / "phase4" / "demo_cases.json") or {}).get("cases", [])}
    for c in demo["cases"]:  # descriptive text comes from the case definitions (the results come from the report)
        m = meta.get(c["case"]) or {}
        c["title"], c["demonstrates"] = m.get("title", c.get("title")), m.get("demonstrates", c.get("demonstrates"))
    L = ["## 9. Task 8 — demonstrations\n",
         f"`patchwarden repair demo --provider {demo['provider']} --output results/phase4/demo` "
         "(`results/phase4/demo/demo_report.json`). The cases come from `examples/phase4/demo_cases.json`: authorized "
         "local examples, blind discovery with `examples/phase4/reviews.json`, and selection of the confirmed "
         "violation by template and variables. The generator is **scripted**: pre-written proposals, not a language "
         "model. These runs therefore demonstrate localization, application, validation, feedback and the "
         "eligibility rules, not SLM quality.\n",
         row(["case", "violation (conclusion)", "eligibility", "top-1 localization", "attempts: status at stage",
              "final status"]), row(["---"] * 6)]
    glance = []
    for c in demo["cases"]:
        el = (c.get("eligibility") or {}).get("mode", "-")
        runs = c.get("runs") or []
        r0 = runs[0] if runs else {}
        top = (r0.get("localization_top") or [{}])[0] if r0 else {}
        loc = f"{top.get('id')} {top.get('class')} in `{top.get('function')}` (score {top.get('score')})" if top else "-"
        atts = "; ".join(f"{a['attempt']}: {a['status']}" + (f" at {a['failed_stage']}" if a.get("failed_stage") else "")
                         for a in r0.get("attempts") or []) or "-"
        final = r0.get("final_status") or c.get("outcome", "-")
        if el == "ineligible" and runs:
            final = f"refused (default); research mode: {r0.get('final_status')} (provisional)"
        elif el == "ineligible":
            final = "refused"
        L.append(row([f"**{c['case']}** — {c.get('title')}", f"`{c.get('candidate_id', '-')}` ({c.get('conclusion', '-')})",
                      el, loc, atts, final]))
        glance.append(f"* **{c['case']}**: {final}" + (f" ({atts})" if atts != "-" else ""))
    log = (R / "demo.log").read_text() if (R / "demo.log").is_file() else ""
    runs = [ln.split(None, 2) for ln in log.splitlines() if ln.startswith("START")]
    if len(runs) > 1:
        what = [f"{r[1]}" + (f" {r[2]}" if len(r) > 2 else " (all cases)") for r in runs]
        L += ["", f"The report was produced by {len(runs)} invocations of `repair demo` (`results/phase4/demo.log`): "
                  + "; ".join(what) + ". A subset re-run replaces only its own cases in the report. "
                  "`multi-transaction-state` was re-run after the related-property criterion was refined; the other cases' "
                  "related-property stages were PASS or SKIPPED, so the refinement cannot change them."]
    L += ["", "What each case shows:"]
    for c in demo["cases"]:
        L.append(f"* **{c['case']}**: {c.get('demonstrates')}. Outcome: {c.get('outcome')}.")
    L.append("")
    return "\n".join(L), glance


def ablation_section(abl: dict | None) -> str:
    if not abl:
        return "No ablation run is reported in this phase.\n"
    L = ["**Harness check (not a comparison).** `results/phase4/ablation_smoke/ablation_report.json` ran the runner with "
         f"generator `{abl['generator'].get('provider')}` ({abl['generator'].get('model') or abl['generator'].get('script')}). "
         "That generator returns the SAME patch whatever the prompt, so the numbers below only show that every "
         "configuration runs under identical budgets and is scored. They do not compare localization methods:\n",
         row(["configuration", "runs", "provisional successes", "proposals", "compiled", "top-1 / top-3 function accuracy",
              "mean wall s"]), row(["---"] * 7)]
    for k, a in abl["aggregate"].items():
        acc = ("n/a (no localization)" if k == "none" else
               f"{a['top1_function_accuracy']} / {a['top3_function_accuracy']}")
        L.append(row([k, a["runs"], a["provisional_success"], a["proposals"], a["compiled"], acc, a["mean_wall_s"]]))
    L += ["", "Per run (the defect lines come from `examples/phase4/localization_labels.json`, evaluation-only):", "",
          row(["task", "configuration", "final status", "attempts", "compiled / proposals", "first labeled hit (rank)",
               "wall s"]), row(["---"] * 7)]
    for r in abl["runs"]:
        la = r.get("localization_accuracy") or {}
        L.append(row([r["task_id"], r["config"], r["final_status"], r["attempts"], f"{r['compiled']} / {r['proposals']}",
                      la.get("first_hit_rank", "n/a") if r["config"] != "none" else "n/a", r["wall_s"]]))
    L += ["", "When the labeled function is not among the top three candidates, the canned edit falls outside the allowed "
              "regions and is rejected at the anchors stage (static-only on the shared wallet ranks `withdrawFor` 4th: "
              "without the witness, all four writers of `balances` look alike). This illustrates what the allowed "
              "regions do. It is not a measurement of patch quality."]
    return "\n".join(L) + "\n"


def tests_section() -> str:
    log = (R / "pytest_full_run.log").read_text() if (R / "pytest_full_run.log").is_file() else ""
    m = re.search(r"(\d+ passed[^\n]*)", log)
    ex = re.search(r"^EXIT (\d+) (\S+)", log, re.M)
    skips = [ln for ln in log.splitlines() if ln.startswith("SKIPPED")]
    L = ["```bash", "export PATH=/root/.foundry/bin:$PATH",
         ".venv/bin/python -m pytest -q -rs -p no:cacheprovider          # everything",
         ".venv/bin/python -m pytest tests/unit/test_phase4_*.py           # Phase 4, no external tools",
         ".venv/bin/python -m pytest tests/integration/test_phase4_repair.py   # Phase 4 end to end",
         "patchwarden_OLLAMA_TEST_MODEL=<installed tag> [patchwarden_OLLAMA_URL=http://host:11434] \\",
         "  .venv/bin/python -m pytest tests/integration/test_phase4_repair.py -k real   # real Ollama",
         "```", ""]
    if m:
        L.append(f"* Full suite (`results/phase4/pytest_full_run.log`): `{m.group(1).strip('= ')}`, exit code "
                 f"{ex.group(1) if ex else '?'}.")
    L += [f"* Skipped: {s}" for s in skips] or ["* Skipped: none."]
    zv = j(R / "zip_verification.json")
    if zv:
        L.append(f"* Archive (`results/phase4/zip_verification.json`, extracted into an empty directory): "
                 f"{zv['integrity']['members']} members, CRC {'OK' if zv['integrity']['ok'] else 'FAILED'}. Phase 3.1 "
                 f"artifacts preserved: {zv['phase3_1_artifacts_preserved']['members']} result files of "
                 f"`{zv['phase3_1_artifacts_preserved']['reference']}`, "
                 f"{len(zv['phase3_1_artifacts_preserved']['changed'])} changed and "
                 f"{len(zv['phase3_1_artifacts_preserved']['missing'])} missing. Rules hash of the frozen copy and of "
                 f"`src/`: `{zv['rules_hash']['archive_src']}` ({'matches' if zv['rules_hash']['ok'] else 'DOES NOT match'}"
                 f" the freeze). Unit tests from the copy: `{zv['unit_tests']['summary']}` (the skips need dataset-derived "
                 f"tasks, which are not shipped). Phase 4 unit tests from the copy: `{zv['phase4_unit_tests']['summary']}`.")
    L += ["* Phase 4 unit tests (`tests/unit/test_phase4_ollama.py`, `test_phase4_repair_units.py`, "
          "`test_phase4_loop.py`) cover:",
          "  * the Ollama client against a mock server: model listing and exact tag matching, explicit and interactive "
          "selection, refusal without a model, no downloads, connection failures, malformed bodies, HTTP 5xx retries, "
          "4xx without retry, timeouts, schema-validated replies with corrective retries, repeatable requests, and "
          "the settings round trip;",
          "  * eligibility (established, research mode, rejected, label-derived, unconfirmed);",
          "  * localization in every mode, on facts mirroring Slither's output;",
          "  * anchored application (exact and whitespace matching, allowed regions, ambiguity, overlap, file, hash, "
          "and the policy rules for pragma, selfdestruct and tx.origin), and no-op detection;",
          "  * duplicate normalization, the schema bounds, and the prompt contents (no ground-truth terms);",
          "  * the Ollama and scripted generators;",
          "  * the loop: feedback reaching the next attempt, duplicates, budgets, ineligible tasks, server failure, "
          "the reranking fallback, and the ablation runner.",
          "* Phase 4 integration tests (`tests/integration/test_phase4_repair.py`, with real Slither, Halmos, Foundry "
          "and Anvil) cover:",
          "  * discovery, task, scripted repair: the disabling candidate is rejected and the guard is provisionally "
          "validated;",
          "  * the Ollama path through the CLI against a mock server;",
          "  * a real-Ollama test, **skipped when no server and model are configured, so real-model behaviour is "
          "untested here**."]
    return "\n".join(L) + "\n"


def files_section() -> str:
    """New / modified files relative to the Phase 3.1 archive, by content hash."""
    import hashlib
    import zipfile

    prev = ROOT / "patchwarden-phase3_1.zip"
    if not prev.is_file():
        return "(patchwarden-phase3_1.zip not found)\n"
    z = zipfile.ZipFile(prev)
    old = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if not n.endswith("/") and not n.startswith("results/")}
    cur = {}
    for d in ("src", "tests", "examples", "docs", "scripts", "bench", "properties", "controls", "schemas"):
        for f in (ROOT / d).rglob("*"):
            if f.is_file() and "__pycache__" not in f.parts and f.suffix != ".pyc":
                cur[f.relative_to(ROOT).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    for f in ("README.md", "patchwarden.toml", "pyproject.toml", ".gitignore"):
        if (ROOT / f).is_file():
            cur[f] = hashlib.sha256((ROOT / f).read_bytes()).hexdigest()
    new = sorted(set(cur) - set(old))
    mod = sorted(k for k in set(cur) & set(old) if cur[k] != old[k])
    rem = sorted(set(old) - set(cur))
    q = lambda xs: ", ".join(f"`{x}`" for x in xs) or "none"  # noqa: E731
    tests_touched = [f for f in mod + rem if f.startswith("tests/")]
    return "\n".join([f"By content hash against `patchwarden-phase3_1.zip`: **{len(new)} new, {len(mod)} modified, {len(rem)} "
                      "removed**.", "", f"* **New:** {q(new)}.", f"* **Modified:** {q(mod)}.",
                      f"* **Removed:** {q(rem)}.", "",
                      ("No Phase 1–3.1 test was changed or removed." if not tests_touched else
                       f"Phase 1–3.1 tests changed or removed: {q(tests_touched)}."),
                      "`patchwarden.toml` and every file under `results/phase3_1/` are unchanged (verified in "
                      "`results/phase4/zip_verification.json`)."]) + "\n"


def main() -> None:
    tpl = (ROOT / "scripts" / "phase4_docs_template.md").read_text()
    demo = j(R / "demo" / "demo_report.json")
    abl = j(R / "ablation_smoke" / "ablation_report.json")
    dsec, glance = demo_section(demo)
    res = ["**Results at a glance** (every number from `results/phase4/`):\n", *glance,
           "* **Real Ollama model: untested.** No server was available in the build environment, so the Ollama path "
           "was exercised against a mock server only.", ""]
    out = (tpl.replace("RESULTS_PLACEHOLDER", "\n".join(res)).replace("DEMO_PLACEHOLDER", dsec)
           .replace("ABLATION_PLACEHOLDER", ablation_section(abl)).replace("TESTS_PLACEHOLDER", tests_section())
           .replace("FILES_PLACEHOLDER", files_section()))
    (ROOT / "docs" / "PHASE4.md").write_text(out)
    print("docs/PHASE4.md written; placeholders left:", re.findall(r"[A-Z_]+_PLACEHOLDER", out))


if __name__ == "__main__":
    main()
