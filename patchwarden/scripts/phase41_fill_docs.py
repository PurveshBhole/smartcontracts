"""Fill docs/PHASE4_1.md from scripts/phase41_docs_template.md with numbers read from results/phase4_1/."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results" / "phase4_1"


def rj(p: Path):
    return json.loads(p.read_text()) if p.is_file() else None


def pct(x):
    return "—" if x is None else f"{100 * x:.0f}%"


def demo_rows() -> tuple[list[str], list[str]]:
    rep = rj(R / "scripted_demo" / "demo_report.json")
    if not rep:
        return ["* scripted demonstration: not run"], []
    glance, rows = [], ["| case | outcome | per attempt: status @ failed stage (replay outcome; behaviour) |",
                        "| --- | --- | --- |"]
    for c in rep["cases"]:
        detail = []
        for r in c.get("runs") or []:
            rd = Path(r["run_dir"])
            for a in r.get("attempts") or []:
                v = rj(rd / "attempts" / f"{a['attempt']:02d}" / "validation.json") or {}
                st = {s["name"]: s for s in v.get("stages") or []}
                rp = (st.get("counterexample_replay") or {}).get("details") or {}
                bh = st.get("behaviour_preservation") or {}
                detail.append(f"{a['attempt']}: {a.get('status')}" + (f" @ {a['failed_stage']}" if a.get("failed_stage") else "")
                              + f" ({rp.get('outcome', '-')}; {bh.get('status', '-')})")
        out = c.get("outcome") or ""
        if out.startswith("refused"):
            parts = [x.strip() for x in out.split("|")]
            cell = "refused (default)" + (f"; {parts[1].split(':')[0]}: {parts[1].split(':')[-1].strip()}"
                                          if len(parts) > 1 else "")
        else:
            cell = out.split(";")[0]
        rows.append(f"| {c['case']} | {cell.replace('|', '/')} | {'; '.join(detail) or '-'} |")
        glance.append(f"  * **{c['case']}**: {cell}" + (f" (attempts: {out.split('attempts: ')[1]})"
                                                          if "attempts: " in out else ""))
    n_rep = sum(1 for c in rep["cases"] if (c.get("outcome") or "").startswith("provisionally_repaired"))
    n_ref = sum(1 for c in rep["cases"] if (c.get("outcome") or "").startswith("refused"))
    head = (f"* **Scripted demonstration** (pre-written proposals, NOT model output; every Phase 4.1 stage): "
            f"{n_rep}/{len(rep['cases'])} cases provisionally repaired, {n_ref} refused as required:")
    return [head, *glance], rows


def loceval() -> tuple[list[str], str]:
    rep = rj(R / "localization" / "localization_eval.json")
    if not rep:
        return ["Localization evaluation: not run."], "localization: not run"
    out = ["Per confirmed violation (every confirmed violation of every fixture):", "",
           "| mode | n | top-1 function | top-3 function | top-1 statement | top-3 statement |",
           "| --- | --- | --- | --- | --- | --- |"]
    for m, a in rep["per_violation"].items():
        out.append(f"| {m} | {a.get('n', 0)} | {a.get('top1_function_count', 0)}/{a.get('n', 0)} ({pct(a.get('top1_function'))}) | "
                   f"{a.get('top3_function_count', 0)}/{a.get('n', 0)} ({pct(a.get('top3_function'))}) | "
                   f"{a.get('top1_statement_count', 0)}/{a.get('n', 0)} ({pct(a.get('top1_statement'))}) | "
                   f"{a.get('top3_statement_count', 0)}/{a.get('n', 0)} ({pct(a.get('top3_statement'))}) |")
    out += ["", "Per fixture (its first confirmed violation, so every fixture weighs the same):", "",
            "| mode | fixtures | top-1 function | top-3 function | top-1 statement | top-3 statement |",
            "| --- | --- | --- | --- | --- | --- |"]
    for m, a in rep["per_fixture_first_violation"].items():
        out.append(f"| {m} | {a.get('n', 0)} | {pct(a.get('top1_function'))} | {pct(a.get('top3_function'))} | "
                   f"{pct(a.get('top1_statement'))} | {pct(a.get('top3_statement'))} |")
    out += ["", "| fixture | annotated lines | status | violations (template: static / counterexample / combined "
                "top-1 function, top-1 statement) |", "| --- | --- | --- | --- |"]
    for f in rep["fixtures"]:
        vs = []
        for v in f.get("violations") or []:
            ms = v.get("modes") or {}
            vs.append(f"{v.get('template')}: " + " / ".join(
                f"{'✓' if (ms.get(m) or {}).get('top1_function') else '✗'}{'✓' if (ms.get(m) or {}).get('top1_statement') else '✗'}"
                for m in ("static", "counterexample", "combined")))
        out.append(f"| {f['fixture']} | {f.get('annotation_lines')} | {f.get('status')} | {'; '.join(vs) or '-'} |")
    out += ["", "`combined_rerank` (SLM reranking) and the model-based comparison of no localization, static, "
                "counterexample, combined and combined-with-reranking repair: **NOT EXECUTED** (no user-selected model; "
                "see Task 5). The harness for that comparison is `scripts/phase41_real_ollama.py --ablation`, which "
                "runs every configuration with the same generator object, seed, attempt limit, inference deadline "
                "and validation, and never puts a reference patch in a prompt.",
            "", "Statement level for an insertion is scored against the vulnerable line *after* the insertion gap, "
                "which can be a block opener (e.g. `unchecked {` in LedgerVault) rather than the statement the "
                "localizer focuses on: statement-level numbers for insertions are conservative."]
    pv = rep["per_violation"]
    g = (f"* **Localization** (heuristic, {pv['combined'].get('n', 0)} confirmed violations on "
         f"{sum(1 for f in rep['fixtures'] if f.get('violations'))} fixtures with diff-derived annotations): "
         + "; ".join(f"{m} top-1/top-3 function {pct(pv[m].get('top1_function'))}/{pct(pv[m].get('top3_function'))}"
                     for m in ("static", "counterexample", "combined")))
    return out, g


def realslm() -> tuple[list[str], str]:
    st = rj(R / "real_ollama" / "status.json") or {"status": "NOT EXECUTED", "reason": "the driver was not run"}
    if st.get("status") != "EXECUTED":
        chk = st.get("server_check") or {}
        txt = [f"**Real-SLM evaluation: {st['status']}.** Reason: {st.get('reason')}.",
               "",
               f"* Server check ({st.get('checked_utc', '?')}): {chk.get('base_url', '?')} reachable = "
               f"{chk.get('reachable')}; error: {chk.get('error')}.",
               "* No Ollama binary or server exists in the build environment, and no model was selected by the user. "
               "Downloading the Ollama runtime was not attempted again: an earlier attempt was blocked by the "
               "environment's permission policy.",
               "* Consequently **no real-SLM repair-success metric exists**. The scripted demonstration "
               "(`results/phase4_1/scripted_demo/`) uses pre-written proposals and is never counted as SLM output, "
               "and the mock-server tests exercise plumbing only.",
               "",
               "How to execute it (on a machine with Ollama and an installed model you choose):",
               "",
               "```bash",
               "python scripts/phase41_real_ollama.py --model <installed-model> --base-url http://127.0.0.1:11434 --ablation",
               "```",
               "",
               "For each defect family (access control, accounting, arithmetic, multi-transaction state), the driver "
               "records under `results/phase4_1/real_ollama/`:",
               "",
               "* the exact model name, digest, details and options;",
               "* every prompt and raw response, and every structured-output and transport attempt;",
               "* runtimes, tokens, patches and every validation stage.",
               "",
               "It writes `summary.json` with metrics computed only from those real runs. With `--ablation` it also "
               "runs the five localization configurations under identical conditions. Without the server or the "
               "named model it records NOT EXECUTED and does nothing else. The integration test "
               "`test_real_ollama_model_produces_validated_candidates` runs when `patchwarden_OLLAMA_TEST_MODEL` names an installed "
               "model."]
        return txt, f"* **Real Ollama model: {st['status']}.** {st.get('reason')[0].upper() + st.get('reason')[1:]}."
    s = rj(R / "real_ollama" / "summary.json") or {}
    m = s.get("model") or {}
    txt = [f"**Executed** with `{m.get('name')}` (digest `{(m.get('digest') or '')[:16]}`, options "
           f"`{json.dumps(m.get('options'))}`).", "", "| family | final status | attempts |", "| --- | --- | --- |"]
    for f, v in (s.get("families") or {}).items():
        txt.append(f"| {f} | {v.get('final_status')} | " + "; ".join(
            f"{a['attempt']}: {a.get('status')}" + (f" @ {a['failed_stage']}" if a.get("failed_stage") else "")
            for a in v.get("attempts") or []) + " |")
    rs = s.get("real_slm_repair") or {}
    return txt, (f"* **Real Ollama model `{m.get('name')}`**: {rs.get('provisionally_repaired')}/{rs.get('tasks')} "
                 "provisionally repaired (real-model runs only).")


def tests_section() -> list[str]:
    out = []
    log = R / "pytest_full_run.log"
    if log.is_file():
        lines = [ln for ln in log.read_text().splitlines() if ln.strip()]
        summ = next((ln for ln in reversed(lines) if re.search(r"\d+ passed", ln)), "?")
        skips = [ln for ln in lines if ln.startswith("SKIPPED")]
        out += [f"* Full suite (`pytest -q -rs`, `results/phase4_1/pytest_full_run.log`): **{summ.strip('= ')}**."]
        out += [f"  * {s}" for s in skips]
    out += ["* Archive: `python scripts/phase41_archive.py build`, then `verify <empty dir>` (extracts the archive and "
            "checks every member's CRC; that every `results/` member of `patchwarden-phase4.zip` and "
            "`patchwarden-phase3_1.zip` is byte-identical; the rules hash of the archive source and of the frozen Phase 3.1 "
            "copy against the freeze record; and runs the unit, Phase 4 and Phase 4.1 unit tests from the copy), and "
            "`check`. The verification record, with the archive's sha256, is `results/phase4_1/zip_verification.json`. "
            "It is written after the build, so it is not inside the archive."]
    return out


LIMITS = """* **No real-SLM result.** Without a reachable Ollama server and a user-selected model, every model-dependent
  measurement is NOT EXECUTED:
  * real repairs per defect family;
  * SLM reranking;
  * the five-way localization comparison with a model.

  The implementation is in place and tested against a mock server.
* **Behaviour probes are concrete and few.** They comprise:
  * single deployer calls with benign arguments and boundary values;
  * hand-offs through variables that guard another function;
  * the property's own sequence with substituted callers and boundary inputs.

  They do not explore arbitrary multi-actor flows, struct/array parameters (reported unsupported), nested-mapping
  storage, or tokens held in other contracts. A PASS is not functional equivalence (Phase 5).
* **Legitimacy is not specified.** Authorized principals are:
  * the deployer, for single-call and hand-off probes;
  * for witness variants, callers the property itself excludes through a caller assumption (the owner, or the
    account itself). Variants excluded only by the adversary model (`caller != DEPLOYER`), by an argument or by the
    environment are not judged.

  Only a block by the patch's own check counts as a FAIL; any other difference is UNKNOWN for a human to judge.
  Some correct patches may therefore end inconclusive, and some narrowing outside the probes goes unseen.
* **Revert attribution is heuristic.** It uses revert messages, custom-error selectors, panic codes, call reach and a
  scan for message-less checks. An empty revert on a path with pre-existing message-less checks is reported as
  ambiguous (UNEXPECTED_REVERT), and modifier bodies are found by a regex.
* **The localization evaluation is small and self-authored.** It covers 10 development fixture pairs with one seeded
  defect each ({NOCONF}), so the numbers are descriptive. Annotations are mechanical diff locations; for insertions,
  statement-level hits are scored against the line after the gap.
* **The inference deadline is wall-clock and absolute.** Validation time between attempts also consumes it, so a
  long validation leaves less time for later model requests. This is by design, and is recorded per run.
* **Unchanged from Phase 4:** symbolic re-checks are bounded, regression tests are only as good as the task
  supplies, and all outcomes are provisional."""


def main() -> None:
    t = (ROOT / "scripts" / "phase41_docs_template.md").read_text()
    glance_demo, demo_table = demo_rows()
    loc, loc_glance = loceval()
    rs, rs_glance = realslm()
    glance = glance_demo + [loc_glance, rs_glance]
    tests = ["### Scripted demonstration (pre-written proposals, NOT model output)", "",
             "`results/phase4_1/scripted_demo/` (`examples/phase4_1/demo_cases.json`; Phase 4 cases plus "
             "`unrelated-revert` and `misplaced-guard-no-tests`), validated with every Phase 4.1 stage:", "",
             *demo_table, "", "### Test runs and archive", "", *tests_section()]
    lrep = rj(R / "localization" / "localization_eval.json") or {"fixtures": []}
    nc = [f["fixture"] for f in lrep["fixtures"] if f.get("status") != "evaluated"]
    noconf = ("with no confirmed violation in blind discovery, hence nothing to localize: " + ", ".join(nc)) if nc else \
        "every fixture had a confirmed violation"
    t = (t.replace("<!--GLANCE-->", "\n".join(glance)).replace("<!--REALSLM-->", "\n".join(rs))
         .replace("<!--LOCEVAL-->", "\n".join(loc)).replace("<!--TESTS-->", "\n".join(tests))
         .replace("<!--LIMITS-->", LIMITS.replace("{NOCONF}", noconf)))
    (ROOT / "docs" / "PHASE4_1.md").write_text(t)
    print("docs/PHASE4_1.md written")


if __name__ == "__main__":
    main()
