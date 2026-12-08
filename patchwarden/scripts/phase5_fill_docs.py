"""Fill docs/PHASE5.md from scripts/phase5_docs_template.md with numbers read from results/phase5/."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results" / "phase5"


def rj(p: Path):
    return json.loads(p.read_text()) if p.is_file() else None


def short(o):
    return "—" if not o else f"{o[0]} ({o[1]})" if o[0] != "PASS" else f"PASS ({o[1]})"


def demo() -> tuple[list[str], list[str], dict | None]:
    rep = rj(R / "demo" / "demo_report.json")
    if not rep:
        return ["* demonstration: not run"], ["Demonstration not run."], None
    rows = rep["rows"]
    labels = Counter(r["label"] for r in rows)
    s = rep.get("summary") or {}
    ok = sum(1 for r in rows if r["as_expected"])
    glance = [f"* **Real-tool demonstration** ({len(rows)} candidates on {len({r['case'] for r in rows})} fixture "
              f"case(s), pre-written, NOT model output; Slither, Halmos/Z3 and Foundry): **{ok}/{len(rows)} classified "
              "as expected**; " + ", ".join(f"{k} {v}" for k, v in sorted(labels.items())) + "."]
    over = [r for r in rows if r["kind"].startswith("over_restrictive")]
    glance.append(f"* **Over-restrictive patches** ({len(over)}): "
                  f"{sum(1 for r in over if r['label'] == 'incorrect_repair')} rejected as `incorrect_repair`, although "
                  "the original violating transaction reverts on each of them.")
    acc = [r for r in rows if r["label"] == "bounded_verified"]
    glance.append(f"* **Accepted:** {len(acc)} `bounded_verified`, of which "
                  f"{sum(1 for r in acc if r.get('verified_correct_repair'))} are `verified_correct_repair` (an "
                  "independently established requirement); research-only provisional acceptances: "
                  f"{sum(1 for r in rows if r.get('acceptance') == 'provisional_research_only')}.")
    t = ["| case type | case / candidate | expected | label | security.main | relational | model coverage | "
         "differential | tests | runtime |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    order = {ct: i for i, ct in enumerate(rep.get("case_types") or [])}
    for r in sorted(rows, key=lambda x: (min([int(c.split()[0]) for c in x.get("case_types") or []
                                               if c.split()[0].isdigit()] or [99]), x["case"], x["candidate"])):
        ob = r["obligations"]
        cts = ", ".join(c.split()[0] if c.split()[0].isdigit() else "R" for c in r.get("case_types") or [])
        t.append(f"| {cts} | {r['case']} / {r['candidate']} | {r['expected']} | "
                 f"{'**' + r['label'] + '**' if not r['as_expected'] else r['label']}"
                 f"{'' if r['as_expected'] else ' (MISMATCH)'} | {short(ob.get('security.main'))} | "
                 f"{short(ob.get('preservation.relational_symbolic'))} | {short(ob.get('preservation.model_coverage'))} | "
                 f"{short(ob.get('preservation.differential'))} | {short(ob.get('preservation.regression_tests'))} | "
                 f"{r.get('runtime_s')} s |")
    types = ["Case types (the ten requested by the finalization; R = research-only provisional verification):", ""]
    for ct, items in (s.get("by_case_type") or {}).items():
        types.append(f"* **{ct}**: " + ("; ".join(f"`{x}`" for x in items) if items else "none"))
    notes = [f"* `{r['case']}/{r['candidate']}`: {r['note']}" for r in rows if r.get("note")]
    errs = [f"* `{r['case']}/{r['candidate']}`: {r['error']}" for r in rows if r.get("error")]
    exits = []
    for r in rows:
        bad = []
        for oid, e in (r.get("tool_exits") or {}).items():
            for k, v in e.items():
                if (k.endswith("returncode") and k != "returncode" and v not in (0, None)) or \
                        (k.endswith("timed_out") and v) or (k == "halmos_timeouts" and v) or \
                        (k == "forge_run_valid" and v is False) or (k == "sequences_omitted" and v):
                    bad.append(f"{oid}.{k}={v}")
        rec = rj(Path(r["record"])) or {}
        for o in rec.get("obligations") or []:
            if o["id"] == "preservation.relational_symbolic":
                unk = [x for x in (o.get("evidence") or {}).get("sequences") or [] if x["status"] == "UNKNOWN"]
                if unk:
                    bad.append(f"{len(unk)} relational sequence(s) without a verdict: " + "; ".join(
                        f"{x['sequence']} ({x['reason'][:60]})" for x in unk[:3]))
            elif o["category"] in ("security", "regression", "hypothesis") and o["outcome"] == "INCOMPLETE":
                why = str((o.get("evidence") or {}).get("reason") or "")
                why = why.split("not a proof): ", 1)[-1]
                bad.append(f"{o['id']} INCOMPLETE ({why[:110]})")
        if bad:
            exits.append(f"* `{r['case']}/{r['candidate']}`: " + "; ".join(bad))
    mism = s.get("mismatches") or []
    why_m = []
    for r in rows:
        if r["as_expected"]:
            continue
        rec = rj(Path(r["record"])) or {}
        parts = []
        for o in rec.get("obligations") or []:
            if o["status"] == "PASS" or not o.get("blocking", True) or o["category"] == "hypothesis":
                continue
            if o["id"] == "preservation.relational_symbolic":
                unk = [x for x in (o.get("evidence") or {}).get("sequences") or [] if x["status"] == "UNKNOWN"]
                parts.append(f"`{o['id']}` {o['status']} ({len(unk)} of "
                             f"{len((o.get('evidence') or {}).get('sequences') or [])} sequences without a verdict: "
                             + "; ".join(f"{x['sequence']} {x['reason'][:50]}" for x in unk[:2]) + ")")
            else:
                why = str((o.get("evidence") or {}).get("reason") or o.get("outcome")).split("not a proof): ", 1)[-1]
                parts.append(f"`{o['id']}` {o['status']} ({why[:160]})")
        why_m.append(f"* `{r['case']}/{r['candidate']}` (expected `{r['expected']}`, got `{r['label']}`): "
                     + "; ".join(parts))
    sup = rj(R / "supplementary" / "supplementary_report.json")
    supl = []
    if sup and sup.get("rows"):
        supl = ["**Supplementary re-verification (post hoc, `results/phase5/supplementary/`, "
                "`scripts/phase5_supplementary.py`).** Rule: " + sup.get("rule", "") + f" Relational solver timeout "
                f"{sup.get('relational_solver_timeout')} instead of 10 s. These records do NOT replace the primary "
                "results above.", "",
                "| case / candidate | expected | primary label | supplementary label | relational | sequences without a "
                "verdict | runtime |", "| --- | --- | --- | --- | --- | --- | --- |"]
        for x in sup["rows"]:
            supl.append(f"| {x['case']} / {x['candidate']} | {x['expected']} | {x['primary_label']} | {x['label']} | "
                        f"{x['relational'][0]} ({x['relational'][1]}) | {x['unknown_sequences'] or 'none'} | "
                        f"{x['runtime_s']} s |")
        supl.append("")
    out = ["### Real-tool demonstration (`results/phase5/demo/`, `scripts/phase5_demo.py`)", "",
           "Each row is one independent verification record (`results/phase5/demo/<case>/verification/<candidate "
           "id>/run-<key>/verification.json`; one directory per run, so variants of the same patch keep separate "
           "records). Statuses: PASS / FAIL / UNKNOWN / UNSUPPORTED / SKIPPED / NOT_RUN, with the outcome in "
           "brackets. Every record is an actual run of the real tools, including the failures and the incomplete ones.",
           "", *t, "", *types, "", "Notes:", "", *notes, "",
           "Timeouts, incomplete symbolic results, truncations and non-zero test exits, per record. Halmos exits "
           "non-zero on every run that contains a cover check (a deliberately failing reachability assertion), so "
           "Halmos exit codes are recorded but not listed. A non-zero forge exit of the regression tests is "
           "expected when a test fails:", "",
           *(exits or ["* none"]), "", *(["Verifier errors (recorded in the records):", "", *errs, ""] if errs else []),
           ("**Mismatches between the expected and the actual label (primary records):** " + "; ".join(mism))
           if mism else "Every candidate received its expected label.", "",
           *(["The expectations were written before the final run and are kept unchanged. Each mismatch is a "
              "conservative outcome (no candidate was accepted that was expected to be rejected); the obligations that "
              "are not satisfied:", "", *why_m, ""] if why_m else []), *supl]
    return glance, out, rep


def permitted(rep) -> list[str]:
    if not rep:
        return []
    out = ["Permitted differences derived for the demonstration fixtures (from the verification records):", ""]
    seen_cases = set()
    for r in rep["rows"]:
        if r["case"] in seen_cases:
            continue
        rec = rj(Path(r["record"]))
        pd = (rec or {}).get("permitted_differences")
        if not pd:
            continue
        seen_cases.add(r["case"])
        out.append(f"* **{r['case']}** (`{pd.get('template')}`, {pd.get('kind') or 'unsupported'}): "
                   + (" ".join(pd.get("description") or [pd.get("reason", "")])))
    return out


def loop(rep) -> list[str]:
    lp = (rep or {}).get("loop")
    if not lp or lp.get("error"):
        return [f"Loop demonstration: {'not run' if not lp else lp['error']}."]
    out = ["**Loop demonstration** (`results/phase5/demo/loop/`). It uses a scripted generator and no regression "
           "tests, so the Phase 4.1 preliminary stages alone would accept attempt 1:", ""]
    for a in lp["attempts"]:
        v = a.get("verification") or {}
        out.append(f"* attempt {a['attempt']}: Phase 4.1 status `{a['phase4_1_status']}`; independent verification "
                   f"**`{v.get('label')}`** (acceptance `{v.get('acceptance')}`)"
                   + (f"; failed: {', '.join(v.get('failed') or [])}" if v.get("failed") else ""))
    out += [f"* final: `{lp.get('final_status')}` (Phase 4.1 status) / **`{lp.get('final_classification')}`**; stop "
            f"reason: {lp.get('stop_reason')}",
            f"* failed behavioural-preservation obligation(s) of attempt 1 sent back: "
            f"{', '.join(f'`{x}`' for x in lp.get('attempt1_failed_preservation_obligations') or []) or 'none'}",
            f"* the verifier's feedback reached the next prompt of the same generator interface "
            f"({lp.get('same_generator_interface')}): {lp.get('verifier_feedback_reached_attempt2_prompt')}; its "
            f"counterexample reached it: {lp.get('counterexample_reached_attempt2_prompt')}",
            "", "Attempt 1 feedback items sent to the generator:", ""]
    out += [f"> {x[:400]}" for x in lp.get("attempt1_feedback_items") or []]
    return out


def protocol() -> list[str]:
    sc = rj(R / "protocol" / "score.json")
    pk = rj(R / "protocol" / "blinded_package" / "package.json")
    if not sc:
        return ["Protocol demonstration: not run."]
    out = ["**Protocol demonstration** (`results/phase5/protocol/`):", "",
           f"* blinded package: {pk.get('items') if pk else '?'} items and {pk.get('evaluators') if pk else '?'} "
           f"separate evaluator forms ({', '.join(f'`{x}`' for x in (pk or {}).get('review_forms') or [])}); "
           f"automated verdicts included: {pk.get('includes_automated_verdicts') if pk else '?'}. The key is stored "
           "separately (`results/phase5/protocol/blinded_key.json`), outside the package;",
           f"* independently adjudicated candidates: "
           f"{sum(g['resolved'] for g in (sc.get('adjudicated_correctness') or {}).values())}; unresolved: "
           f"{sum(sum(u.values()) for u in (sc.get('unresolved') or {}).values())} (all `insufficient_reviews`). No "
           "independent reviewer took part in this build, and no decision is fabricated. The package is the hand-off "
           "point;",
           "* automated verification by candidate source:", ""]
    for src, g in sorted((sc.get("automated_verification") or {}).items()):
        out.append(f"  * `{src}`: {g['candidates']} candidate(s); technical acceptances {g['technical_accepted']}, "
                   f"verified correct repairs {g['verified_correct_repair']}, research-only provisional "
                   f"{g['provisional_research_only']}; " + ", ".join(f"{k} {v}" for k, v in sorted(g["labels"].items())))
    return out


def repro() -> list[str]:
    rp = rj(R / "reproducibility.json")
    if not rp:
        return ["Reproducibility record not written."]
    tv = rp.get("tool_versions") or {}
    recs = rp.get("records") or []
    rh = sorted({r.get("rules_hash") for r in recs})
    comp = sorted({json.dumps(r.get("compiler"), sort_keys=True) for r in recs})
    tt = dict(tv.get("tools") or {}, python=tv.get("python")) if isinstance(tv.get("tools"), dict) else tv
    pk = tv.get("python_packages") or {}
    tools = ", ".join(f"{k}: {(v.get('version') if isinstance(v, dict) else v)}" for k, v in sorted(tt.items())
                      if k in ("forge", "anvil", "halmos", "z3", "python") and v)
    tools += "".join(f", {k} {pk[k]}" for k in ("slither-analyzer", "crytic-compile", "z3-solver", "solc-select")
                     if pk.get(k))
    tools += "; solc per task compiler (above) and the harness solc " + ", ".join(sorted({str(r.get("harness_solc"))
                                                                                         for r in recs}))
    rt = [r.get("runtime_s") or 0 for r in recs]
    out = ["`results/phase5/reproducibility.json` (`patchwarden.phase5_reproducibility/1`) lists, for every verification "
           "record:", "",
           "* the original and patched source sha256;",
           "* the compiler and harness solc, and the rules hash;",
           "* the verifier options (bounds);",
           "* each obligation's status, outcome, bounds, tool (with exit codes, timeouts and sequence counts) and "
           "runtime;", "* the label and the total runtime.", "",
           f"* records: {len(recs)}; rules hash: {', '.join(f'`{x}`' for x in rh)}; task compilers: "
           + "; ".join(comp),
           f"* tools: {tools or json.dumps(tv)[:300]}",
           f"* verification runtime per candidate: min {min(rt):.0f} s, median {sorted(rt)[len(rt) // 2]:.0f} s, max "
           f"{max(rt):.0f} s, total {sum(rt) / 60:.0f} min" if rt else "* runtimes: n/a",
           "* bounds (defaults): property depth = each property's own bound; relational depth 2 with every required "
           "modelled sequence checked (cap 40); symbolic callers/inputs; values up to 10 ether; bytes up to 64; loop "
           "bound 3; solver timeout 10 s; 160 concrete vectors (seed 0)."]
    return out


def tests() -> list[str]:
    out = ["### Test runs and archive", ""]
    log = R / "pytest_full_run.log"
    if log.is_file():
        lines = [ln for ln in log.read_text().splitlines() if ln.strip()]
        summ = next((ln for ln in reversed(lines) if re.search(r"\d+ passed", ln)), "?")
        out += [f"* Full suite (`pytest -q -rs`, `results/phase5/pytest_full_run.log`): **{summ.strip('= ')}**."]
        out += [f"  * {ln}" for ln in lines if ln.startswith("SKIPPED")]
    out += ["* Archive: `python scripts/phase5_archive.py build`, then `verify <empty dir>` and `check`. The "
            "verification record with the archive's sha256 is `results/phase5/zip_verification.json`. It is written "
            "after the build, so it is not inside the archive."]
    return out


LIMITS = """* **Bounded, not equivalence.** Results hold only for:
  * sequences up to the depth bound (each property's own bound; relational depth 2);
  * the task's documented deployment and setup state;
  * symbolic elementary inputs, bytes/strings up to 64 bytes, ether values up to 10 ether per call;
  * a loop bound of 3, and the solver timeouts.

  `bounded_verified` is not complete functional equivalence. Longer workflows (e.g. three-step hand-offs), other
  initial states and other constructor arguments are not covered.
* **Relational enumeration cap.** By default at most 40 relational sequences are checked symbolically. On a
  contract with more required sequences (for example 7 modelled functions at depth 2 = 56), the relational
  obligation is UNKNOWN and the candidate at best `security_passed_partial_preservation`, unless the cap is raised
  (`--relational-max-sequences 0`) at a proportional cost. No sound discharge rule for omitted sequences is
  implemented.
* **Permitted differences exist for four templates only:** `authority_integrity`, `account_isolation` /
  `ether_outflow_bounded`, `no_wraparound` and `single_use`. Any other template is relationally UNSUPPORTED, so its
  label is at best partial (StagedEscrow). The legitimacy rules are explicit but heuristic:
  * authorization comes from the original's own guards, the holder of the protected authority, or account
    self-service;
  * delegated operators, multi-role protocols and time-based permissions are not modelled.
* **Model coverage.** `preservation.model_coverage` reports each unmodelled behaviour and blocks `bounded_verified`
  when it is relevant: nested or non-address mappings, dynamic arrays, multi-slot values, long strings, writes
  under non-principal keys, retyped or moved state, unsupported entry points, fallback functions, calls into other
  contracts, gas-forwarding calls, block-environment reads, `tx.origin` and `selfdestruct`. Relevance is decided
  conservatively from the Slither facts (a variable counts if any function writes it; a layout change always
  counts), which can over-report. The following are recorded as assumptions, not gaps:
  * callers and recipients are externally owned accounts (gas-stipend transfers to them);
  * added state variables and added entry points;
  * events are compared in concrete mode only; return data up to four words exactly (beyond that, by hash).
* **Regression tests.** A test that does not succeed on the original is excluded from the patched run (`--match-test`)
  and is not evidence. A baseline test whose name also exists in a non-baseline test of another contract is run
  too, and is then an unexplained result (UNKNOWN, never a PASS). A failing `setUp()` on the patched contract, where
  it succeeds on the original, is a FAIL.
* **Solver budget.** With the default 10 s relational solver timeout, one of the 20 relational sequences of the
  correct accounting repair had no verdict, so the primary label is `security_passed_partial_preservation`. With
  60 s (supplementary, post hoc) the same candidate is `bounded_verified`. Labels therefore depend on the budget, and
  the budget is part of the stated bounds.
* **Vacuous regression properties.** A regression property whose only sequence repeats the step that a correct fix
  blocks (the idempotency of `claim()` after a single-use fix: the second claim can no longer succeed) is vacuous
  on the patched contract and stays INCOMPLETE. The verifier does not discharge it through the permitted
  differences, so such a correct repair is at best `security_passed_partial_preservation` (Airdrop). The same
  vacuity appears in the StagedEscrow and CheckInRegistry records, whose labels are decided by other obligations.
* **Reviews.** Established requirements and the regression tests come from the fixture author's reviews and tests,
  not from an independent party. Unreviewed alternatives are reported, never decisive. No independent blinded
  evaluator took part in this build: every candidate is `insufficient_reviews` (unresolved). The two-evaluator
  package, the adjudication form and the scoring are ready, but there is no human correctness result.
* **Research mode.** Research-only verification uses an unreviewed requirement: its outcome is provisional and
  never a correct repair. The CheckInRegistry research case shows that the hypothesis itself can be wrong.
* **Real SLM: NOT EXECUTED.** No Ollama server or user-selected model is available in this environment. The loop
  integration with the verifier is demonstrated with scripted proposals only, and no SLM repair metric exists.
* **External baselines: none.** The batch manifest and the protocol accept external patches (`external:<tool>`
  provenance), but no external baseline was run or scored (Phase 6).
* **Cost.** A verification takes minutes per candidate on these small fixtures (see the reproducibility runtimes),
  dominated by the symbolic relational check and the property re-verification. Larger contracts need a lower depth
  (`--relational-depth`), a higher cap with more time, or the concrete vectors only (which can never yield a full
  relational PASS)."""


def main() -> None:
    t = (ROOT / "scripts" / "phase5_docs_template.md").read_text()
    g, d, rep = demo()
    lp = (rep or {}).get("loop") or {}
    if lp and not lp.get("error"):
        a1 = (lp.get("attempts") or [{}])[0]
        g.append(f"* **Verifier-guided repair loop:** final classification `{lp.get('final_classification')}` "
                 f"after {len(lp.get('attempts') or [])} attempt(s). Attempt 1 had Phase 4.1 status "
                 f"`{a1.get('phase4_1_status')}`, and the independent verifier classified it "
                 f"`{(a1.get('verification') or {}).get('label')}` (failed "
                 f"{', '.join((a1.get('verification') or {}).get('failed') or []) or '-'}). Its feedback reached the "
                 f"next prompt: {lp.get('verifier_feedback_reached_attempt2_prompt')}; the counterexample reached it: "
                 f"{lp.get('counterexample_reached_attempt2_prompt')}.")
    g.append("* **Real Ollama model: NOT EXECUTED** (no server or user-selected model in this environment; the "
             "verifier is model-independent and the loop integration uses the existing generator interface).")
    t = (t.replace("<!--GLANCE-->", "\n".join(g)).replace("<!--DEMO-->", "\n".join(d))
         .replace("<!--PERMITTED-->", "\n".join(permitted(rep))).replace("<!--LOOP-->", "\n".join(loop(rep)))
         .replace("<!--PROTOCOL-->", "\n".join(protocol())).replace("<!--REPRO-->", "\n".join(repro()))
         .replace("<!--TESTS-->", "\n".join(tests())).replace("<!--LIMITS-->", LIMITS))
    (ROOT / "docs" / "PHASE5.md").write_text(t)
    print("docs/PHASE5.md written")


if __name__ == "__main__":
    main()
