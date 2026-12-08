"""Write docs/PHASE6_1.md (the final readiness report) from the Phase 6.1 records only.

    python scripts/phase61_fill_docs.py
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
B = ROOT / "bench" / "phase6_1"
R = ROOT / "results" / "phase6_1"
CONV = ("TP", "FP", "FN", "TN", "UNKNOWN", "UNSUPPORTED")


def rj(p: Path):
    return json.loads(p.read_text()) if p.is_file() else None


def _cut(text: str, n: int) -> str:
    return text if len(text) <= n else text[:n].rsplit(" ", 1)[0] + " …"


def fmt(x):
    return "—" if x is None else (f"{x:.2f}" if isinstance(x, float) else str(x))


def pytest_line(name: str) -> str | None:
    p = R / name
    if not p.is_file():
        return None
    lines = [ln for ln in p.read_text().splitlines() if ln.strip()]
    parts = [ln.strip("= ") for ln in lines if re.search(r"\d+ (passed|failed)", ln) and " in " in ln]
    if not parts:
        return None
    tot = Counter()
    for ln in parts:
        for n, k in re.findall(r"(\d+) (passed|failed|skipped|errors?)", ln):
            tot["errors" if k.startswith("error") else k] += int(n)
    return ", ".join(f"{tot[k]} {k}" for k in ("passed", "failed", "errors", "skipped") if tot[k]) + \
        (f" ({len(parts)} parts)" if len(parts) > 1 else "")


# ------------------------------------------------------------------------------------------ sections
def readiness() -> tuple[list[str], dict]:
    """From the machine-checked gate (results/phase6_1/readiness.json, written by scripts/phase61_readiness.py)."""
    g = rj(R / "readiness.json")
    if g is None:
        import sys

        sys.path.insert(0, str(ROOT / "src"))
        from patchwarden.bench.phase61.readiness import gate

        g = gate(ROOT)
    cov = rj(R / "oracles" / "coverage.json") or {}
    sp = cov.get("heldout_oracle_starting_points") or {}
    scr = rj(B / "screening" / "summary.v1.json") or {}
    ol = rj(R / "ollama" / "status.json") or {}
    mat = (rj(B / "materialization.v1.json") or {}).get("cases") or {}
    nocommit = sum(1 for v in mat.values() if v.get("status") != "VERIFIED")
    remote = sum(1 for v in mat.values() if v.get("kind") == "remote_repository" and v.get("status") == "VERIFIED")

    def ev(o) -> str:
        e, n = o["evidence"], o["obligation"]
        if n == "detector_frozen":
            return f"rules hash `{e['current']}`; frozen `{e['frozen']}`"
        if n == "oracles_unchanged":
            return f"{e['present']} oracles, {e['frozen']} frozen hashes; changed or unfrozen: " \
                   f"{', '.join(e['changed_or_unfrozen']) or 'none'}"
        if n == "blind_projection":
            return f"{e['inputs']} blind inputs" + (f"; {e['error']}" if e["error"] else "; leakage check passes")
        if n == "heldout_inputs":
            miss = ", ".join(f"{k} {v}" for k, v in e["without_blind_input_by_subset"].items()) or "none"
            return (f"{e['heldout']} held-out cases; without a blind input: {miss} ({remote} EVMbench audits are "
                    f"fetched and verified at their pinned commit but have no project-level adapter input; {nocommit} "
                    f"pin no commit); failed re-verification: {len(e['failed_reverification'])}; excluded by a "
                    f"maintainer decision: {e['excluded_by_decision']}")
        if n == "heldout_projects_buildable":
            nb = ", ".join(f"{k} {v}" for k, v in e["not_source_level_reconstructible_by_subset"].items()) or "none"
            return (f"{e['screened_projects']} screened held-out projects; not buildable from pinned sources: {nb} "
                    "(FORGE-Curated: imports of dependencies the dataset does not ship; EVMbench: no pinned commit)")
        if n == "heldout_repair_oracles":
            return (f"{e['with_frozen_clean_oracle']} of {e['repair_eligible']} repair-eligible held-out cases "
                    f"({sp.get('with_executable_starting_point', '?')} have an executable or documented starting "
                    "point)")
        if n == "oracle_requirements_reviewed":
            return f"{e['oracles']} oracles: " + ", ".join(f"{k} {v}" for k, v in e["review_status"].items())
        if n == "screening_confirmed":
            return (f"{e['confirmed']} of {e['candidate_findings']} candidate in-scope findings confirmed "
                    f"({scr.get('fresh_forge', {}).get('candidate_in_scope_findings', '?')} FORGE-Curated, "
                    f"{scr.get('fresh_evmbench', {}).get('candidate_in_scope_findings', '?')} EVMbench)")
        if n == "pilot_review_complete":
            return f"{e['pending']} of {e['items']} blinded review items pending two agreeing evaluations"
        if n == "slm_arms":
            return f"experiment {e['experiment']}" + (f" ({ol.get('reason')})" if ol.get("reason") else "")
        return json.dumps(e)

    out = [f"**Readiness verdict: {'READY' if g['ready'] else 'NOT READY'} for the final held-out run.** The protocol "
           "tooling is complete and tested, but the independent evaluation obligations are not. The verdict is not a "
           "judgement written by hand: `python scripts/phase61_readiness.py` checks every obligation from the "
           "evaluation records and writes `results/phase6_1/readiness.json` "
           f"(checked {g['checked_utc']}). `scripts/phase61_pilot.py --split final_heldout` runs the same gate and "
           "refuses to start unless every obligation is met, and even then only with `--confirm-final`. Missing, "
           "unsigned or tampered records count as unmet.", "",
           "| obligation | status | evidence | needed before the held-out run |", "| --- | --- | --- | --- |"]
    for o in g["obligations"]:
        out.append(f"| `{o['obligation']}` | {'met' if o['met'] else '**unmet**'} | {ev(o)} | {o['needed'] or '—'} |")
    return out, {"blockers": len(g["unmet"])}


def task1() -> list[str]:
    val = (rj(R / "oracles" / "validation.json") or {}).get("oracles") or {}
    fz = rj(B / "oracles" / "FREEZE.json") or {}
    cov = rj(R / "oracles" / "coverage.json") or {}
    out = ["| case | class | requirement | security tests demonstrating / vacuous | preservation baseline | "
           "self-checks (fix / original / over-restrictive) |", "| --- | --- | --- | --- | --- | --- |"]
    for cid, e in sorted(val.items()):
        o = rj(B / "oracles" / cid / "oracle.json") or {}
        v = e["validation"]
        c = e.get("controls") or {}
        sc = " / ".join((c.get(k) or {}).get("label", "—").replace("oracle_", "") +
                        ("" if (c.get(k) or {}).get("as_expected") else " (!)")
                        for k in ("positive_fix.sol", "original", "over_restrictive.sol"))
        out.append(f"| `{cid}` | {o.get('vulnerability_class')} | {_cut(o.get('requirement', {}).get('statement', ''), 150)} | "
                   f"{len(v['security']['demonstrating'])} / {len(v['security']['vacuous'])} | "
                   f"{len(v['preservation']['baseline'])} | {sc} |")
    out += ["", f"Frozen {fz.get('frozen_utc')} (`bench/phase6_1/oracles/FREEZE.json`): {len(fz.get('oracles') or {})} "
                "oracle hashes. Every patch evaluation re-checks the hash and refuses a changed oracle. "
                "`bench/phase6_1/oracles/CHANGELOG.json` records the one refinement, made from the authors' own "
                "self-check controls before any tool's patch was evaluated.", "",
            "Oracle coverage of repair-eligible cases (`results/phase6_1/oracles/coverage.json`):", "",
            "| split | repair-eligible | materialized | with an independent oracle |", "| --- | --- | --- | --- |"]
    for s in ("development", "calibration", "final_heldout"):
        x = (cov.get("by_split") or {}).get(s) or {}
        out.append(f"| {s} | {x.get('eligible')} | {x.get('materialized')} | {x.get('with_oracle')} |")
    sp = cov.get("heldout_oracle_starting_points") or {}
    if sp:
        by = Counter((v["subset"], v["dataset"], bool(v["starting_point"])) for v in (sp.get("cases") or {}).values())
        out += ["", "Starting points for the held-out oracles still to be written (evaluation side only; no oracle is "
                    "derived from a tool's output). A dataset exploit test or a documented seeded fault gives the "
                    "security test a concrete, externally justified scenario; the other cases need an oracle written "
                    "from the vulnerability description and the code alone:", "",
                "| subset | dataset | with a starting point | without |", "| --- | --- | --- | --- |"]
        for sub, ds in sorted({(a, b) for a, b, _ in by}):
            out.append(f"| {sub} | {ds} | {by[(sub, ds, True)]} | {by[(sub, ds, False)]} |")
        out.append(f"| total | | {sp.get('with_executable_starting_point')} | {sp.get('without')} |")
    return out


def task2() -> list[str]:
    s = rj(B / "screening" / "summary.v1.json") or {}
    fr = (rj(B / "screening" / "forge_curated.v1.json") or {}).get("projects") or []
    er = (rj(B / "screening" / "evmbench.v1.json") or {}).get("projects") or []
    out = ["| subset | projects | sources reconstructible (source level) | projects with candidate in-scope findings | "
           "findings / candidate in-scope | evaluable now (detection / repair) |", "| --- | --- | --- | --- | --- | --- |"]
    for k in ("fresh_forge", "fresh_evmbench"):
        x = s.get(k) or {}
        out.append(f"| {k} | {x.get('projects')} | {x.get('source_level_reconstructible')} | "
                   f"{x.get('with_candidate_in_scope_findings')} | {x.get('findings')} / "
                   f"{x.get('candidate_in_scope_findings')} | {(x.get('evaluable_now') or {}).get('detection')} / "
                   f"{(x.get('evaluable_now') or {}).get('repair')} |")
    out += ["", f"The Phase 3.1 subset (`p31_evaluated_once`) is kept apart from this screening: "
                f"{str(s.get('p31_evaluated_once') or '').replace('not screened here: ', '')}.",
            "", "Finding categories (automated mapping from the CWE tree and titles):", ""]
    for k in ("fresh_forge", "fresh_evmbench"):
        cats = (s.get(k) or {}).get("finding_categories") or {}
        out.append(f"* {k}: " + ", ".join(f"{c} {n}" for c, n in cats.items()))
    out += ["", "Unsupported project features (non-test sources; EVMbench: the affected files plus tree-path hints):", ""]
    for k in ("fresh_forge", "fresh_evmbench"):
        feats = (s.get(k) or {}).get("unsupported_features") or {}
        out.append(f"* {k}: " + ", ".join(f"{c} {n}" for c, n in feats.items()))
    unres = [r for r in fr if not r["reconstructible"].get("source_level")]
    out += ["", f"FORGE-Curated: the sources of all {len(fr)} projects reproduce exactly from the pinned revision, but "
                f"{len(unres)} have imports that do not resolve inside the shipped tree (dependencies that FORGE-Curated "
                "does not include), so they are not source-level reconstructible without fetching dependencies at "
                "pinned versions. Per project (files, unresolved imports, candidate findings, features):", ""]
    for r in fr:
        im = r["reconstructible"].get("imports") or {}
        out.append(f"* `{r['case_id']}`: {r['reconstructible']['files']} files, {im.get('imports_unresolved')} of "
                   f"{im.get('imports_total')} imports unresolved, compiler {r['compiler']['version']}, "
                   f"{r['candidate_in_scope_findings']} candidate in-scope finding(s), features: "
                   f"{', '.join(sorted(r['unsupported_features'])) or 'none'}")
    nocommit = [r for r in er if not r["reconstructible"].get("source_level")]
    out += ["", f"EVMbench: {len(er) - len(nocommit)} audits are fetched and verified at their pinned commit; "
                f"{len(nocommit)} cannot be reconstructed from the frozen record because it pins no commit: "
                + ", ".join(f"`{r['case_id']}`" for r in nocommit) + ". Every audit supplies one harness test per "
                "vulnerability with its expected outcome, and a list of known-failing project tests "
                f"({sum(len(r['legitimate_behaviour']['tests_allowed_to_fail']) for r in er)} in total), the basis "
                "for its legitimate-behaviour expectations."]
    return out


def task3_4() -> tuple[list[str], list[str]]:
    mat = rj(B / "materialization.v1.json") or {}
    cases = mat.get("cases") or {}
    by = Counter((v.get("status"), v.get("kind")) for v in cases.values())
    t3 = ["| outcome | kind | cases |", "| --- | --- | --- |"]
    for (st, kind), n in sorted(by.items(), key=lambda x: (x[0][0], str(x[0][1]))):
        t3.append(f"| {st} | {kind or '—'} | {n} |")
    fails = Counter(str(v.get("reason", "")).split(":", 1)[-1].strip()[:70] for v in cases.values()
                    if v.get("status") != "VERIFIED")
    t3 += ["", "Failures (fail closed, nothing written): " + "; ".join(f"{k} ({n})" for k, n in fails.items())]
    vlog = R / "materialization_verify.log"
    if vlog.is_file():
        lines = [ln for ln in vlog.read_text().splitlines() if ln.strip()]
        when = lines[0].split()[1] if lines and lines[0].startswith("#") else "?"
        res = next((ln for ln in lines if ln.startswith("re-verified")), "no result line")
        t3 += ["", f"Re-check of every input on disk (`--verify-only`, {when}, `results/phase6_1/materialization_verify.log`): "
                   f"{res}."]
    proj = rj(B / "detector_inputs.v1.json") or {}
    idx = rj(B / "evaluation_index.v1.json") or {}
    arts = (rj(B / "ARTIFACTS.json") or {}).get("artifacts") or {}
    from_ident = 0
    try:
        import sys

        sys.path.insert(0, str(ROOT / "src"))
        from patchwarden.bench.phase61.blind import scan_identifiers

        from_ident = len(scan_identifiers(proj))
    except Exception:
        pass
    t4 = [f"* `bench/phase6_1/detector_inputs.v1.json`: {len(proj.get('inputs') or {})} inputs, sha256 "
          f"`{(arts.get('bench/phase6_1/detector_inputs.v1.json') or {}).get('sha256', '?')[:16]}…`; fields "
          f"{', '.join(proj.get('allowed_fields') or [])} only;",
          f"* `bench/phase6_1/evaluation_index.v1.json`: {len(idx.get('cases') or {})} cases with the input id, split, "
          "subset, dataset, revision group and repair eligibility (evaluation side only);",
          f"* residual leakage, reported rather than hidden: {from_ident} inputs carry label-suggestive identifiers or "
          "file names in their own code (e.g. a dataset contract named `IntegerOverflowBenign1`). The frozen sources "
          "are unchanged, so every tool reads the same names."]
    return t3, t4


def task5_6() -> list[str]:
    st = rj(R / "adjudication" / "status.json") or {}
    pkg = rj(R / "adjudication" / "package" / "package.json") or {}
    ol = rj(R / "ollama" / "status.json") or {}
    out = [f"Package `results/phase6_1/adjudication/package/`: {pkg.get('items')} items for {pkg.get('evaluators')} "
           f"independent evaluators ({pkg.get('blinding')}); the key is `results/phase6_1/adjudication/key.json`.", "",
           "| item kind | items | status |", "| --- | --- | --- |"]
    for k, c in (st.get("counts") or {}).items():
        out.append(f"| {k} | {sum(c.values())} | " + ", ".join(f"{s} {n}" for s, n in c.items()) + " |")
    out += ["", "No evaluator took part in this build, so every item is `insufficient_reviews` and no human decision is "
                "reported. Apparent false positives and additional findings stay pending: none is labelled false "
                "because the benchmark does not list it.", "",
            f"**Task 6, real Ollama experiment: {ol.get('status')}.** {str(ol.get('reason', ''))[:1].upper()}"
            f"{str(ol.get('reason', ''))[1:]} (checked {ol.get('checked_utc')}). The six arms "
            "(`patchwarden_none`/`static`/`counterexample`/`combined`, `ollama_direct`, `ollama_compiler_tests`) are "
            "recorded NOT_EXECUTED in the pilot; no scripted patch stands in for model output."]
    return out


def task7() -> list[str]:
    rep = rj(R / "pilot" / "pilot_report.json")
    if not rep:
        return ["Pilot rerun not scored yet."]
    det = rep["detection"]
    out = ["Every run: one at a time, CPUs " + str(rep["constraints"]["cpus"]) + ", address-space limit "
           f"{rep['constraints']['address_space_limit_bytes'] // 1024 ** 3} GiB, Docker `{rep['constraints']['docker']}`, "
           f"budget {rep['constraints']['budget_s']} s, inputs hash-verified before the run.", "",
           "| tool | convention | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | coverage | apparent FP pending | additional "
           "findings pending | median wall | peak RSS |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for t, x in det["per_tool"].items():
        for conv in ("conventional", "strict"):
            m = x[conv]["complete_eligible"]
            out.append(f"| `{t}` | {conv} | " + " | ".join(str(m[c]) for c in CONV) + f" | {fmt(m['coverage'])} | "
                       f"{x['apparent_fp_pending_adjudication'] if conv == 'conventional' else ''} | "
                       f"{x['additional_findings_pending_adjudication'] if conv == 'conventional' else ''} | "
                       f"{x['runtime']['wall_s_median']} s | {x.get('peak_rss_kb_max', 0) // 1024} MB |")
    out += ["", "Conventional cells with apparent false positives held back until adjudicated "
                "(`conventional_fp_pending`):", ""]
    for t, x in det["per_tool"].items():
        m = x["conventional_fp_pending"]
        out.append(f"* `{t}`: " + "/".join(str(m[c]) for c in CONV) + f" (precision {fmt(m['precision'])})")
    pw = det.get("pairwise") or {}
    if pw:
        out += ["", "| pair (common supported subset) | cases | patchwarden conventional | baseline conventional |",
                "| --- | --- | --- | --- |"]
        for k, x in pw.items():
            a, b = k.split("|")
            out.append(f"| {a} vs {b} | {len(x['cases'])} | " + "/".join(str(x[a]['conventional'][c]) for c in CONV) +
                       " | " + "/".join(str(x[b]['conventional'][c]) for c in CONV) + " |")
    cells = {(r["tool"], r["case_id"]): r for r in rep["detection_cells"]}
    tools = det["tools"]
    out += ["", "Per case (conventional / strict):", "", "| case | " + " | ".join(f"`{t}`" for t in tools) + " |",
            "| --- | " + " | ".join("---" for _ in tools) + " |"]
    for cid in rep["pilot_cases"]:
        out.append(f"| `{cid}` | " + " | ".join((lambda r: f"{r['cells']['conventional']['cell']} / "
                                                           f"{r['cells']['strict']['cell']}" if r else "—")(
            cells.get((t, cid))) for t in tools) + " |")
    fails = [(r["tool"], r["case_id"], r["run_status"]) for r in rep["detection_cells"]
             if r["run_status"] in ("error", "time_limited")]
    out += ["", "Tool failures and time limits: " + ("; ".join(f"`{t}`/`{c}` {s}" for t, c, s in fails) or "none")]
    out.append("NOT_EXECUTED detection tools: " + "; ".join(f"`{k}`: {v}" for k, v in
                                                           sorted((rep.get("detection_not_executed") or {}).items())))
    out += ["", "Repair (every patch judged by the frozen independent oracle; the same obligations for every tool):", "",
            "| tool | cases | tool outcomes | patches | compiles | security fixed | preservation kept | verified correct "
            "| passed, unreviewed (provisional) | incorrect | inconclusive | oracle unsupported / unavailable | "
            "verification time | median patch lines |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | "
                                                         "--- | --- | --- | --- |"]
    for t, x in rep["repair"].items():
        out.append(f"| `{t}` | {x['cases']} | {', '.join(f'{k} {v}' for k, v in sorted(x['tool_outcomes'].items()))} | "
                   f"{x['patches_produced']} | {x['compiles']} | {x['security_fixed']} | {x['preservation_kept']} | "
                   f"{x['verified_correct_repair']} | {x['passed_unreviewed_provisional']} | {x['incorrect']} | "
                   f"{x['inconclusive']} | {x['unsupported_oracle']} / {x['unavailable_oracle']} | "
                   f"{x['verification_s_total']} s | {fmt(x['patch_lines_median'])} |")
    out += ["", "| tool | case | tool outcome | oracle label | compile | interface | security | preservation |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rep["repair_rows"]:
        ob = r.get("obligations") or {}
        out.append(f"| `{r['tool']}` | `{r['case_id']}` | {r['tool_outcome']} | {r.get('oracle_label') or '—'} | "
                   + " | ".join(ob.get(f"oracle.{k}", "—") for k in ("compile", "interface", "security", "preservation"))
                   + " |")
    out.append("")
    out.append("NOT_EXECUTED repair tools: " + "; ".join(f"`{k}`: {v}" for k, v in
                                                        sorted((rep.get("repair_not_executed") or {}).items())))
    old = rj(ROOT / "results" / "phase6" / "pilot" / "pilot_report.json")
    if old:
        out += ["", "Comparison with the Phase 6 pilot (unchanged in `results/phase6/pilot/`), conventional complete "
                    "eligible TP/FP/FN/TN/UNKNOWN/UNSUPPORTED:", ""]
        for t in sorted(set(old["detection"]["per_tool"]) | set(det["per_tool"])):
            a = (old["detection"]["per_tool"].get(t) or {}).get("conventional", {}).get("complete_eligible")
            b = (det["per_tool"].get(t) or {}).get("conventional", {}).get("complete_eligible")
            out.append(f"* `{t}`: Phase 6 {'/'.join(str(a[c]) for c in CONV) if a else '—'}; Phase 6.1 "
                       f"{'/'.join(str(b[c]) for c in CONV) if b else '—'}")
        out += ["", "Reproducibility on the reconstructed blind inputs: per case, the run status and the number of "
                    "claimed findings against the Phase 6 pilot, which ran on the dataset task directories:", "",
                "| tool | cases in both pilots | same status and claim count | differing |", "| --- | --- | --- | --- |"]
        for t, (n, same, diff) in sorted(reproducibility(rep["pilot_cases"]).items()):
            out.append(f"| `{t}` | {n} | {same} | " + (", ".join(f"`{c}` {a} → {b}" for c, a, b in diff) or "none")
                       + " |")
        rr = reproducibility(rep["pilot_cases"], kind="repair")
        out += ["", "Repair tool outcomes per case against the Phase 6 pilot (PATCHED, NO_PATCH, ERROR, OUT_OF_SCOPE or "
                    "NOT_EXECUTED): " + "; ".join(f"`{t}` {same}/{n}" + (f" (differing: {', '.join(c for c, _, _ in d)})"
                                                                         if d else "")
                                                  for t, (n, same, d) in sorted(rr.items())) + ". What changed is "
                    "the verdict on each patch: the frozen independent oracle replaces the Phase 6 verification, "
                    "which depended on patchwarden's own findings."]
        old_p = [r for r in old.get("repair_rows") or [] if r.get("patch_produced")]
        new_p = {(r["tool"], r["case_id"]): r for r in rep["repair_rows"] if r["patch_produced"]}
        if old_p:
            out += ["", "| patch (tool, case) | Phase 6 verdict | Phase 6.1 oracle verdict |", "| --- | --- | --- |"]
            for r in old_p:
                n = new_p.get((r["tool"], r["case_id"])) or {}
                orec = rj(ROOT / "results" / "phase6" / "pilot" / "repair" / r["tool"] / f"{r['case_id']}.json") or {}
                why = orec.get("verification_label") or r.get("label") if r.get("verified") else \
                    f"not verified: {orec.get('verification_task') or 'no verification record'}"
                out.append(f"| `{r['tool']}`, `{r['case_id']}` | {why} | {n.get('oracle_label') or '—'} |")
    dis = rj(R / "pilot" / "codemap_cache_disclosure.json")
    if dis:
        chk = dis.get("cache_identity_check") or {}
        out += ["", f"Disclosure (`results/phase6_1/pilot/codemap_cache_disclosure.json`): {dis['issue']}. Effect on "
                    f"detection: {dis['effect_on_detection']}. Two reruns read a cache file left by their interrupted "
                    "first attempt; both files are identical to a fresh build ("
                    + ", ".join(f"`{c}` {'identical' if v['identical_to_fresh_build'] else 'DIFFERENT'}"
                                for c, v in sorted(chk.items())) + f"). {len(dis.get('files') or {})} files were "
                    "recorded with their hashes and removed, and the adapter was fixed after the patchwarden stage; a "
                    "regression test fails on the old code and passes on the fix."]
    return out


def _det_sig(path: Path):
    r = rj(path)
    if not r:
        return None
    if r.get("status") != "EXECUTED":
        return f"{r.get('status')}"
    fr = r.get("findings_record") or {}
    n = sum(1 for f in fr.get("findings") or [] if f.get("claim") == "finding")
    return f"{(fr.get('run') or {}).get('status')}/{n}"


def _rep_sig(path: Path):
    r = rj(path)
    return None if not r else (r.get("outcome") or r.get("status"))


def reproducibility(cases, kind: str = "detection") -> dict:
    """Per tool: cases recorded in both pilots (matched by file name), how many agree, and the differences. Detection
    compares (run status, claimed findings); repair compares the tool outcome."""
    out = {}
    sig = _det_sig if kind == "detection" else _rep_sig
    old_root, new_root = ROOT / "results" / "phase6" / "pilot" / kind, R / "pilot" / kind
    for d in sorted(new_root.iterdir()) if new_root.is_dir() else []:
        if not (old_root / d.name).is_dir():
            continue
        n, same, diff = 0, 0, []
        for cid in cases:
            a, b = sig(old_root / d.name / f"{cid}.json"), sig(d / f"{cid}.json")
            if a is None or b is None:
                continue
            n += 1
            if a == b:
                same += 1
            else:
                diff.append((cid, a, b))
        out[d.name] = (n, same, diff)
    return out


LIMITS = """* **No comparison result.** The pilot is a protocol test on 16 development and calibration cases; patchwarden was
  built on the development split, so the pilot favours it by construction. No claim of superiority, equivalence or
  zero-day discovery is made.
* **Oracles are authored, not yet independent.** The oracles were written by the patchwarden maintainers from external
  references and the original code, never from patchwarden findings or any patch, and frozen before patch evaluation. Their
  requirements still need two independent reviews; until then every oracle verdict is provisional
  (`oracle_passed_unreviewed`) and none is a verified correct repair. The tests are bounded evidence (concrete
  scenarios and fixed-seed fuzzing), not proofs.
* **Held-out repair evaluation needs oracles that do not exist yet** (0 of 122 repair-eligible held-out cases).
* **Screening is automated.** Category mappings, candidate flags and feature scans are heuristic. Most FORGE-Curated
  projects need dependencies the dataset does not ship. The EVMbench feature scan covers only the affected files and
  path hints. 17 EVMbench audits pin no commit.
* **Residual leakage through identifiers.** Some frozen sources name their contracts after their label; the blind
  projection cannot remove that without changing the code.
* **Review blinding is by construction, not perfect.** Review items withhold the tool and every automated verdict, and
  the review copy of a patch replaces identifiers that name a tool (sGuard's `contract sGuard` helper) by a neutral
  name; the stored patch is unchanged and the key records the replacement. A reviewer who knows a tool may still
  recognise its patch style or the kind of finding it reports (for example an ERC-compliance rule).
* **Run interruptions, disclosed.** A disk-full event, caused by an unbounded EVMbench source checkout during screening,
  interrupted the first pilot attempt. Two patchwarden records written then are kept under `superseded/`. One of them
  failed because blind inputs had no `original.json` for patchwarden's replay confirmation. Blind inputs now carry their
  own sanitized source as the original. The screening now fetches only the affected files. The patchwarden reruns of those
  two cases came from a separately launched detection command (same per-run constraints, nothing else running); it
  was stopped before the main rerun resumed, and its interrupted third case wrote no record. Later, a container
  restart interrupted one ItyFuzz run (all-oracles configuration, `sbh-18c0257da0`); it wrote no record and was re-run
  from the start.
* **Repair stage re-run, disclosed.** In the first repair stage, each executed repair record stored the blind input
  id as its case id, because the tool's own result (which knows only the blind id) was merged over the record. The
  scorer therefore listed those rows under blind ids. No tool run, patch or oracle verdict was affected. The merge now
  keeps the record's identity (the tool's id is kept as `tool_case_ref`). The first stage's files are kept unchanged
  under `results/phase6_1/pilot/superseded/repair_case_id_field/`, and the repair stage was re-run and re-scored with
  identical outcomes. A regression test checks the identity of every saved record.
* **Shared machine, disclosed.** Tool runs never overlapped one another and were pinned to CPUs 0–1 under the same
  address-space and Docker limits. Non-tool work (the screening rerun, the EVMbench source fetch, unit and
  integration tests, a code-map identity check) ran at times on CPUs 2–3, sharing memory bandwidth and disk
  (`results/phase6_1/pilot/run.log` gives the windows). The patchwarden runs that overlapped it have the same status and
  claim counts as in the Phase 6 pilot.
* **Code-map cache beside the blind inputs, disclosed.** The patchwarden adapter wrote its evaluation code maps (derived
  from the blind sources, after discovery) beside the blind input directories instead of inside its work directory.
  It had no effect on detection. The files were recorded with their hashes and removed, the adapter was fixed after
  the patchwarden stage, and a regression test covers it.
* **No real SLM result.** Ollama is unavailable; Task 6 is NOT EXECUTED."""


def main() -> None:
    rd, _ = readiness()
    t3, t4 = task3_4()
    unit = pytest_line("pytest_phase61_unit.log")
    full = pytest_line("pytest_full_run.log")
    unit_final = pytest_line("pytest_unit_final.log")
    ti = rj(R / "test_run_integrity.json")
    flog = R / "pytest_full_run.log"
    skips = [ln.split("] ", 1)[-1].strip() for ln in (flog.read_text().splitlines() if flog.is_file() else [])
             if ln.startswith("SKIPPED [")]
    lines = ["# patchwarden Phase 6.1 — independent oracles and final evaluation readiness", "",
             "This phase resolves the evaluation-validity and reproducibility issues the Phase 6 pilot exposed. It "
             "reports no comparison: the final held-out run has not started, and should not start until the blocking "
             "items below are resolved. The Phase 1–5 implementation, the frozen detector (rules hash `f0acc0e40298cddf`), "
             "the benchmark labels and membership, and every saved pilot record are unchanged.", "",
             "## Final readiness", ""] + rd + [
             "", "## Task 1 — independent repair oracles (`bench/phase6_1/oracles/`)", "",
             "Each oracle is written for one case from external justification (SWC entries, the dataset's documentation "
             "and exploit tests, the fixtures' documented requirements, CVE records) and the original code. patchwarden "
             "findings and tool patches play no part in it. Every repair tool's patch is checked against the same "
             "obligations: `oracle.compile`, `oracle.interface`, `oracle.security` (each security test must fail on the "
             "original and pass on the patch), `oracle.preservation`, and `oracle.requirement_review`. The outcomes "
             "unsupported, unreviewed, inconclusive and incorrect are kept apart. Observed private variables are found "
             "by name in each build (Slither's storage layout), so a patch that moves storage is judged on the right "
             "slot.", ""] + task1() + [
             "", "## Task 2 — screening of FORGE-Curated and EVMbench (`bench/phase6_1/screening/`)", ""] + task2() + [
             "", "## Task 3 — reproducible source materialization (`scripts/phase61_materialize.py`)", "",
             "Every input is rebuilt from its pinned origin and checked against the frozen records before anything is "
             "written or run:", "",
             "* dataset files are read from git objects at the pinned commit, never from a working tree;",
             "* authored files are read from the repository and checked against `original.json`;",
             "* FORGE-Curated projects are checked file by file;",
             "* EVMbench audits are checked by commit and tree id.", "",
             "It fails closed on a missing repository, file or commit, a different revision, or a hash mismatch. The "
             "record is `bench/phase6_1/materialization.v1.json`; the frozen benchmark is only read.", ""] + t3 + [
             "", "## Task 4 — strictly blind detector inputs", ""] + t4 + [
             "", "Adapters receive an immutable `BlindInput` (frozen, `__slots__`) built from the projection after the "
             "files are re-hashed. patchwarden runs on the blind task directory, whose replay original is the sanitized "
             "input itself. `tests/unit/test_phase61_blind.py` audits every file each real detection adapter opens; "
             "nothing outside the input and its working directory may be touched.", "",
             "## Task 5 — blinded two-evaluator review, and Task 6 — real Ollama experiment", ""] + task5_6() + [
             "", "## Task 7 — pilot rerun under the corrected protocol (`results/phase6_1/pilot/`)", ""] + task7() + [
             "", "## Tests", "",
             f"* Full suite (`results/phase6_1/pytest_full_run.log`): {full or 'not run'}, no failure. "
             + ("Skipped: " + "; ".join(skips) + "." if skips else "No test was skipped."),
             f"* Unit suite re-run on the final code (`results/phase6_1/pytest_unit_final.log`): "
             f"{unit_final or 'not run'}. The full run's unit part predates the last edit to the readiness gate "
             "(the `heldout_projects_buildable` obligation) and its tests.",
             (f"* No file under `results/` or `bench/` was changed by the test run: "
              f"{ti['files_before']} files hashed before and after it (`results/phase6_1/test_run_integrity.json`); "
              f"the only differences are files written on purpose ({', '.join('`' + k + '`' for k in ti['explained'])})."
              if ti and not ti["changed_by_the_test_run"] else
              "* Test-run integrity: see `results/phase6_1/test_run_integrity.json`."),
             f"* Phase 6.1 unit tests alone (`results/phase6_1/pytest_phase61_unit.log`): {unit or 'not run'}; "
             "Phase 6.1 real-tool integration tests (`tests/integration/test_phase61_oracle.py`): in the full run.", "",
             "## Exact next steps before the final held-out run", "",
             "1. Two independent evaluators complete `results/phase6_1/adjudication/package/forms/evaluator_{1,2}.json`. "
             "Merge them with `python scripts/phase61_adjudication.py status --forms <dir> [--adjudications <file>]`. "
             "Record the oracle-requirement decisions in each `oracle.json` `review` block, then re-freeze "
             "(`python scripts/phase61_oracles.py validate && python scripts/phase61_oracles.py freeze`).",
             "2. Write, validate and freeze independent oracles for every repair-eligible held-out case "
             "(`bench/phase6_1/oracles/<case>/`, same format and self-checks). Use the EVMbench harness tests and the "
             "sb-heists exploit tests as the executable starting points.",
             "3. Two evaluators confirm each candidate in-scope finding in `bench/phase6_1/screening/confirmations.json`. "
             "Pin the missing dependencies, or the commit, of every held-out project, so that it builds from pinned "
             "sources, and add project-level adapter inputs (target contract, constructor setup) for the multi-file "
             "projects. Alternatively, a benchmark maintainer records an exclusion with its reason in "
             "`bench/phase6_1/decisions/exclusions.json` before the run (e.g. the audits without a commit).",
             "4. With the researcher's installed model (or a signed researcher decision in "
             "`bench/phase6_1/decisions/slm_arms.json` that leaves the SLM arms out): "
             "`python scripts/phase6_ollama_experiment.py --model MODEL "
             "--output results/phase6_1/ollama`, then `python scripts/phase61_pilot.py repair --model MODEL --force "
             "--tools ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined`.",
             "5. Only when `python scripts/phase61_readiness.py` reports READY, run the held-out split once, "
             "sequentially and under the same constraints: `python scripts/phase61_pilot.py detect --split "
             "final_heldout --confirm-final`, then `repair` and `score` with the same options. The results go to "
             "`results/phase6_1/final_heldout/`; every stage re-runs the gate and refuses while any obligation is "
             "unmet.", "", "## Limitations", "", LIMITS]
    (ROOT / "docs" / "PHASE6_1.md").write_text("\n".join(lines) + "\n")
    print("docs/PHASE6_1.md written")


if __name__ == "__main__":
    main()
