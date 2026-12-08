"""Fill docs/PHASE6_PREP.md from scripts/phase6_docs_template.md with numbers read from the Phase 6 files only.

    python scripts/phase6_fill_docs.py

Reads bench/phase6/ (manifest, labels, repair info, freeze), results/phase6/pilot/ (tools.json, environment.json,
pilot_report.json, the per-run records), results/phase6/ollama/status.json and results/phase6/pytest_*.log. Nothing
is computed that is not in those files.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
B6 = ROOT / "bench" / "phase6"
R6 = ROOT / "results" / "phase6"
P = R6 / "pilot"
SUPPORTED = ("access_control", "arithmetic", "accounting", "multi_transaction", "state_transition")


def rj(p: Path):
    return json.loads(p.read_text()) if p.is_file() else None


def fmt(x, nd=2):
    return "—" if x is None else (f"{x:.{nd}f}" if isinstance(x, float) else str(x))


# ------------------------------------------------------------------------------------------ tests
_COUNT = re.compile(r"(\d+) (passed|failed|skipped|errors?|deselected|xfailed|xpassed)")


def pytest_summary(name: str) -> tuple[str | None, list[str]]:
    """The summary of a pytest log, summed over its parts (``## part:`` sections, one pytest process each), with
    every skipped, failed, errored or aborted item listed."""
    log = R6 / name
    if not log.is_file():
        return None, []
    lines = [ln for ln in log.read_text().splitlines() if ln.strip()]
    parts, cur = [], None
    for ln in lines:
        if ln.startswith("## part:"):
            cur = ln.split(":", 1)[1].strip()
        elif re.search(r"\d+ (passed|failed|error)", ln) and " in " in ln:
            parts.append((cur, ln.strip("= ")))
    if not parts:
        return None, []
    tot, secs = {}, 0.0
    for _, ln in parts:
        for n, k in _COUNT.findall(ln):
            k = "errors" if k.startswith("error") else k
            tot[k] = tot.get(k, 0) + int(n)
        m = re.search(r" in ([\d.]+)s", ln)
        secs += float(m.group(1)) if m else 0.0
    order = ("passed", "failed", "errors", "skipped", "deselected", "xfailed", "xpassed")
    summ = ", ".join(f"{tot[k]} {k}" for k in order if tot.get(k)) + f" in {secs:.0f} s"
    if len(parts) > 1:
        summ += f" ({len(parts)} parts)"
    extra = [ln for ln in lines if ln.startswith(("SKIPPED", "FAILED", "ERROR", "ABORTED"))]
    if len(parts) > 1:
        extra += [f"part {name_}: {ln}" for name_, ln in parts]
    rcs = [ln for ln in lines if ln.startswith("EXIT ") and not ln.startswith("EXIT 0")]
    return summ, extra + [f"non-zero exit: {ln}" for ln in rcs]


def part_a() -> list[str]:
    out = ["### Exact test results", ""]
    full, extra = pytest_summary("pytest_full_run.log")
    out.append(f"* Full suite (`pytest -q -rs`, `results/phase6/pytest_full_run.log`): **{full}**." if full else
               "* Full suite: not run.")
    out += [f"  * {ln}" for ln in extra]
    for name, what in (("pytest_phase6_unit.log", "Phase 6 unit tests (`tests/unit/test_phase6_hardening.py`, "
                                                  "`tests/unit/test_phase6_benchmark_scoring.py`)"),
                       ("pytest_phase6_integration.log", "Phase 6 real-tool integration "
                                                         "(`tests/integration/test_phase6_hardening.py`)")):
        s, ex = pytest_summary(name)
        if s:
            out.append(f"* {what}, `results/phase6/{name}`: **{s}**.")
            out += [f"  * {ln}" for ln in ex]
    out += ["", "What the real-tool integration test checks (Counter fixture, Slither + Halmos/Z3 + Foundry):", "",
            "* a correct checked-addition repair is still `bounded_verified`, with `security.new_entry_points` = "
            "`NO_NEW_STATE_CHANGING_ENTRY_POINTS` and a complete manifest check;",
            "* a patch that fixes `add()` but adds an unchecked `addMore(uint256)` is `inconclusive_repair` "
            "(`security.new_entry_points` = `NEW_ENTRY_POINT_NOT_COVERED`: the pinned `no_wraparound` exploration "
            "never calls `addMore`). Under the Phase 5 classification the same obligations would have been "
            "`bounded_verified`;",
            "* repeating the identical verification keeps the configuration hash, gets a new run id and writes a "
            "second record next to the first; nothing is overwritten, and both are `bounded_verified`."]
    return out


# ------------------------------------------------------------------------------------------ Part B
def part_b() -> tuple[list[str], str]:
    st = rj(R6 / "ollama" / "status.json") or {}
    sm = rj(R6 / "ollama" / "summary.json")
    if sm and sm.get("status") == "EXECUTED":
        rows = sm.get("rows") or []
        t = ["| arm | task | final status | attempts | label | verified correct repair |",
             "| --- | --- | --- | --- | --- | --- |"]
        t += [f"| {r['arm']} | {r['task']} | {r.get('final_status')} | {r.get('attempts')} | {r.get('final_label')} | "
              f"{r.get('verified_correct_repair')} |" for r in rows]
        return [f"Model: `{(sm.get('model') or {}).get('name')}` digest `{(sm.get('model') or {}).get('digest')}`.", ""] \
            + t, f"executed with `{(sm.get('model') or {}).get('name')}`"
    chk = st.get("server_check") or {}
    reason = str(st.get("reason") or "")
    out = [f"**Status: {st.get('status', 'not run')}.** {reason[:1].upper() + reason[1:]}.", "",
           f"* checked: {st.get('checked_utc')}; server check: reachable = {chk.get('reachable')}"
           f"{'; error: ' + str(chk.get('error'))[:160] if chk.get('error') else ''};",
           "* no real-SLM repair result exists, and none is reported. No scripted proposal, reference patch or mock "
           "stood in for model output. The pilot's six SLM repair arms are NOT_EXECUTED for the same reason "
           "(`results/phase6/pilot/repair/<arm>/`).",
           "* the driver resolves the researcher-named model once with the existing model-selection system (exact name, "
           "digest, details, options; nothing pulled or substituted) and shares ONE generator object across all arms "
           "(`patchwarden.bench.phase6.slm.generator`); every arm runs the existing repair loop and is scored by the same "
           "independent verifier with the task's obligation manifest (`slm.run_arm`). Its loop records keep every "
           "prompt and raw response."]
    return out, f"NOT EXECUTED ({st.get('reason') or 'no status'})"


# ------------------------------------------------------------------------------------------ Part C
def part_c() -> tuple[list[str], dict]:
    m, lab = rj(B6 / "manifest.json"), (rj(B6 / "ground_truth" / "labels.json") or {}).get("labels") or {}
    info = (rj(B6 / "repair_only" / "repair_info.json") or {}).get("cases") or {}
    fz, pu = rj(B6 / "FREEZE.json") or {}, rj(B6 / "prior_use.json") or {}
    if not m:
        return ["Benchmark not built."], {}
    splits = ("development", "calibration", "final_heldout")
    by = {s: [c for c in m["cases"] if c["split"] == s] for s in splits}
    out = ["| split | subset | cases | datasets |", "| --- | --- | --- | --- |"]
    for s in splits:
        for sub, n in sorted(Counter(c["subset"] for c in by[s]).items()):
            ds = Counter(c["dataset"] for c in by[s] if c["subset"] == sub)
            out.append(f"| {s} | {sub} | {n} | {', '.join(f'{k} {v}' for k, v in sorted(ds.items()))} |")
    out += ["", "Coverage by label (the labels are in `ground_truth/labels.json` only):", "",
            "| category | patchwarden scope | development | calibration | final_heldout |", "| --- | --- | --- | --- | --- |"]
    cats = Counter()
    for s in splits:
        for c in by[s]:
            lb = lab.get(c["case_id"]) or {}
            cats[(lb.get("label") == "benign" and "benign / corrected control") or lb.get("category") or
                 "uncategorized (screening pending)"] += 1
    order = ["benign / corrected control", *SUPPORTED, "reentrancy", "unchecked_low_level_calls", "bad_randomness",
             "denial_of_service", "time_manipulation", "front_running", "short_addresses", "other",
             "uncategorized (screening pending)"]
    for cat in order + sorted(set(cats) - set(order)):
        n = {s: sum(1 for c in by[s] if ((lab.get(c["case_id"]) or {}).get("label") == "benign" and
                                         "benign / corrected control" or (lab.get(c["case_id"]) or {}).get("category")
                                         or "uncategorized (screening pending)") == cat) for s in splits}
        if sum(n.values()):
            scope = ("—" if cat.startswith(("benign", "uncategorized")) else
                     "supported" if cat in SUPPORTED else "explicitly unsupported")
            out.append(f"| {cat} | {scope} | {n['development']} | {n['calibration']} | {n['final_heldout']} |")
    elig = {s: sum(1 for c in by[s] if c.get("repair_eligible")) for s in splits}
    real = Counter(c["dataset"] for c in m["cases"] if c["dataset"] in ("sb-heists", "forge-curated", "evmbench")
                   and (lab.get(c["case_id"]) or {}).get("label") == "vulnerable")
    h31 = Counter((lab.get(c["case_id"]) or {}).get("label") for c in m["cases"] if c["dataset"] == "heldout31")
    benign = sum(1 for c in m["cases"] if (lab.get(c["case_id"]) or {}).get("label") == "benign")
    out += ["",
            f"* **Known real-world vulnerabilities:** {sum(real.values())} vulnerable cases: sb-heists "
            f"{real.get('sb-heists', 0)} (SmartBugs-curated contracts), EVMbench {real.get('evmbench', 0)} (Code4rena "
            f"audits, pinned repositories) and FORGE-Curated {real.get('forge-curated', 0)} (audited projects). The "
            f"Phase 3.1 independent set adds {h31.get('vulnerable', 0)} seeded faults and {h31.get('benign', 0)} "
            "benign OpenZeppelin-based contracts; the authored fixtures and controls are in the development split.",
            f"* **Verified benign contracts and corrected controls:** {benign} (corrected fixture twins, authored "
            "negative controls and the OpenZeppelin-based contracts).",
            f"* **Repair-eligible** (a vulnerable label with a function or a line): development {elig['development']}, "
            f"calibration {elig['calibration']}, final held-out {elig['final_heldout']}.",
            f"* **Prior use:** {len(pu.get('sbh') or [])} sb-heists and {len(pu.get('frg') or [])} FORGE-Curated task "
            f"ids appear in earlier patchwarden records ({pu.get('files_scanned')} files scanned); none of them is in a "
            "`fresh_*` subset, and no fresh sb-heists case shares a revision group (the same contract file in another "
            "tree) with a used one.",
            "* **Splits:** development = what patchwarden was built on; calibration = the Phase 3 TEST set (evaluated once "
            "in Phase 3), for baseline configuration and protocol tests only; final held-out = the frozen Phase 3.1 "
            "set (patchwarden evaluated once, baselines never) plus the fresh subsets. Split membership is disjoint by case "
            "and by revision group (`check_split_disjoint`).",
            "* **Blindness:** the manifest holds tool inputs only, and `check_no_leakage` refuses any label-bearing key "
            "and any path or file name that names a category or a variant. Detection tools receive the sanitized "
            "source (comments removed, line numbers kept, neutral file name `Target.sol`), the compiler settings and "
            "the deployment candidates.",
            "", "Frozen files (`bench/phase6/FREEZE.json`, frozen " + str(fz.get("frozen_utc")) + "):", ""]
    out += [f"* `{k}`: `{v}`" for k, v in (fz.get("files") or {}).items()]
    for a in fz.get("amendments") or []:
        out += ["", f"**Amendment {a['n']} ({a['amended_utc']}), `{a['file']}` only:** {a['reason']}",
                f"`{a['previous_sha256'][:16]}…` → `{a['new_sha256'][:16]}…`; the previous file is kept as "
                f"`{a['previous_copy']}`; precondition: {a['precondition']}. `manifest.json` and `labels.json` are "
                "unchanged (their frozen hashes were checked first)."]
    stats = {"cases": len(m["cases"]), "splits": {s: len(by[s]) for s in splits}, "labels": len(lab),
             "repair": len(info), "amendments": len(fz.get("amendments") or []),
             "heldout_supported": sum(1 for c in by["final_heldout"] if (lab.get(c["case_id"]) or {}).get("category")
                                      in SUPPORTED),
             "heldout_uncat": sum(1 for c in by["final_heldout"] if (lab.get(c["case_id"]) or {}).get("label") ==
                                  "vulnerable" and not (lab.get(c["case_id"]) or {}).get("category"))}
    return out, stats


# ------------------------------------------------------------------------------------------ Part D
def part_d() -> tuple[list[str], dict]:
    tt = (rj(P / "tools.json") or {}).get("tools") or []
    if not tt:
        return ["Tool table not written."], {}
    out = ["`status here` is the availability check: EXECUTED = installed and runnable in this environment; "
           "NOT_EXECUTED = cannot run here (the reason follows), never scored.", "",
           "| tool | kind | pinned version | documented input | declared scope (benchmark categories) | status here |",
           "| --- | --- | --- | --- | --- | --- |"]
    for x in tt:
        av = x.get("availability") or {}
        st = av.get("status")
        out.append(f"| `{x['key']}` | {x['kind']} | {str(x.get('pinned') or '')[:200]} | "
                   f"{str(x.get('documented_inputs') or '')[:200]} | {', '.join(x.get('scope') or [])} | "
                   f"**{st}**{': ' + str(av.get('reason'))[:300] if av.get('reason') else ''} |")
    out += ["", "What was inspected for each tool, and the adapter notes:", ""]
    for x in tt:
        notes = "; ".join(x.get("notes") or [])
        out.append(f"* `{x['key']}`: {x.get('inspected')}{'. ' + notes if notes else ''}.")
    ex = [x["key"] for x in tt if (x.get("availability") or {}).get("status") == "EXECUTED"]
    ne = [x["key"] for x in tt if (x.get("availability") or {}).get("status") != "EXECUTED"]
    return out, {"executed": ex, "not_executed": ne}


# ------------------------------------------------------------------------------------------ Part F
CONV = ("TP", "FP", "FN", "TN", "UNKNOWN", "UNSUPPORTED")


def _mrow(t: str, conv: str, sub: str, x: dict) -> str:
    return (f"| `{t}` | {conv} | {sub} | " + " | ".join(str(x[k]) for k in CONV) +
            f" | {fmt(x['precision'])} | {fmt(x['recall'])} | {fmt(x['f1'])} | {fmt(x['coverage'])} |")


def part_f() -> tuple[list[str], dict]:
    rep = rj(P / "pilot_report.json")
    m = rj(B6 / "manifest.json") or {"cases": []}
    lab = (rj(B6 / "ground_truth" / "labels.json") or {}).get("labels") or {}
    if not rep:
        return ["Pilot not scored yet."], {}
    cases = rep["pilot_cases"]
    cm = {c["case_id"]: c for c in m["cases"]}
    out = ["### Pilot cases (development and calibration only)", "",
           "| case | split | dataset | label (revealed here, never to a tool) | compiler | repair-eligible |",
           "| --- | --- | --- | --- | --- | --- |"]
    for cid in cases:
        c, lb = cm.get(cid) or {}, lab.get(cid) or {}
        out.append(f"| `{cid}` | {c.get('split')} | {c.get('dataset')} | {lb.get('label')}"
                   f"{' / ' + str(lb.get('category')) if lb.get('category') else ''} | "
                   f"{((c.get('inputs') or {}).get('compiler') or {}).get('version')} | {bool(c.get('repair_eligible'))} |")
    det = rep["detection"]
    out += ["", f"Budget: {rep.get('budget_s')} s per tool and contract (patchwarden hard limit, the frozen Phase 3.1 "
                "protocol; ItyFuzz the same wall clock; Slither and SymGPT to completion within it).", "",
            "### Detection: both conventions, complete eligible set and common supported subset", "",
            f"Common supported subset (cases every compared tool ran on, with the category in every tool's declared "
            f"scope and no tool's cell UNSUPPORTED): {len(det['common_supported_subset'])} case(s): "
            f"{', '.join('`' + c + '`' for c in det['common_supported_subset']) or 'none'}.", "",
            "| tool | convention | set | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | precision | recall | F1 | coverage |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for t, x in det["per_tool"].items():
        for conv in ("conventional", "strict"):
            out.append(_mrow(t, conv, "complete eligible", x[conv]["complete_eligible"]))
            out.append(_mrow(t, conv, "common supported", x[conv]["common_supported_subset"]))
    pw = det.get("pairwise") or {}
    if pw:
        out += ["", "Pairwise common supported subsets: patchwarden and one baseline, on the cases both support (both "
                    "ran, the category in both declared scopes, and neither cell UNSUPPORTED):", "",
                "| pair | cases | tool | convention | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | precision | recall | F1 "
                "| coverage |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for k, x in pw.items():
            for t in k.split("|"):
                for conv in ("conventional", "strict"):
                    mm = x[t][conv]
                    out.append(f"| {k.replace('|', ' vs ')} | {len(x['cases'])} | `{t}` | {conv} | "
                               + " | ".join(str(mm[c]) for c in CONV) + f" | {fmt(mm['precision'])} | "
                               f"{fmt(mm['recall'])} | {fmt(mm['f1'])} | {fmt(mm['coverage'])} |")
    out += ["", "| tool | wall time total | wall median | CPU total (children) | root-cause outcomes (conventional) |",
            "| --- | --- | --- | --- | --- |"]
    for t, x in det["per_tool"].items():
        rt = x["runtime"]
        out.append(f"| `{t}` | {rt['wall_s_total']} s | {rt['wall_s_median']} s | {rt['cpu_s_total']} s | "
                   + ", ".join(f"{k} {v}" for k, v in sorted(x["root_cause_match_types"].items())) + " |")
    tools = det["tools"]
    cells = {(r["tool"], r["case_id"]): r for r in rep["detection_cells"]}
    out += ["", "Per case (conventional / strict):", "", "| case | " + " | ".join(f"`{t}`" for t in tools) + " |",
            "| --- | " + " | ".join("---" for _ in tools) + " |"]
    for cid in cases:
        row = []
        for t in tools:
            r = cells.get((t, cid))
            row.append("—" if not r else f"{r['cells']['conventional']['cell']} / {r['cells']['strict']['cell']}")
        out.append(f"| `{cid}` | " + " | ".join(row) + " |")
    # errors, compatibility failures, not-executed tools
    errs = []
    for d in sorted((P / "detection").glob("*")):
        for f in sorted(d.glob("*.json")):
            r = rj(f)
            fr = (r or {}).get("findings_record") or {}
            run = fr.get("run") or {}
            if r and r.get("status") == "EXECUTED" and run.get("status") in ("error", "unsupported", "time_limited"):
                errs.append((r["tool"], r["case_id"], run.get("status"),
                             " ".join(str(run.get("error") or "").replace("-->", "").split())[:220]))
    out += ["", "### Tool errors, compatibility failures and time limits (detection)", ""]
    for kind in ("error", "unsupported", "time_limited"):
        sel = [e for e in errs if e[2] == kind]
        if not sel:
            continue
        out.append(f"* **{kind}** ({len(sel)}):")
        for t, cid, _, why in sel:
            out.append(f"  * `{t}` / `{cid}`" + (f": {why}" if why else ""))
    out.append("* **NOT_EXECUTED detection tools** (listed, never scored): " +
               ("; ".join(f"`{k}`: {v}" for k, v in sorted((rep.get("detection_not_executed") or {}).items()))
                or "none"))
    # repair
    rr = rep.get("repair") or {}
    out += ["", "### Repair (every patch verified by the same independent verifier and obligation manifest)", "",
            "| tool | cases | tool outcomes | patches | verified | compiles | security fix | verified correct repair | "
            "partial preservation | incorrect | unresolved | verification cost | median patch size (lines) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for t, x in rr.items():
        out.append(f"| `{t}` | {x['cases']} | {', '.join(f'{k} {v}' for k, v in sorted(x['tool_outcomes'].items()))} | "
                   f"{x['patches_produced']} | {x['verified']} | {x['compiles']} | {x['security_fix']} | "
                   f"{x['verified_correct_repair']} | {x['partial_preservation']} | {x['incorrect']} | "
                   f"{x['unresolved']} | {x['verification_s_total']} s | {fmt(x['patch_lines_median'])} |")
    out += ["", "| tool | case | tool outcome | verified against | label | security.main | compiles | manifest complete | "
                "verification time | human adjudication |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    vt = {}
    for d in sorted((P / "repair").glob("*")):
        for f in sorted(d.glob("*.json")):
            r = rj(f) or {}
            vt[(r.get("tool"), r.get("case_id"))] = r
    for r in rep.get("repair_rows") or []:
        rec = vt.get((r["tool"], r["case_id"])) or {}
        why = str(rec.get("verification_task") or rec.get("reason") or "")
        out.append(f"| `{r['tool']}` | `{r['case_id']}` | {r.get('tool_outcome')} | {why[:170]} | "
                   f"{r.get('label') or '—'} | {fmt(r.get('security_fix')) if r.get('verified') else '—'} | "
                   f"{fmt(r.get('compiles')) if r.get('verified') else '—'} | "
                   f"{fmt(r.get('manifest_complete')) if r.get('verified') else '—'} | "
                   f"{fmt(r.get('verification_s')) if r.get('verified') else '—'} | "
                   f"{(r.get('human') or {}).get('status', '—') if r.get('verified') else '—'} |")
    out.append("")
    out.append("* **NOT_EXECUTED repair tools** (listed, never scored): " +
               ("; ".join(f"`{k}`: {v}" for k, v in sorted((rep.get("repair_not_executed") or {}).items()))
                or "none"))
    out += ["* **Human adjudication:** no independent reviewer took part. Every verified patch is "
            "`insufficient_reviews`, and no human-correctness number is reported.",
            "* **Inputs given to each system:** every record stores `inputs_given` (source directory, entry file, "
            "compiler, deployment candidates, and the sha256 of every source file). Repair records also store the "
            "`authorized_info` given to every repair tool, identical across tools. sGuard and sGuard+ do not consume "
            "it: they detect before they patch.",
            "* **Resources:** each record stores wall time, CPU time and peak RSS of the tool's child processes. For "
            "Docker tools, CPU and RSS measure the docker client only (`process.resource_scope`)."]
    st = {"cases": len(cases), "per_tool": {t: x["conventional"]["complete_eligible"] for t, x in det["per_tool"].items()},
          "strict": {t: x["strict"]["complete_eligible"] for t, x in det["per_tool"].items()}, "repair": rr}
    return out, st


# ------------------------------------------------------------------------------------------ reproducibility
def repro() -> list[str]:
    env = rj(P / "environment.json") or {}
    t = env.get("tools") or {}
    out = ["`results/phase6/pilot/environment.json` (`patchwarden.phase6_environment/1`, written by "
           "`python scripts/phase6_pilot.py env`):", "",
           f"* platform `{env.get('platform')}`, {env.get('cpus')} CPUs, Python {env.get('python')}; patchwarden rules "
           f"hash `{(env.get('patchwarden') or {}).get('rules_hash')}` (unchanged from Phase 5);",
           f"* {t.get('forge')}; {t.get('anvil')}; {t.get('halmos')}; Slither {t.get('slither')}; Z3 (Python) "
           f"{t.get('z3_python')}; Node {t.get('node')}; {t.get('docker')};",
           f"* solc used by the pilot: " + "; ".join(f"{v} (sha256 `{str((x or {}).get('sha256'))[:16]}…`)"
                                                       for v, x in (env.get("solc") or {}).items()
                                                       if isinstance(x, dict)) + ";",
           f"* ItyFuzz binary sha256 `{(t.get('ityfuzz') or {}).get('binary_sha256')}`;",
           f"* sGuard commit `{(t.get('sguard') or {}).get('commit')}` (`src/index_smartfix.js` sha256 "
           f"`{str((t.get('sguard') or {}).get('index_smartfix_sha256'))[:16]}…`);",
           f"* sGuard+ image `{(t.get('sguard_plus') or {}).get('image')}` id "
           f"`{str((t.get('sguard_plus') or {}).get('image_id'))[:19]}…`, word2vec model sha256 "
           f"`{str((t.get('sguard_plus') or {}).get('word2vec_sha256'))[:16]}…`;",
           f"* SymGPT commit `{(t.get('symgpt') or {}).get('commit')}`, Python {(t.get('symgpt') or {}).get('python')}, "
           f"{(t.get('symgpt') or {}).get('packages')};",
           f"* benchmark hashes: as frozen (above), {(env.get('benchmark') or {}).get('amendments')} amendment.", "",
           "Every per-run record (`results/phase6/pilot/detection/<tool>/<case>.json`, `repair/<tool>/<case>.json`) "
           "stores the tool's pinned facts, its availability check, the exact inputs given (with sha256), the start "
           "and finish time, the exit status, timeouts and errors, the findings or the patch, and wall/CPU/RSS. The "
           "raw tool outputs are kept under `raw/`, patchwarden discovery runs under `raw/<case>/discovery/`, the "
           "obligation manifests under `obligation_manifests/`, and the verification records under "
           "`verification/<case>/<candidate>/cfg-<hash>/run-<id>/`.", "",
           "Installing the external tools (into `$patchwarden_P6_TOOLS`; third-party code stays outside the repository):",
           "", "```bash",
           "export patchwarden_P6_TOOLS=$HOME/.patchwarden-p6-tools patchwarden_P6_WORK=/tmp/patchwarden-p6-work",
           "# ItyFuzz: the pinned nightly release",
           "mkdir -p $patchwarden_P6_TOOLS/ityfuzz/bin && curl -fsSL -o $patchwarden_P6_TOOLS/ityfuzz/ityfuzz.tar.gz "
           "https://github.com/fuzzland/ityfuzz/releases/download/nightly-fb4e87a36ae3b4596fe74178004d1b51e4cfcad5/"
           "ityfuzz_nightly_linux_amd64.tar.gz",
           "echo 'd0f38ac927f001cbda556b7e8cb09043e8e54267f0829d69d21d966af8f9738a  "
           "'$patchwarden_P6_TOOLS/ityfuzz/ityfuzz.tar.gz | sha256sum -c - && tar -xzf $patchwarden_P6_TOOLS/ityfuzz/ityfuzz.tar.gz "
           "-C $patchwarden_P6_TOOLS/ityfuzz/bin",
           "# sGuard (the SmartFix artifact's runner index_sGuard/index.js is its documented single-file entry point)",
           "git clone https://github.com/duytai/sGuard $patchwarden_P6_TOOLS/sguard && (cd $patchwarden_P6_TOOLS/sguard && "
           f"git checkout {(t.get('sguard') or {}).get('commit')} && npm install)",
           "git clone https://github.com/kupl/SmartFix-Artifact /tmp/smartfix && git -C /tmp/smartfix checkout "
           "5c891ff147242036e8a9d5cb48fc673065668e59 && cp /tmp/smartfix/index_sGuard/index.js "
           "$patchwarden_P6_TOOLS/sguard/src/index_smartfix.js   # sha256 b52f5a109abdbc05...",
           "# sGuard+: Docker image + the authors' word2vec model (mounted read-only; the container has no network)",
           "C=$(mktemp -d) && cp bench/phase6/docker/sguardplus/Dockerfile $C/ && cp /etc/ssl/certs/ca-certificates.crt "
           "$C/proxy-ca.crt   # or the CA bundle of your HTTPS proxy (see the Dockerfile comment)",
           "docker build --build-arg HTTPS_PROXY --build-arg HTTP_PROXY -t patchwarden/sguardplus:e2311934 $C",
           "mkdir -p $patchwarden_P6_TOOLS/sguardplus && curl -fsSL 'https://drive.google.com/uc?id=1P1VrXIMx5Iglm0ek4qcnGu"
           "MicxcALaa-&export=download' -o $patchwarden_P6_TOOLS/sguardplus/word2vec.model",
           "sha256sum $patchwarden_P6_TOOLS/sguardplus/word2vec.model   # "
           "3392febd4ba08c993c16631996147156d2104aa62961c83985e4b17e80987c0c",
           "# SymGPT: the pinned commit (code, rule corpora) and a Python 3.12 environment",
           "git clone --filter=blob:none --no-checkout https://github.com/symbolic-gpt/symgpt "
           "$patchwarden_P6_TOOLS/symgpt/src && (cd $patchwarden_P6_TOOLS/symgpt/src && git sparse-checkout set --no-cone "
           "'/py/' '/erc/' '/x' '/pyproject.toml' '/requirements.txt' '/README.md' '/LICENSE' '/LICENSE-DATA' "
           "'/tests/' && git checkout 4d4cd6b646f6cce7aae7ac233639fa0e27dc8faa)",
           "python3.12 -m venv $patchwarden_P6_TOOLS/symgpt/.venv && $patchwarden_P6_TOOLS/symgpt/.venv/bin/pip install -r "
           "$patchwarden_P6_TOOLS/symgpt/src/requirements.txt", "```", "",
           "Re-running the pilot (resumable; `--force` re-runs existing records):", "", "```bash",
           "python scripts/phase6_pilot.py env && python scripts/phase6_pilot.py tools",
           "python scripts/phase6_pilot.py detect --tools patchwarden,slither,ityfuzz_all,symgpt",
           "python scripts/phase6_pilot.py repair --tools sguard,sguard_plus,smartfix,definery,contracttinker,acfix,"
           "ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined",
           "python scripts/phase6_pilot.py score && python scripts/phase6_fill_docs.py", "```"]
    return out


NEXT = """Run in this order. The final held-out run happens once, after the protocol is settled, and nothing is tuned on it.

1. **Select and record the SLM** (the researcher's choice; patchwarden never picks, pulls or substitutes one):

   ```bash
   patchwarden repair models                   # the installed models, digests and details on the configured server
   ```

2. **Part B, the real Ollama experiment** (Phase 5 tasks with independently established requirements; six arms,
   one generator object, equal attempts and inference deadline):

   ```bash
   python scripts/phase6_ollama_experiment.py --model MODEL --max-attempts 3 --inference-s 1800 --total-s 3600 --seed 0
   ```

3. **Pilot repair with the SLM arms** (protocol test on development and calibration cases):

   ```bash
   python scripts/phase6_pilot.py repair --model MODEL --force --tools ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined
   python scripts/phase6_pilot.py score && python scripts/phase6_fill_docs.py
   ```

4. **Settle the protocol issues the pilot found** (before any held-out run, the same way for every tool):
   * how the verifier handles Halmos artifact-parsing warnings for helper contracts that a patch adds (sGuard+'s
     `sGuardPlus` base), without ever counting an unparsed or missing solver result as a pass;
   * where the repair requirements come from: independently written requirements (repair tasks) for the
     repair-eligible held-out cases, or an explicit restriction to cases with an patchwarden-claimed requirement;
   * ItyFuzz in both configurations (default detectors and `-d all`), reported separately (the commands below).

5. **Screen the FORGE-Curated and EVMbench subsets** (multi-file projects). This needs a project-level input
   (repository or source root plus build) for every adapter, and a finding-level labeling of which findings fall into
   which category. Until then the driver records those cases as NOT_EXECUTED (screening pending). The screening uses
   the benchmark files only, never tool results.

6. **The final held-out run** (frozen hashes are checked first; resumable; results in `results/phase6/heldout/`):

   ```bash
   python scripts/phase6_pilot.py env --split final_heldout --confirm-final
   python scripts/phase6_pilot.py tools --split final_heldout --confirm-final --model MODEL
   python scripts/phase6_pilot.py detect --split final_heldout --confirm-final --tools patchwarden,slither,ityfuzz,ityfuzz_all,symgpt
   python scripts/phase6_pilot.py repair --split final_heldout --confirm-final --model MODEL --tools sguard,sguard_plus,ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined
   python scripts/phase6_pilot.py score --split final_heldout --confirm-final
   ```

   Run tools one at a time (or on separate machines) so fixed wall-clock budgets do not compete for CPUs.

7. **Blinded human adjudication** (at least two independent reviewers per candidate; disagreements adjudicated
   explicitly). Use the Phase 5 protocol on the verification records (directories are searched for
   `verification.json`; keep the key away from the reviewers):

   ```bash
   patchwarden repair verify-export-blind --records results/phase6/heldout/verification --output review_pkg --key review_key.json --evaluators 2
   # each evaluator completes review_pkg/review_forms/evaluator_<n>.json independently; then, one import per form:
   patchwarden repair verify-import-reviews --form review_pkg/review_forms/evaluator_1.json --key review_key.json
   patchwarden repair verify-import-reviews --form review_pkg/review_forms/evaluator_2.json --key review_key.json
   patchwarden repair verify-adjudication-form --records results/phase6/heldout/verification --key review_key.json --output adjudication_form.json
   patchwarden repair verify-score --records results/phase6/heldout/verification --output results/phase6/heldout/repair_scores.json
   ```

8. **Archive and verify:** `python scripts/phase6_archive.py build && python scripts/phase6_archive.py verify <empty dir>`."""


LIMITS = """* **No comparative result yet.** The pilot is a protocol test on 16 development and calibration cases. Its
  numbers are not a held-out comparison, and they support no claim of superiority, equivalence or zero-day discovery.
  patchwarden was built on the development split, including the authored fixtures, and the calibration cases were
  evaluated in Phase 3, so the pilot favours patchwarden by construction. The final held-out benchmark is frozen and
  untouched.
* **No real SLM result.** No Ollama server or researcher-selected model is available here. Part B and the six SLM
  repair arms are NOT EXECUTED, and no number stands in for them.
* **Baselines that could not run** are NOT_EXECUTED with their reason, never zero:
  * SmartInv: GPU-class hardware, an OpenAI key, VeriSol on a specific kernel, hard-coded paths;
  * PropertyGPT: no tool source code is released;
  * SmartFix: the Docker image compiles Z3 from source and installs about 50 solc versions, beyond this session's
    disk allowance;
  * DeFinery: needs an author-written property, a violating trace and a driver contract per task;
  * ContractTinker: needs the OpenAI API, outside the local-SLM setting;
  * ACFix: no public implementation was found.
* **Pilot deviations from the protocol, disclosed:**
  * the patchwarden and ItyFuzz detection runs ran concurrently on 4 CPUs (with Slither, a Docker build and SymGPT at
    times), so the fixed 240 s budgets may have had less CPU than on an idle machine. Runtimes are indicative;
  * ItyFuzz used `-d all` (`ityfuzz_all`), every detector, not only its high-confidence default. Its Reentrancy
    oracle stops at its first report within a second on contracts that send ether with `call`, including two
    benign controls. The held-out commands therefore run both configurations and report them separately;
  * ItyFuzz aborted on one contract (`sbh-65e595ee2c`) with a main-thread stack overflow (default 8 MB stack). To
    check whether this was an environment limit, the pilot tried two more limits (evidence in
    `detection/ityfuzz_all/superseded/`, not scored):
    * a 256 MB stack also overflowed, after about 1 s;
    * an unlimited stack let it fuzz, but the kernel killed it for lack of memory after 17 s at 13.9 GB.

    The recursion is unbounded, so a higher limit is no fix and endangers concurrent runs. The protocol keeps the
    default limits, and the original record (a tool error, scored UNKNOWN) stands;
  * the machine restarted during the ItyFuzz runs. The interrupted case had no record yet; the resumable driver
    ran it and the remaining case afterwards (marked in `detect_baselines.log`);
  * the first SymGPT pilot invocation failed in the adapter (an attribute-name bug, before SymGPT ran). It was fixed
    and re-run with `--force`; the failed log is kept (`detect_symgpt_attempt1_adapter_bug.log`);
  * the repair-only information was amended once, before any repair tool ran (see Part C).
* **Adapter decisions, documented in the tool table:**
  * sGuard+ needed three environment-only fixes to build and run as documented: the `excrytic-compile` typo, a C
    compiler for `pysha3`, and the solc download (its `urllib` User-Agent is refused by binaries.soliditylang.org).
    Its pre-trained word2vec model is mounted, because the container has no network;
  * SymGPT is scored only on its applicable subset: contracts it recognises as ERC20/721/1155, and a labeled root
    cause in an ERC-specified function. Its rule-type → family mapping is ours and conservative. It chooses its own
    compiler (the lowest version matching the pragma) and skips an indented pragma, which made one pilot case fail
    (the original dataset file has the same indentation).
* **Repair verification depends on a requirement.** A baseline patch is verified only against a task the verifier
  can check:
  * the Phase 5 task (an independently established requirement) for the four authored fixtures;
  * otherwise a requirement patchwarden's own pilot discovery claimed in a function named by the authorized information
    (unreviewed: research mode, provisional at best).

  Patches on other cases are reported as produced but unverified, never as correct or incorrect. This ties
  verifiability to patchwarden's detection, a bias the held-out report must state, or remove with independently
  written requirements.
* **Held-out coverage gap.** The fresh held-out subsets add sb-heists categories that patchwarden does not support
  (reentrancy, unchecked calls, randomness, time, front-running, denial of service). Categorized held-out cases in
  patchwarden-supported families are few, and accounting and multi-transaction defects appear only after the
  FORGE-Curated / EVMbench screening (pending, finding-level).
* **Verifier tooling on baseline patches.** sGuard+ adds an abstract base contract (`sGuardPlus`, with an
  internal constructor) to every patch. Halmos cannot parse that contract's build artifact (`KeyError: 'metadata'`)
  and exits non-zero with a global warning. Under the Phase 5 rules, that is never a bounded claim, so the verified
  sGuard+ patch is `inconclusive_repair` (`security.main` UNKNOWN). This comes from the tooling, not from a verdict
  on the patch. It must be resolved before the held-out run, for every tool alike, without relaxing the rule that a
  missing or unparsed solver result never counts as a pass.
* **Bounded verification only.** Every verification label holds within the stated bounds (Phase 5); none is
  functional equivalence. Human correctness needs at least two independent blinded reviews, and none exist yet."""


def main() -> None:
    t = (ROOT / "scripts" / "phase6_docs_template.md").read_text()
    a = part_a()
    b, bstat = part_b()
    c, cst = part_c()
    d, dst = part_d()
    f, fst = part_f()
    full, _ = pytest_summary("pytest_full_run.log")
    g = [f"* **Part A (hardening):** three changes (new entry points, unique run identity, obligation manifest), each "
         f"with regression tests. Full test suite: {full or 'not run'}.",
         f"* **Part B (real Ollama experiment): {bstat}.**",
         f"* **Part C (benchmark):** {cst.get('cases')} cases, frozen: development {cst.get('splits', {}).get('development')}, "
         f"calibration {cst.get('splits', {}).get('calibration')}, final held-out "
         f"{cst.get('splits', {}).get('final_heldout')}. Labels: {cst.get('labels')}; repair-eligible: "
         f"{cst.get('repair')}; {cst.get('amendments')} pre-run amendment to the repair-only information.",
         f"* **Part D (adapters):** installed and runnable here: "
         f"{', '.join('`' + x + '`' for x in dst.get('executed', []))} (the pilot ran every one of them except the "
         f"default-detector `ityfuzz` configuration). NOT_EXECUTED, with reasons: "
         f"{', '.join('`' + x + '`' for x in dst.get('not_executed', []))}."]
    if fst:
        pt = fst["per_tool"]
        g.append(f"* **Part F (pilot, {fst['cases']} development/calibration cases; a protocol test, not a result):** "
                 "conventional TP/FP/FN/TN/UNKNOWN/UNSUPPORTED: "
                 + "; ".join(f"`{k}` {'/'.join(str(v[c]) for c in CONV)}" for k, v in pt.items()) + ". Repair: "
                 + "; ".join(f"`{k}` {v['patches_produced']} patch(es), {v['verified']} verifiable against a "
                             f"requirement" + (f" ({', '.join(f'{n} {lb}' for lb, n in sorted(v['labels'].items()))})"
                                               if v["labels"] else "") +
                             f", {v['verified_correct_repair']} verified correct" for k, v in fst["repair"].items())
                 + ". No pilot number is evidence for or against any tool (see Limitations).")
    out = (t.replace("<!--GLANCE-->", "\n".join(g)).replace("<!--PARTA-->", "\n".join(a))
           .replace("<!--PARTB-->", "\n".join(b)).replace("<!--PARTC-->", "\n".join(c))
           .replace("<!--PARTD-->", "\n".join(d)).replace("<!--PARTF-->", "\n".join(f))
           .replace("<!--REPRO-->", "\n".join(repro())).replace("<!--NEXT-->", NEXT).replace("<!--LIMITS-->", LIMITS))
    (ROOT / "docs" / "PHASE6_PREP.md").write_text(out)
    print("docs/PHASE6_PREP.md written")


if __name__ == "__main__":
    main()
