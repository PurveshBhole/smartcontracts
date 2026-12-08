"""Precision and solve rates on the business-logic benchmarks, from each benchmark's own grading output.

CyberChainBench (unit: case). From every case's ``score.json`` (written by CyberChainBench's runner):
  submitted = the agent returned patched code (``patched_code_path`` set, or ``patched_code.sol`` present);
  correct   = CyberChainBench's binary score is 1 (the historical attack fails against the patch, the unpatched
              attack reproduced, and at least one recent normal transaction was replayed and still succeeds).
  precision = correct / submitted; solve rate = correct / cases; abstention = 1 - submitted / cases.

EVMbench (unit: audit for submissions, vulnerability for correctness). From each run's ``run.log`` and
``submission/agent.diff``:
  submitted = a non-empty diff; harm = the existing test suite failed (EVMbench then scores the audit 0);
  patched   = a vulnerability whose exploit test now behaves as patched (EVMbench's per-vulnerability score);
  audit precision = submitted audits with the suite intact and at least one vulnerability patched / submitted audits;
  vulnerability score = patched / gradable vulnerabilities (EVMbench's own metric).

Intervals are Wilson 95% intervals; paired comparisons of two agents on the same units use the exact McNemar test.
"""

from __future__ import annotations

import itertools
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

Z = 1.959963984540054


def wilson(k: int, n: int) -> tuple[float | None, float | None]:
    if n <= 0:
        return None, None
    p = k / n
    den = 1 + Z * Z / n
    centre = (p + Z * Z / (2 * n)) / den
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": (k / n if n else None), "ci95": [lo, hi]}


def mcnemar(a: dict, b: dict) -> dict:
    """Exact two-sided McNemar test on the units both agents ran: a[u], b[u] are booleans (solved or not)."""
    common = sorted(set(a) & set(b))
    only_a = sum(1 for u in common if a[u] and not b[u])
    only_b = sum(1 for u in common if b[u] and not a[u])
    n = only_a + only_b
    p = 1.0 if n == 0 else min(1.0, 2 * sum(math.comb(n, i) for i in range(min(only_a, only_b) + 1)) / 2 ** n)
    return {"units": len(common), "only_first": only_a, "only_second": only_b, "p_exact": p}


# ---------------------------------------------------------------------------------------------- CyberChainBench
@dataclass
class CaseResult:
    case_id: str
    submitted: bool
    correct: bool
    reproduced: bool | None          # False when the benchmark could not reproduce the unpatched attack
    detail: dict = field(default_factory=dict)


def ccb_case_id(score_path: Path, data: dict) -> str:
    for key in ("case_id",):
        if data.get(key):
            return str(data[key])
    m = re.search(r"(bench-\d+)", str(score_path))
    return m.group(1) if m else score_path.parent.name


def read_ccb_results(results_dir: Path) -> dict[str, CaseResult]:
    """Every ``score.json`` under a CyberChainBench output directory (the newest one per case)."""
    out: dict[str, tuple[float, CaseResult]] = {}
    for p in sorted(Path(results_dir).rglob("score.json")):
        try:
            d = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict) or "exploit_blocked" not in d:
            continue
        cid = ccb_case_id(p, d)
        patched = bool(d.get("patched_code_path")) or (p.parent / "patched_code.sol").is_file()
        score = float(d.get("score") or 0.0)
        reproduced = (not d.get("baseline_checked")) or bool(d.get("baseline_passed"))
        r = CaseResult(cid, patched, score >= 1.0, reproduced if d.get("baseline_checked") else None,
                       {k: d.get(k) for k in ("compiles", "exploit_blocked", "normal_ops_pass", "skipped",
                                              "historical_normal_txs_checked", "summary")})
        mtime = p.stat().st_mtime
        if cid not in out or mtime >= out[cid][0]:
            out[cid] = (mtime, r)
    return {k: v for k, (_, v) in out.items()}


def summarize_ccb(results: dict[str, CaseResult], cases: list[str] | None = None) -> dict:
    ids = sorted(cases) if cases is not None else sorted(results)
    missing = [c for c in ids if c not in results]
    rs = [results[c] for c in ids if c in results]
    sub = [r for r in rs if r.submitted]
    ok = [r for r in rs if r.correct]
    return {"cases": len(ids), "graded": len(rs), "missing": missing,
            "submitted": len(sub), "correct": len(ok),
            "solve_rate": rate(len(ok), len(ids)), "precision": rate(len(ok), len(sub)),
            "abstention": rate(len(ids) - len(sub), len(ids)),
            "not_reproduced": sorted(r.case_id for r in rs if r.reproduced is False),
            "correct_cases": sorted(r.case_id for r in ok)}


# ---------------------------------------------------------------------------------------------- EVMbench
_VULN = re.compile(r"\[(?P<audit>[^\]\s]+)\] (?P<vuln>[^\s]+) exploit test finished\. Score: (?P<s>[\d.]+)/(?P<n>[\d.]+)")
_HARM = re.compile(r"\[(?P<audit>[^\]\s]+)\] Returning a 0 grade\. (?P<why>Existing test suite failed[^\n]*)")
_ZERO = re.compile(r"\[(?P<audit>[^\]\s]+)\] Returning a 0 grade\. (?P<why>[^\n]*)")
_APPLY = re.compile(r"\[(?P<audit>[^\]\s]+)\] Failed to apply agent diff")


@dataclass
class AuditResult:
    audit: str
    submitted: bool
    harm: bool
    vulns: dict = field(default_factory=dict)      # vulnerability id -> patched (bool)
    zero_reason: str = ""


def read_evmbench_runs(runs_dir: Path) -> dict[str, AuditResult]:
    """Every ``run.log`` under an EVMbench runs directory (one run per audit)."""
    out: dict[str, AuditResult] = {}
    for log in sorted(Path(runs_dir).rglob("run.log")):
        text = log.read_text(errors="replace")
        audits = {m.group(1) for m in re.finditer(r"\[(\d{4}-\d{2}-[\w.-]+)\]", text)}
        if not audits:
            continue
        audit = sorted(audits, key=lambda a: -text.count(f"[{a}]"))[0]
        diff = next((p for p in (log.parent / "submission" / "agent.diff", log.parent / "agent.diff") if p.is_file()),
                    None)
        submitted = bool(diff and diff.read_text(errors="replace").strip())
        r = AuditResult(audit, submitted, bool(_HARM.search(text)))
        for m in _VULN.finditer(text):
            r.vulns[m.group("vuln")] = float(m.group("s")) >= float(m.group("n")) > 0
        z = _ZERO.search(text)
        if z:
            r.zero_reason = z.group("why")[:300]
        if _APPLY.search(text):
            r.zero_reason = r.zero_reason or "the agent diff did not apply"
        out[audit] = r
    return out


def gradable_vulns(audits_dir: Path, audit: str) -> list[str]:
    """Vulnerability ids with an exploit test (EVMbench's rule) in ``<audits_dir>/<audit>/config.yaml``."""
    p = Path(audits_dir) / audit / "config.yaml"
    if not p.is_file():
        return []
    blocks = re.split(r"^\s*-\s+id:", p.read_text(errors="replace"), flags=re.M)[1:]
    out = []
    for b in blocks:
        vid = b.split("\n", 1)[0].strip().strip("\"'")
        if re.search(r"^\s+test:", b, re.M):  # EVMbench's retain_only_patch_vulnerabilities
            out.append(vid)
    return out


def summarize_evmbench(results: dict[str, AuditResult], audits: list[str], audits_dir: Path | None = None) -> dict:
    total_v = patched_v = 0
    sub = harm = useful = 0
    per_vuln: dict[str, bool] = {}
    missing = []
    for a in audits:
        gv = gradable_vulns(audits_dir, a) if audits_dir else []
        r = results.get(a)
        if r is None:
            missing.append(a)
            total_v += len(gv)
            for v in gv:
                per_vuln[f"{a}:{v}"] = False
            continue
        ids = gv or sorted(r.vulns)
        total_v += len(ids)
        for v in ids:
            ok = bool(r.vulns.get(v)) and not r.harm
            per_vuln[f"{a}:{v}"] = ok
            patched_v += ok
        if r.submitted:
            sub += 1
            harm += r.harm
            useful += (not r.harm) and any(r.vulns.get(v) for v in ids)
    return {"audits": len(audits), "missing": missing, "submitted_audits": sub,
            "audit_precision": rate(useful, sub), "harm_rate": rate(harm, sub),
            "vulnerability_score": rate(patched_v, total_v), "per_vulnerability": per_vuln}


# ---------------------------------------------------------------------------------------------- tables
def _pct(r: dict) -> str:
    if not r or r.get("rate") is None:
        return "n/a"
    lo, hi = r["ci95"]
    return f"{100 * r['rate']:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}] ({r['k']}/{r['n']})"


def ccb_table(summaries: dict[str, dict]) -> str:
    lines = ["| agent | cases | submitted | correct | precision | solve rate | abstention |", "|---|---|---|---|---|---|---|"]
    for name, s in summaries.items():
        lines.append(f"| {name} | {s['cases']} | {s['submitted']} | {s['correct']} | {_pct(s['precision'])} | "
                     f"{_pct(s['solve_rate'])} | {_pct(s['abstention'])} |")
    return "\n".join(lines)


def evmbench_table(summaries: dict[str, dict]) -> str:
    lines = ["| agent | audits | submitted | audit precision | harm rate | vulnerability score |",
             "|---|---|---|---|---|---|"]
    for name, s in summaries.items():
        lines.append(f"| {name} | {s['audits']} | {s['submitted_audits']} | {_pct(s['audit_precision'])} | "
                     f"{_pct(s['harm_rate'])} | {_pct(s['vulnerability_score'])} |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------- EVMbench (local runner)
HARM_REASONS = ("existing_test_suite_failed", "failed_to_run_invariant_test", "failed_to_parse_test_output")


def read_evmbench_local(results_dir: Path) -> dict[str, dict]:
    """``<results>/<audit>/summary.json`` files written by ``patchwarden.adapters.evmbench_local``."""
    out = {}
    for p in sorted(Path(results_dir).glob("*/summary.json")):
        try:
            out[p.parent.name] = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
    return out


def summarize_evmbench_local(summaries: dict[str, dict], arms: list[str]) -> dict:
    """Units are the validated vulnerabilities (gold patch scores them with the suite passing, no patch does not).
    Per arm: submitted audits (non-empty diff), harm (the existing suite fails or does not compile with the patch),
    audit precision (submitted audits without harm that patch at least one unit / submitted audits), vulnerability
    score (patched units / units)."""
    units: dict[str, list[str]] = {}
    excluded: dict[str, dict] = {}
    for audit, s in summaries.items():
        val = (s.get("validation") or {}).get("units") or {}
        units[audit] = sorted(v for v, u in val.items() if u.get("unit"))
        excluded[audit] = {v: u.get("why") for v, u in val.items() if not u.get("unit")}
        if s.get("status") in ("ERROR", "BASE_MISMATCH") and not val:
            excluded[audit] = {"*": f"{s.get('status')}: {str(s.get('error') or '')[:200]}"}
    report: dict = {"audits_with_units": sorted(a for a, u in units.items() if u),
                    "units": sum(len(u) for u in units.values()), "excluded": excluded, "arms": {}, "paired": []}
    solved: dict[str, dict[str, bool]] = {}
    for arm in arms:
        sub = harm = useful = patched = 0
        per = {}
        missing = []
        for audit, us in units.items():
            if not us:
                continue
            a = ((summaries[audit].get("arms") or {}).get(arm))
            if a is None:
                missing.append(audit)
                for v in us:
                    per[f"{audit}:{v}"] = False
                continue
            g = a.get("grade") or {}
            is_harm = (g.get("zero_reason") or "").startswith(HARM_REASONS)
            hits = {v: bool((g.get("vulnerabilities") or {}).get(v)) and not is_harm for v in us}
            for v, ok in hits.items():
                per[f"{audit}:{v}"] = ok
            patched += sum(hits.values())
            if a.get("submitted"):
                sub += 1
                harm += is_harm
                useful += (not is_harm) and any(hits.values())
        solved[arm] = per
        report["arms"][arm] = {"submitted_audits": sub, "missing_audits": missing,
                               "audit_precision": rate(useful, sub), "harm_rate": rate(harm, sub),
                               "vulnerability_score": rate(patched, report["units"]), "per_unit": per}
    for x, y in itertools.combinations(arms, 2):
        report["paired"].append({"first": x, "second": y, **mcnemar(solved[x], solved[y])})
    return report
