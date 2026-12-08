"""PropertyGPT track scored against the benchmark's own labels (deviation D1).

The pre-registered scoring (``scripts/pgpt_compare.py score``) graded against labels the evaluator wrote: line-level
root causes, an incident category, and a "presence" reading that excluded 7 inputs as NOT_GRADABLE. The researcher's
rule is that the ground truth is whatever the benchmark itself labels, and nothing is added. This script applies it.

What PropertyGPT labels (repository at the pinned commit):

* CVEs: the vulnerability type (paper Table IV, also column ``vuln`` of ``RQ2 cve/CVEs_comparision.xlsx``) and the
  CVE description (column ``Description``), which names or quotes the vulnerable function. ``CVE_FUNCTIONS`` below
  lists, for each CVE, the function the description names together with the exact words that name it; ``labels``
  refuses to run if those words are not in the spreadsheet. Two descriptions name no function (CVE-2021-3004,
  CVE-2023-26488). One quotes the vulnerable statement instead of a usable name (CVE-2018-14087: "integer overflow
  in fallback function", statement ``msg.value * buyPrice``); its location is the function of the input that
  contains that statement.
* Incidents: the ``vul function`` column of ``RQ2 smartInv/assets/SmartInvRQ1 -3-.xlsx`` (sheet 统计数据). No type.

Every unit is vulnerable; nothing is excluded. A tool detects a unit when one of its claimed findings (the same
claims as the pre-registered scoring: patchwarden replay-confirmed violations, Slither High/Medium results)

* ``primary``: is located in a labeled function (finding functions or site functions, compared by bare name) and,
  where the benchmark gives a type, belongs to a requirement family compatible with that type (the frozen
  ``CATEGORY_FAMILIES`` with the pre-registered type mapping); where no function is labeled, the type alone;
* ``lenient``: is located in a labeled function, whatever its family (type alone where no function is labeled).

Run errors, time limits and out-of-scope types are simply not detections. The detection runs are the pre-registered
ones (``results/propertygpt/detection/``); nothing is re-run. Output: ``results/propertygpt/native/``.

Usage:
  .venv/bin/python -I scripts/pgpt_native.py labels --pgpt-repo DIR
  .venv/bin/python -I scripts/pgpt_native.py score --mat DIR
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase6 import scoring as _phase6  # noqa: E402,F401  (adds the Phase 6 category keys)
from patchwarden.bench.rootcause import CATEGORY_FAMILIES  # noqa: E402

BENCH = ROOT / "bench" / "propertygpt"
OUT = ROOT / "results" / "propertygpt" / "native"
DET = ROOT / "results" / "propertygpt" / "detection"
TOOLS = ("patchwarden", "slither")

_spec = importlib.util.spec_from_file_location("pgpt_build", ROOT / "scripts" / "pgpt_build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)

INC_SHEET = "RQ2 smartInv/assets/SmartInvRQ1 -3-.xlsx"
INC_TAB = "统计数据"
INC_ALIAS = {"VTF": "VFT(应为VTF)"}  # the sheet's own row name, annotated "should be VTF"

# CVE -> (functions the description names, the words in the description that name them, quoted statement)
CVE_FUNCTIONS = {
    "CVE-2021-34273": (["owned"], "function owned() public", None),
    "CVE-2021-33403": (["transfer"], "function transfer(address _to, uint256 _value)", None),
    "CVE-2018-18425": (["doAirdrop"], "doAirdrop 功能", None),
    "CVE-2021-3004": ([], None, None),
    "CVE-2018-14085": (["sweep"], "function sweep(address _token, uint _amount)", None),
    "CVE-2018-14089": (["transferFrom"], "function transferFrom(address _from, address _to, uint256 _value)", None),
    "CVE-2018-17111": (["onlyOwner"], "The onlyOwner modifier", None),
    "CVE-2018-17987": (["determineWinner"], "The determineWinner function", None),
    "CVE-2019-15079": (["EAI_TokenERC20"], "function EAI_TokenERC20(", None),
    "CVE-2023-26488": ([], None, None),
    "CVE-2021-34272": (["owned"], "function owned() public", None),
    "CVE-2021-34270": (["mintToken"], "function mintToken(address _target, uint256 _mintedAmount)", None),
    "CVE-2018-14087": (["fallback"], "integer overflow in fallback function", "msg.value * buyPrice"),
}
# The pre-registered mapping of PropertyGPT's type words to the frozen categories (labels.json "rules.category").
TYPE_TO_CATEGORY = {"access control": "access_control", "delegatecall": "access_control", "overflow": "arithmetic",
                    "logic error": "accounting", "bad randomness": "bad_randomness"}


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _rows(path: Path, sheet: str) -> list[dict]:
    tab = build.read_xlsx(path)[sheet]
    hdr = [h.strip() for h in tab[0]]
    return [dict(zip(hdr, r + [""] * (len(hdr) - len(r)))) for r in tab[1:]]


def cmd_labels(a) -> int:
    repo = Path(a.pgpt_repo)
    units = json.loads((BENCH / "units.json").read_text())["units"]
    cve_rows = {r["CVE"].strip(): r for r in _rows(repo / build.CVE_SHEET, "Sheet1") if r.get("CVE")}
    inc_rows = {r["Attack"].strip(): r for r in _rows(repo / INC_SHEET, INC_TAB) if r.get("Attack")}
    out = {}
    for u in units:
        if u["group"] == "cve":
            cve = u["name"]
            row = cve_rows[cve]
            fns, words, stmt = CVE_FUNCTIONS[cve]
            desc = _norm(row.get("Description"))
            if words and _norm(words) not in desc:
                raise SystemExit(f"{cve}: the words {words!r} are not in the benchmark's description")
            if stmt and _norm(stmt) not in desc:
                raise SystemExit(f"{cve}: the statement {stmt!r} is not in the benchmark's description")
            out[u["unit_id"]] = {
                "benchmark_type": build.TABLE_IV[cve][0], "sheet_vuln": row.get("vuln"),
                "functions": fns, "quoted_statement": stmt,
                "evidence": words, "source": {"file": build.CVE_SHEET, "sheet": "Sheet1", "row": cve,
                                              "columns": ["vuln", "Description"], "type_from": "paper Table IV"}}
        else:
            name = INC_ALIAS.get(u["name"], u["name"])
            row = inc_rows[name]
            fns = [f.strip() for f in (row.get("vul function") or "").split(",") if f.strip()]
            out[u["unit_id"]] = {
                "benchmark_type": None, "functions": fns, "quoted_statement": None,
                "evidence": row.get("vul function"),
                "source": {"file": INC_SHEET, "sheet": INC_TAB, "row": name, "columns": ["vul function"]}}
    doc = {"schema": "patchwarden.pgpt_native_labels/1",
           "written_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "benchmark": {"repo": build.REPO_URL, "commit": build.COMMIT},
           "rule": "the benchmark's own labels only: CVE type (paper Table IV) and the function its description "
                   "names or the statement it quotes; incident 'vul function'. Every unit is vulnerable.",
           "spreadsheet_sha256": {build.CVE_SHEET: _sha(repo / build.CVE_SHEET), INC_SHEET: _sha(repo / INC_SHEET)},
           "units": out}
    (BENCH / "native_labels.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    print(f"wrote {BENCH / 'native_labels.json'} ({len(out)} units)")
    return 0


def _bare(name: str | None) -> str | None:
    if not name:
        return None
    return name.split("(")[0].split(".")[-1].strip() or None


def _functions_of(f: dict) -> set[str]:
    names = {_bare(x) for x in f.get("functions") or []}
    names |= {_bare(s.get("function")) for s in f.get("sites") or [] if isinstance(s, dict)}
    names |= {_bare(s.get("step_function")) for s in f.get("sites") or [] if isinstance(s, dict)}
    return {n for n in names if n}


def _input_functions(unit_id: str) -> dict[str, list[int]]:
    """bare function name -> [first, last] line, from the scorer's code map of the analysed input."""
    p = ROOT / "results" / "propertygpt" / "codemaps" / f"{unit_id}.json"
    out: dict[str, list[int]] = {}
    if not p.exists():
        return out
    for c in (json.loads(p.read_text()).get("contracts") or {}).values():
        for key, fn in (c.get("functions") or {}).items():
            span = fn.get("span") or []
            name = fn.get("name") or _bare(key)
            if span:
                out.setdefault(name, span)
    return out


def _resolve_location(unit_id: str, lab: dict, src: str | None) -> tuple[set[str], list[str]]:
    """Labeled function names to match, and the labeled names that do not exist in this input."""
    have = _input_functions(unit_id)
    names = set(lab["functions"])
    stmt = lab.get("quoted_statement")
    if stmt and src:
        lines = src.splitlines()
        for name, (lo, hi) in have.items():
            body = _norm(" ".join(lines[lo - 1:hi]))
            if _norm(stmt) in body:
                names.add(name)
    declared = set(re.findall(r"\b(?:function|modifier)\s+([A-Za-z_][A-Za-z0-9_]*)", src or ""))
    missing = [n for n in lab["functions"] if n not in have and n not in declared and n != "fallback"]
    return names, missing


def _verdict(lab: dict, names: set[str], findings: list[dict]) -> dict:
    cat = TYPE_TO_CATEGORY.get((lab.get("benchmark_type") or "").lower())
    fams = CATEGORY_FAMILIES.get(cat, set()) if cat else None
    primary, lenient = [], []
    for f in findings:
        if f.get("claim") != "finding":
            continue
        type_ok = None if fams is None else (f.get("family") in fams)
        if names:
            if _functions_of(f) & names:
                lenient.append(f["id"])
                if type_ok is not False:
                    primary.append(f["id"])
        elif type_ok:  # no labeled function: the type alone
            primary.append(f["id"])
            lenient.append(f["id"])
    return {"primary": bool(primary), "lenient": bool(lenient), "primary_findings": primary,
            "lenient_findings": lenient, "category": cat}


def cmd_score(a) -> int:
    mat = Path(a.mat)
    nl = json.loads((BENCH / "native_labels.json").read_text())
    labels = nl["units"]
    units = {u["unit_id"]: u for u in json.loads((BENCH / "units.json").read_text())["units"]}
    rows = []
    for uid, u in units.items():
        lab = labels[uid]
        sp = mat / u["blind_id"] / "src" / "Target.sol"
        src = sp.read_text() if sp.exists() else None
        names, missing = _resolve_location(uid, lab, src)
        row = {"unit_id": uid, "tracks": u["tracks"], "group": u["group"], "name": u["name"],
               "benchmark_type": lab["benchmark_type"], "benchmark_functions": lab["functions"],
               "matched_against": sorted(names), "labeled_functions_missing_from_input": missing,
               "paper": u.get("paper") or {}}
        for t in TOOLS:
            rec = json.loads((DET / t / f"{uid}.json").read_text())
            fr = rec.get("findings_record") or {}
            v = _verdict(lab, names, fr.get("findings") or [])
            row[t] = {**v, "status": rec.get("status"), "claimed": sum(1 for f in fr.get("findings") or []
                                                                       if f.get("claim") == "finding")}
        rows.append(row)

    def pub(r, key="propertygpt"):
        return bool(r["paper"].get(key))

    summary = {}
    for tr in ("A", "B", "C"):
        rs = [r for r in rows if tr in r["tracks"]]
        s = {"units": len(rs)}
        for t in TOOLS:
            s[t] = {"primary": sum(r[t]["primary"] for r in rs), "lenient": sum(r[t]["lenient"] for r in rs)}
        if tr in ("A", "C"):
            s["propertygpt_published"] = sum(pub(r) for r in rs)
            s["paired_primary"] = {
                "both": sum(r["patchwarden"]["primary"] and pub(r) for r in rs),
                "propertygpt_only": sum(pub(r) and not r["patchwarden"]["primary"] for r in rs),
                "patchwarden_only": sum(r["patchwarden"]["primary"] and not pub(r) for r in rs),
                "neither": sum(not pub(r) and not r["patchwarden"]["primary"] for r in rs)}
        if tr == "A":
            for k in ("gptscan_plus", "slither", "manticore", "mythril"):
                s[f"{k}_published"] = sum(pub(r, k) for r in rs)
        if tr == "C":
            s["propertygpt_published_without_added_knowledge"] = sum(
                pub(r) and not r["paper"].get("propertygpt_after_added_knowledge") for r in rs)
        s["units_with_labeled_functions_missing"] = [r["unit_id"] for r in rs if r["labeled_functions_missing_from_input"]]
        summary[tr] = s
    OUT.mkdir(parents=True, exist_ok=True)
    doc = {"schema": "patchwarden.pgpt_native_score/1",
           "scored_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "deviation": "D1 (bench/propertygpt/deviations.json)",
           "native_labels_sha256": _sha(BENCH / "native_labels.json"),
           "criteria": {"primary": "claimed finding in a labeled function and, where the benchmark gives a type, of a "
                                   "compatible family; type alone where no function is labeled",
                        "lenient": "claimed finding in a labeled function, any family"},
           "summary": summary, "rows": rows}
    (OUT / "score.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    (OUT / "tables.md").write_text(_tables(rows, summary))
    print(json.dumps(summary, indent=1))
    return 0


def _mark(v: dict) -> str:
    if v["primary"]:
        return "✓"
    if v["lenient"]:
        return "(✓)"
    return {"error": "✗ (run failed)", "time_limited": "✗ (time limit)"}.get(v.get("status"), "✗")


def _tables(rows: list[dict], s: dict) -> str:
    yes = lambda b: "✓" if b else "✗"  # noqa: E731
    L = ["# PropertyGPT track scored against the benchmark's own labels", "",
         "Generated by `scripts/pgpt_native.py score` (deviation D1). Ground truth: PropertyGPT's own labels only "
         "(CVE type and the function its description names; incident `vul function`); every unit is vulnerable. "
         "✓ = a claimed finding in a labeled function (and of a compatible type where the benchmark gives one); "
         "(✓) = in a labeled function but of another type (counted only by the lenient criterion); "
         "PropertyGPT, GPTScan+, Mythril, Manticore and 'Slither (paper)' are the paper's published results.", ""]
    L += ["## Track A: the 13 CVEs as PropertyGPT verified them (paper Table IV)", "",
          "| CVE | type | vulnerable function (benchmark) | PropertyGPT | GPTScan+ | Slither (paper) | Manticore | "
          "Mythril | Slither (ours) | patchwarden |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        if "A" not in r["tracks"]:
            continue
        p = r["paper"]
        fn = ", ".join(r["benchmark_functions"]) or "(none named)"
        if r["labeled_functions_missing_from_input"]:
            fn += " (not in this input)"
        L.append(f"| {r['name']} | {r['benchmark_type']} | {fn} | {yes(p.get('propertygpt'))} | "
                 f"{yes(p.get('gptscan_plus'))} | {yes(p.get('slither'))} | {yes(p.get('manticore'))} | "
                 f"{yes(p.get('mythril'))} | {_mark(r['slither'])} | {_mark(r['patchwarden'])} |")
    a = s["A"]
    L.append(f"| **detected** | | | **{a['propertygpt_published']}/13** | {a['gptscan_plus_published']}/13 | "
             f"{a['slither_published']}/13 | {a['manticore_published']}/13 | {a['mythril_published']}/13 | "
             f"{a['slither']['primary']}/13 (lenient {a['slither']['lenient']}) | "
             f"**{a['patchwarden']['primary']}/13** (lenient {a['patchwarden']['lenient']}) |")
    L += ["", "## Track B: the 13 CVEs as released (original contracts; no published results)", "",
          "| CVE | type | vulnerable function (benchmark) | Slither (ours) | patchwarden |", "|---|---|---|---|---|"]
    for r in rows:
        if "B" not in r["tracks"]:
            continue
        fn = ", ".join(r["benchmark_functions"]) or "(none named)"
        if r["labeled_functions_missing_from_input"]:
            fn += " (not in this input)"
        L.append(f"| {r['name']} | {r['benchmark_type']} | {fn} | {_mark(r['slither'])} | {_mark(r['patchwarden'])} |")
    b = s["B"]
    L.append(f"| **detected** | | | {b['slither']['primary']}/13 (lenient {b['slither']['lenient']}) | "
             f"**{b['patchwarden']['primary']}/13** (lenient {b['patchwarden']['lenient']}) |")
    L += ["", "## Track C: the 24 attack incidents (paper Table V)", "",
          "| project | vulnerable function (benchmark) | PropertyGPT (paper) | Slither (ours) | patchwarden |",
          "|---|---|---|---|---|"]
    for r in rows:
        if "C" not in r["tracks"]:
            continue
        p = r["paper"]
        pg = ("✓ (after added knowledge)" if p.get("propertygpt_after_added_knowledge") else "✓") \
            if p.get("propertygpt") else "✗"
        fn = ", ".join(r["benchmark_functions"]) or "(none named)"
        if r["labeled_functions_missing_from_input"]:
            fn += f" ({', '.join(r['labeled_functions_missing_from_input'])} not in this input)"
        L.append(f"| {r['name']} | {fn} | {pg} | {_mark(r['slither'])} | {_mark(r['patchwarden'])} |")
    c = s["C"]
    L.append(f"| **detected** | | **{c['propertygpt_published']}/24** "
             f"({c['propertygpt_published_without_added_knowledge']}/24 without added knowledge) | "
             f"{c['slither']['primary']}/24 | **{c['patchwarden']['primary']}/24** |")
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("labels")
    p.add_argument("--pgpt-repo", required=True)
    p = sub.add_parser("score")
    p.add_argument("--mat", required=True)
    a = ap.parse_args()
    return {"labels": cmd_labels, "score": cmd_score}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
