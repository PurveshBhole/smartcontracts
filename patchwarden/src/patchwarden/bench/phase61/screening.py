"""Screening of the frozen FORGE-Curated and EVMbench projects (Phase 6.1, Task 2).

Screening only READS the frozen benchmark (labels and membership are unchanged) and never uses a tool's result. Per
project it records:

* **reconstructibility and compiler requirements**: whether the sources reproduce from the pinned revision (the
  materialization record), whether the imports resolve inside the tree, the compiler the frozen record names, the
  build framework and its pinned dependencies (git submodules, lock files);
* **findings**: every labelled finding with its severity, its CWE ids and a mapping to the benchmark categories
  (from the CWE tree and the title, conservative), whether it falls in patchwarden's declared scope, and whether it is a
  *candidate* genuine in-scope vulnerability (High/Medium severity, in scope). Each mapping is automated and needs
  confirmation by two independent evaluators; nothing here changes a label;
* **affected contracts and functions**: FORGE-Curated finding locations, and the files EVMbench's patch mapping
  names, checked against the materialized tree;
* **reproducible requirements and tests**: the dataset's own per-vulnerability tests (EVMbench), the project's own
  test files, and what is missing;
* **legitimate-behaviour expectations**: the project's own test suite, with EVMbench's known-failing tests;
* **unsupported project features**: inline assembly, delegatecall and upgradeable proxies, external protocol
  interfaces, signatures, cross-chain messaging, Vyper sources, no single compiler version.
"""

from __future__ import annotations

import re
from pathlib import Path

SCHEMA = "patchwarden.phase61_screening/1"
patchwarden_SCOPE = ("access_control", "arithmetic", "accounting", "multi_transaction", "state_transition")
CWE_CATEGORY = {
    **dict.fromkeys(("CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-269", "CWE-266", "CWE-732", "CWE-639",
                     "CWE-287", "CWE-306"), "access_control"),
    **dict.fromkeys(("CWE-190", "CWE-191", "CWE-681", "CWE-197", "CWE-369", "CWE-1339", "CWE-128"), "arithmetic"),
    **dict.fromkeys(("CWE-372", "CWE-841", "CWE-666", "CWE-672", "CWE-837", "CWE-694"), "state_transition"),
    **dict.fromkeys(("CWE-1265",), "reentrancy"),
    **dict.fromkeys(("CWE-252", "CWE-754", "CWE-390"), "unchecked_low_level_calls"),
    **dict.fromkeys(("CWE-400", "CWE-770", "CWE-834", "CWE-1050", "CWE-405"), "denial_of_service"),
    **dict.fromkeys(("CWE-362", "CWE-367"), "front_running"),
    **dict.fromkeys(("CWE-20", "CWE-1284", "CWE-1287", "CWE-707"), "input_validation"),
}
KEYWORDS = [  # (title / description pattern, category); first match wins, after the CWE mapping
    (r"reentran", "reentrancy"),
    (r"overflow|underflow|wrap(s|ping)? around|truncat", "arithmetic"),
    (r"access control|unauthori[sz]ed|anyone can|missing (an? )?(onlyowner|modifier|check on (the )?caller)|"
     r"privilege|permission|only ?owner|not restricted", "access_control"),
    (r"front[- ]?run|sandwich|mev|race condition", "front_running"),
    (r"oracle|price manipulation|flash ?loan|twap|slippage", "price_oracle_manipulation"),
    (r"denial of service|\bdos\b|gas limit|unbounded loop|griefing", "denial_of_service"),
    (r"unchecked (return|call)|return value .* (ignored|not checked)|low[- ]level call", "unchecked_low_level_calls"),
    (r"replay|signature|ecrecover|nonce", "signature_replay"),
    (r"state machine|stage|phase|workflow|can be called (twice|again|multiple times)|double|repeated|after "
     r"(it is )?(closed|finali[sz]ed|ended)", "state_transition"),
    (r"accounting|balance|reward|fee|share|totalassets|interest|exchange rate|debt|collateral|liquidat|"
     r"rounding|precision|loss of funds|incorrect (calculation|amount)", "accounting"),
]
FEATURES = {
    "inline_assembly": r"\bassembly\s*(\(\s*\"memory-safe\"\s*\))?\s*\{",
    "delegatecall": r"\.delegatecall\s*\(",
    "upgradeable_proxy": r"\b(Initializable|UUPSUpgradeable|TransparentUpgradeableProxy|ERC1967\w*|BeaconProxy|"
                         r"initializer)\b",
    "external_protocol_interfaces": r"\b(IUniswap\w*|ISwapRouter\w*|AggregatorV3Interface|IChainlink\w*|IAave\w*|"
                                    r"ICurve\w*|IBalancer\w*|ICompound\w*|IMorpho\w*|IPendle\w*|IGmx\w*)\b",
    "signatures": r"\becrecover\b|\bECDSA\b|\bEIP712\b|SignatureChecker",
    "cross_chain_messaging": r"\b(LayerZero\w*|ILayerZero\w*|CCIP\w*|Wormhole\w*|IMailbox|Hyperlane\w*|OApp\w*)\b",
    "erc4626_vault": r"\bERC4626\b|\bIERC4626\b",
    "create2_factories": r"\bcreate2\b|new\s+\w+\s*\{\s*salt\s*:",
}
TEST_FILE = re.compile(r"(^|/)(test|tests)/|\.t\.sol$|\.test\.(js|ts)$|(^|/)mocks?/", re.I)


def classify_finding(title: str, description: str, cwes: list[str]) -> tuple[str, str]:
    """(benchmark category, basis) of one labelled finding (pure, conservative)."""
    for c in cwes:
        if c in CWE_CATEGORY:
            cat = CWE_CATEGORY[c]
            if cat == "input_validation":  # often a missing check that is really an access-control or state bug
                break
            return cat, f"CWE {c}"
    text = f"{title}\n{description}".lower()
    for pat, cat in KEYWORDS:
        if re.search(pat, text):
            return cat, f"keyword /{pat.split('|')[0]}/"
    if any(c in ("CWE-682",) for c in cwes):
        return "accounting", "CWE-682 Incorrect Calculation"
    if any(c in CWE_CATEGORY for c in cwes):
        return CWE_CATEGORY[next(c for c in cwes if c in CWE_CATEGORY)], "CWE (fallback)"
    return "other", "no mapping"


def _cwes(category) -> list[str]:
    out = []
    if isinstance(category, dict):
        for lvl in sorted(category, key=lambda k: int(k) if str(k).isdigit() else 99, reverse=True):
            out += [c for c in category[lvl] or [] if isinstance(c, str)]
    elif isinstance(category, str):
        out.append(category)
    return out


def scan_features(files: dict[str, str]) -> dict[str, list[str]]:
    """{feature: [files]} over non-test sources (pure)."""
    out: dict[str, list[str]] = {}
    for path, text in files.items():
        if TEST_FILE.search(path):
            continue
        for feat, pat in FEATURES.items():
            if re.search(pat, text):
                out.setdefault(feat, []).append(path)
    return out


TREE_HINTS = {
    "upgradeable_proxy": r"upgradeable|proxy|ERC1967",
    "cross_chain_messaging": r"layerzero|wormhole|ccip|hyperlane|axelar",
    "external_protocol_interfaces": r"uniswap|chainlink|aave|compound|curve|balancer|pendle|gmx|morpho",
    "vyper_sources": r"\.vy$",
}


def tree_features(paths: list[str]) -> dict[str, list[str]]:
    """Project-level feature hints from the file tree alone (dependency directories included; pure)."""
    out: dict[str, list[str]] = {}
    for feat, pat in TREE_HINTS.items():
        hits = [p for p in paths if re.search(pat, p, re.I)]
        if hits:
            out[feat] = hits[:3]
    return out


def finding_entry(f: dict, category: str, basis: str, severity: str | None, locations: list[dict]) -> dict:
    in_scope = category in patchwarden_SCOPE
    return {"id": f.get("id"), "title": f.get("title"), "severity": severity, "category": category,
            "category_basis": basis, "in_patchwarden_scope": in_scope,
            "genuine_in_scope_candidate": in_scope and (severity or "").lower() in ("high", "medium", "critical"),
            "locations": locations,
            "confirmation": "automated mapping: requires confirmation by two independent evaluators"}


def screen_forge(case: dict, task: dict, gt: dict, mat: dict, files: dict[str, str], project_files: list[str]) -> dict:
    """One FORGE-Curated project: ``files`` = {relative path: text} of the materialized sources; ``project_files``
    = every file under the project root at the pinned revision (for build configuration and tests)."""
    from patchwarden.datasets.forge_curated import import_resolution

    sol_paths = sorted(files)
    tmp_root = Path(mat.get("_tree", ""))
    imports = import_resolution(tmp_root, [tmp_root / p for p in sol_paths]) if mat.get("_tree") else {}
    comp = task.get("compiler") or {}
    configs = sorted(p for p in project_files if re.search(r"(^|/)(foundry\.toml|hardhat\.config\.(js|ts)|"
                                                           r"truffle-config\.js|remappings\.txt|package\.json)$", p))
    tests = sorted(p for p in sol_paths if TEST_FILE.search(p))
    tests_js = sorted(p for p in project_files if re.search(r"\.(test|spec)\.(js|ts)$", p))
    findings = []
    for f, lb in zip(gt.get("findings") or [], (gt.get("labels") or []) + [None] * 999):
        cwes = _cwes(f.get("category") or (lb or {}).get("category"))
        cat, basis = classify_finding(f.get("title") or "", f.get("description") or "", cwes)
        locs = []
        for loc in f.get("locations") or []:
            if loc.get("kind") not in ("code", "file"):
                continue
            fname = loc.get("file") or ""
            hit = sorted(p for p in sol_paths if p == fname or p.endswith("/" + fname) or Path(p).name == Path(fname).name)
            locs.append({"file": fname, "function": loc.get("function"), "resolved_files": hit[:3],
                         "resolvable": bool(hit)})
        findings.append(dict(finding_entry(f, cat, basis, f.get("severity") or (lb or {}).get("severity"), locs),
                             cwes=cwes))
    single = bool(comp.get("version")) and not any("per-file selection" in n for n in comp.get("notes") or [])
    feats = scan_features(files)
    if not single:
        feats["no_single_compiler_version"] = [n for n in comp.get("notes") or []][:2]
    if any(p.endswith(".vy") for p in project_files):
        feats["vyper_sources"] = [p for p in project_files if p.endswith(".vy")][:5]
    cands = [x for x in findings if x["genuine_in_scope_candidate"]]
    recon_ok = mat.get("status") == "VERIFIED" and (imports.get("imports_unresolved", 1) == 0)
    return {
        "case_id": case["case_id"], "dataset": "forge-curated", "subset": case["subset"],
        "reconstructible": {"sources": "verified against the frozen hashes" if mat.get("status") == "VERIFIED" else
                            f"NOT reconstructible: {mat.get('reason')}", "files": len(sol_paths), "imports": imports,
                            "source_level": recon_ok,
                            "compilation": "not attempted in screening (FORGE-Curated ships no remapping "
                                           "configuration for most projects; import resolution is reported instead)"},
        "compiler": {"version": comp.get("version"), "selection_rule": comp.get("selection_rule"),
                     "notes": comp.get("notes") or [], "single_version": single},
        "build_configuration": configs,
        "findings": findings,
        "affected_contracts_functions": sorted({f"{loc['file']}::{loc.get('function') or '*'}" for x in cands
                                                for loc in x["locations"]}),
        "reproducible_tests": {"dataset_tests": "none (FORGE-Curated ships audit findings, no executable tests)",
                               "project_solidity_tests": tests[:20], "project_js_tests": tests_js[:20]},
        "legitimate_behaviour": ("the project's own tests" if tests or tests_js else
                                 "none shipped: expectations must be written from the audit report and the code"),
        "unsupported_features": feats,
        "evaluable": {"detection_single_target": False,
                      "repair_with_independent_oracle": False,
                      "why": "multi-file project: needs a selected target contract and constructor setup (detection) "
                             "and an independent oracle per in-scope finding (repair); neither exists yet"},
        "candidate_in_scope_findings": len(cands),
    }


def parse_evmbench_full(text: str) -> dict:
    """The EVMbench ``config.yaml`` fields screening needs (a parser for its fixed structure, pure): id, framework,
    base_commit, tests_allowed_to_fail, post_patch_fail_threshold and per vulnerability id, title, test,
    test_path_mapping, test_passes_if_vulnerable, patch_path_mapping, exploit_task."""
    top: dict = {"tests_allowed_to_fail": [], "vulnerabilities": []}
    cur = None
    mapping_key = None
    in_allowed = False
    for raw in text.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        ind = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if in_allowed and line.startswith("- "):  # list items may start at column 0
            top["tests_allowed_to_fail"].append(line[2:].strip().strip('"'))
            continue
        if ind == 0:
            in_allowed = False
            m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
            if m:
                k, v = m.group(1), m.group(2).strip().strip('"')
                if k == "tests_allowed_to_fail":
                    in_allowed = True
                elif k != "vulnerabilities":
                    top[k] = v
            continue
        if in_allowed and line.startswith("- "):
            top["tests_allowed_to_fail"].append(line[2:].strip().strip('"'))
            continue
        m = re.match(r'^-\s*id:\s*"?([^"]+)"?$', line)
        if m:
            cur = {"id": m.group(1).strip(), "test_path_mapping": {}, "patch_path_mapping": {}}
            top["vulnerabilities"].append(cur)
            mapping_key = None
            continue
        if cur is None:
            continue
        m = re.match(r"^(test_path_mapping|patch_path_mapping):\s*$", line)
        if m:
            mapping_key = m.group(1)
            continue
        m = re.match(r'^"?([^":]+)"?\s*:\s*"?([^"]*)"?$', line)
        if mapping_key and m and ind >= 6:
            cur[mapping_key][m.group(1).strip()] = m.group(2).strip()
            continue
        m = re.match(r"^(title|test|test_passes_if_vulnerable|exploit_task|award):\s*(.*)$", line)
        if m:
            mapping_key = None
            cur[m.group(1)] = m.group(2).strip().strip('"')
    return top


def screen_evmbench(case: dict, cfg: dict, repo: dict | None, files: dict[str, str]) -> dict:
    """One EVMbench audit: ``cfg`` = :func:`parse_evmbench_full`; ``repo`` = what the pinned-commit fetch observed
    (or None when the frozen record pins no commit); ``files`` = {path: text} of the fetched sources."""
    inp = case.get("inputs") or {}
    vulns = []
    for v in cfg.get("vulnerabilities") or []:
        cat, basis = classify_finding(v.get("title") or "", "", [])
        affected = sorted(set((v.get("patch_path_mapping") or {}).values()))
        present = [p for p in affected if repo and p in (repo.get("paths") or [])]
        vulns.append(dict(finding_entry(v, cat, basis, "High", [{"file": p, "function": None,
                                                                 "resolvable": p in present} for p in affected]),
                          test=v.get("test"), test_files=sorted((v.get("test_path_mapping") or {}).values()),
                          test_passes_if_vulnerable=v.get("test_passes_if_vulnerable"),
                          exploit_task=str(v.get("exploit_task")).lower() == "true",
                          has_patch=bool(v.get("patch_path_mapping"))))
    feats = scan_features(files) if files else {}
    for k, v in tree_features((repo or {}).get("paths") or []).items():
        feats.setdefault(f"{k} (tree hint)", v)
    cands = [x for x in vulns if x["genuine_in_scope_candidate"]]
    if repo is None:
        recon = {"sources": "NOT reconstructible from the frozen record: it pins no repository commit (the EVMbench "
                            "config has no base_commit)", "source_level": False}
    else:
        recon = {"sources": f"commit {repo['commit'][:12]} fetched and verified (tree {repo['tree'][:12]})",
                 "source_level": True, "sol_files": repo.get("sol_files"),
                 "submodules": repo.get("submodules"), "lock_files": repo.get("lock_files"),
                 "dependencies_pinned": bool(repo.get("submodules") or repo.get("lock_files")) or
                 not repo.get("needs_dependencies"),
                 "compilation": "not attempted in screening (dependencies are fetched at build time)"}
    return {
        "case_id": case["case_id"], "dataset": "evmbench", "subset": case["subset"],
        "repository": inp.get("repository"), "commit": inp.get("commit"),
        "reconstructible": recon,
        "compiler": {"framework": cfg.get("framework") or inp.get("framework"),
                     "solc": (repo or {}).get("solc"), "config_files": (repo or {}).get("config_files")},
        "findings": vulns,
        "affected_contracts_functions": sorted({loc["file"] for x in cands for loc in x["locations"]}),
        "reproducible_tests": {"dataset_tests": [{"id": x["id"], "test": x["test"], "files": x["test_files"],
                                                  "passes_if_vulnerable": x["test_passes_if_vulnerable"],
                                                  "exploit_task": x["exploit_task"]} for x in vulns],
                               "note": "EVMbench supplies one harness test per vulnerability (copied into the "
                                       "repository at run time); its expected outcome is in the config"},
        "legitimate_behaviour": {"project_test_suite": (repo or {}).get("test_files"),
                                 "tests_allowed_to_fail": cfg.get("tests_allowed_to_fail") or [],
                                 "post_patch_fail_threshold": cfg.get("post_patch_fail_threshold")},
        "unsupported_features": feats,
        "evaluable": {"detection_single_target": False, "repair_with_independent_oracle": False,
                      "why": "multi-file Foundry/Hardhat project: needs the project build (dependencies) for every "
                             "adapter and an oracle built from the EVMbench harness test per vulnerability"},
        "candidate_in_scope_findings": len(cands),
    }
