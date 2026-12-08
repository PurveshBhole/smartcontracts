"""PropertyGPT track, rules v4 and the v4 model arms (development): pre-registration, detection, proposals, checks,
scoring.

    python -I scripts/pgpt_v4.py prereg    --mat DIR --kb DIR            # bench/propertygpt/protocol_v4.json (once)
    python -I scripts/pgpt_v4.py detect    --mat DIR --work DIR          # rules v4 (main arm) on the subset
    python -I scripts/pgpt_v4.py propose   --mat DIR --kb DIR --arm ARM  # model calls only
    python -I scripts/pgpt_v4.py check     --mat DIR --work DIR --arm ARM
    python -I scripts/pgpt_v4.py score     --mat DIR                     # results/propertygpt_v4/{score.json,tables.md}
    python -I scripts/pgpt_v4.py supersede --deviation ID --step STEP    # set aside the records a deviation re-runs

Deviation V4-D2 (bench/propertygpt/deviations.json): ``propose ... --transport stream`` sends each model call with
``"stream": true`` and joins the streamed reply; without the flag nothing changes.

Same subset (``bench/propertygpt/subset_v2.json``), ground truth (the benchmark's own labels, ``native_labels.json``)
and scoring code as rules v2 and v3. Rules v4 is the frozen v1 detector plus the v2, v3 and v4 overlays
(``src/patchwarden/rules_v4``), installed at run time in each child process; v1, v2 and v3 stay reproducible.

Arms, each run in its own child process per unit, sequentially, in units.json order:

* ``patchwarden_v4``            rules v4 (main arm). Its run also writes the tiers (``tiers.json``): tier 2 and static
                            (v3's) and the modular tier (v4). Tiers are reported, never counted as detections.
* ``patchwarden_v4_rag_glm``    the v4 model arm (``src/patchwarden/llmprops_v4``) with retrieval from PropertyGPT's knowledge
                            base and glm-5.3-flash (the researcher's choice for this arm). Exploratory.
* ``patchwarden_v4_rag_gemma``  the same arm with gemma4:31b, the model of the earlier arms: the MODEL's effect.
* ``patchwarden_v4_norag_glm``  the same arm with glm-5.3-flash and no retrieval: the effect of RETRIEVAL.

Constraints (as v3): all 4 CPUs (taskset 0-3) for one unit at a time, two Halmos workers, 8 GiB address space per
process, 240 s hard limit per unit for the main checking, then at most 60 s for tier 2 and at most 60 s for the
modular tier.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import resource
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# The environment overrides exist only for the plumbing smoke test on a synthetic unit; the benchmark run uses none.
BENCH = Path(os.environ.get("patchwarden_PGPT_V4_BENCH") or ROOT / "bench" / "propertygpt")
OUT = Path(os.environ.get("patchwarden_PGPT_V4_OUT") or ROOT / "results" / "propertygpt_v4")
V1_DET = ROOT / "results" / "propertygpt" / "detection"
V2_DET = ROOT / "results" / "propertygpt_v2" / "detection"
V3_DET = ROOT / "results" / "propertygpt_v3" / "detection"
SUBSET = BENCH / "subset_v2.json"
PROTOCOL = BENCH / "protocol_v4.json"
DEVIATIONS = BENCH / "deviations.json"
BUDGET_S = 240.0
TIER2_S = 60.0
MODULAR_S = 60.0
CPUS = "0-3"
AS_LIMIT = 8 * 1024 ** 3
CONSTRAINTS = {"sequential_units": True, "cpus": CPUS, "halmos_workers": 2, "address_space_limit_bytes": AS_LIMIT,
               "budget_s": BUDGET_S, "tier2_budget_s": TIER2_S, "modular_budget_s": MODULAR_S,
               "time_limit_mode": "hard", "mode": "blind"}
CHILD_TIMEOUT_S = BUDGET_S * 4 + 1800
FROZEN_RULES_HASH = "f0acc0e40298cddf"
IGNORE = shutil.ignore_patterns("workspace", "workspace_*", "workspaces", "out", "cache", "lib")
MAIN = "patchwarden_v4"
OPTIONS = {"temperature": 0.2, "num_ctx": 131072, "num_predict": 65536}
REQUEST_TIMEOUT_S = 1200.0  # per call (CloudModel default 600 s); a reply of 65536 tokens can take longer than 600 s
LISTED = {"glm-5.3-flash": {"digest_listed": "0c238824336d", "modified_at_listed": "2026-08-26T07:00:00-07:00",
                            "parameters_listed": "321323031390 (FP8)", "context_length_listed": 1048576},
          "gemma4:31b": {"digest_listed": "221b330d11a8", "modified_at_listed": "2026-04-02T09:00:00-08:00",
                         "parameters_listed": "32682372656 (BF16)", "context_length_listed": 262144}}
ARMS = {"patchwarden_v4_rag_glm": {"model": "glm-5.3-flash", "retrieval": True,
                               "role": "the v4 model arm: retrieval and the researcher's model for it"},
        "patchwarden_v4_rag_gemma": {"model": "gemma4:31b", "retrieval": True,
                                 "role": "model ablation: the same arm with the model of the earlier arms"},
        "patchwarden_v4_norag_glm": {"model": "glm-5.3-flash", "retrieval": False,
                                 "role": "retrieval ablation: the same arm and model without retrieval"}}
PRIMARY_ARM = "patchwarden_v4_rag_glm"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


V3 = _load("pgpt_v3", "scripts/pgpt_v3.py")  # pure helpers only (unchanged, hashed in protocol_v3.json)
V2 = V3.V2
_sha, _utc, _rel, _finding_row = V2._sha, V2._utc, V2._rel, V2._finding_row
LOGIC_ERROR_FIX = V3.LOGIC_ERROR_FIX


def _units() -> list[dict]:
    return json.loads((BENCH / "units.json").read_text())["units"]


def _subset_ids() -> list[str]:
    keep = {u["unit_id"] for u in json.loads(SUBSET.read_text())["units"] if u["in_subset"]}
    return [u["unit_id"] for u in _units() if u["unit_id"] in keep]


def _blind(unit: dict, mat: Path):
    from patchwarden.bench.phase61.blind import BlindInput

    return BlindInput.from_projection(json.loads((BENCH / "detector_inputs.json").read_text()), unit["blind_id"], mat)


def _model_spec(name: str) -> dict:
    return {"provider": "Ollama Cloud", "base_url": "https://ollama.com", "name": name, **LISTED[name],
            "options": dict(OPTIONS),
            "seed": "0 for the first call of every arm on every unit; call n uses seed n-1",
            "request_timeout_s": REQUEST_TIMEOUT_S,
            "thinking": "not set (the model's default), recorded per call"}


# ------------------------------------------------------------------------------------------ pre-registration
CODE = [*sorted(_rel(f) for f in (ROOT / "src" / "patchwarden" / "rules_v4").glob("*.py")),
        *sorted(_rel(f) for f in (ROOT / "src" / "patchwarden" / "llmprops_v4").glob("*.py")),
        *sorted(_rel(f) for f in (ROOT / "src" / "patchwarden" / "rules_v3").glob("*.py")),
        "src/patchwarden/llmprops/__init__.py", "src/patchwarden/pilot_v2/model.py", "src/patchwarden/repair/llm/ollama.py",
        "scripts/pgpt_v4.py", "scripts/pgpt_v3.py", *V2.CODE]
DATA = [*V2.DATA, "bench/propertygpt/protocol_v2.json", "bench/propertygpt/protocol_v3.json"]
DEV_TESTS = ["tests/unit/test_rules_v4.py", "tests/unit/test_llmprops_v4.py",
             "tests/integration/test_rules_v4_synthetic.py", "tests/integration/test_llmprops_v4_synthetic.py",
             *sorted(f"tests/fixtures/rules_v4/{f.name}" for f in (ROOT / "tests" / "fixtures" / "rules_v4").glob("*.sol"))]


def _baselines(ids: list[str]) -> list[str]:
    out = []
    for uid in ids:
        for p in (ROOT / "results" / "propertygpt" / "codemaps" / f"{uid}.json", V1_DET / "patchwarden" / f"{uid}.json",
                  V1_DET / "slither" / f"{uid}.json", V2_DET / "patchwarden" / f"{uid}.json",
                  V3_DET / "patchwarden_v3" / f"{uid}.json", V3_DET / "patchwarden_v3_llm" / f"{uid}.json"):
            if p.is_file() and p.resolve().is_relative_to(ROOT):
                out.append(_rel(p))
    return out


def _kb_overlap(kb_dir: Path, ids: list[str]) -> dict:
    """Projects of the knowledge base next to the subset's units (recorded; no entry is excluded unless a project IS
    a subset unit's codebase)."""
    from patchwarden.llmprops_v4 import kb as KB

    es = KB.load(kb_dir)
    projects = sorted({e.project for e in es})
    units = {u["unit_id"]: u for u in _units()}
    names = {uid: units[uid]["name"] for uid in ids}
    same = {uid: [p for p in projects if p.split("_")[0].lower() in n.lower().replace(" ", "")
                  or n.lower().replace(" ", "") in p.lower()] for uid, n in names.items()}
    return {"projects": projects, "entries": len(es),
            "name_matches": {k: v for k, v in same.items() if v},
            "excluded_projects": [],
            "reading": "sushi_benttobox (BentoBox, 27 entries) shares only the organisation with pgpt-inc-sushiswap "
                       "(the MISO batch auction, VulnerableBatchAuction); no knowledge-base entry pairs a batch with "
                       "msg.value or delegatecall. No project is the codebase of a subset unit, so nothing is "
                       "excluded."}


def cmd_prereg(a) -> int:
    from patchwarden.discovery.run import rules_hash

    if PROTOCOL.is_file():
        raise SystemExit("protocol_v4.json already exists: a pre-registration is written once")
    if any((OUT / "detection").glob("*/*.json")) or any((OUT / "llm").glob("*/*/*.json")):
        raise SystemExit("v4 results already exist: pre-registration must precede every run")
    v1 = rules_hash()
    if v1 != FROZEN_RULES_HASH:
        raise SystemExit(f"v1 rules hash {v1} != frozen {FROZEN_RULES_HASH}")
    from patchwarden import llmprops_v4 as L
    from patchwarden.llmprops_v4 import kb as KB
    from patchwarden.rules_v4 import install, package_files

    v4 = install()
    ids = _subset_ids()
    units = {u["unit_id"]: u for u in _units()}
    for uid in ids:  # every input present and exact before anything is registered
        _blind(units[uid], a.mat)
    sub = json.loads(SUBSET.read_text())
    proto = {
        "schema": "patchwarden.pgpt_protocol_v4/1", "written_utc": _utc(),
        "written_before_any_rules_v4_benchmark_run": True,
        "question": "On the PropertyGPT RQ2 units whose benchmark data has no issue (subset_v2.json): how many labeled "
                    "vulnerabilities does patchwarden with rules v4 find, next to rules v3, v2, the frozen v1 detector and "
                    "PropertyGPT's published results; how many does the v4 model arm find (retrieval from "
                    "PropertyGPT's knowledge base, glm-5.3-flash, PropertyGPT's revision budget, a wider property "
                    "language); and how much of the arm's result is due to retrieval and how much to the model "
                    "(two ablation arms)?",
        "nature": "DEVELOPMENT RESULT. Rules v4 (src/patchwarden/rules_v4) fixes defects found by reading the v3 runs "
                  "on this benchmark (the DODO witness that did not replay, the missed CVE-2018-14087 operand and "
                  "its undecided multiplications, the time spent on one-call units on ShadowFinance, Ragnarok and "
                  "CVE-2021-33403); the v4 inference was run (inference only, no checking) on the CVE-2018-14087 "
                  "inputs while it was written. The model arm adopts PropertyGPT's published ingredients "
                  "(retrieval, revision budget, ~16 properties) after reading v3's results. No label, no name as "
                  "evidence and no benchmark input is used by the code or its tests, but the design was informed by "
                  "this benchmark, so these results are not a held-out evaluation and do not estimate performance "
                  "on new contracts.",
        "subset": {"file": _rel(SUBSET), "sha256": _sha(SUBSET), "rules": sub["rules"],
                   "tracks": {tr: {"meaning": V2.TRACK_NAMES[tr], "units": t["in_subset"], "left_out": t["left_out"]}
                              for tr, t in sub["tracks"].items()}},
        "ground_truth": "the benchmark's own labels (bench/propertygpt/native_labels.json, deviation D1); no label is "
                        "added or changed",
        "detector": {
            "rules_v1_frozen": v1, "rules_v4": v4,
            "v4_package_sha256": {_rel(f): _sha(f) for f in package_files()},
            "how": "the frozen v1 code and the v2 and v3 overlays, unchanged on disk, plus the rules_v4 overlay "
                   "installed in each child process",
            "changes": {
                "F1 environment stub": "the neutral stub's runtime code is etched at the stubbed addresses; no "
                                       "instance is created, so no address exists in the symbolic run that the "
                                       "concrete replay lacks (the v3 DODO witness passed the instance's address)",
                "F2 U4 operand order": "writes are ordered by the call site of the internal function that makes "
                                       "them; a stored operand assigned a parameter or a constant just before the "
                                       "operation is that parameter or constant",
                "F3 U4 probes": "a second candidate per unchecked multiplication with one operand pinned to "
                                "2**(bits-1) (the product becomes a shift); a probe narrows, never widens",
                "S1 one-call pruning": "an enumerated one-call unit whose call cannot change what the property "
                                       "observes is not checked (v3's rule for the last call of longer sequences)",
                "S2 short first pass": "every unit first runs with a 20 s cap; units stopped by it run again with "
                                       "v3's cap after every unit had its first pass",
                "modular tier": "after the main run, under its own 60 s (15 s per unit): every candidate the main "
                                "run did not confirm, one call at a time from an arbitrary storage state "
                                "(PropertyGPT's checking order); never replayed, never counted"},
            "claimed_finding": "unchanged: replay-confirmed violation of an applicable inferred requirement "
                               "(patchwarden.bench.findings FINDING_CONCLUSIONS)",
            "tiers": {"symbolic_state": "tier 2 (v3), own 60 s, never replayed", "static": "v3's static tier",
                      "modular": "v4's modular tier, own 60 s, never replayed"},
        },
        "llm_arms": {
            "nature": "EXPLORATORY ARMS (development)",
            "arms": {k: {**v, "model_spec": _model_spec(v["model"])} for k, v in ARMS.items()},
            "primary_arm": PRIMARY_ARM,
            "model_choice": "glm-5.3-flash: the researcher's choice for the retrieval arm (Ollama Cloud retired the "
                            "Qwen models first proposed); gemma4:31b: the researcher's model of the earlier arms. "
                            "Options identical for both models (temperature 0.2, num_ctx 131072 so that the longest "
                            "input with the reference section fits, num_predict 65536: in the smoke test on the "
                            "synthetic contract, glm-5.3-flash spent all of 32768 tokens thinking on its first "
                            "proposal); thinking not set (each model's default); per-call timeout 1200 s",
            "limits": L.limits(),
            "knowledge_base": {**KB.fingerprint(a.kb), "source": "the PropertyGPT artifact repository (third-party "
                               "data; kept outside this repository and read as data)",
                               "files_used": dict(KB.KB_FILES), "entries": len(KB.load(a.kb)),
                               "overlap_check": _kb_overlap(a.kb, ids)},
            "retrieval": f"BM25 (k1 1.2, b 0.75) over identifier words: query = the analysed contract's name, its "
                         f"functions' and parameters' names and its state variables' names; documents = each "
                         f"property's name, methods, PropertyGPT's two descriptions and its function bodies; the "
                         f"{L.SHORTLIST} best entries are shown to the model (name, type, project, descriptions, "
                         f"CVL truncated to {L.SHORTLIST_RULE_CHARS} characters), which selects at most "
                         f"{L.MAX_EXAMPLES} (call 'select'); an unreadable selection reply falls back to the first "
                         f"{L.MAX_EXAMPLES} of the shortlist (recorded)",
            "generation": f"one 'propose' call: the source, the entry points, the observable state variables, the "
                          f"readable view functions, the selected reference properties (CVL up to "
                          f"{L.EXAMPLE_RULE_CHARS} characters each, with PropertyGPT's descriptions), the three "
                          f"property kinds; at most {L.MAX_PROPERTIES} properties",
            "revision": f"up to {L.MAX_REPAIRS} 'repair' calls, each returning the validation and compilation "
                        f"errors of the rejected properties; accepted properties are kept; exact duplicates "
                        f"dropped; at most {2 + L.MAX_REPAIRS} calls and {L.MODEL_WALL_S:.0f} s of model time per "
                        f"unit",
            "language": "invariant (assumed before, asserted after 1-3 calls), function (pinned last call, up to "
                        "two setup calls), transition (around the last call of 1-2 calls, any entry point last); "
                        "state variables, mapping entries, ether balances and view calls (pre.f(...)/post.f(...); "
                        "a run on which a view call reverts is not checked); no other call (a call on an argument "
                        "or a stored value is a validation error returned to the model)",
            "checking": "only the accepted model-proposed properties, rules v4 machinery and constraints (240 s, "
                        "two workers, replay, the short first pass, the modular tier)",
            "claimed_finding": "replay-confirmed violation of a model-proposed property (conclusion "
                               "confirmed_violation_unreviewed_user_property); family = the family the model "
                               "declared for that property",
            "caveats": ["a model-proposed property is not an established requirement; its violation can be the "
                        "property's error",
                        "the benchmark contracts and incidents are public and may be in the models' training data "
                        "(contamination); glm-5.3-flash is newer than the incidents",
                        "the knowledge base was built by PropertyGPT's authors, who also built this benchmark"],
            "runs": "proposals (model calls only) for the three arms side by side, each arm one unit at a time in "
                    "units.json order, alongside the main arm and the checks; the checks after the main arm, one "
                    "unit at a time, arm after arm in the order their proposals finish (rag_gemma, the fastest "
                    "model, then rag_glm, then norag_glm), each in units.json order; a unit's check starts only "
                    "after its proposal is written. Every run is separate, so the order does not change a result; "
                    "a unit whose proposal failed (status error) has no check and counts as not detected"},
        "constraints": CONSTRAINTS,
        "runs": "one run per subset unit and arm, sequential, in units.json order; a unit is re-run only if its child "
                "process left no record (infrastructure failure, or a model infrastructure error), and any re-run is "
                "recorded as a deviation",
        "scoring": {
            "primary": "claimed finding in a labeled function and, where the benchmark gives a type, of a family "
                       "compatible with it (frozen CATEGORY_FAMILIES and type mapping, unchanged)",
            "corrected_primary_D2": "as primary, except that the benchmark type 'logic error' places no family "
                                    "restriction (deviation D2, as for v3)",
            "lenient": "claimed finding in a labeled function, any family",
            "code": "scripts/pgpt_native.py _resolve_location and _verdict, unchanged",
            "tiers": "tier-2, static and modular-tier violations located in a labeled function are counted "
                     "separately ('tier evidence'), never as detected",
            "union": "patchwarden_v4 or patchwarden_v4_rag_glm detected (from the two separate runs)",
            "ablations": "per unit and track: rag_glm vs norag_glm (retrieval), rag_glm vs rag_gemma (model); "
                         "differences in detected units listed, with the proposals' counts; no statistical test "
                         "(35 units)",
        },
        "comparisons": {**json.loads((BENCH / "protocol_v3.json").read_text())["comparisons"],
                        "patchwarden_v3": "the pre-registered rules-v3 runs in results/propertygpt_v3 (and its model "
                                      "arm), re-scored with the same criteria"},
        "reporting": ["per track: detected / subset units (primary, corrected primary, lenient) for every arm",
                      "paired per unit: v4 vs v3, v4 vs PropertyGPT, each model arm and the union vs PropertyGPT",
                      "the two ablations per unit",
                      "every claimed finding away from the labeled functions, listed (not scored)",
                      "tier evidence per unit (tier 2, static, modular); wall time and time-limited runs; model "
                      "calls, tokens and time per arm",
                      "no claim of superiority or equivalence; UNKNOWN never counts as detected",
                      "deviations in bench/propertygpt/deviations.json; superseded results kept"],
        "development_tests": {"files": {p: _sha(ROOT / p) for p in DEV_TESTS},
                              "note": "synthetic contracts written for v4 development (not benchmark code); the "
                                      "model arm was smoke-tested with both models on the synthetic share-token "
                                      "contract only, and this runner end to end (prereg, detect, propose, check, "
                                      "score, a recorded code deviation) on a synthetic two-unit copy of the "
                                      "benchmark layout made of the v4 fixtures; in that run one accepted gemma "
                                      "property called an argument (arg.newMaintainer()) and its harness did not "
                                      "build, so the validation now rejects such calls (tested in "
                                      "tests/unit/test_llmprops_v4.py); no v4 proposal or checking run on any "
                                      "benchmark input before this pre-registration"},
        "code_sha256": {p: _sha(ROOT / p) for p in CODE + DATA + _baselines(ids)},
    }
    proto["protocol_sha256"] = hashlib.sha256(json.dumps(proto, sort_keys=True).encode()).hexdigest()
    PROTOCOL.write_text(json.dumps(proto, indent=1, ensure_ascii=False) + "\n")
    print(f"pre-registered: {PROTOCOL} ({proto['protocol_sha256'][:16]}) at {proto['written_utc']}; rules {v4}")
    return 0


def _deviations(proto: dict) -> list[dict]:
    if not DEVIATIONS.is_file():
        return []
    return [d for d in json.loads(DEVIATIONS.read_text())["deviations"]
            if d.get("protocol_sha256") == proto["protocol_sha256"]]


def _check_prereg() -> dict:
    if not PROTOCOL.is_file():
        raise SystemExit("no pre-registration (run prereg first)")
    proto = json.loads(PROTOCOL.read_text())
    want, used = V3._locked_hashes(proto, _deviations(proto))
    changed = [k for k, v in want.items() if _sha(ROOT / k) != v]
    if changed:
        raise SystemExit(f"files changed after pre-registration: {changed} (record a deviation first)")
    proto["_code_deviations"] = used
    return proto


def _check_kb(proto: dict, kb_dir: Path) -> None:
    from patchwarden.llmprops_v4 import kb as KB

    want = proto["llm_arms"]["knowledge_base"]["files"]
    got = KB.fingerprint(kb_dir)["files"]
    if got != want:
        raise SystemExit(f"the knowledge base differs from the pre-registered one: {got} != {want}")


# ------------------------------------------------------------------------------------------ child processes
def _proposal_file(arm: str, uid: str) -> Path:
    return OUT / "llm" / arm / "proposals" / f"{uid}.json"


def cmd_run_one(a) -> int:
    """Rules v4 (main arm) or one model arm's check on one unit, inside the child process."""
    from patchwarden.rules_v4 import install

    v4 = install()  # refuses to run if the frozen v1 files changed
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.config import load_config

    unit = next(u for u in _units() if u["unit_id"] == a.unit)
    inp = _blind(unit, a.mat).tool_inputs()  # the only thing the adapter receives
    arm = a.arm
    if arm in ARMS:
        _install_llm_candidates(arm, unit["unit_id"])
    work = Path(a.work) / arm / unit["blind_id"]
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    try:
        rec = registry()["patchwarden"].detect(inp, ROOT, work, BUDGET_S, cfg=load_config(ROOT / "patchwarden.toml"))
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    raw = V3._copy_raw(rec, OUT / "detection" / arm / "raw" / a.unit / "discovery")
    out = {"findings_record": rec, "raw": raw, "rules": v4, "tiers": V3._tiers(rec) if raw else None}
    if arm in ARMS:
        _declared_families(rec, arm, unit["unit_id"])
    Path(a.out).write_text(json.dumps(V3._usage_out(out, t0), indent=1))
    shutil.rmtree(work, ignore_errors=True)
    return 0


def _accepted(arm: str, uid: str) -> list[dict]:
    return (json.loads(_proposal_file(arm, uid).read_text()).get("proposal") or {}).get("accepted") or []


def _install_llm_candidates(arm: str, uid: str) -> None:
    from patchwarden import llmprops_v4 as L
    from patchwarden.discovery import run as R
    from patchwarden.rules_v3 import env_v3

    L.install_templates()
    prop = json.loads(_proposal_file(arm, uid).read_text())
    cands = L.candidates_of(uid, _accepted(arm, uid))
    name = prop["proposal"].get("contract")

    def infer(contract, sdg):
        env_v3.register(contract)  # the same environment stubs as the main arm
        return list(cands) if contract.name == name else []

    R.infer_candidates = infer


def _declared_families(rec: dict, arm: str, uid: str) -> None:
    from patchwarden import llmprops_v4 as L

    fam = {c.id: c.property["evidence"]["details"]["family"] for c in L.candidates_of(uid, _accepted(arm, uid))}
    for f in rec.get("findings") or []:
        if f.get("id") in fam:
            f["template_family"], f["family"] = f.get("family"), fam[f["id"]]
    for c in rec.get("checks") or []:
        if c.get("candidate_id") in fam:
            c["family"] = fam[c["candidate_id"]]


def cmd_propose_one(a) -> int:
    """One model arm's proposal for one unit (model calls only), inside the child process."""
    from patchwarden.rules_v4 import install

    v4 = install()
    from patchwarden import llmprops_v4 as L
    from patchwarden.llmprops_v4 import kb as KB

    L.install_templates()
    from patchwarden.config import load_config
    from patchwarden.datasets.registry import resolve_task
    from patchwarden.pilot_v2.model import CloudModel, InfrastructureError
    from patchwarden.pipeline import _open_view, select_target, slither_analyze

    arm = ARMS[a.arm]
    cfg = load_config(ROOT / "patchwarden.toml")
    unit = next(u for u in _units() if u["unit_id"] == a.unit)
    bi = _blind(unit, a.mat)
    inp = bi.tool_inputs()
    task_dir = resolve_task(cfg, inp["task_id"])
    t0 = time.monotonic()
    spec = _model_spec(arm["model"])
    out = {"schema": "patchwarden.pgpt_v4_proposal/1", "unit_id": a.unit, "arm": a.arm, "rules": v4, "model": spec,
           "retrieval": arm["retrieval"]}
    try:
        if arm["retrieval"]:
            out["knowledge_base"] = KB.fingerprint(Path(a.kb))
            index = KB.Index(KB.load(Path(a.kb)))
        else:
            index = None
        view = _open_view(cfg, task_dir, "blind")
        record, facts = slither_analyze(cfg, view, None)
        if record.get("status") != "OK":
            raise RuntimeError(f"analysis failed: {record.get('status')}")
        contract, _sel = select_target(facts, view, None)
        src = Path(inp["source_dir"])
        files = [(str(p.relative_to(src)), p.read_text(errors="replace")) for p in sorted(src.rglob("*.sol"))]
        transport = _streamed_transport() if getattr(a, "transport", "plain") == "stream" else None
        if transport is not None:
            out["transport"] = {"mode": "stream", "deviation": "V4-D2", "calls": transport.log}
        model = CloudModel(spec, request_timeout_s=REQUEST_TIMEOUT_S, transport=transport)
        out["served_listing"] = _listing(model, spec)
        out["proposal"] = L.propose(model, files, contract, cfg, a.unit, index=index)
        out["status"] = "ok"
    except InfrastructureError as exc:
        out.update(status="infrastructure_error", error=str(exc)[:500])
    except Exception as exc:  # recorded, never hidden
        out.update(status="error", error=f"{type(exc).__name__}: {exc}"[:500])
    Path(a.out).write_text(json.dumps(V3._usage_out(out, t0), indent=1, default=str))
    return 0


def _listing(model, spec: dict) -> dict:
    """The model service's listing of the model right before the proposal; a digest that differs from the
    pre-registered one is reported (the proposal goes on: the served model is outside our control)."""
    try:
        m = model.client.find_model(spec["name"])
    except Exception as exc:  # recorded, never hidden
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}
    if m is None:
        return {"error": "the model is not listed"}
    return {"digest": m.digest, "modified_at": m.modified_at,
            "matches_preregistered": bool(m.digest and m.digest.startswith(spec["digest_listed"]))}


# Deviation V4-D2. A non-streamed request whose reply is not complete within about 300 s (time in the service's queue
# included) is cut on its way from the model service (HTTP 502 'upstream request failed' at 300 s): a reply that
# needs longer never arrives, and asking again helps only when the model's next reply happens to be shorter. With
# --transport stream a model call goes out with "stream": true (same model, messages, options and seed) and the
# streamed pieces are joined into the reply a non-streamed request returns. The pre-registered per-call timeout still
# bounds the whole reply (then the call is spent, as before); a stream that sends nothing for 300 s, ends early or
# reports an error is an infrastructure failure, as a dropped connection or a server error is without streaming.
STREAM_STALL_S = 300.0


def _join_stream(lines, t0: float, timeout_s: float, clock=time.monotonic, log: dict | None = None) -> tuple[int, bytes]:
    """The streamed pieces of one /api/chat reply joined into the (status, body) a non-streamed request returns."""
    log = {} if log is None else log
    content, thinking, n = [], [], 0
    for line in lines:
        if not line.strip():
            continue
        d = json.loads(line)
        n += 1
        log.setdefault("first_piece_s", round(clock() - t0, 3))
        log["pieces"] = n
        if d.get("error"):  # the service gave up after the reply had started: a server error, as without streaming
            log["outcome"] = "error_piece"
            return 500, json.dumps({"error": f"the streamed reply ended with an error: {d['error']}"}).encode()
        m = d.get("message") if isinstance(d.get("message"), dict) else {}
        content.append(m.get("content") or "")
        thinking.append(m.get("thinking") or "")
        if d.get("done"):
            msg = {**m, "role": m.get("role") or "assistant", "content": "".join(content)}
            if any(thinking):
                msg["thinking"] = "".join(thinking)
            log["outcome"] = "complete"
            return 200, json.dumps({**d, "message": msg}).encode()
        if clock() - t0 > timeout_s:
            log["outcome"] = "timeout"
            raise TimeoutError(f"the streamed reply was not complete within {timeout_s:.0f} s")
    log["outcome"] = "ended_early"
    raise ConnectionResetError(f"the streamed reply ended after {n} piece(s) without its last piece")


def _streamed_transport(opener=None, clock=time.monotonic):
    """A transport for CloudModel (deviation V4-D2): /api/chat requests are streamed, every other request is sent
    as before. ``transport.log`` lists each streamed request (pieces, time to the first piece, wall time, outcome)."""
    from patchwarden.pilot_v2.model import USER_AGENT, _authorization, proxy_transport

    opener = opener or urllib.request.build_opener()
    plain = proxy_transport(opener)

    def transport(method: str, url: str, body: bytes | None, timeout_s: float) -> tuple[int, bytes]:
        payload = json.loads(body) if method == "POST" and url.endswith("/api/chat") and body else None
        if not isinstance(payload, dict) or payload.get("stream") is not False:
            return plain(method, url, body, timeout_s)
        req = urllib.request.Request(url, data=json.dumps({**payload, "stream": True}).encode(), method=method,
                                     headers={"Content-Type": "application/json", "Accept": "application/x-ndjson",
                                              "User-Agent": USER_AGENT, "Authorization": _authorization()})
        log = {"started_utc": _utc(), "timeout_s": round(timeout_s, 3)}
        transport.log.append(log)
        t0 = clock()
        try:
            with opener.open(req, timeout=min(timeout_s, STREAM_STALL_S)) as r:
                return _join_stream(r, t0, timeout_s, clock, log)
        except urllib.error.HTTPError as exc:
            log["outcome"] = f"http_{exc.code}"
            return exc.code, exc.read() or b""
        except (urllib.error.URLError, TimeoutError) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            if not isinstance(reason, (socket.timeout, TimeoutError)):
                log["outcome"] = "unreachable"
                raise
            if clock() - t0 >= timeout_s:
                log["outcome"] = "timeout"
                raise TimeoutError(f"no complete reply within {timeout_s:.0f} s") from exc
            log["outcome"] = "stalled"
            raise ConnectionResetError(f"the streamed reply stalled: nothing arrived for {STREAM_STALL_S:.0f} s") \
                from exc
        finally:
            log["wall_s"] = round(clock() - t0, 3)

    transport.log = []
    return transport


def _spawn(cmd: str, unit: dict, a, tmp: Path, extra: list[str], timeout: float = CHILD_TIMEOUT_S) -> dict:
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.unlink(missing_ok=True)
    argv = ["taskset", "-c", CPUS, "prlimit", f"--as={AS_LIMIT}", "--", sys.executable, "-I",
            str(Path(__file__).resolve()), cmd, "--unit", unit["unit_id"], "--out", str(tmp),
            "--mat", str(a.mat), *extra]
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        rc, err = p.returncode, (p.stderr or p.stdout or "")[-800:]
    except subprocess.TimeoutExpired:  # a hung child is recorded as an error; the loop goes on
        rc, err = None, f"child process killed after {timeout:.0f} s"
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    out = json.loads(tmp.read_text()) if tmp.is_file() else {"child_error": err}
    usage = {"wall_s": round(time.monotonic() - t0, 2),
             "cpu_s": round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 2),
             "max_rss_kb": out.get("child_peak_rss_kb"), "returncode": rc}
    return {**out, "usage": usage}


def _base(proto: dict, arm: str, uid: str, bi) -> dict:
    return {"schema": "patchwarden.propertygpt_v4_run/1", "protocol_sha256": proto["protocol_sha256"], "tool": arm,
            "rules": proto["detector"]["rules_v4"], "unit_id": uid,
            "code_deviations": list(proto.get("_code_deviations") or []),
            "inputs_given": {"blind_id": bi.blind_id, "files": [list(x) for x in bi.files],
                             "entry_file": bi.entry_file, "compiler": dict(bi.compiler),
                             "contract_candidates": list(bi.contract_candidates)},
            "constraints": CONSTRAINTS, "started_utc": _utc()}


def _detect_arm(a, arm: str) -> int:
    proto = _check_prereg()
    units = {u["unit_id"]: u for u in _units()}
    for uid in _subset_ids():
        if a.only and uid not in a.only.split(","):
            continue
        f = OUT / "detection" / arm / f"{uid}.json"
        if f.is_file():
            continue  # one run per unit
        if arm in ARMS:
            pf = _proposal_file(arm, uid)
            if not pf.is_file() or json.loads(pf.read_text()).get("status") != "ok":
                print(f"{arm} {uid}: no usable proposal yet (run propose first)", flush=True)
                continue
        unit = units[uid]
        bi = _blind(unit, a.mat)  # hashes re-verified before every run
        base = _base(proto, arm, uid, bi)
        res = _spawn("run-one", unit, a, Path(a.work) / "child" / f"{arm}-{uid}.json",
                     ["--work", str(a.work), "--arm", arm])
        fr = res.get("findings_record") or {"run": {"status": "error", "error": res.get("child_error")}, "findings": []}
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({**base, "status": "EXECUTED", "finished_utc": _utc(), "findings_record": fr,
                                 "tiers": res.get("tiers"), "child_rules": res.get("rules"),
                                 "raw": res.get("raw") or [], "usage": res["usage"]}, indent=1) + "\n")
        t = res.get("tiers") or {}
        print(f"{arm} {uid:<28} {fr['run'].get('status'):<12} claimed "
              f"{sum(1 for x in fr.get('findings') or [] if x.get('claim') == 'finding')} tier2 "
              f"{sum(1 for x in t.get('symbolic_state') or [] if x.get('status') == 'VIOLATED')} modular "
              f"{sum(1 for x in t.get('modular') or [] if x.get('status') == 'VIOLATED')} static "
              f"{len(t.get('static') or [])} [{res['usage']['wall_s']} s, rss {res['usage']['max_rss_kb']} kB]",
              flush=True)
    return 0


def cmd_detect(a) -> int:
    return _detect_arm(a, MAIN)


def cmd_check(a) -> int:
    if a.arm not in ARMS:
        raise SystemExit(f"--arm must be one of {sorted(ARMS)}")
    return _detect_arm(a, a.arm)


def cmd_propose(a) -> int:
    from patchwarden.llmprops_v4 import MODEL_WALL_S

    proto = _check_prereg()
    if a.arm not in ARMS:
        raise SystemExit(f"--arm must be one of {sorted(ARMS)}")
    if ARMS[a.arm]["retrieval"]:
        _check_kb(proto, Path(a.kb))
    units = {u["unit_id"]: u for u in _units()}
    for uid in _subset_ids():
        if a.only and uid not in a.only.split(","):
            continue
        f = _proposal_file(a.arm, uid)
        if f.is_file() and json.loads(f.read_text()).get("status") != "infrastructure_error":
            continue  # one proposal per unit; only a unit the model service never answered is tried again
        unit = units[uid]
        bi = _blind(unit, a.mat)
        tries = []
        for attempt in range(3):  # infrastructure errors (no reply for a reason outside the model) are retried
            res = _spawn("propose-one", unit, a, Path(a.work) / "child" / f"propose-{a.arm}-{uid}.json",
                         ["--arm", a.arm, "--kb", str(a.kb or ""),
                          *(["--transport", "stream"] if a.transport == "stream" else [])],
                         timeout=MODEL_WALL_S + 1800)
            tries.append({k: res.get(k) for k in ("status", "error", "child_error")})
            if res.get("status") != "infrastructure_error":
                break
            time.sleep(60 * (attempt + 1))
        f.parent.mkdir(parents=True, exist_ok=True)
        doc = {**_base(proto, f"{a.arm}.propose", uid, bi), **res, "attempts": tries, "finished_utc": _utc()}
        tmp = f.with_name(f".{f.name}.tmp")  # the check loop may read proposals while they are written
        tmp.write_text(json.dumps(doc, indent=1, ensure_ascii=False, default=str) + "\n")
        tmp.replace(f)
        pr = res.get("proposal") or {}
        ret = pr.get("retrieval") or {}
        print(f"propose {a.arm} {uid:<28} {res.get('status')}: accepted {len(pr.get('accepted') or [])}, rejected "
              f"{len(pr.get('rejected') or [])}, calls {len(pr.get('calls') or [])}, examples "
              f"{len(ret.get('selected') or [])} ({ret.get('source', '-')}) [{res['usage']['wall_s']} s]", flush=True)
    return 0


# ------------------------------------------------------------------------------------------ deviations
def _step_paths(step: str, uid: str) -> tuple[Path, Path | None]:
    if step.endswith(".proposals"):
        return _proposal_file(step[:-len(".proposals")], uid), None
    return OUT / "detection" / step / f"{uid}.json", OUT / "detection" / step / "raw" / uid


STEPS = [MAIN, *ARMS, *(f"{k}.proposals" for k in ARMS)]


def cmd_supersede(a) -> int:
    """Move the records of the units a recorded deviation re-runs out of the way (kept, never deleted)."""
    proto = _check_prereg()
    dev = next((d for d in _deviations(proto) if d["id"] == a.deviation), None)
    if dev is None:
        raise SystemExit(f"no deviation {a.deviation} recorded for this protocol")
    reruns = dev.get("reruns") or {}
    units = reruns.get(a.step) if isinstance(reruns, dict) else None
    if not units:
        raise SystemExit(f"deviation {a.deviation} re-runs no unit of step {a.step}")
    for uid in units:
        rec, raw = _step_paths(a.step, uid)
        dst = rec.parent / "superseded" / a.deviation
        if (dst / rec.name).exists():
            print(f"{a.step} {uid}: already set aside under {_rel(dst)}")
            continue
        if not rec.is_file():
            raise SystemExit(f"{a.step} {uid}: no record to set aside")
        dst.mkdir(parents=True, exist_ok=True)
        if raw is not None and raw.is_dir():
            shutil.move(str(raw), str(dst / "raw" / uid))
        doc = json.loads(rec.read_text())
        doc["superseded_by"] = {"deviation": a.deviation, "moved_utc": _utc()}
        (dst / rec.name).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        rec.unlink()
        print(f"{a.step} {uid}: set aside under {_rel(dst)}")
    return 0


# ------------------------------------------------------------------------------------------ scoring
TOOLS = {MAIN: OUT / "detection" / MAIN, **{k: OUT / "detection" / k for k in ARMS},
         "patchwarden_v3": V3_DET / "patchwarden_v3", "patchwarden_v3_llm": V3_DET / "patchwarden_v3_llm",
         "patchwarden_v2": V2_DET / "patchwarden", "patchwarden_v1": V1_DET / "patchwarden", "slither": V1_DET / "slither"}
V4_TOOLS = [MAIN, *ARMS]
KEYS = ("primary", "corrected", "lenient")


def _modular_evidence(pn, rec: dict, names: set) -> list[str]:
    t = rec.get("tiers") or {}
    hits = []
    for x in t.get("modular") or []:
        if x.get("status") != "VIOLATED":
            continue
        fs = set(x.get("functions") or []) | {f for c in x.get("checks") or [] if c.get("status") == "VIOLATED"
                                               for f in c.get("sequence") or []}
        if {pn._bare(f) for f in fs} & names:
            hits.append(x.get("title") or x.get("candidate_id"))
    return hits


def _proposal_summary(arm: str, uid: str) -> dict:
    pf = _proposal_file(arm, uid)
    prop = json.loads(pf.read_text()) if pf.is_file() else {}
    pr = prop.get("proposal") or {}
    calls = pr.get("calls") or []
    usage = [((c.get("record") or {}).get("usage") or {}) for c in calls]
    return {"status": prop.get("status"), "accepted": len(pr.get("accepted") or []),
            "rejected": len(pr.get("rejected") or []), "duplicates": pr.get("duplicates"), "calls": len(calls),
            "repairs": sum(1 for c in calls if c.get("purpose") == "repair"),
            "examples": [s.get("id") for s in ((pr.get("retrieval") or {}).get("selected") or [])],
            "retrieval_source": (pr.get("retrieval") or {}).get("source"),
            "kinds": sorted({(p.get("template") or "") for p in pr.get("accepted") or []}),
            "model_wall_s": round(sum(float((c.get("record") or {}).get("wall_s") or 0) for c in calls), 1),
            "prompt_tokens": sum(int(u.get("prompt_tokens") or 0) for u in usage),
            "output_tokens": sum(int(u.get("output_tokens") or 0) for u in usage),
            "truncated": sum(1 for c in calls if (c.get("record") or {}).get("done_reason") == "length"),
            "listing_matches_preregistered": (prop.get("served_listing") or {}).get("matches_preregistered"),
            "code_deviations": prop.get("code_deviations") or [],
            "superseded": [q.parent.name for q in sorted((pf.parent / "superseded").glob(f"*/{uid}.json"))]}


def cmd_score(a) -> int:
    proto = _check_prereg()
    pn = _load("pgpt_native", "scripts/pgpt_native.py")
    labels = json.loads((BENCH / "native_labels.json").read_text())["units"]
    units = {u["unit_id"]: u for u in _units()}
    rows = []
    for uid in _subset_ids():
        u, lab = units[uid], labels[uid]
        sp = Path(a.mat) / u["blind_id"] / "src" / "Target.sol"
        src = sp.read_text() if sp.exists() else None
        names, missing = pn._resolve_location(uid, lab, src)
        row = {"unit_id": uid, "tracks": u["tracks"], "name": u["name"], "benchmark_type": lab["benchmark_type"],
               "benchmark_functions": lab["functions"], "matched_against": sorted(names),
               "labeled_functions_missing_from_input": missing, "paper": u.get("paper") or {}}
        for tool, d in TOOLS.items():
            fp = d / f"{uid}.json"
            if not fp.is_file():
                row[tool] = {k: False for k in KEYS} | {"status": "NOT_RUN"}
                continue
            rec = json.loads(fp.read_text())
            fr = rec.get("findings_record") or {}
            fs = fr.get("findings") or []
            v = V3._verdicts(pn, lab, names, fs)
            claimed = [f for f in fs if f.get("claim") == "finding"]
            row[tool] = {**v, "status": rec.get("status"), "run_status": (fr.get("run") or {}).get("status"),
                         "claimed": len(claimed), "wall_s": (rec.get("usage") or {}).get("wall_s")}
            if tool in V4_TOOLS:
                row[tool]["away_from_label"] = [_finding_row(f) for f in claimed
                                                if f.get("id") not in set(v["lenient_findings"])]
                row[tool]["matched"] = [_finding_row(f) for f in claimed if f.get("id") in set(v["lenient_findings"])]
                row[tool]["modular_in_labeled_function"] = _modular_evidence(pn, rec, names)
                row[tool]["code_deviations"] = rec.get("code_deviations") or []
                row[tool]["superseded"] = []
                for old_fp in sorted((d / "superseded").glob(f"*/{uid}.json")):
                    old = json.loads(old_fp.read_text())
                    ofr = old.get("findings_record") or {}
                    ov = V3._verdicts(pn, lab, names, ofr.get("findings") or [])
                    row[tool]["superseded"].append({
                        "deviation": old_fp.parent.name, **{k: ov[k] for k in KEYS},
                        "run_status": (ofr.get("run") or {}).get("status"),
                        "wall_s": (old.get("usage") or {}).get("wall_s")})
            if tool == MAIN:
                row[tool]["tiers"] = V3._tier_evidence(pn, rec, names)
        row["union"] = {k: bool(row[MAIN].get(k) or row[PRIMARY_ARM].get(k)) for k in KEYS}
        row["proposals"] = {arm: _proposal_summary(arm, uid) for arm in ARMS}
        rows.append(row)

    def pub(r, key="propertygpt"):
        return bool(r["paper"].get(key))

    def pub_noak(r):
        return pub(r) and not r["paper"].get("propertygpt_after_added_knowledge")

    def get(r, tool, k):
        return bool(r["union"][k] if tool == "union" else r[tool].get(k))

    def paired(rs, tool, ref, k="primary"):
        return {"both": sum(get(r, tool, k) and ref(r) for r in rs),
                "propertygpt_only": sum(ref(r) and not get(r, tool, k) for r in rs),
                "patchwarden_only": sum(get(r, tool, k) and not ref(r) for r in rs),
                "neither": sum(not ref(r) and not get(r, tool, k) for r in rs)}

    def diff(rs, t1, t2, k="primary"):
        return {"only_" + t1: [r["unit_id"] for r in rs if get(r, t1, k) and not get(r, t2, k)],
                "only_" + t2: [r["unit_id"] for r in rs if get(r, t2, k) and not get(r, t1, k)],
                "both": sum(get(r, t1, k) and get(r, t2, k) for r in rs)}

    summary = {}
    arms = [*TOOLS, "union"]
    for tr in ("A", "B", "C"):
        rs = [r for r in rows if tr in r["tracks"]]
        s = {"units": len(rs)}
        for t in arms:
            s[t] = {k: sum(get(r, t, k) for r in rs) for k in KEYS}
            if t != "union":
                s[t].update(time_limited=sum(r[t].get("run_status") == "time_limited" for r in rs),
                            errors=sum(r[t].get("run_status") == "error" for r in rs),
                            not_run=sum(r[t].get("status") == "NOT_RUN" for r in rs))
        s["v4_vs_v3"] = diff(rs, MAIN, "patchwarden_v3")
        s["arm_vs_v3_arm"] = diff(rs, PRIMARY_ARM, "patchwarden_v3_llm")
        s["retrieval_ablation"] = diff(rs, PRIMARY_ARM, "patchwarden_v4_norag_glm")
        s["model_ablation"] = diff(rs, PRIMARY_ARM, "patchwarden_v4_rag_gemma")
        s["tiers"] = {"units_with_tier2_violation": sum(bool((r[MAIN].get("tiers") or {}).get("tier2_violations"))
                                                        for r in rs),
                      "tier2_in_labeled_function": [r["unit_id"] for r in rs
                                                    if (r[MAIN].get("tiers") or {}).get("tier2_in_labeled_function")],
                      "static_in_labeled_function": [r["unit_id"] for r in rs
                                                     if (r[MAIN].get("tiers") or {}).get("static_in_labeled_function")],
                      "modular_in_labeled_function": {t: [r["unit_id"] for r in rs
                                                          if r[t].get("modular_in_labeled_function")]
                                                      for t in V4_TOOLS}}
        if tr in ("A", "C"):
            s["propertygpt_published"] = sum(pub(r) for r in rs)
            for t in (MAIN, *ARMS, "union"):
                s[f"paired_{t}_propertygpt"] = paired(rs, t, pub)
        if tr == "A":
            for k in ("gptscan_plus", "slither", "manticore", "mythril"):
                s[f"{k}_published"] = sum(pub(r, k) for r in rs)
        if tr == "C":
            s["propertygpt_published_without_added_knowledge"] = sum(pub_noak(r) for r in rs)
            for t in (MAIN, "union"):
                s[f"paired_{t}_propertygpt_without_added_knowledge"] = paired(rs, t, pub_noak)
        summary[tr] = s
    totals = {arm: {k: sum(r["proposals"][arm][k] or 0 for r in rows)
                    for k in ("accepted", "rejected", "calls", "repairs", "model_wall_s", "prompt_tokens",
                              "output_tokens", "truncated")} for arm in ARMS}
    for arm in ARMS:
        totals[arm]["model_wall_s"] = round(totals[arm]["model_wall_s"], 1)
    for arm in ARMS:
        totals[arm]["status"] = {st: sum(str(r["proposals"][arm]["status"]) == st for r in rows)
                                 for st in sorted({str(r["proposals"][arm]["status"]) for r in rows})}
        totals[arm]["fallback_selections"] = sum(r["proposals"][arm]["retrieval_source"] == "fallback_lexical"
                                                 for r in rows)
        totals[arm]["listing_changed"] = [r["unit_id"] for r in rows
                                          if r["proposals"][arm]["listing_matches_preregistered"] is False]
    OUT.mkdir(parents=True, exist_ok=True)
    devs = [{"id": d["id"], "recorded_utc": d["recorded_utc"], "applies_to": d.get("applies_to"),
             "reruns": d.get("reruns")} for d in _deviations(proto)]
    doc = {"schema": "patchwarden.pgpt_v4_score/1", "scored_utc": _utc(), "protocol_sha256": proto["protocol_sha256"],
           "nature": proto["nature"], "rules": proto["detector"]["rules_v4"], "criteria": proto["scoring"],
           "deviations": devs, "code_deviations_in_force": proto.get("_code_deviations") or [],
           "summary": summary, "proposal_totals": totals, "rows": rows}
    (OUT / "score.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    (OUT / "tables.md").write_text(_tables(rows, summary, totals, proto, devs))
    print(json.dumps({tr: {t: s[t] for t in arms} for tr, s in summary.items()}, indent=1))
    return 0


NAMES = {"patchwarden_v1": "patchwarden v1 (frozen)", "patchwarden_v2": "patchwarden v2", "patchwarden_v3": "patchwarden v3",
         "patchwarden_v3_llm": "v3 model arm (gemma4:31b, no retrieval)", MAIN: "**patchwarden v4 (development)**",
         "patchwarden_v4_rag_glm": "**v4 model arm: retrieval + glm-5.3-flash**",
         "patchwarden_v4_rag_gemma": "v4 model arm: retrieval + gemma4:31b (model ablation)",
         "patchwarden_v4_norag_glm": "v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation)",
         "union": "v4 or the v4 model arm (retrieval + glm)", "slither": "Slither 0.11.6 (our run)"}


def _ids(xs) -> str:
    return ", ".join(xs) if xs else "none"


def _tables(rows: list[dict], s: dict, totals: dict, proto: dict, devs: list[dict]) -> str:
    A, C = s["A"], s["C"]

    def n(tr, tool, k="primary"):
        return f"{s[tr][tool][k]}/{s[tr]['units']}"

    out = ["# PropertyGPT benchmark: rules v4 and the v4 model arms on the issue-free subset", "",
           f"**{proto['nature'].split('. ', 1)[0].capitalize()}.** {proto['nature'].split('. ', 1)[1]}", "",
           f"Rules: `{proto['detector']['rules_v4']}` (v1 frozen `{proto['detector']['rules_v1_frozen']}`). "
           f"Protocol `{proto['protocol_sha256'][:16]}`. Ground truth: the benchmark's own labels.", "",
           "## Detected units", "",
           "Each cell: primary (frozen criterion) / corrected (D2: the type 'logic error' places no family "
           "restriction) / lenient (a claimed finding in a labeled function, any family).", "",
           "| tool | Track A: CVE ports | Track B: CVE originals | Track C: incidents |", "|---|---|---|---|",
           f"| PropertyGPT (published) | {A['propertygpt_published']}/{A['units']} | not reported | "
           f"{C['propertygpt_published']}/{C['units']} ({C['propertygpt_published_without_added_knowledge']}/"
           f"{C['units']} without added knowledge) |"]
    for t in ("patchwarden_v1", "patchwarden_v2", "patchwarden_v3", "patchwarden_v3_llm", MAIN, *ARMS, "union", "slither"):
        out.append(f"| {NAMES[t]} | " + " | ".join(
            f"{n(tr, t)} / {n(tr, t, 'corrected')} / {n(tr, t, 'lenient')}" for tr in "ABC") + " |")
    out += [f"| GPTScan+ / Slither / Mythril / Manticore (published) | {A['gptscan_plus_published']} / "
            f"{A['slither_published']} / {A['mythril_published']} / {A['manticore_published']} of {A['units']} | "
            "not reported | not reported |", "",
            "Runs cut by the 240 s limit: " + "; ".join(
                f"Track {tr}: " + ", ".join(f"{t.replace('patchwarden_', '')} {s[tr][t]['time_limited']}"
                                            for t in V4_TOOLS) for tr in "ABC") + ".", "",
            "## Ablations (primary criterion)", ""]
    for tr in "ABC":
        ra, ma = s[tr]["retrieval_ablation"], s[tr]["model_ablation"]
        out.append(f"* Track {tr}, retrieval (rag_glm vs norag_glm): both {ra['both']}; only with retrieval "
                   f"{_ids(ra['only_patchwarden_v4_rag_glm'])}; only without {_ids(ra['only_patchwarden_v4_norag_glm'])}.")
        out.append(f"* Track {tr}, model (glm vs gemma, both with retrieval): both {ma['both']}; only glm "
                   f"{_ids(ma['only_patchwarden_v4_rag_glm'])}; only gemma {_ids(ma['only_patchwarden_v4_rag_gemma'])}.")
    out += ["", "## Proposals", "", "| arm | accepted | rejected after repairs | calls | repair calls | model time s | "
            "prompt / output tokens | cut off | status | fallback selections | model listing changed |",
            "|---|---|---|---|---|---|---|---|---|---|---|"]
    for arm in ARMS:
        t = totals[arm]
        out.append(f"| {NAMES[arm].strip('*')} | {t['accepted']} | {t['rejected']} | {t['calls']} | {t['repairs']} | "
                   f"{t['model_wall_s']} | {t['prompt_tokens']} / {t['output_tokens']} | {t['truncated']} | "
                   f"{', '.join(f'{k} {v}' for k, v in t['status'].items())} | {t['fallback_selections']} | "
                   f"{', '.join(t['listing_changed']) or 'no'} |")
    out += ["", "## Separate tiers (never counted as detected)", ""]
    for tr in "ABC":
        t = s[tr]["tiers"]
        out.append(f"* Track {tr}: v4 units with a tier-2 violation: {t['units_with_tier2_violation']}; tier 2 in a "
                   f"labeled function: {_ids(t['tier2_in_labeled_function'])}; static randomness in a labeled "
                   f"function: {_ids(t['static_in_labeled_function'])}; modular-tier violation in a labeled "
                   "function: " + "; ".join(f"{k.replace('patchwarden_', '')} {_ids(v)}"
                                            for k, v in t["modular_in_labeled_function"].items()) + ".")
    out += ["", "## Paired", ""]
    for tr, S in (("A", A), ("C", C)):
        for t in (MAIN, *ARMS, "union"):
            p = S[f"paired_{t}_propertygpt"]
            out.append(f"* Track {tr}, {NAMES[t].strip('*')} vs PropertyGPT: both {p['both']}, PropertyGPT only "
                       f"{p['propertygpt_only']}, patchwarden only {p['patchwarden_only']}, neither {p['neither']}.")
    for tr in "ABC":
        d = s[tr]["v4_vs_v3"]
        out.append(f"* Track {tr}, v4 vs v3: gained {_ids(d['only_patchwarden_v4'])}; lost {_ids(d['only_patchwarden_v3'])}.")
    out += ["", "## Per unit (primary; corrected where it differs)", "",
            "| unit | track | type | labeled functions | PropertyGPT | v3 | v3 arm | v4 | rag+glm | rag+gemma | "
            "glm, no rag | v4 wall s | tier 2 / static / modular |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        tr = r["tracks"][0]
        pg = "n/a" if tr == "B" else ("**yes**" if r["paper"].get("propertygpt") else "no") + (
            " (added knowledge)" if r["paper"].get("propertygpt_after_added_knowledge") else "")

        def cell(t):
            v = r[t]
            c = V3._mk(v)
            if v.get("status") != "NOT_RUN" and v.get("corrected") != v.get("primary"):
                c += " (corrected: yes)"
            return c
        te = r[MAIN].get("tiers") or {}
        mod = sum(1 for t in V4_TOOLS if r[t].get("modular_in_labeled_function"))
        tiers = f"{'t2 ' + str(len(te.get('tier2_in_labeled_function') or [])) if te.get('tier2_violations') else '-'} / " \
                f"{len(te.get('static_in_labeled_function') or []) if te.get('static_sites') else '-'} / {mod or '-'}"
        out.append(f"| {r['unit_id']} | {tr} | {r['benchmark_type'] or '-'} | {', '.join(r['benchmark_functions'])} | "
                   f"{pg} | {cell('patchwarden_v3')} | {cell('patchwarden_v3_llm')} | {cell(MAIN)} | "
                   f"{cell('patchwarden_v4_rag_glm')} | {cell('patchwarden_v4_rag_gemma')} | {cell('patchwarden_v4_norag_glm')} | "
                   f"{r[MAIN].get('wall_s')} | {tiers} |")
    reruns = [(r["unit_id"], t, x) for r in rows for t in V4_TOOLS for x in r[t].get("superseded") or []]
    reprop = [(r["unit_id"], arm, p) for r in rows for arm, p in r["proposals"].items() if p["superseded"]]
    if devs or reruns or reprop:
        out += ["", "## Deviations", ""]
        out += [f"* {d['id']} (recorded {d['recorded_utc']}): see bench/propertygpt/deviations.json"
                + (f"; units: {', '.join(d['applies_to'])}" if isinstance(d.get("applies_to"), list) else "")
                for d in devs or []]
        for uid, t, x in reruns:
            out.append(f"* {uid}, {NAMES[t].strip('*')}: re-run under {x['deviation']} (the re-run is scored); the "
                       f"set-aside run: primary {'yes' if x['primary'] else 'no'}, lenient "
                       f"{'yes' if x['lenient'] else 'no'}, {x['run_status']}, {x['wall_s']} s")
        for uid, arm, p in reprop:
            out.append(f"* {uid}, {arm}: proposal re-made under {', '.join(p['superseded'])}")
    for t in V4_TOOLS:
        out += ["", f"## {NAMES[t].strip('*')}: claimed findings away from the labeled functions (not scored)", ""]
        any_away = False
        for r in rows:
            for f in r[t].get("away_from_label") or []:
                any_away = True
                out.append(f"* {r['unit_id']}: `{f['template']}` ({f['family']}) on {f['functions']}: {f['requirement']}")
        if not any_away:
            out.append("None.")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------------------------ CLI
def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prereg")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--kb", required=True, type=Path)
    for name in ("run-one", "propose-one"):
        p = sub.add_parser(name)
        p.add_argument("--unit", required=True)
        p.add_argument("--out", required=True)
        p.add_argument("--mat", required=True, type=Path)
        p.add_argument("--work", default="")
        p.add_argument("--arm", default=MAIN)
        p.add_argument("--kb", default="")
        if name == "propose-one":
            p.add_argument("--transport", choices=("plain", "stream"), default="plain")  # stream: deviation V4-D2
    p = sub.add_parser("detect")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True)
    p.add_argument("--only", default="")
    p = sub.add_parser("check")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True)
    p.add_argument("--arm", required=True)
    p.add_argument("--only", default="")
    p = sub.add_parser("propose")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--kb", default="")
    p.add_argument("--arm", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--only", default="")
    p.add_argument("--transport", choices=("plain", "stream"), default="plain")  # stream: deviation V4-D2
    p = sub.add_parser("score")
    p.add_argument("--mat", required=True, type=Path)
    p = sub.add_parser("supersede")
    p.add_argument("--deviation", required=True)
    p.add_argument("--step", required=True, choices=STEPS)
    a = ap.parse_args()
    return {"prereg": cmd_prereg, "run-one": cmd_run_one, "propose-one": cmd_propose_one, "detect": cmd_detect,
            "check": cmd_check, "propose": cmd_propose, "score": cmd_score, "supersede": cmd_supersede}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
