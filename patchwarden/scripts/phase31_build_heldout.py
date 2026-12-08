"""Build the Phase 3.1 held-out set sources and manifests (run once, before any patchwarden run on them).

Inputs (all local): the flattened OpenZeppelin-based benign controls in bench/heldout31/sources/
(made with `forge flatten` from the OpenZeppelin trees vendored in FORGE-Curated, see
bench/heldout31/PROVENANCE.md), the seeded-fault operators in patchwarden.bench.seeded, and the ingested
sb-heists tasks. Outputs: mutant sources, bench/heldout31/examples.json (adapter manifest; labels are
evaluation-only ground truth), bench/heldout31/label_review.json (pre-run author review of every chosen
seeded fault) and bench/heldout31/natural_sample.json (fixed-seed sample of unused SmartBugs contracts).

Usage: python scripts/phase31_build_heldout.py
"""

from __future__ import annotations

import json
import random
import subprocess
from pathlib import Path

from patchwarden.bench.manifest import DEV_REGISTRY, rel_key
from patchwarden.bench.seeded import SEED, apply, choose, sites

ROOT = Path(__file__).resolve().parent.parent
H = ROOT / "bench" / "heldout31"
SRC = H / "sources"
SOLC = Path.home() / ".solc-select/artifacts/solc-0.8.28/solc-0.8.28"

CONTROLS = {
    # file stem: (main contract, OpenZeppelin basis, families it is benign for, DEV-shared code)
    "TwoStepRegistry": ("TwoStepRegistry", "OpenZeppelin Ownable2Step v5.1 / Ownable v5", ["authorization",
                        "state_transition", "accounting", "arithmetic"], ["OpenZeppelin Ownable v5 (Phase 3 vault)"]),
    "RoleRegistry": ("RoleRegistry", "OpenZeppelin AccessControl v5.4", ["authorization", "arithmetic"], []),
    "PausableCounter": ("PausableCounter", "OpenZeppelin Pausable v5.3 + Ownable v5", ["authorization",
                        "state_transition", "arithmetic", "accounting"], ["OpenZeppelin Ownable v5 (Phase 3 vault)"]),
    "Vesting": ("Vesting", "OpenZeppelin VestingWallet v5.3 + Ownable v5", ["authorization", "asset_outflow",
                "accounting", "arithmetic"], ["OpenZeppelin Ownable v5 (Phase 3 vault)"]),
    "PaymentEscrow": ("PaymentEscrow", "OpenZeppelin Escrow v4.7 + Ownable v4.9", ["authorization",
                      "asset_outflow", "accounting", "arithmetic"], []),
    "Refunds": ("Refunds", "OpenZeppelin RefundEscrow v4.4 + Escrow v4.7 + Ownable v4.9", ["authorization",
                "asset_outflow", "accounting", "state_transition", "arithmetic"], []),
    "Splitter": ("Splitter", "OpenZeppelin PaymentSplitter v4.8", ["asset_outflow", "accounting", "arithmetic"], []),
    "BurnToken": ("BurnToken", "OpenZeppelin ERC20 + ERC20Burnable v4.9", ["authorization", "accounting",
                  "arithmetic", "asset_conservation"], ["ERC20 design (Phase 3 benign token, OpenZeppelin v5)"]),
}

# Pre-run label review (author, before any tool run): is removing this check a genuine defect against the
# control's intended requirement, or a harmless change? Keyed by (control, function, operator).
REVIEW = {
    ("BurnToken", "_transfer", "balance_check"): (True, "transfer debits without the balance check inside "
                                                  "unchecked: the sender balance wraps and tokens are created"),
    ("BurnToken", "_burn", "balance_check"): (True, "burn debits without the balance check inside unchecked: "
                                              "the balance and the total supply wrap"),
    ("PausableCounter", "renounceOwnership", "auth_modifier"): (True, "any account can renounce ownership: the "
                                                               "owner-only pause control is lost"),
    ("PausableCounter", "transferOwnership", "auth_modifier"): (True, "any account can take ownership"),
    ("PausableCounter", "hit", "pause_modifier"): (True, "hit() advances counters while paused, violating the "
                                                   "paused-state requirement"),
    ("PaymentEscrow", "transferOwnership", "auth_modifier"): (True, "any account can take ownership and then "
                                                             "withdraw every payee's deposit to the payee at will "
                                                             "or block withdrawals"),
    ("PaymentEscrow", "deposit", "auth_modifier"): (False, "third-party deposits only add funds for a payee; no "
                                                    "account loses value or control (harmless)"),
    ("Refunds", "deposit", "auth_modifier"): (False, "third-party deposits only add refundable funds for a "
                                              "refundee (harmless)"),
    ("Refunds", "close", "auth_modifier"): (True, "any account can close the escrow: refunds become impossible "
                                            "and the beneficiary can take every deposit"),
    ("Refunds", "enableRefunds", "state_require"): (True, "the owner can leave the terminal Closed state "
                                                    "(Closed -> Refunding); privileged, but the state machine is "
                                                    "broken"),
    ("Refunds", "beneficiaryWithdraw", "state_require"): (True, "the beneficiary withdraws while Active or "
                                                          "Refunding: refundees lose their deposits"),
    ("RoleRegistry", "bump", "auth_modifier"): (True, "any account can act without OPERATOR_ROLE"),
    ("TwoStepRegistry", "transferOwnership", "auth_modifier"): (True, "any account can nominate itself and "
                                                                "accept ownership"),
    ("TwoStepRegistry", "setValue", "auth_modifier"): (True, "any account can set the owner-only value"),
    ("Vesting", "renounceOwnership", "auth_modifier"): (True, "any account can renounce ownership: vested ether "
                                                        "is then released to address(0)"),
    ("Vesting", "transferOwnership", "auth_modifier"): (True, "any account can become the beneficiary and take "
                                                        "the vested ether"),
}

NATURAL_PER_CATEGORY = {"reentrancy": 3, "unchecked_low_level_calls": 3, "denial_of_service": 2,
                        "time_manipulation": 2, "bad_randomness": 2, "front_running": 2, "short_addresses": 1,
                        "other": 2}


def compiles(path: Path) -> bool:
    return subprocess.run([str(SOLC), "--bin", str(path)], capture_output=True).returncode == 0


def main() -> None:
    examples, review_out = [], []
    for stem, (main_c, basis, fams, shared) in CONTROLS.items():
        src_path = SRC / f"{stem}.sol"
        source = src_path.read_text()
        examples.append({
            "id": f"h31-{stem.lower()}", "file": f"sources/{stem}.sol", "main_contract": main_c, "solc": "0.8.28",
            "optimizer": False, "optimizer_runs": 200, "evm_version": "shanghai", "family": "control",
            "variant": "benign", "group": stem, "description": f"held-out benign control built on {basis}",
            "benign_for": fams, "shares_dev_code": shared,
            "provenance": {"basis": basis, "source": "FORGE-Curated vendored openzeppelin-contracts",
                           "independent_of_patchwarden": True, "wrapper": "author-written, constructor/entry wiring only"},
            "labels": [{"family": f} for f in fams], "annotations": []})
        for site in choose(stem, sites(source)):
            key = (stem, site["function"], site["operator"])
            if key not in REVIEW:
                raise SystemExit(f"no pre-run review for {key}")
            genuine, why = REVIEW[key]
            mid = f"{stem}__{site['operator']}_{site['function']}"
            mpath = SRC / f"{mid}.sol"
            mpath.write_text(apply(source, site))
            ok = compiles(mpath)
            review_out.append({**site, "control": stem, "mutant": mid, "compiles": ok, "genuine_defect": genuine,
                               "rationale": why, "reviewer": "patchwarden author (pre-run, not independent)"})
            if not (ok and genuine):
                mpath.unlink()
                continue
            examples.append({
                "id": f"h31-{mid.lower()}", "file": f"sources/{mid}.sol", "main_contract": main_c, "solc": "0.8.28",
                "optimizer": False, "optimizer_runs": 200, "evm_version": "shanghai", "family": site["category"],
                "variant": "vulnerable", "group": stem,
                "description": f"seeded fault ({site['operator']}): removed `{site['removed']}` in {site['function']}",
                "seeded_defect": why, "shares_dev_code": shared,
                "provenance": {"basis": basis, "operator": site["operator"], "seed": SEED,
                               "removed": site["removed"], "mutated_line": site["line"]},
                "labels": [{"family": site["category"], "category": site["category"]}],
                "annotations": [{"id": f"h31-{mid.lower()}:defect", "kind": "requirement", "defect": True,
                                 "expressible": True, "category": site["category"], "lines": [site["label_line"]],
                                 "statement": why, "label_source": "seeded_fault"}]})
    (H / "examples.json").write_text(json.dumps({"schema": "patchwarden.bench_external/1",
                                                 "note": "Phase 3.1 held-out set: independent benign controls and "
                                                         "seeded faults. Evaluation-only ground truth.",
                                                 "examples": examples}, indent=1))
    (H / "label_review.json").write_text(json.dumps({"schema": "patchwarden.label_review/1", "seed": SEED,
                                                     "reviews": review_out}, indent=1))
    # natural out-of-scope sample from unused SmartBugs-curated categories
    idx = json.loads((ROOT / "data/tasks/sb-heists/ground_truth_index.json").read_text())["tasks"]
    used = set()
    p3 = ROOT / "results/phase3/benchmark/manifest.json"
    if p3.is_file():
        used = {c["task_id"] for c in json.loads(p3.read_text())["cases"]}
    rows = {}
    for tid, e in sorted(idx.items()):
        path, cat = e.get("dataset_path") or "", e.get("category")
        if cat in NATURAL_PER_CATEGORY and tid not in used and rel_key(path) not in DEV_REGISTRY:
            rows.setdefault(cat, []).append({"task_id": tid, "dataset_path": path, "category": cat})
    sample = []
    rnd = random.Random(SEED)
    for cat, n in NATURAL_PER_CATEGORY.items():
        grp = rows.get(cat, [])
        sample += sorted(rnd.sample(grp, min(n, len(grp))), key=lambda r: r["dataset_path"])
    (H / "natural_sample.json").write_text(json.dumps({"schema": "patchwarden.natural_sample/1", "seed": SEED,
                                                       "per_category": NATURAL_PER_CATEGORY,
                                                       "excluded": "DEV registry and every Phase 3 benchmark case",
                                                       "cases": sample}, indent=1))
    print(f"controls {len(CONTROLS)}, mutants kept {sum(e['variant'] == 'vulnerable' for e in examples)} "
          f"of {len(review_out)}, natural {len(sample)}")


if __name__ == "__main__":
    main()
