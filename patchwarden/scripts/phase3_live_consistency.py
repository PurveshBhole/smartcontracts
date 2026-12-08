"""Live consistency check for the Phase 3 cost replay (new; the Phase 2.1 check covered only
semantic/baseline/random on the Phase 2.1 sets). For each label-valid cost contract and each strategy,
run discovery LIVE with budget 1 (random: seed 0) and check that it verifies the same candidate the
replay starts with, reaching the same conclusion as that candidate's record in the frozen exhaustive
run. Writes only under results/phase3/live_consistency/."""
import json
import random
import sys
from pathlib import Path

from patchwarden.config import load_config
from patchwarden.discovery.run import rules_hash, run_discovery
from patchwarden.util.jsonio import read_json

cfg = load_config("patchwarden.toml")
R = Path("results/phase3")
OUT = R / "live_consistency"
OUT.mkdir(parents=True, exist_ok=True)
cor = read_json(R / "phase3_evaluation_corrected.json")
contracts = cor["cost_aware"]["contracts"]
rows = []
for cid in contracts:
    rec = read_json(R / "adjudication" / f"{cid}.new.json")
    disc = read_json(rec["discovery"])
    ranking = read_json(disc["artifacts"]["ranking"])
    checkable = {r["candidate_id"]: r for r in disc["records"]
                 if r.get("candidate_status") in ("proposed", "unresolved")}
    for strategy in ("semantic", "cost_aware", "baseline", "random"):
        if strategy == "random":
            ids = sorted(checkable)
            random.Random(0).shuffle(ids)
            replay_first = ids[0]
        else:
            replay_first = next(e["candidate_id"] for e in ranking[strategy] if e["candidate_id"] in checkable)
        live = run_discovery(cfg, rec["task_id"], strategy=strategy, budget=1, seed=0,
                             out_dir=OUT / "runs")
        live_checked = [r for r in live["records"] if r.get("checked")]
        live_first = live_checked[0]["candidate_id"] if live_checked else None
        live_concl = live_checked[0].get("conclusion") if live_checked else None
        frozen_concl = checkable[replay_first].get("conclusion")
        ok = (len(live_checked) == 1 and live_first == replay_first and live_concl == frozen_concl)
        rows.append({"case_id": cid, "strategy": strategy, "replay_first": replay_first, "live_first": live_first,
                     "frozen_conclusion": frozen_concl, "live_conclusion": live_concl,
                     "live_checked": len(live_checked), "consistent": ok, "live_run": live.get("_path")})
        print(cid, strategy, "consistent" if ok else f"MISMATCH {replay_first} vs {live_first} "
              f"({frozen_concl} vs {live_concl})", flush=True)
summary = {"schema": "patchwarden.live_consistency/1", "rules_hash": rules_hash(), "budget": 1, "random_seed": 0,
           "contracts": contracts, "runs": len(rows), "consistent": sum(r["consistent"] for r in rows),
           "rows": rows}
(OUT / "live_consistency.json").write_text(json.dumps(summary, indent=2))
print("DONE", summary["consistent"], "/", summary["runs"])
