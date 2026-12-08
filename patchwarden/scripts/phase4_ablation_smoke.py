"""Harness check of the Phase 4 ablation runner with a MOCK Ollama model.

The mock answers patch requests with one canned, correct patch per contract and rerank requests with the heuristic
order, whatever the prompt says. Every configuration therefore receives the same patch, and the run shows only that
the five configurations execute under identical budgets and get scored. It does NOT compare localization methods;
that needs a real SLM (`patchwarden repair ablation --provider ollama --model TAG ...`).

    python scripts/phase4_ablation_smoke.py OUT_DIR TASK.json [TASK.json ...]
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # tests.mock_ollama

PATCHES = {
    "OwnedVault": ("proposeOwner(address)", "        pendingOwner = next;",
                   '        require(msg.sender == owner, "not owner");\n        pendingOwner = next;'),
    "Airdrop": ("claim()", "        claimed[msg.sender] = true;",
                '        require(!claimed[msg.sender], "already claimed");\n        claimed[msg.sender] = true;'),
    "SharedWallet": ("withdrawFor(address,uint256)", '        require(balances[account] >= amount, "insufficient");',
                     '        require(account == msg.sender, "not account owner");\n'
                     '        require(balances[account] >= amount, "insufficient");'),
    "Counter": ("add(uint256)", "        total += x;", "        require(total + x >= total);\n        total += x;"),
}


def chat_fn(payload: dict) -> dict:
    text = "\n".join(m.get("content", "") for m in payload.get("messages") or [])
    props = (payload.get("format") or {}).get("properties") or {}
    if "ranking" in props:
        ids = re.findall(r"^- (L\d+):", text, re.M)
        return {"content": json.dumps({"ranking": [{"id": i, "reason": "mock: heuristic order"} for i in ids]})}
    for contract, (fn, orig, repl) in PATCHES.items():
        if f"Contract `{contract}`" in text:
            return {"content": json.dumps({"requirement_id": "mock", "summary": "canned mock patch", "edits": [
                {"file": "Target.sol", "location_id": "L1", "anchor": {"contract": contract, "function": fn},
                 "original": orig, "replacement": repl, "explanation": "canned reply of the mock model"}]})}
    return {"content": "{}"}


def main() -> None:
    from patchwarden.config import load_config
    from patchwarden.repair.ablation import run_ablation
    from patchwarden.repair.llm import OllamaClient, OllamaSettings, establish_model
    from patchwarden.repair.loop import RepairBudget
    from patchwarden.repair.patch import OllamaPatchGenerator, make_reranker
    from tests.mock_ollama import MockOllama

    out, tasks = Path(sys.argv[1]), sys.argv[2:]
    cfg = load_config(ROOT / "patchwarden.toml")
    with MockOllama(chat_fn=chat_fn) as m:
        client = OllamaClient(m.base_url, backoff_s=0)
        sel = establish_model(OllamaSettings(base_url=m.base_url), "mock-coder:1.5b", interactive=False, client=client)
        gen = OllamaPatchGenerator(client, sel)
        rep = run_ablation(cfg, tasks, gen, out, budget=RepairBudget(max_attempts=2),
                           reranker_factory=lambda recs, deadline=None: make_reranker(client, sel, recs, deadline=deadline),
                           labels_file=str(ROOT / "examples" / "phase4" / "localization_labels.json"))
    rep["note"] = ("HARNESS CHECK with a MOCK model (canned patch per contract): " + rep["note"] +
                   "; these numbers do not compare localization methods")
    (out / "ablation_report.json").write_text(json.dumps(rep, indent=1))
    print(json.dumps(rep["aggregate"], indent=1))


if __name__ == "__main__":
    main()
