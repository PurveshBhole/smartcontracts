"""Select each ACFix case's legitimate historical transactions (bench/acfix/legit/<row>.json). Run once, before any
model run; the selection is then frozen. Needs the RPC relay (patchwarden.adapters.rpc_relay)."""
from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from patchwarden.adapters import acfix_harness as H


def one(case: dict, overwrite: bool) -> str:
    p = H.legit_path(case)
    if p.is_file() and not overwrite:
        return f"{case['row']} {case['name']}: kept existing selection"
    t = time.time()
    sel = H.select_legit(case)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(sel, indent=1) + "\n")
    sels = sorted({t['selector'] for t in sel['transactions']})
    return (f"{case['row']} {case['name']}: {len(sel['transactions'])} txs from {sel['candidates']} candidates "
            f"(back to block {sel['scanned_from_block']}), selectors {sels} in {time.time() - t:.0f}s")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rows", type=int, nargs="*")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(argv)
    cases = [c for c in H.load_cases() if not a.rows or c["row"] in a.rows]
    with ThreadPoolExecutor(a.workers) as pool:
        futs = {pool.submit(one, c, a.overwrite): c for c in cases}
        for f in as_completed(futs):
            try:
                print(f.result(), flush=True)
            except Exception as e:  # noqa: BLE001
                print(f"{futs[f]['row']} {futs[f]['name']}: ERROR {type(e).__name__}: {str(e)[:300]}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
