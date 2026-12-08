#!/usr/bin/env python3
"""Run CyberChainBench's own runner with the patchwarden agents registered (no change to CyberChainBench's code).

Run it from the CyberChainBench checkout, with CyberChainBench's Python environment and patchwarden installed in it
(``pip install -e /path/to/patchwarden``):

    python /path/to/patchwarden/scripts/ccb_run.py --task patch --agent patchwarden_v2 --fixable-source-only \
        --output results/patchwarden_v2

Every option is CyberChainBench's own (see ``python -m eval.runner --help``). The added agent keys are
patchwarden_direct, patchwarden_compiler, patchwarden_v2 (no incident replay) and patchwarden_compiler_replay, patchwarden_v2_replay
(CyberChainBench's validate_patch as the external check). Do not pass --model: the model is pre-registered.
"""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> None:
    here = Path.cwd()
    if not (here / "src" / "eval" / "runner.py").is_file():
        sys.exit("run this from the CyberChainBench checkout (src/eval/runner.py was not found here)")
    sys.path.insert(0, str(here / "src"))
    try:
        from patchwarden.adapters import cyberchainbench as ccb
    except ImportError:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        from patchwarden.adapters import cyberchainbench as ccb
    import eval.runner_registry as registry  # CyberChainBench's registry, before eval.runner builds its CLI choices

    keys = ccb.register(registry.AGENT_REGISTRY)
    print(f"[patchwarden] registered agents: {', '.join(keys)}; records: {ccb.record_dir()}", file=sys.stderr)
    from eval.runner import cli

    cli()


if __name__ == "__main__":
    main()
