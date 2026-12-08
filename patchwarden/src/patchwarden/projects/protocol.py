"""Pre-registered settings of the business-logic benchmark runs (CyberChainBench, EVMbench). Fixed before any run;
``bench/business/protocol.json`` records them with the prompt and code fingerprints.

The model is the researcher's choice (Gemma4 31B on Ollama Cloud, as in the pilot); only the context and output limits
are larger, because project files are much larger than the pilot's single contracts.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

MODEL_SPEC = {
    "provider": "Ollama Cloud",
    "base_url": "https://ollama.com",
    "name": "gemma4:31b",
    "options": {"temperature": 0.2, "num_ctx": 131072, "num_predict": 8192},
}
MAX_CALLS = 12                                  # model calls per task per arm
WALL_S = {"none": 2400.0, "replay": 3600.0}     # wall time per task per arm, by setting
MAX_FILE_CHARS = 150_000                        # shown files (the target file is always shown)
MAX_TARGET_CHARS = 360_000                      # a larger target file is not attempted (TOO_LARGE)

CODE_FILES = ("projects/arms.py", "projects/edits.py", "projects/prompts.py", "projects/workspace.py",
              "projects/protocol.py", "pilot_v2/model.py", "pilot_v2/solidity.py", "pilot_v2/toolchain.py")


def code_fingerprint() -> str:
    """sha256 over the files that decide the arms' behaviour."""
    root = Path(__file__).resolve().parents[1]
    h = hashlib.sha256()
    for rel in CODE_FILES:
        p = root / rel
        h.update(rel.encode() + b"\0" + (p.read_bytes() if p.is_file() else b"missing") + b"\0")
    return h.hexdigest()


def describe() -> dict:
    from patchwarden.projects import prompts
    return {"model": MODEL_SPEC, "max_calls": MAX_CALLS, "wall_s": WALL_S, "max_file_chars": MAX_FILE_CHARS,
            "max_target_chars": MAX_TARGET_CHARS, "prompts_fingerprint": prompts.fingerprint(),
            "code_fingerprint": code_fingerprint()}


if __name__ == "__main__":
    print(json.dumps(describe(), indent=1))
