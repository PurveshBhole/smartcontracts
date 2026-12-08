"""PropertyGPT comparison, step 1: build blind detector inputs from PropertyGPT's released RQ2 benchmark.

    python -I scripts/pgpt_build.py --pgpt-repo DIR --materialize DIR

PropertyGPT (Liu et al., NDSS 2025) releases no tool code, only its benchmark contracts and results
(https://github.com/Pr0pertyGPT/PropertyGPT, pinned below). This script builds one blind input per RQ2 unit:

* 13 CVEs, two tracks. Track A (same code as PropertyGPT): for the 10 CVEs whose spreadsheet
  ``RQ2 cve/CVEs_comparision.xlsx`` holds the "simplified + modified" Solidity 0.6.12 version that PropertyGPT
  verified (column ``简化+修改版本结果``), that exact text; the other 3 (marked ``无简化修改``, "no simplified
  version") use the released file in ``RQ2 cve/CVEs/``. Track B (the CVE as published): the released file for all
  13 (10 extra units ``...-orig``; the 3 unported units are shared by both tracks). Several ports no longer contain
  the CVE's defect (e.g. the EAI port turns the typo constructor into a real constructor), hence Track B.
* Track C, 24 attack-incident units: the released files in ``RQ2 smartInv/smartInv_RQ1/``.

Each input is sanitized exactly as in Phase 6.1 (every comment blanked, line numbers kept), named ``Target.sol``,
given an opaque blind id, and written as a Phase 6.1 blind task directory (``task.json``, ``original.json``,
``src/Target.sol``) under ``--materialize`` (outside the repository: third-party code stays in scratch). The
repository gets only the evaluation-side unit list (``bench/propertygpt/units.json``: provenance, hashes, compiler,
PropertyGPT's published outcome) and the blind projection (``bench/propertygpt/detector_inputs.json``).

Compiler rule (fixed before any detection run): a 0.6.12 port uses 0.6.12 (the authors' stated version); an
incident file uses the version its file-name suffix names (``08`` is 0.8.0, ``084`` 0.8.4, ``0612`` 0.6.12, ...);
a released CVE file uses 0.8.0 for ``^0.8.0`` and 0.4.25 for 0.4-era code or no pragma (the version the frozen
detection benchmark uses for SmartBugs-era code). Optimizer off, the compiler's default EVM version.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase61.materialize import sha256_bytes, write_case  # noqa: E402
from patchwarden.datasets.base import deployment_candidates  # noqa: E402
from patchwarden.datasets.sanitize import leakage_scan, sanitize_for_blind  # noqa: E402

BENCH = ROOT / "bench" / "propertygpt"
REPO_URL = "https://github.com/Pr0pertyGPT/PropertyGPT"
COMMIT = "24a80982a6d3d69ad70a114490847d4cccc0609e"
SALT = "patchwarden-propertygpt-blind"
CVE_SHEET = "RQ2 cve/CVEs_comparision.xlsx"
CVE_DIR = "RQ2 cve/CVEs"
INC_DIR = "RQ2 smartInv/smartInv_RQ1"
PAPER = ("Y. Liu et al., PropertyGPT: LLM-driven Formal Verification of Smart Contracts through Retrieval-Augmented "
         "Property Generation, NDSS 2025 (arXiv 2405.02580v2)")

# Released CVE file for each CVE (the spreadsheet's contract_name, matched to the file in RQ2 cve/CVEs/).
CVE_FILE = {
    "CVE-2021-34273": "B2X.sol", "CVE-2021-33403": "BlocklancerToken.sol", "CVE-2018-18425": "Primeo.sol",
    "CVE-2021-3004": "StableYieldCredit.sol", "CVE-2018-14085": "UserWallet.sol",
    "CVE-2018-14089": "VirgoZodiacToken.sol", "CVE-2018-17111": "Coinlancer.sol", "CVE-2018-17987": "Tiles.sol",
    "CVE-2019-15079": "EAITokenERC.sol", "CVE-2023-26488": "SimplifiedERC721.sol", "CVE-2021-34272": "RobotBTC.sol",
    "CVE-2021-34270": "SimplifiedDoftcoin.sol", "CVE-2018-14087": "EncryptedToken.sol",
}
# Paper Table IV (13 CVEs): type, then PropertyGPT, GPTScan+, Slither, Manticore, Mythril (True = detected).
TABLE_IV = {
    "CVE-2021-34273": ("access control", True, True, False, False, False),
    "CVE-2021-33403": ("overflow", True, False, False, False, True),
    "CVE-2018-18425": ("logic error", True, False, False, False, False),
    "CVE-2021-3004": ("logic error", False, False, False, False, False),
    "CVE-2018-14085": ("delegatecall", False, False, True, False, False),
    "CVE-2018-14089": ("logic error", True, True, False, False, False),
    "CVE-2018-17111": ("access control", False, False, False, False, False),
    "CVE-2018-17987": ("bad randomness", False, True, False, False, False),
    "CVE-2019-15079": ("access control", True, False, False, False, False),
    "CVE-2023-26488": ("logic error", True, False, False, False, False),
    "CVE-2021-34272": ("access control", True, True, False, False, False),
    "CVE-2021-34270": ("overflow", True, True, False, False, True),
    "CVE-2018-14087": ("overflow", True, False, False, False, True),
}
TABLE_IV_TOOLS = ("propertygpt", "gptscan_plus", "slither", "manticore", "mythril")
# Paper Table V (24 attack incidents) in the paper's order: project, released file, detected by PropertyGPT.
# "after_added_knowledge": the repository's smartInvRQ2.md / SmartInvRQ1 -3-.xlsx record these 8 as missed by the
# first run and detected only after new examples were added to PropertyGPT's knowledge base ("New knowledge can be
# detected"; Ragnarok: "Existing knowledge can be detected").
TABLE_V = [
    ("dfxFinance", "dfxfinance08.sol", True), ("AnySwap", "anyswap08.sol", False), ("Dodo", "dodo069.sol", True),
    ("Bancor", "bancor08.sol", True), ("BeautyChain", "beautychain0612.sol", True), ("Melo", "melo0511.sol", True),
    ("BGLD", "bgld08.sol", False), ("GYMNetwork", "gym08.sol", True), ("elasticSwap", "elastic08.sol", True),
    ("EulerFinance", "euler08.sol", False), ("monoSwap", "mono08.sol", True), ("nimBus", "nimbus08.sol", True),
    ("VTF", "vtf087.sol", False), ("Nomad", "nomad08.sol", True), ("Umbrella", "umbrella08.sol", True),
    ("Fortress Loan", "fortressloan08.sol", True), ("ShadowFinance", "shadowfi084.sol", True),
    ("Revest", "revest08.sol", True), ("Cartel", "cartel08.sol", True), ("sushiSwap", "sushi08.sol", False),
    ("ChainSwap", "chainswap08.sol", False), ("Ragnarok", "ragnatok084.sol", True),
    ("templeDao", "templedao08.sol", True), ("BabySwap", "babyswap08.sol", False),
]
AFTER_ADDED_KNOWLEDGE = {"Dodo", "Melo", "GYMNetwork", "monoSwap", "Fortress Loan", "ShadowFinance", "Ragnarok",
                         "templeDao"}

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
      "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"}


def read_xlsx(path: Path) -> dict[str, list[list[str]]]:
    """Minimal standard-library .xlsx reader (shared and inline strings, plain values)."""
    def col(ref: str) -> int:
        n = 0
        for ch in re.match(r"[A-Z]+", ref).group(0):
            n = n * 26 + (ord(ch) - 64)
        return n - 1
    z = zipfile.ZipFile(path)
    shared = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", NS):
            shared.append("".join(t.text or "" for t in si.iter("{%s}t" % NS["m"])))
    rels = {r.get("Id"): r.get("Target") for r in ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))}
    out = {}
    for sh in ET.fromstring(z.read("xl/workbook.xml")).find("m:sheets", NS):
        target = rels[sh.get("{%s}id" % NS["r"])].lstrip("/")
        target = target if target.startswith("xl/") else "xl/" + target
        rows = []
        for row in ET.fromstring(z.read(target)).iter("{%s}row" % NS["m"]):
            cells = {}
            for c in row.findall("m:c", NS):
                t, v = c.get("t"), c.find("m:v", NS)
                if t == "s" and v is not None:
                    val = shared[int(v.text)]
                elif t == "inlineStr":
                    val = "".join(x.text or "" for x in c.iter("{%s}t" % NS["m"]))
                else:
                    val = v.text if v is not None else ""
                cells[col(c.get("r"))] = val
            if cells and any(cells.values()):
                rows.append([cells.get(i, "") for i in range(max(cells) + 1)])
        out[sh.get("name")] = rows
    return out


def bid(unit_id: str) -> str:
    return "in-" + hashlib.sha256(f"{SALT}:{unit_id}".encode()).hexdigest()[:12]


def compiler_for(unit_kind: str, name: str, text: str) -> str:
    if unit_kind == "cve_port":
        return "0.6.12"
    if unit_kind == "incident":
        suf = re.search(r"(\d+)\.sol$", name).group(1)  # 08 -> 0.8.0, 084 -> 0.8.4, 0612 -> 0.6.12, 0511 -> 0.5.11
        major, rest = suf[:2], suf[2:]
        return f"{int(major[0])}.{int(major[1])}.{int(rest) if rest else 0}"
    m = re.search(r"pragma\s+solidity\s+([^;]+);", text)
    if m and "0.8" in m.group(1):
        return "0.8.0"
    return "0.4.25"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pgpt-repo", required=True, type=Path)
    ap.add_argument("--materialize", required=True, type=Path)
    a = ap.parse_args()
    repo = a.pgpt_repo.resolve()
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != COMMIT:
        raise SystemExit(f"PropertyGPT checkout is at {head or '?'}, expected {COMMIT}")
    sheet = read_xlsx(repo / CVE_SHEET)["Sheet1"]
    hdr = {h: i for i, h in enumerate(sheet[0])}

    def cell(r, k):
        return r[hdr[k]] if hdr[k] < len(r) else ""
    units = []
    for r in sheet[1:]:
        cve = cell(r, "CVE").strip()
        port = cell(r, "简化+修改版本结果")
        rel = f"{CVE_DIR}/{CVE_FILE[cve]}"
        if "pragma solidity" in port:
            text, kind = port, "cve_port"
            src = {"file": CVE_SHEET, "sheet": "Sheet1", "row_cve": cve, "column": "简化+修改版本结果",
                   "note": "the simplified + modified 0.6.12 version PropertyGPT verified"}
        else:
            text, kind = (repo / rel).read_text(encoding="utf-8", errors="replace"), "cve_file"
            src = {"file": rel, "note": f"spreadsheet port column: {port.strip() or '(empty)'}"}
        typ, *res = TABLE_IV[cve]
        paper = {"table": "IV", "type": typ, **dict(zip(TABLE_IV_TOOLS, res))}
        # Track A: the code PropertyGPT verified (the port when there is one). Track B: the released original file.
        units.append({"unit_id": f"pgpt-{cve.lower()}", "group": "cve", "kind": kind, "name": cve,
                      "tracks": ["A"] if kind == "cve_port" else ["A", "B"],
                      "contract_name_in_sheet": cell(r, "contract_name"), "source": src, "text": text,
                      "paper": paper, "released_file": rel})
        if kind == "cve_port":
            units.append({"unit_id": f"pgpt-{cve.lower()}-orig", "group": "cve", "kind": "cve_file", "name": cve,
                          "tracks": ["B"], "contract_name_in_sheet": cell(r, "contract_name"),
                          "source": {"file": rel, "note": "released original (Track B)"},
                          "text": (repo / rel).read_text(encoding="utf-8", errors="replace"), "paper": paper,
                          "released_file": rel})
    for proj, fname, det in TABLE_V:
        rel = f"{INC_DIR}/{fname}"
        units.append({"unit_id": "pgpt-inc-" + re.sub(r"[^a-z0-9]+", "", proj.lower()), "group": "incident",
                      "kind": "incident", "name": proj, "tracks": ["C"], "source": {"file": rel},
                      "released_file": rel,
                      "text": (repo / rel).read_text(encoding="utf-8", errors="replace"),
                      "paper": {"table": "V", "propertygpt": det,
                                "propertygpt_after_added_knowledge": proj in AFTER_ADDED_KNOWLEDGE}})
    a.materialize.mkdir(parents=True, exist_ok=True)
    projection, out_units = {"schema": "patchwarden.propertygpt_detector_inputs/1", "inputs": {}}, []
    for u in units:
        raw = u.pop("text")
        name = Path(u["source"]["file"]).name if u["kind"] != "cve_port" else f"{u['name']}.port.sol"
        san = sanitize_for_blind(raw.replace("\r\n", "\n"))
        if leakage_scan(san.text):
            raise SystemExit(f"{u['unit_id']}: forbidden marker left after sanitization")
        data = san.text.encode("utf-8")
        ver = compiler_for(u["kind"], name, raw)
        b = bid(u["unit_id"])
        rec = {"blind_id": b, "case_id": u["unit_id"], "kind": "single_file",
               "files": [{"path": "Target.sol", "sha256": sha256_bytes(data)}], "entry_file": "Target.sol",
               "compiler": {"version": ver, "optimizer": False, "optimizer_runs": 200, "evm_version": None},
               "contract_candidates": deployment_candidates(san.text)}
        write_case(a.materialize, rec, {"Target.sol": data})
        projection["inputs"][b] = {k: rec[k] for k in ("blind_id", "kind", "files", "entry_file", "compiler",
                                                         "contract_candidates")}
        out_units.append({**u, "blind_id": b, "original_sha256": sha256_bytes(raw.encode("utf-8")),
                          "input_sha256": rec["files"][0]["sha256"], "compiler": rec["compiler"],
                          "contract_candidates": rec["contract_candidates"], "lines": raw.count("\n") + 1,
                          "comments_removed": san.comments_removed})
        print(f"{u['unit_id']:<28} {b} solc {ver:<7} {out_units[-1]['lines']:>5} lines  "
              f"candidates {','.join(rec['contract_candidates'])[:60]}")
    BENCH.mkdir(parents=True, exist_ok=True)
    meta = {"schema": "patchwarden.propertygpt_units/1", "benchmark": {"repository": REPO_URL, "commit": COMMIT,
                                                                    "paper": PAPER},
            "salt": SALT, "units": out_units}
    (BENCH / "units.json").write_text(json.dumps(meta, indent=1, ensure_ascii=False, sort_keys=False) + "\n")
    (BENCH / "detector_inputs.json").write_text(json.dumps(projection, indent=1, sort_keys=True) + "\n")
    print(f"{len(out_units)} units; wrote {BENCH / 'units.json'} and {BENCH / 'detector_inputs.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
