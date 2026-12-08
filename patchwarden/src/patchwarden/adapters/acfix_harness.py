"""Executable ground truth for the ACFix benchmark (Zhang et al., TSE 2025; github.com/zly123987/Repair-Access-Control-C
at 869bc83): the cases that come with a DeFiHackLabs exploit test.

A patched contract is judged on a fork of its own chain at the block the exploit test uses:

1. the patched source is compiled with the exact compiler and settings the deployed contract was verified with
   (Sourcify's standard-JSON input, or the recorded settings for the two cases Sourcify lacks); immutables are
   copied from the deployed code;
2. the compiled runtime code replaces the code at the implementation address (the address that runs the vulnerable
   function; behind a proxy that is the implementation, never the proxy), keeping all storage;
3. the case's exploit test runs unchanged apart from the RPC alias and the hook that swaps the code in right after the
   test creates its fork. Whether the exploit succeeded is decided by a per-case predicate on chain state (for
   example "the attacker's WBNB balance rose by more than the 0.01 BNB it put in"), measured before and after the
   test body, not by the test passing: most of these tests assert nothing;
4. legitimate behaviour is checked by replaying recent historical transactions that touched the victim before the
   attack (each on a fork at the end of the block before it), and by calls the case's privileged account must still
   be able to make. A check counts only if it passes with the recompiled original code; with the patch it must
   still succeed and emit exactly the same logs and return data.

Verdicts: BUILD_FAIL (does not compile with the deployed contract's compiler), NOT_FIXED (the exploit predicate
still holds), HARMFUL (exploit blocked, but a legitimate check fails or changes behaviour), FIXED.

Paths: the ACFix clone is ``$patchwarden_ACFIX_REPO``; downloaded sources, generated harness projects and cached results
live under ``$patchwarden_ACFIX_CACHE`` (default ``~/.cache/patchwarden/acfix``). The forks go through
:mod:`patchwarden.adapters.rpc_relay` at ``$patchwarden_RPC_RELAY`` (default ``http://127.0.0.1:8547``).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from eth_utils import keccak

ROOT = Path(__file__).resolve().parents[3]
BENCH = ROOT / "bench" / "acfix"
CHAIN_IDS = {"mainnet": 1, "bsc": 56, "optimism": 10, "arbitrum": 42161, "fantom": 250}
SOURCIFY = "https://sourcify.dev/server/v2/contract/{chain_id}/{address}?fields=compilation,sources,stdJsonInput,runtimeBytecode,deployment,storageLayout,abi"
USER_AGENT = "research-client/1.0"
FORGE_TIMEOUT_S = 3600

VERDICTS = ("BUILD_FAIL", "NOT_FIXED", "HARMFUL", "FIXED")
HARNESS_VERSION = "2"        # 2: replays get twice the transaction's gas limit plus 100k (patches add checks)
REPLAY_GAS = lambda g: 2 * int(g) + 100_000  # noqa: E731


# --------------------------------------------------------------------------------------------------------------------
# locations
# --------------------------------------------------------------------------------------------------------------------

def acfix_repo() -> Path:
    p = Path(os.environ.get("patchwarden_ACFIX_REPO", "")).expanduser()
    if not (p / "evaluation_test").is_dir():
        raise FileNotFoundError("set patchwarden_ACFIX_REPO to a clone of zly123987/Repair-Access-Control-C (869bc83)")
    return p


def cache_dir() -> Path:
    p = Path(os.environ.get("patchwarden_ACFIX_CACHE", "~/.cache/patchwarden/acfix")).expanduser()
    p.mkdir(parents=True, exist_ok=True)
    return p


def relay_url() -> str:
    return os.environ.get("patchwarden_RPC_RELAY", "http://127.0.0.1:8547").rstrip("/")


def forge_bin() -> str:
    found = shutil.which("forge") or str(Path.home() / ".foundry" / "bin" / "forge")
    return found


def load_cases(path: Path | None = None) -> list[dict]:
    return json.loads((path or BENCH / "cases.json").read_text())["cases"]


def case_by_row(row: int, cases: list[dict] | None = None) -> dict:
    for c in cases or load_cases():
        if c["row"] == row:
            return c
    raise KeyError(row)


# --------------------------------------------------------------------------------------------------------------------
# chain access (through the relay)
# --------------------------------------------------------------------------------------------------------------------

def rpc(chain: str, method: str, params: list, timeout: float = 600.0):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(f"{relay_url()}/{chain}", data=body, headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(f"{chain} {method}: {out['error']}")
    return out["result"]


def code_at(chain: str, address: str, block: int) -> bytes:
    return bytes.fromhex(rpc(chain, "eth_getCode", [address, hex(block)])[2:])


# --------------------------------------------------------------------------------------------------------------------
# sources and compilation
# --------------------------------------------------------------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sourcify_record(chain: str, address: str) -> dict:
    """Sourcify's verified-contract record (cached)."""
    dst = cache_dir() / "sourcify" / f"{CHAIN_IDS[chain]}_{address.lower()}.json"
    if not dst.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        url = SOURCIFY.format(chain_id=CHAIN_IDS[chain], address=address)
        data = urllib.request.urlopen(urllib.request.Request(url, headers={"user-agent": USER_AGENT}), timeout=120).read()
        dst.write_bytes(data)
    return json.loads(dst.read_text())


@dataclass
class Bundle:
    """Everything needed to rebuild the deployed contract from source."""
    version: str                    # e.g. "0.8.9"
    std_input: dict | None          # standard-JSON input (None: legacy CLI for solc < 0.4.11)
    target_path: str                # source unit holding the vulnerable function (the one patches replace)
    contract: str                   # contract name of the deployed code
    sources: dict[str, str]         # path -> content (the original)
    optimizer: dict = field(default_factory=dict)
    origin: str = ""
    deployed_unit: str = ""         # source unit of the deployed contract (defaults to target_path)

    @property
    def unit(self) -> str:
        return self.deployed_unit or self.target_path

    @property
    def fqn(self) -> str:
        return f"{self.unit}:{self.contract}"


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.match(r"(\d+)\.(\d+)\.(\d+)", v).groups())


def bundle_for(case: dict) -> Bundle:
    src = case["source"]
    if src["kind"] == "sourcify":
        rec = sourcify_record(case["chain"], src["address"])
        comp = rec["compilation"]
        version = comp["compilerVersion"].split("+")[0].lstrip("v")
        path, contract = comp["fullyQualifiedName"].rsplit(":", 1)
        sj = copy.deepcopy(rec["stdJsonInput"])
        for unit in sj["sources"].values():       # LF line endings: edits are line based; only metadata changes
            unit["content"] = _lf(unit["content"])
            unit.pop("keccak256", None)
        sources = {p: s["content"] for p, s in sj["sources"].items()}
        return Bundle(version, sj, src.get("target_path", path), contract, sources,
                      sj.get("settings", {}).get("optimizer", {}),
                      origin=f"sourcify:{CHAIN_IDS[case['chain']]}:{src['address']}", deployed_unit=path)
    if src["kind"] == "sanctuary":                # a verified multi-file source kept by smart-contract-sanctuary
        files = {k: _lf(v) for k, v in sanctuary_files(src).items()}
        settings = {"optimizer": src.get("optimizer", {"enabled": False, "runs": 200})}
        sj = {"language": "Solidity", "sources": {k: {"content": v} for k, v in files.items()}, "settings": settings}
        return Bundle(src["version"], sj, src["target_path"], src["contract"], files, settings["optimizer"],
                      origin=f"sanctuary:{src['repo']}/{src['path']}")
    if src["kind"] == "file":                     # a single file from the ACFix repository, recorded settings
        content = _lf((acfix_repo() / src["path"]).read_text(encoding="utf-8", errors="replace"))
        name = src.get("unit", Path(src["path"]).name)
        version = src["version"]
        settings = {"optimizer": src.get("optimizer", {"enabled": False, "runs": 200})}
        if src.get("evmVersion"):
            settings["evmVersion"] = src["evmVersion"]
        sj = None if _ver(version) < (0, 4, 11) else {"language": "Solidity", "sources": {name: {"content": content}},
                                                       "settings": settings}
        return Bundle(version, sj, name, src["contract"], {name: content}, settings["optimizer"],
                      origin=f"acfix:{src['path']}")
    raise ValueError(src["kind"])


def sanctuary_files(src: dict) -> dict[str, str]:
    """A smart-contract-sanctuary file holds every source unit of a multi-file verification one after another,
    imports kept. Split it at the SPDX lines, name each unit after its first contract/interface/library, and point the
    imports at those names (all units in one directory). Cached."""
    dst = cache_dir() / "sanctuary" / src["path"].replace("/", "_")
    if not dst.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://raw.githubusercontent.com/{src['repo']}/{src.get('ref', 'master')}/{src['path']}"
        dst.write_bytes(urllib.request.urlopen(urllib.request.Request(url, headers={"user-agent": USER_AGENT}),
                                               timeout=120).read())
    raw = dst.read_text(encoding="utf-8")
    if src.get("sha256") and _sha256(raw.encode()) != src["sha256"]:
        raise ValueError(f"{src['path']}: content differs from the recorded sha256")
    sections, cur = [], []
    for line in raw.splitlines(keepends=True):
        if line.startswith("// SPDX-License-Identifier") and cur and any(x.strip() for x in cur):
            sections.append("".join(cur))
            cur = []
        cur.append(line)
    sections.append("".join(cur))
    files: dict[str, str] = {}
    for sec in sections:
        m = re.search(r"^\s*(?:abstract\s+contract|contract|interface|library)\s+(\w+)", sec, re.M)
        files[m.group(1) + ".sol"] = re.sub(
            r'(import\s+(?:\{[^}]*\}\s+from\s+)?")([^"]+)(")',
            lambda mm: mm.group(1) + "./" + mm.group(2).rsplit("/", 1)[-1] + mm.group(3), sec)
    return files


def _lf(text: str) -> str:
    return text.replace("\r\n", "\n")


def solc_path(version: str) -> Path:
    from patchwarden.toolchain.solc import ensure_solc
    return ensure_solc(version).path


@dataclass
class Compiled:
    ok: bool
    errors: list[str]
    runtime: bytes = b""
    immutables: dict[str, list[tuple[int, int]]] = field(default_factory=dict)   # name -> [(start, length)]
    link_refs: dict = field(default_factory=dict)
    storage: list[dict] | None = None


def _immutable_names(ast: dict) -> dict[int, str]:
    out: dict[int, str] = {}

    def walk(n):
        if isinstance(n, dict):
            if n.get("nodeType") == "VariableDeclaration" and n.get("mutability") == "immutable":
                out[n["id"]] = n["name"]
            for v in n.values():
                walk(v)
        elif isinstance(n, list):
            for v in n:
                walk(v)
    walk(ast)
    return out


def compile_bundle(b: Bundle, target_content: str | None = None, *, timeout: float = 600.0) -> Compiled:
    """Compile with the deployed contract's exact compiler and settings; the target unit replaced if given."""
    solc = str(solc_path(b.version))
    if b.std_input is None:                       # solc < 0.4.11: no standard JSON
        return _compile_legacy(b, solc, target_content, timeout)
    sj = copy.deepcopy(b.std_input)
    if target_content is not None:
        sj["sources"][b.target_path] = {"content": target_content}
    outs = ["evm.deployedBytecode.object", "evm.deployedBytecode.linkReferences"]
    v = _ver(b.version)
    if v >= (0, 6, 5):
        outs.append("evm.deployedBytecode.immutableReferences")
    if v >= (0, 5, 13):
        outs.append("storageLayout")
    sj.setdefault("settings", {})["outputSelection"] = {"*": {"*": outs, "": ["ast"]}}
    p = subprocess.run([solc, "--standard-json"], input=json.dumps(sj), capture_output=True, text=True,
                       timeout=timeout)
    try:
        out = json.loads(p.stdout)
    except ValueError:
        return Compiled(False, [f"solc produced no JSON: {p.stderr[-2000:]}"])
    errors = [e.get("formattedMessage", e.get("message", "")) for e in out.get("errors", [])
              if e.get("severity") == "error"]
    if errors:
        return Compiled(False, errors)
    try:
        c = out["contracts"][b.unit][b.contract]
    except KeyError:
        return Compiled(False, [f"{b.fqn} missing from the compiler output"])
    dep = c["evm"]["deployedBytecode"]
    names: dict[int, str] = {}
    for unit in out.get("sources", {}).values():
        names.update(_immutable_names(unit.get("ast", {})))
    imm: dict[str, list[tuple[int, int]]] = {}
    for ast_id, refs in (dep.get("immutableReferences") or {}).items():
        imm[names.get(int(ast_id), ast_id)] = [(r["start"], r["length"]) for r in refs]
    obj = dep["object"]
    links = dep.get("linkReferences") or {}
    if "__" in obj:                               # library placeholders: zero them, link_libraries fills them in
        obj = re.sub(r"__.{36}__", "0" * 40, obj)
    return Compiled(True, [], bytes.fromhex(obj), imm, links, (c.get("storageLayout") or {}).get("storage"))


def _compile_legacy(b: Bundle, solc: str, target_content: str | None, timeout: float) -> Compiled:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        for path, content in b.sources.items():
            f = Path(d) / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(target_content if (path == b.target_path and target_content is not None) else content)
        args = [solc, "--combined-json", "bin-runtime"]
        if b.optimizer.get("enabled"):
            args += ["--optimize", "--optimize-runs", str(b.optimizer.get("runs", 200))]
        p = subprocess.run(args + [b.unit], cwd=d, capture_output=True, text=True, timeout=timeout)
        if p.returncode != 0:
            return Compiled(False, [p.stderr[-4000:]])
        out = json.loads(p.stdout)
        for key, c in out.get("contracts", {}).items():
            if key.split(":")[-1] == b.contract:
                return Compiled(True, [], bytes.fromhex(c["bin-runtime"]))
        return Compiled(False, [f"{b.contract} missing from the compiler output"])


def metadata_length(code: bytes) -> int:
    """Length of the trailing CBOR metadata (with its 2-byte length), 0 if there is none."""
    if len(code) < 2:
        return 0
    n = int.from_bytes(code[-2:], "big") + 2
    if n > len(code) or n < 10:
        return 0
    tail = code[-n:]
    return n if (tail[:1] in (b"\xa1", b"\xa2", b"\xa3", b"\xa4") or b"bzzr" in tail or b"ipfs" in tail) else 0


def _masked(code: bytes, ranges: list[tuple[int, int]]) -> bytes:
    ba = bytearray(code[: len(code) - metadata_length(code)])
    for s, l in ranges:
        if s + l <= len(ba):
            ba[s:s + l] = b"\0" * l
    return bytes(ba)


def compare_to_chain(compiled: Compiled, onchain: bytes) -> str:
    """exact | equivalent (equal apart from metadata, immutables and library addresses) | different."""
    if compiled.runtime == onchain:
        return "exact"
    ranges = [r for refs in compiled.immutables.values() for r in refs]
    ranges += [(r["start"], 20) for libs in compiled.link_refs.values() for refs in libs.values() for r in refs]
    return "equivalent" if _masked(compiled.runtime, ranges) == _masked(onchain, ranges) else "different"


def with_immutables(patched: Compiled, original: Compiled, onchain: bytes) -> tuple[bytes, list[str]]:
    """Copy each immutable's deployed value (located through the original build) into the patched build, and link
    external libraries to the addresses the deployed code uses."""
    code = bytearray(patched.runtime)
    for unit, libs in patched.link_refs.items():
        for lib, refs in libs.items():
            src = (original.link_refs.get(unit) or {}).get(lib)
            if not src:
                raise ValueError(f"library {unit}:{lib} is not linked in the deployed code")
            s0 = src[0]["start"]
            for r in refs:
                code[r["start"]:r["start"] + 20] = onchain[s0:s0 + 20]
    missing = []
    for name, refs in patched.immutables.items():
        src = original.immutables.get(name)
        if not src:
            missing.append(name)               # new immutable: the constructor never ran, so it stays zero
            continue
        s0, l0 = src[0]
        value = onchain[s0:s0 + l0]
        for s, l in refs:
            code[s:s + l] = value
    return bytes(code), missing


def layout_changes(original: list[dict] | None, patched: list[dict] | None) -> list[str]:
    """Original storage variables (in slot order) whose label, slot, offset or type differ in the patched build.
    Variables appended after the original ones are not changes."""
    if original is None or patched is None:
        return []
    out = []
    for i, v in enumerate(original):
        w = patched[i] if i < len(patched) else None
        if w is None:
            out.append(f"{v['label']} (slot {v['slot']}) removed")
        elif w["label"] != v["label"] or _tname(w["type"]) != _tname(v["type"]):
            out.append(f"slot {v['slot']}+{v['offset']} held {v['label']} and now holds {w['label']}")
        elif (w["slot"], w["offset"]) != (v["slot"], v["offset"]):
            out.append(f"{v['label']} moved from slot {v['slot']}+{v['offset']} to {w['slot']}+{w['offset']}")
    return out


def _tname(t: str) -> str:
    return re.sub(r"\)\d+", ")", t)            # struct/contract type ids carry AST ids that change between builds


# --------------------------------------------------------------------------------------------------------------------
# harness project
# --------------------------------------------------------------------------------------------------------------------

HOOK_SOL = r'''// SPDX-License-Identifier: MIT
// Generated by patchwarden (acfix_harness): swaps patched code in right after the exploit test forks, and measures the
// case's exploit predicate. Read-only apart from the code swap.
pragma solidity >=0.8.0 <0.9.0;

interface AegisVm {
    struct Log { bytes32[] topics; bytes data; address emitter; }
    function createSelectFork(string calldata, uint256) external returns (uint256);
    function createSelectFork(string calldata) external returns (uint256);
    function etch(address, bytes calldata) external;
    function envOr(string calldata, uint256) external view returns (uint256);
    function envOr(string calldata, address) external view returns (address);
    function envOr(string calldata, bytes calldata) external view returns (bytes memory);
    function roll(uint256) external;
    function warp(uint256) external;
    function deal(address, uint256) external;
    function prank(address, address) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
}

abstract contract AegisHook {
    AegisVm internal constant AEGIS_VM = AegisVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address internal constant AEGIS_CONSOLE = 0x000000000000000000636F6e736F6c652e6c6f67;
    uint256[] internal aegisBefore;
    bool internal aegisApplied;
    bool internal aegisInTest;

    function aegisFork(string memory a, uint256 b) internal returns (uint256 id) {
        id = AEGIS_VM.createSelectFork(a, b);
        _aegisApply();
    }

    function aegisFork(string memory a) internal returns (uint256 id) {
        id = AEGIS_VM.createSelectFork(a);
        _aegisApply();
    }

    function _aegisApply() internal {
        uint256 n = AEGIS_VM.envOr("AEGIS_ETCH_N", uint256(0));
        for (uint256 i = 0; i < n; i++) {
            address a = AEGIS_VM.envOr(_aegisKey("AEGIS_ETCH_ADDR_", i, ""), address(0));
            bytes memory code = AEGIS_VM.envOr(_aegisKey("AEGIS_ETCH_CODE_", i, ""), bytes(""));
            AEGIS_VM.etch(a, code);
            aegisLog(string(abi.encodePacked("AEGIS_ETCHED ", _aegisU(i), " ", _aegisH(keccak256(a.code)))));
        }
        aegisApplied = true;
        if (aegisInTest) aegisMeasureBefore();
    }

    function aegisMeasureBefore() internal {
        delete aegisBefore;
        uint256 m = AEGIS_VM.envOr("AEGIS_M_N", uint256(0));
        for (uint256 j = 0; j < m; j++) aegisBefore.push(aegisMeasure(j));
    }

    // kind 1: target.balanceOf(holder); 2: holder.balance; 3: target code size;
    // 4: staticcall(target, data) returns holder (1) or not (0); 5: staticcall(target, data) first word.
    // holder 0 means this contract. A failed call reads as type(uint256).max - 1.
    function aegisMeasure(uint256 j) internal view returns (uint256) {
        uint256 kind = AEGIS_VM.envOr(_aegisKey("AEGIS_M_", j, "_KIND"), uint256(0));
        address target = AEGIS_VM.envOr(_aegisKey("AEGIS_M_", j, "_TARGET"), address(0));
        address holder = AEGIS_VM.envOr(_aegisKey("AEGIS_M_", j, "_HOLDER"), address(0));
        if (holder == address(0)) holder = address(this);
        if (kind == 2) return holder.balance;
        if (kind == 3) return target.code.length;
        bytes memory data = kind == 1 ? abi.encodeWithSignature("balanceOf(address)", holder)
                                      : AEGIS_VM.envOr(_aegisKey("AEGIS_M_", j, "_DATA"), bytes(""));
        (bool ok, bytes memory r) = target.staticcall(data);
        if (!ok || r.length < 32) return type(uint256).max - 1;
        uint256 w = abi.decode(r, (uint256));
        if (kind == 4) return w == uint256(uint160(holder)) ? 1 : 0;
        return w;
    }

    function aegisReport(bool reverted) internal {
        aegisLog(string(abi.encodePacked("AEGIS_RESULT ", reverted ? "1" : "0", " ", aegisApplied ? "1" : "0")));
        uint256 m = AEGIS_VM.envOr("AEGIS_M_N", uint256(0));
        for (uint256 j = 0; j < m; j++) {
            uint256 b = j < aegisBefore.length ? aegisBefore[j] : type(uint256).max;
            aegisLog(string(abi.encodePacked("AEGIS_M ", _aegisU(j), " ", _aegisU(b), " ", _aegisU(aegisMeasure(j)))));
        }
    }

    // replay of a historical transaction on a fork at the end of the block before it
    function aegisReplay(string memory alias_, uint256 number, uint256 ts, address from, address to, uint256 value,
                         uint256 gasLimit, bytes memory data, string memory tag) internal {
        aegisFork(alias_, number - 1);
        AEGIS_VM.roll(number);
        AEGIS_VM.warp(ts);
        if (from.balance < value) AEGIS_VM.deal(from, value);
        _aegisCall(from, to, value, gasLimit, data, tag);
    }

    // a call the case's privileged account must still be able to make, at the exploit's fork block
    function aegisAuthorized(string memory alias_, uint256 number, address from, address to, uint256 value,
                             bytes memory data, string memory tag) internal {
        aegisFork(alias_, number);
        if (from.balance < value) AEGIS_VM.deal(from, value);
        _aegisCall(from, to, value, 15_000_000, data, tag);
    }

    function _aegisCall(address from, address to, uint256 value, uint256 gasLimit, bytes memory data,
                        string memory tag) private {
        AEGIS_VM.recordLogs();
        AEGIS_VM.prank(from, from);
        (bool ok, bytes memory ret) = to.call{value: value, gas: gasLimit}(data);
        AegisVm.Log[] memory logs = AEGIS_VM.getRecordedLogs();
        aegisLog(string(abi.encodePacked("AEGIS_CALL ", tag, " ", ok ? "1" : "0", " ", _aegisH(keccak256(ret)), " ",
                                         _aegisH(keccak256(abi.encode(logs))), " ", _aegisU(logs.length))));
    }

    function aegisLog(string memory s) internal view {
        (bool ok,) = AEGIS_CONSOLE.staticcall(abi.encodeWithSignature("log(string)", s));
        ok;
    }

    function _aegisKey(string memory a, uint256 i, string memory b) internal pure returns (string memory) {
        return string(abi.encodePacked(a, _aegisU(i), b));
    }

    function _aegisU(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        uint256 n;
        for (uint256 t = v; t != 0; t /= 10) n++;
        bytes memory s = new bytes(n);
        for (; v != 0; v /= 10) s[--n] = bytes1(uint8(48 + v % 10));
        return string(s);
    }

    function _aegisH(bytes32 h) internal pure returns (string memory) {
        bytes memory s = new bytes(64);
        bytes16 hexd = "0123456789abcdef";
        for (uint256 i = 0; i < 32; i++) {
            s[2 * i] = hexd[uint8(h[i]) >> 4];
            s[2 * i + 1] = hexd[uint8(h[i]) & 15];
        }
        return string(s);
    }
}
'''

CHECK_SOL = r'''// SPDX-License-Identifier: MIT
// Generated by patchwarden (acfix_harness): runs the exploit test body and reports the predicate measurements.
pragma solidity >=0.8.0 <0.9.0;

import "./original/{poc}";

contract AegisCheck is {contract} {
    function testAegis() public {
        if (aegisApplied) aegisMeasureBefore();
        aegisInTest = true;
        bool reverted = false;
        try this.{test}() {} catch {
            reverted = true;
        }
        aegisReport(reverted);
    }
}
'''

RPC_URL_RE = re.compile(r'"https?://[^"]+"')
FORK_CALL_RE = re.compile(r"\b\w+\s*\.\s*createSelectFork\s*\(")


def transform_poc(text: str, case: dict) -> str:
    """The case's exploit test with its RPC endpoint replaced by the relay alias and the fork call hooked."""
    alias = case["chain"]
    text = RPC_URL_RE.sub(lambda m: f'"{alias}"' if _is_rpc_url(m.group(0)) else m.group(0), text)
    for old, new in case.get("poc_edits", []):
        if old not in text:
            raise ValueError(f"poc edit not applicable for row {case['row']}: {old[:60]!r}")
        text = text.replace(old, new)
    text, n = FORK_CALL_RE.subn("aegisFork(", text)
    if n == 0:
        raise ValueError(f"no createSelectFork call in {case['poc']}")
    text = re.sub(r"(pragma solidity[^;]*;)", r'\1\nimport "../AegisHook.sol";', text, count=1)
    pat = re.compile(r"(contract\s+" + re.escape(case["poc_contract"]) + r"\s+is\s+)")
    text, n = pat.subn(r"\1AegisHook, ", text, count=1)
    if n == 0:
        text, n = re.subn(r"(contract\s+" + re.escape(case["poc_contract"]) + r")(\s*\{)", r"\1 is AegisHook\2",
                          text, count=1)
    if n == 0:
        raise ValueError(f"contract {case['poc_contract']} not found in {case['poc']}")
    return text


def _is_rpc_url(quoted: str) -> bool:
    u = quoted.strip('"').lower()
    return any(k in u for k in ("rpc", "llamarpc", "infura", "alchemy", "ankr", "publicnode", "blastapi", "drpc",
                                "builder0x69", "fantom.network", "quiknode", "chainstack", "base.org"))


def legit_sol(case: dict, legit: list[dict], authorized: list[dict]) -> str:
    lines = ["// SPDX-License-Identifier: MIT",
             "// Generated by patchwarden (acfix_harness): legitimate-behaviour checks for ACFix row %d." % case["row"],
             "pragma solidity >=0.8.0 <0.9.0;", "", 'import "./AegisHook.sol";', "",
             "contract AegisLegit is AegisHook {"]
    alias = case["chain"]
    for i, t in enumerate(legit):
        lines.append(f"    function test_legit_{i}() public {{")
        lines.append(f'        aegisReplay("{alias}", {t["block"]}, {t["timestamp"]}, {_addr(t["from"])}, {_addr(t["to"])}, '
                     f'{int(t["value"], 16) if isinstance(t["value"], str) else t["value"]}, {REPLAY_GAS(t["gas"])}, hex"{t["input"][2:]}", "L{i}");')
        lines.append("    }")
    for i, a in enumerate(authorized):
        lines.append(f"    function test_auth_{i}() public {{")
        lines.append(f'        aegisAuthorized("{alias}", {case["block"]}, {_addr(a["from"])}, {_addr(a["to"])}, '
                     f'{a.get("value", 0)}, hex"{a["data"][2:]}", "A{i}");')
        lines.append("    }")
    if not legit and not authorized:
        lines.append("    function test_none() public {}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _addr(a: str) -> str:
    from eth_utils import to_checksum_address
    return to_checksum_address(a)


def spec_digest(case: dict) -> str:
    return _sha256(json.dumps(case, sort_keys=True).encode() + HOOK_SOL.encode() + CHECK_SOL.encode()
                   + HARNESS_VERSION.encode())[:16]


def harness_dir(case: dict, legit: list[dict] | None = None, authorized: list[dict] | None = None) -> Path:
    """Build (once per spec) the Foundry project that runs the case's exploit test and legitimate checks."""
    legit = load_legit(case) if legit is None else legit
    authorized = case.get("authorized", []) if authorized is None else authorized
    digest = _sha256((spec_digest(case) + json.dumps([legit, authorized], sort_keys=True)).encode())[:16]
    d = cache_dir() / "harness" / f"{case['row']}"
    stamp = d / ".aegis_digest"
    if stamp.is_file() and stamp.read_text() == digest and (d / "out").is_dir():
        return d
    if d.exists():
        shutil.rmtree(d)
    repo = acfix_repo() / "evaluation_test"
    (d / "src" / "original").mkdir(parents=True)
    (d / "lib").mkdir()
    shutil.copytree(repo / "lib" / "forge-std", d / "lib" / "forge-std", symlinks=True)
    shutil.copy(repo / "src" / "interface.sol", d / "src" / "interface.sol")
    shutil.copy(repo / "src" / "original" / "interface.sol", d / "src" / "original" / "interface.sol")
    poc_src = (repo / "src" / "original" / case["poc"]).read_text(encoding="utf-8", errors="replace")
    (d / "src" / "original" / Path(case["poc"]).name).write_text(transform_poc(poc_src, case))
    for extra in case.get("poc_support", []):            # files the PoC imports next to itself
        shutil.copy(repo / "src" / "original" / extra, d / "src" / "original" / Path(extra).name)
    (d / "src" / "AegisHook.sol").write_text(HOOK_SOL)
    (d / "src" / "AegisCheck.t.sol").write_text(CHECK_SOL.replace("{poc}", Path(case["poc"]).name)
                                                .replace("{contract}", case["poc_contract"])
                                                .replace("{test}", case["poc_test"]))
    (d / "src" / "AegisLegit.t.sol").write_text(legit_sol(case, legit, authorized))
    relay = relay_url()
    endpoints = ", ".join(f'{c} = "{relay}/{c}"' for c in CHAIN_IDS)
    (d / "foundry.toml").write_text(
        "[profile.default]\nsrc = 'src'\nout = 'out'\nlibs = ['lib']\nffi = false\nfs_permissions = []\n"
        f"rpc_endpoints = {{ {endpoints} }}\n"
        'rpc_storage_caching = { chains = "all", endpoints = "all" }\n')
    p = subprocess.run([forge_bin(), "build", "--root", str(d)], capture_output=True, text=True, timeout=1800)
    if p.returncode != 0:
        raise RuntimeError(f"harness for row {case['row']} does not build:\n{p.stdout[-3000:]}\n{p.stderr[-3000:]}")
    stamp.write_text(digest)
    return d


# --------------------------------------------------------------------------------------------------------------------
# running
# --------------------------------------------------------------------------------------------------------------------

def _env(etch: list[tuple[str, bytes]], measures: list[dict]) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env["AEGIS_ETCH_N"] = str(len(etch))
    for i, (addr, code) in enumerate(etch):
        env[f"AEGIS_ETCH_ADDR_{i}"] = addr
        env[f"AEGIS_ETCH_CODE_{i}"] = "0x" + code.hex()
    env["AEGIS_M_N"] = str(len(measures))
    kinds = {"erc20": 1, "native": 2, "codesize": 3, "call_is_holder": 4, "call_word": 5}
    for j, m in enumerate(measures):
        env[f"AEGIS_M_{j}_KIND"] = str(kinds[m["kind"]])
        env[f"AEGIS_M_{j}_TARGET"] = m.get("target", "0x0000000000000000000000000000000000000000")
        env[f"AEGIS_M_{j}_HOLDER"] = m.get("holder", "0x0000000000000000000000000000000000000000")
        if m.get("data"):
            env[f"AEGIS_M_{j}_DATA"] = m["data"]
    return env


def _forge_json(stdout: str) -> dict:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    raise ValueError("no JSON report in forge output")


def run_forge(d: Path, match_contract: str, match_test: str, env: dict, timeout: float = FORGE_TIMEOUT_S) -> dict:
    """{test name: {"status", "reason", "logs"}} for the matched tests."""
    t0 = time.monotonic()
    p = subprocess.run([forge_bin(), "test", "--root", str(d), "--match-contract", match_contract, "--match-test",
                        match_test, "--json", "-vv"], capture_output=True, text=True, timeout=timeout, env=env, cwd=d)
    try:
        report = _forge_json(p.stdout)
    except ValueError:
        raise RuntimeError(f"forge test gave no report (exit {p.returncode}):\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}")
    out = {}
    for suite in report.values():
        for name, r in suite.get("test_results", {}).items():
            out[name.split("(")[0]] = {"status": r.get("status"), "reason": r.get("reason"),
                                       "logs": [l for l in (r.get("decoded_logs") or []) if l.startswith("AEGIS_")]}
    out["_wall_s"] = round(time.monotonic() - t0, 1)
    return out


def predicate_holds(m: dict, before: int, after: int) -> bool:
    op, thr = m.get("op", "inc"), int(m.get("threshold", 0))
    failed = (2 ** 256 - 2, 2 ** 256 - 1)
    if before in failed or after in failed:
        return False
    if op == "inc":
        return after > before + thr
    if op == "dec":
        return after + thr < before
    if op == "set1":
        return before != 1 and after == 1
    raise ValueError(op)


def run_exploit(case: dict, etch: list[tuple[str, bytes]], d: Path | None = None) -> dict:
    d = d or harness_dir(case)
    res = run_forge(d, "^AegisCheck$", "^testAegis", _env(etch, case["measures"]))
    r = res.get("testAegis") or {}
    logs = r.get("logs", [])
    out = {"status": r.get("status"), "reason": r.get("reason"), "wall_s": res["_wall_s"], "logs": logs,
           "etched": [l.split()[2] for l in logs if l.startswith("AEGIS_ETCHED ")]}
    result = [l.split() for l in logs if l.startswith("AEGIS_RESULT ")]
    if not result:
        out.update(ok=False, error="no AEGIS_RESULT (harness did not run)")
        return out
    reverted, applied = result[-1][1] == "1", result[-1][2] == "1"
    ms = {int(p[1]): (int(p[2]), int(p[3])) for p in (l.split() for l in logs if l.startswith("AEGIS_M "))}
    holds = [predicate_holds(m, *ms.get(j, (2 ** 256 - 1, 2 ** 256 - 1))) for j, m in enumerate(case["measures"])]
    want = [keccak(code).hex() for _, code in etch]
    etch_ok = all(e.lower().removeprefix("0x") == w for e, w in zip(out["etched"][:len(want)], want)) \
        and len(out["etched"]) >= len(want)
    out.update(ok=applied and etch_ok, reverted=reverted, applied=applied, etch_verified=etch_ok,
               measures={j: list(v) for j, v in ms.items()}, predicate=holds,
               exploited=(not reverted) and any(holds))
    return out


def run_checks(case: dict, etch: list[tuple[str, bytes]], d: Path | None = None) -> dict:
    """{tag: {"ok", "ret", "logs", "nlogs"}} for every legitimate-behaviour check."""
    if not load_legit(case) and not case.get("authorized"):
        return {"_wall_s": 0.0}                    # nothing to run (forge refuses an empty selection)
    d = d or harness_dir(case)
    res = run_forge(d, "^AegisLegit$", "^test_(legit|auth)_", _env(etch, []))
    out = {}
    for name, r in res.items():
        if name.startswith("_"):
            continue
        calls = [l.split() for l in r.get("logs", []) if l.startswith("AEGIS_CALL ")]
        if calls:
            c = calls[-1]
            out[c[1]] = {"ok": c[2] == "1", "ret": c[3], "logs": c[4], "nlogs": int(c[5]), "status": r["status"]}
        else:
            out[name] = {"ok": False, "error": r.get("reason") or "no AEGIS_CALL", "status": r["status"]}
    out["_wall_s"] = res["_wall_s"]
    return out


# --------------------------------------------------------------------------------------------------------------------
# legitimate transactions
# --------------------------------------------------------------------------------------------------------------------

def legit_path(case: dict) -> Path:
    return BENCH / "legit" / f"{case['row']}.json"


def load_legit(case: dict) -> list[dict]:
    p = legit_path(case)
    return json.loads(p.read_text())["transactions"] if p.is_file() else []


LOG_WINDOW = {"mainnet": 2000, "bsc": 100, "optimism": 2000, "arbitrum": 2000, "fantom": 2000}
LOG_MAX_BACK = {"mainnet": 400_000, "bsc": 120_000, "optimism": 400_000, "arbitrum": 400_000, "fantom": 400_000}


def select_legit(case: dict, *, want: int = 10, max_candidates: int = 80, workers: int = 8,
                 window: int | None = None, max_back: int | None = None) -> dict:
    """Recent successful transactions that emitted a log from the victim (the proxy when there is one) at or before
    the exploit's fork block, excluding the known attacker accounts. Among the ``max_candidates`` most recent, one per
    distinct (to, selector) first, most recent first, then the most recent repeats, up to ``want``."""
    from concurrent.futures import ThreadPoolExecutor
    chain = case["chain"]
    addr = case.get("legit_log_address", case["entry"])
    exclude = {a.lower() for a in case.get("attackers", [])}
    window = window or LOG_WINDOW[chain]
    max_back = max_back or LOG_MAX_BACK[chain]
    top = case["block"]
    floor = max(top - max_back, 0)

    def logs_in(hi: int) -> list[dict]:
        lo = max(hi - window + 1, floor)
        return rpc(chain, "eth_getLogs", [{"address": addr, "fromBlock": hex(lo), "toBlock": hex(hi)}])

    seen, cands, hi, scanned_to = set(), [], top, top
    with ThreadPoolExecutor(workers) as pool:
        while hi >= floor and len(cands) < max_candidates:
            his = [h for h in range(hi, hi - workers * window, -window) if h >= floor]
            for batch in pool.map(logs_in, his):          # in order: most recent window first
                for lg in sorted(batch, key=lambda x: (int(x["blockNumber"], 16), int(x["transactionIndex"], 16)),
                                 reverse=True):
                    h = lg["transactionHash"]
                    if h not in seen:
                        seen.add(h)
                        cands.append(h)
            scanned_to = max(his[-1] - window + 1, floor)
            hi = scanned_to - 1
    cands = cands[:max_candidates]

    def fetch(h: str) -> dict | None:
        tx = rpc(chain, "eth_getTransactionByHash", [h])
        if not tx or not tx.get("to") or tx["from"].lower() in exclude or tx["to"].lower() in exclude:
            return None
        rc = rpc(chain, "eth_getTransactionReceipt", [h])
        if not rc or int(rc["status"], 16) != 1:
            return None
        blk = rpc(chain, "eth_getBlockByNumber", [tx["blockNumber"], False])
        return {"hash": h, "block": int(tx["blockNumber"], 16), "timestamp": int(blk["timestamp"], 16),
                "from": tx["from"], "to": tx["to"], "value": tx["value"], "gas": int(tx["gas"], 16),
                "input": tx["input"], "selector": tx["input"][:10]}

    with ThreadPoolExecutor(workers) as pool:
        items = [i for i in pool.map(fetch, cands) if i]
    picked, keys, rest = [], set(), []
    for item in items:                          # already most recent first
        key = (item["to"].lower(), item["selector"])
        (picked if key not in keys else rest).append(item)
        keys.add(key)
    chosen = (picked + rest)[:want]
    return {"row": case["row"], "address": addr, "fork_block": case["block"], "candidates": len(cands),
            "scanned_from_block": scanned_to, "window": window,
            "selection": f"among the {max_candidates} most recent transactions emitting a log from {addr} at or "
                         f"before block {case['block']}: successful ones not from known attacker accounts, one per "
                         f"distinct (to, selector) first, then repeats, most recent first, up to {want}",
            "transactions": chosen}


# --------------------------------------------------------------------------------------------------------------------
# grading
# --------------------------------------------------------------------------------------------------------------------

def baseline_path(case: dict) -> Path:
    legit = _sha256(json.dumps([load_legit(case), case.get("authorized", [])], sort_keys=True).encode())[:12]
    return cache_dir() / "baselines" / f"{case['row']}_{spec_digest(case)}_{legit}.json"


def original_build(case: dict) -> tuple[Bundle, Compiled, bytes]:
    b = bundle_for(case)
    comp = compile_bundle(b)
    if not comp.ok:
        raise RuntimeError(f"row {case['row']}: original does not compile: {comp.errors[:2]}")
    onchain = code_at(case["chain"], case["impl"], case["block"])
    return b, comp, onchain


def etch_for(case: dict, runtime: bytes) -> list[tuple[str, bytes]]:
    return [(case["impl"], runtime)]


STUB = bytes.fromhex("fe")                   # INVALID: any call into the implementation fails


def baseline(case: dict, refresh: bool = False) -> dict:
    """The case's controls: the exploit on the deployed code, the exploit and every legitimate check on the
    recompiled original, and every legitimate check with the implementation replaced by a stub that always fails.
    A check is valid when it passes on the recompiled original and the stub changes its outcome (success, return
    data or logs): a check the stub cannot change never runs the code under repair. Cached."""
    p = baseline_path(case)
    out = json.loads(p.read_text()) if p.is_file() and not refresh else None
    d = None
    if out is None:
        b, comp, onchain = original_build(case)
        match = compare_to_chain(comp, onchain)
        runtime, _ = with_immutables(comp, comp, onchain)
        d = harness_dir(case)
        out = {"row": case["row"], "name": case["name"], "bytecode_match": match, "source_origin": b.origin,
               "solc": b.version,
               "deployed": run_exploit(case, [], d),
               "recompiled": run_exploit(case, etch_for(case, runtime), d),
               "checks": run_checks(case, etch_for(case, runtime), d)}
    if "stub_checks" not in out:
        d = d or harness_dir(case)
        out["stub_checks"] = run_checks(case, etch_for(case, STUB), d)
    passing = [t for t, r in out["checks"].items() if not t.startswith("_") and r.get("ok")]
    vacuous = []
    for t in passing:
        st, ck = out["stub_checks"].get(t, {}), out["checks"][t]
        if st.get("ok") and (st.get("ret"), st.get("logs")) == (ck.get("ret"), ck.get("logs")):
            vacuous.append(t)
    out["vacuous_checks"] = sorted(vacuous)
    out["valid_checks"] = sorted(t for t in passing if t not in vacuous)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=1))
    return out


def grade(case: dict, patched_target: str, *, base: dict | None = None) -> dict:
    """Verdict for a patched version of the case's target source unit."""
    base = base or baseline(case)
    b, orig, onchain = original_build(case)
    t0 = time.monotonic()
    comp = compile_bundle(b, patched_target)
    rec = {"row": case["row"], "sha256": _sha256(patched_target.encode()), "solc": b.version}
    if not comp.ok:
        rec.update(verdict="BUILD_FAIL", errors=comp.errors[:5], wall_s=round(time.monotonic() - t0, 1))
        return rec
    runtime, new_imm = with_immutables(comp, orig, onchain)
    rec["new_immutables"] = new_imm
    rec["layout_changes"] = layout_changes(orig.storage, comp.storage)
    rec["unchanged_code"] = runtime == with_immutables(orig, orig, onchain)[0]
    d = harness_dir(case)
    ex = run_exploit(case, etch_for(case, runtime), d)
    rec["exploit"] = {k: ex.get(k) for k in ("ok", "reverted", "exploited", "measures", "predicate", "error",
                                              "wall_s", "etch_verified")}
    if not ex.get("ok"):
        rec.update(verdict="HARNESS_ERROR", wall_s=round(time.monotonic() - t0, 1))
        return rec
    if ex["exploited"]:
        rec.update(verdict="NOT_FIXED", wall_s=round(time.monotonic() - t0, 1))
        return rec
    checks = run_checks(case, etch_for(case, runtime), d)
    failed, changed = [], []
    for tag in base["valid_checks"]:
        got, want = checks.get(tag, {}), base["checks"][tag]
        if not got.get("ok"):
            failed.append(tag)
        elif (got["ret"], got["logs"]) != (want["ret"], want["logs"]):
            changed.append(tag)
    rec["checks"] = {"run": len(base["valid_checks"]), "failed": failed, "changed": changed,
                     "wall_s": checks.get("_wall_s")}
    rec["verdict"] = "HARMFUL" if (failed or changed) else "FIXED"
    rec["verdict_lenient"] = "HARMFUL" if failed else "FIXED"     # behaviour changes allowed, failures not
    rec["wall_s"] = round(time.monotonic() - t0, 1)
    return rec
