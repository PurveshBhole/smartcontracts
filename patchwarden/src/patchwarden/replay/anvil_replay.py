"""Independent counterexample replay on a live Anvil JSON-RPC node.

This is a second, independent reproduction path (distinct from the in-process Foundry test).
Phase 1.1 makes it a faithful, property-level check:

* the node starts at the witness's environment (genesis ``block_number - 1``, zero base fee and
  gas price so account balances stay exact, the configured hardfork and chain id);
* the original compiled contract is deployed by the (impersonated) deployer with the encoded
  constructor arguments in block ``block_number`` at ``block_timestamp``;
* the target is credited and **every setup transaction is actually sent** (each in its own block,
  same schedule as the harness) and must succeed;
* adversary accounts are funded exactly as in the harness, and **every witness step is sent in
  order**, each in its own block with the recorded timestamp, caller, ETH value and calldata;
* observations are read from the exact storage slots (mapping keys hashed with the concrete key
  values) and decoded exactly as the harness does;
* the compiled environment/property assumptions, post-sequence assumptions and the property
  assertion are evaluated with :mod:`patchwarden.properties.evaluator` — the same expressions the
  symbolic harness asserted — instead of a template-specific approximation.

Verdicts: ``reproduced`` (assumptions hold and the assertion is false), ``not_reproduced``,
``assumption_violated``, ``not_attempted`` (inputs not concrete / disabled) or ``error``.
"""

from __future__ import annotations

import json
import socket
import subprocess
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from eth_utils import keccak

from patchwarden.config import Config
from patchwarden.logging_utils import get_logger
from patchwarden.properties.dsl import Observation
from patchwarden.properties.evaluator import evaluate, evaluate_bool
from patchwarden.properties.plan import CheckPlan
from patchwarden.properties.templates import FOUNDRY_TEST_ADDR, SPECIAL_ADDRESS_CONSTANTS
from patchwarden.symbolic.witness import check_witness_matches_plan, render_calldata
from patchwarden.toolchain import tools
from patchwarden.toolchain.foundry import load_artifact

log = get_logger("anvil")
TX_GAS = 25_000_000


@dataclass
class AnvilReplayResult:
    method: str = "anvil_rpc"
    status: str = "not_attempted"  # reproduced | not_reproduced | assumption_violated | not_attempted | error
    reason: str = ""
    rpc_url: str | None = None
    anvil_version: str | None = None
    target_address: str | None = None
    deploy_tx: dict | None = None
    setup_txs: list[dict] = field(default_factory=list)
    step_txs: list[dict] = field(default_factory=list)
    pre_state: dict = field(default_factory=dict)
    post_state: dict = field(default_factory=dict)
    assumptions_hold: bool | None = None
    post_assumptions_hold: bool | None = None
    property_holds: bool | None = None
    environment_matches: bool | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------------------------
# value helpers (mirror harness decoding exactly)
# --------------------------------------------------------------------------------------------

def _int(v: Any) -> int:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    return int(str(v), 0)


def leaf_binding(value: Any, abi: str, target: int) -> Any:
    if isinstance(value, dict) and value.get("ref") == "target":
        return target
    if abi == "bool":
        return bool(value)
    if abi.startswith("bytes") or abi == "string":
        hx = value[2:] if isinstance(value, str) and value.startswith("0x") else value
        return int(hx, 16) if hx else 0
    return _int(value)


def encode_key(abi: str, v: Any) -> bytes:
    """abi.encode(key) for an elementary mapping key (32-byte word)."""
    if isinstance(v, bool):
        v = int(v)
    if abi.startswith("int"):
        return (v % (1 << 256)).to_bytes(32, "big")
    if abi.startswith("bytes") and abi[5:].isdigit():
        n = int(abi[5:])
        return (v & ((1 << (8 * n)) - 1)).to_bytes(n, "big").ljust(32, b"\x00") if v < (1 << (8 * n)) else \
            v.to_bytes(32, "big")
    return (v & ((1 << 256) - 1)).to_bytes(32, "big")


def mapping_slot(base_slot: int, keys: list[tuple[str, Any]]) -> int:
    slot = base_slot
    for abi, v in keys:
        slot = int.from_bytes(keccak(encode_key(abi, v) + slot.to_bytes(32, "big")), "big")
    return slot


def decode_word(word: int, obs: Observation) -> Any:
    shift = (obs.offset or 0) * 8
    raw = word >> shift
    t = obs.sol_type
    if t == "address":
        return raw & ((1 << 160) - 1)
    if t == "bool":
        return (raw & 1) == 1
    if t in ("uint", "uint256"):
        return raw & ((1 << 256) - 1)
    if t.startswith("uint"):
        return raw & ((1 << int(t[4:])) - 1)
    if t.startswith("int"):
        bits = int(t[3:] or "256")
        w = raw & ((1 << bits) - 1)
        return w - (1 << bits) if w >= (1 << (bits - 1)) else w
    if t.startswith("bytes") and t[5:].isdigit():
        n = int(t[5:])
        return raw & ((1 << (8 * n)) - 1)
    return raw


# --------------------------------------------------------------------------------------------
# JSON-RPC
# --------------------------------------------------------------------------------------------

def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class RpcError(Exception):
    pass


class _Node:
    def __init__(self, cfg: Config, plan: CheckPlan):
        self.cfg = cfg
        self.plan = plan
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc = None
        self._id = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # local node: no proxy

    def rpc(self, method: str, params: list | None = None) -> Any:
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or []}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        from patchwarden.util import budget as _budget

        if _budget.exhausted(0.0):
            raise RpcError(f"{method}: hard per-contract time limit reached")
        with self._opener.open(req, timeout=max(_budget.cap(60) or 60, 0.5)) as resp:
            data = json.loads(resp.read())
        if "error" in data:
            raise RpcError(f"{method}: {data['error']}")
        return data.get("result")

    def __enter__(self) -> "_Node":
        from patchwarden.util import budget as _budget

        if _budget.exhausted():
            raise RpcError("anvil not started: hard per-contract time limit reached")
        anvil = tools.require("anvil", self.cfg)
        env = self.plan.env
        if env.block_number < 1:
            raise RpcError("environment block_number must be >= 1 to start the node one block earlier")
        argv = [anvil, "--port", str(self.port), "--silent", "--accounts", "1",
                "--number", str(env.block_number - 1),
                "--timestamp", str(max(env.block_timestamp - max(env.block_interval, 1), 0)),
                "--base-fee", "0", "--gas-price", "0", "--chain-id", str(env.chain_id),
                "--hardfork", str(self.cfg.get("environment.evm_version", "shanghai"))]
        self.proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        for _ in range(150):
            try:
                self.rpc("eth_blockNumber")
                return self
            except Exception:
                time.sleep(0.1)
        raise RpcError("anvil did not become ready")

    def __exit__(self, *exc) -> None:
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()

    # helpers
    def set_balance(self, addr: int, wei: int) -> None:
        self.rpc("anvil_setBalance", [_hexaddr(addr), hex(wei)])

    def send(self, frm: int, to: int | None, data: str, value: int, timestamp: int) -> dict:
        self.rpc("anvil_impersonateAccount", [_hexaddr(frm)])
        self.rpc("evm_setNextBlockTimestamp", [timestamp])
        tx = {"from": _hexaddr(frm), "data": data if data.startswith("0x") else "0x" + data, "value": hex(value),
              "gas": hex(TX_GAS), "gasPrice": "0x0"}
        if to is not None:
            tx["to"] = _hexaddr(to)
        h = self.rpc("eth_sendTransaction", [tx])
        rcpt = None
        for _ in range(200):  # the receipt can lag the hash by a few milliseconds
            rcpt = self.rpc("eth_getTransactionReceipt", [h])
            if rcpt and rcpt.get("blockNumber"):
                break
            time.sleep(0.02)
        if not rcpt or not rcpt.get("blockNumber"):
            raise RpcError(f"no receipt for transaction {h}")
        blk = self.rpc("eth_getBlockByNumber", [rcpt["blockNumber"], False])
        return {"hash": h, "status": int(rcpt["status"], 16), "block_number": int(rcpt["blockNumber"], 16),
                "block_timestamp": int(blk["timestamp"], 16), "gas_used": int(rcpt["gasUsed"], 16),
                "contract_address": rcpt.get("contractAddress"), "logs": len(rcpt.get("logs") or [])}

    def storage(self, addr: int, slot: int) -> int:
        return int(self.rpc("eth_getStorageAt", [_hexaddr(addr), hex(slot), "latest"]), 16)

    def balance(self, addr: int) -> int:
        return int(self.rpc("eth_getBalance", [_hexaddr(addr), "latest"]), 16)


def _hexaddr(a: int) -> str:
    return "0x" + f"{a:040x}"


# --------------------------------------------------------------------------------------------
# replay
# --------------------------------------------------------------------------------------------

def _bindings(plan: CheckPlan, witness: dict, target: int) -> dict[str, Any]:
    from patchwarden.properties.harness import input_leaves

    env: dict[str, Any] = {"target": target, "DEPLOYER": plan.deployer_addr, "this": FOUNDRY_TEST_ADDR,
                           **SPECIAL_ADDRESS_CONSTANTS}
    leaves = witness["leaves"]
    for leaf in input_leaves(plan):
        env[leaf.name] = leaf_binding(leaves[leaf.name], leaf.abi, target)
    if plan.uses_probe:
        env["probe"] = target if env["probeT"] else env["probeF"]
    from patchwarden.properties.harness import array_elem_type

    for st in plan.steps:
        for t, local in zip(st.function.param_types, st.arg_locals):
            elem = array_elem_type(t)
            if elem:
                env[local] = [(target if env[f"{local}e{k}T"] else env[f"{local}e{k}F"]) if elem == "address"
                              else env[f"{local}e{k}"] for k in range(plan.dynamic_array_length)]
            elif t == "address":
                env[local] = target if env[f"{local}T"] else env[f"{local}F"]
    return env


def _observe(node: _Node, plan: CheckPlan, point: int, env: dict[str, Any], target: int, out: dict) -> None:
    for o in plan.observations:
        if o.point != point:
            continue
        if o.kind == "eth":
            who = evaluate(o.address_expr, env)
            val = node.balance(int(who))
        else:
            keys = [(abi, evaluate(k, env)) for k, abi in zip(o.keys, o.key_abis)]
            slot = mapping_slot(o.slot, keys) if keys else o.slot
            val = decode_word(node.storage(target, slot), o)
        env[o.local] = val
        out[f"{o.text} [{o.local}@{o.point}]"] = hex(val) if o.sol_type == "address" else val


def anvil_replay(cfg: Config, built_workspace: Path, plan: CheckPlan, witness: dict,
                 target_file: str = "Target.sol") -> AnvilReplayResult:
    res = AnvilReplayResult()
    if not cfg.get("replay.anvil", True):
        res.reason = "anvil replay disabled in configuration"
        return res
    problems = check_witness_matches_plan(witness, plan)
    if problems:
        res.reason = "witness does not match the replay plan: " + "; ".join(problems)
        return res
    if plan.deployer_addr is None:
        res.reason = "deployer is not a concrete address"
        return res
    if plan.constructor_args_sol and plan.constructor_calldata_hex is None:
        res.reason = "constructor arguments are not concrete values; cannot encode them for an independent deployment"
        return res
    if any(sc.caller_addr is None or sc.calldata_hex is None for sc in plan.setup_calls):
        res.reason = "a setup transaction has non-concrete caller/arguments; cannot send it independently"
        return res
    try:
        artifact = load_artifact(built_workspace, target_file, plan.deploy_contract)
    except FileNotFoundError as exc:
        res.status, res.reason = "error", f"original artifact not found (replay workspace not built?): {exc}"
        return res
    bytecode = ((artifact.get("bytecode") or {}).get("object") or "").removeprefix("0x")
    if not bytecode:
        res.status, res.reason = "error", "no creation bytecode in artifact"
        return res

    env_ok = True
    try:
        with _Node(cfg, plan) as node:
            res.rpc_url = node.url
            res.anvil_version = tools.tool_info("anvil", cfg).version
            envp = plan.env
            bn0, ts0 = envp.block_of(0)
            # 1. deployment
            node.set_balance(plan.deployer_addr, int(plan.constructor_value or 0))
            dep = node.send(plan.deployer_addr, None, "0x" + bytecode + (plan.constructor_calldata_hex or ""),
                            int(plan.constructor_value or 0), ts0)
            res.deploy_tx = dep
            if dep["status"] != 1 or not dep["contract_address"]:
                res.status, res.reason = "error", f"deployment failed on the node: {dep}"
                return res
            env_ok &= (dep["block_number"], dep["block_timestamp"]) == (bn0, ts0)
            target = int(dep["contract_address"], 16)
            res.target_address = _hexaddr(target)
            if int(plan.initial_target_balance or 0):
                node.set_balance(target, int(plan.initial_target_balance))
            # 2. setup transactions (actually executed, in order, each in its own block)
            for sc in plan.setup_calls:
                if sc.value:
                    node.set_balance(sc.caller_addr, sc.value)
                r = node.send(sc.caller_addr, target, "0x" + sc.calldata_hex, sc.value, sc.block_timestamp)
                r["index"] = sc.index
                res.setup_txs.append(r)
                env_ok &= (r["block_number"], r["block_timestamp"]) == (sc.block_number, sc.block_timestamp)
                if r["status"] != 1:
                    res.status, res.reason = "error", f"setup transaction {sc.index} reverted on the node"
                    return res
            # 3. pre-state and assumptions
            env = _bindings(plan, witness, target)
            _observe(node, plan, 0, env, target, res.pre_state)
            failed = [a for a in plan.env_assumptions_sol + plan.assumptions_sol if not evaluate_bool(a, env)]
            res.assumptions_hold = not failed
            # 4. fund adversary accounts exactly like the harness
            funded: list[int] = []
            for st in plan.steps:
                c = env[st.caller_local]
                if c not in funded:
                    node.set_balance(c, envp.caller_balance)
                    funded.append(c)
            # 5. every witness step, in order, each in its own block
            for st, ws in zip(plan.steps, witness["steps"]):
                cd = render_calldata(ws, target)
                value = int(ws["value"])
                r = node.send(env[st.caller_local], target, cd, value, st.block_timestamp)
                r.update({"index": st.index, "function": ws["function"], "caller": _hexaddr(env[st.caller_local]),
                          "value": str(value), "calldata": cd})
                res.step_txs.append(r)
                env_ok &= (r["block_number"], r["block_timestamp"]) == (st.block_number, st.block_timestamp)
                env[f"ok{st.index}"] = r["status"] == 1
                _observe(node, plan, st.index + 1, env, target, res.post_state)
            res.environment_matches = env_ok
            post_failed = [a for a in plan.post_assumptions_sol if not evaluate_bool(a, env)]
            res.post_assumptions_hold = not post_failed
            res.property_holds = evaluate_bool(plan.assertion_sol, env)
    except Exception as exc:  # a cross-check backend must never abort the pipeline
        res.status, res.reason = "error", f"anvil replay error: {exc!r}"
        return res

    if not res.environment_matches:
        res.status = "error"
        res.reason = "the node did not execute transactions in the witness's block/timestamp schedule"
    elif not res.assumptions_hold:
        res.status = "assumption_violated"
        res.reason = "witness inputs do not satisfy the property assumptions on the live node: " + "; ".join(failed[:3])
    elif not res.post_assumptions_hold:
        res.status = "assumption_violated"
        res.reason = "post-sequence assumptions do not hold on the live node: " + "; ".join(post_failed[:3])
    elif res.property_holds is False:
        res.status = "reproduced"
        res.reason = (f"all {len(res.step_txs)} witness transaction(s) executed on the live node in the recorded "
                      f"blocks and the property assertion `{plan.assertion_sol}` evaluates to false")
    else:
        res.status = "not_reproduced"
        res.reason = f"the property assertion `{plan.assertion_sol}` holds on the live node after the sequence"
    return res
