"""Extract concrete, replayable counterexamples (multi-transaction) from a Halmos model.

A fixed-sequence harness creates every symbolic input as a named, underscore-free *leaf*
(``caller``/``caller<i>``, ``probeF``/``probeT``, ``val<i>``, ``s<i>arg<j>`` or, for address
arguments, ``s<i>arg<j>F`` + ``s<i>arg<j>T``). The witness records the value of every leaf and,
from them, the complete ordered transaction sequence: for each step the function, caller, ETH
value, decoded arguments, calldata and the block (number/timestamp) it executes in, plus the
deployment and setup transactions and the environment schedule.

Addresses that the model chose to be the target's own address are recorded as
``{"ref": "target"}`` (the target is deployed at different addresses in Halmos, Foundry and
Anvil); replays substitute their actual target address.
"""

from __future__ import annotations

from typing import Any

from eth_abi import encode as abi_encode

from patchwarden.errors import PatchWardenError
from patchwarden.properties.harness import array_elem_type, input_leaves
from patchwarden.properties.plan import CheckPlan
from patchwarden.properties.templates import PINNED_ENV

WITNESS_SCHEMA = "patchwarden.witness/2"
TARGET_REF = {"ref": "target"}


def _addr(value: int) -> str:
    return "0x" + f"{value & ((1 << 160) - 1):040x}"


def _as_int(raw: Any) -> int:
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, int):
        return raw
    s = str(raw).strip().lower()
    if s in ("true", "false"):
        return 1 if s == "true" else 0
    return int(s, 0)


def decode_value(abi_type: str, value: Any, size_bits: int | None = None) -> Any:
    """Decode a model value for a leaf of the given ABI type into a JSON-friendly value
    (addresses and byte strings as 0x-hex, integers as ints, bools as bools)."""
    v = _as_int(value)
    if abi_type == "address":
        return _addr(v)
    if abi_type == "bool":
        return bool(v & 1)
    if abi_type in ("uint", "int"):
        abi_type += "256"
    if abi_type.startswith("uint"):
        return v & ((1 << int(abi_type[4:])) - 1)
    if abi_type.startswith("int"):
        bits = int(abi_type[3:])
        w = v & ((1 << bits) - 1)
        return w - (1 << bits) if w >= (1 << (bits - 1)) else w
    if abi_type.startswith("bytes") and abi_type[5:].isdigit():
        n = int(abi_type[5:])
        nbytes = (size_bits or 256) // 8
        raw = (v & ((1 << (8 * nbytes)) - 1)).to_bytes(nbytes, "big")
        return "0x" + raw[:n].hex()  # bytesN(bytes32 x) keeps the high-order bytes
    if abi_type in ("bytes", "string"):
        nbytes = (size_bits or 0) // 8
        return "0x" + (v.to_bytes(nbytes, "big") if nbytes else b"").hex()
    raise PatchWardenError(f"cannot decode witness value of type {abi_type!r}")


def _default(abi: str) -> Any:
    if abi == "address":
        return _addr(0)
    if abi == "bool":
        return False
    if abi.startswith("bytes") and abi[5:].isdigit():
        return "0x" + "00" * int(abi[5:])
    if abi in ("bytes", "string"):
        return "0x"
    return 0


def _model_by_name(model: dict) -> dict[str, dict]:
    out = {}
    for _k, entry in model.items():
        vn = entry.get("variable_name")
        if vn:
            out[vn] = entry
    return out


def _abi_value(abi: str, v: Any, target_addr: int | None) -> Any:
    if abi.endswith("[]") and isinstance(v, list):
        return [_abi_value(abi[:-2], e, target_addr) for e in v]
    if isinstance(v, dict) and v.get("ref") == "target":
        if target_addr is None:
            raise PatchWardenError("argument refers to the target address; supply it to render calldata")
        return _addr(target_addr)
    if abi.startswith("bytes") and abi[5:].isdigit():
        return bytes.fromhex(v[2:])
    if abi in ("bytes", "string"):
        return bytes.fromhex(v[2:])
    return v


def render_calldata(step: dict, target_addr: int | None = None) -> str:
    """0x-hex calldata of a witness step (resolving ``{"ref": "target"}`` arguments)."""
    if step["kind"] != "function":
        return "0x" + step.get("raw_calldata", "")
    types = ["bytes" if a["abi_type"] == "string" else a["abi_type"] for a in step["args"]]
    vals = [_abi_value(a["abi_type"], a["value"], target_addr) for a in step["args"]]
    enc = abi_encode(types, vals).hex() if types else ""
    return step["selector"] + enc


def extract(plan: CheckPlan, model: dict, attacker_model: str = "eoa", task_id: str = "",
            mode: str = "blind", property_spec: dict | None = None) -> dict:
    """Build a replayable multi-transaction witness from a validated Halmos model."""
    if plan.strategy != "fixed_sequence" or any(s.function is None for s in plan.steps):
        raise PatchWardenError("witness extraction requires a fixed-sequence plan")
    by_name = _model_by_name(model)
    notes: list[str] = []
    leaves: dict[str, Any] = {}
    for leaf in input_leaves(plan):
        e = by_name.get(leaf.name)
        if e is None:
            leaves[leaf.name] = _default(leaf.abi)
            notes.append(f"model does not constrain {leaf.name!r}; any value satisfies the path condition, "
                         f"defaulted to {leaves[leaf.name]!r}")
            continue
        leaves[leaf.name] = decode_value(leaf.abi, e.get("value"), e.get("size_bits"))

    def resolved_address(f_name: str, t_name: str) -> Any:
        return dict(TARGET_REF) if leaves.get(t_name) else leaves[f_name]

    probe = resolved_address("probeF", "probeT") if plan.uses_probe else None
    steps: list[dict] = []
    for st in plan.steps:
        fn = st.function
        args = []
        for j, (t, local) in enumerate(zip(fn.param_types, st.arg_locals)):
            elem = array_elem_type(t)
            if elem:
                v = [resolved_address(f"{local}e{k}F", f"{local}e{k}T") if elem == "address" else leaves[f"{local}e{k}"]
                     for k in range(plan.dynamic_array_length)]
            else:
                v = resolved_address(f"{local}F", f"{local}T") if t == "address" else leaves[local]
            pname = fn.param_names[j] if j < len(fn.param_names) and fn.param_names[j] else f"arg{j}"
            args.append({"name": pname, "local": local, "abi_type": t, "value": v})
        step = {
            "index": st.index, "function": fn.signature, "kind": fn.kind,
            "selector": fn.selector, "raw_calldata": fn.raw_calldata,
            "caller": leaves[st.caller_local], "caller_local": st.caller_local,
            "value": str(leaves[st.value_local]) if st.value_local else "0",
            "args": args,
            "block_number": st.block_number, "block_timestamp": st.block_timestamp,
        }
        refs = any(isinstance(a["value"], dict) or (isinstance(a["value"], list)
                                                    and any(isinstance(e, dict) for e in a["value"])) for a in args)
        step["calldata"] = None if refs else render_calldata(step)
        step["calldata_requires_target_address"] = refs
        steps.append(step)

    uncontrolled = [d for d in plan.environment_dependencies if d not in PINNED_ENV]
    bn0, ts0 = plan.env.block_of(0)
    requirement = None
    if property_spec and isinstance(property_spec.get("evidence"), dict):
        ev = property_spec["evidence"]
        requirement = {"requirement_basis": ev.get("requirement_basis"), "evidence_source": ev.get("source"),
                       "reference": ev.get("reference")}
    return {
        "schema": WITNESS_SCHEMA,
        "property_id": plan.property_id.split("__")[0],
        "check_id": plan.property_id,
        "task_id": task_id,
        "mode": mode,
        "property_spec": property_spec or {},
        "requirement": requirement,
        "contract": plan.contract,
        "deploy_contract": plan.deploy_contract,
        "source": "halmos_model",
        "attacker_model": attacker_model,
        "callers_mode": plan.callers_mode,
        "sequence": plan.sequence_signature,
        "sequence_depth": plan.sequence_depth,
        "environment": {
            **plan.env.as_dict(), "deploy_block": bn0, "deploy_timestamp": ts0,
            "pinned_fields": sorted(PINNED_ENV), "dependencies": plan.environment_dependencies,
            "uncontrolled_dependencies": uncontrolled,
        },
        "deployment": {
            "deployer": plan.deployer, "deployer_addr": None if plan.deployer_addr is None else _addr(plan.deployer_addr),
            "constructor_args": plan.constructor_args_sol,
            "constructor_calldata": None if plan.constructor_calldata_hex is None else "0x" + plan.constructor_calldata_hex,
            "value": plan.constructor_value, "initial_target_balance": plan.initial_target_balance,
        },
        "setup_calls": [sc.as_dict() for sc in plan.setup_calls],
        "steps": steps,
        "probe": probe,
        "leaves": leaves,
        "raw_model": model,
        "notes": notes,
    }


def check_witness_matches_plan(witness: dict, plan: CheckPlan) -> list[str]:
    """Structural consistency between a witness and the plan it is replayed with."""
    problems = []
    if witness.get("schema") != WITNESS_SCHEMA:
        problems.append(f"witness schema {witness.get('schema')!r} is not {WITNESS_SCHEMA!r} (re-run detect)")
        return problems
    if list(witness.get("sequence") or []) != plan.sequence_signature:
        problems.append(f"witness sequence {witness.get('sequence')} != plan sequence {plan.sequence_signature}")
    if len(witness.get("steps") or []) != plan.sequence_depth:
        problems.append(f"witness has {len(witness.get('steps') or [])} step(s); plan has {plan.sequence_depth}")
    missing = [leaf.name for leaf in input_leaves(plan) if leaf.name not in (witness.get("leaves") or {})]
    if missing:
        problems.append(f"witness lacks values for inputs {missing}")
    for st, ws in zip(plan.steps, witness.get("steps") or []):
        if (ws.get("block_number"), ws.get("block_timestamp")) != (st.block_number, st.block_timestamp):
            problems.append(f"step {st.index}: block/timestamp in witness differ from the plan's schedule")
        if ws.get("caller_local") != st.caller_local:
            problems.append(f"step {st.index}: caller binding differs ({ws.get('caller_local')} vs {st.caller_local})")
    dep = witness.get("deployment") or {}
    if dep.get("deployer") != plan.deployer:
        problems.append(f"deployer differs (witness {dep.get('deployer')!r}, plan {plan.deployer!r})")
    if str(dep.get("initial_target_balance")) != str(plan.initial_target_balance):
        problems.append("initial target balance differs between witness and plan")
    if list(dep.get("constructor_args") or []) != list(plan.constructor_args_sol):
        problems.append("constructor arguments differ between witness and plan")
    if [sc.as_dict() for sc in plan.setup_calls] != list(witness.get("setup_calls") or []):
        problems.append("setup transactions differ between witness and plan")
    return problems


def environment_from_witness(witness: dict):
    """The environment schedule recorded in a witness (replays must use it, not the config)."""
    from patchwarden.properties.plan import EnvironmentPlan

    env = witness.get("environment") or {}
    try:
        return EnvironmentPlan(chain_id=int(env["chain_id"]), block_number=int(env["block_number"]),
                               block_timestamp=int(env["block_timestamp"]), block_interval=int(env["block_interval"]),
                               caller_balance=int(env["caller_balance"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise PatchWardenError(f"witness does not record a complete environment: {exc}") from exc
