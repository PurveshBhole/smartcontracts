"""Builders for analysis facts and plans used by unit tests (no Slither / tools required)."""

from __future__ import annotations

from pathlib import Path

from patchwarden.analysis.facts import AuthPredicate, ContractFacts, ExternalCall, FunctionFacts, Param, StateVar
from patchwarden.config import load_config
from patchwarden.properties.model import Property

REPO = Path(__file__).resolve().parent.parent.parent


def cfg():
    return load_config(REPO / "patchwarden.toml")


def fn(name: str, params: list[tuple[str, str]] | None = None, *, selector: str = "0x11111111",
       payable: bool = False, writes: list[str] | None = None, fallback: bool = False, receive: bool = False,
       auth: list[AuthPredicate] | None = None, external_calls: list[ExternalCall] | None = None,
       selfdestruct: bool = False, env_reads: list[str] | None = None, view: bool = False) -> FunctionFacts:
    params = params or []
    sig = "" if (fallback or receive) else f"{name}({','.join(t for _, t in params)})"
    return FunctionFacts(
        name=name, signature=sig, selector=None if (fallback or receive) else selector, visibility="public",
        state_mutability="view" if view else ("payable" if payable else "nonpayable"), is_constructor=False,
        is_fallback=fallback, is_receive=receive, is_entry_point=True, modifiers=[],
        params=[Param(n, t) for n, t in params], abi_supported=True, state_reads=[], state_writes=writes or [],
        direct_state_writes=writes or [], internal_calls=[], external_calls=external_calls or [], sends_eth=False,
        selfdestruct=selfdestruct, authorization=auth or [], ledger_checks=[], conditions_read_vars=[], lines=[1],
        env_reads=env_reads or [])


def contract(functions: list[FunctionFacts], state_vars: list[StateVar] | None = None,
             auth_vars: list[str] | None = None, name: str = "C", ctor_params: list[Param] | None = None) -> ContractFacts:
    svs = state_vars if state_vars is not None else [
        StateVar("owner", "address", "public", 0, 0, 20, name, value_abi="address")]
    return ContractFacts(
        name=name, kind="contract", file="Target.sol", lines=[1], inheritance=[], state_vars=svs, functions=functions,
        deployable=True, constructor_params=ctor_params or [], constructor_payable=False, solc_version="0.8.28",
        authority_candidates=[AuthPredicate("equals", "msg.sender", v, "modifier:onlyOwner", "", [])
                              for v in (auth_vars if auth_vars is not None else ["owner"])])


def authority_property(var: str = "owner", depth: int = 1, source: str = "user", **evidence) -> Property:
    return Property.model_validate({
        "schema": "patchwarden.property/1", "id": "p", "title": "t", "kind": "access_control",
        "template": "authority_integrity", "target": {"contract": "C"}, "params": {"variable": var},
        "bounds": {"sequence_depth": depth},
        "evidence": {"source": source, "justification": "x", **evidence}})


def two_step_contract() -> ContractFacts:
    """deposit() payable, claimOwnership(address) writes owner, withdrawAll() guarded."""
    return contract([
        fn("deposit", selector="0xd0e30db0", payable=True, writes=["deposits"]),
        fn("claimOwnership", [("newOwner", "address")], selector="0xda92d3ae", writes=["owner"]),
        fn("withdrawAll", selector="0x853828b6",
           auth=[AuthPredicate("equals", "msg.sender", "owner", "function", "", [])]),
    ], state_vars=[StateVar("owner", "address", "public", 0, 0, 20, "C", value_abi="address"),
                   StateVar("deposits", "mapping(address => uint256)", "public", 1, 0, 32, "C",
                            value_abi="uint256", key_abis=["address"])])


def sv(name: str, value_abi: str = "uint256", *, mapping: bool = False, key: str = "address",
       observable: bool = True, slot: int = 0) -> StateVar:
    """Convenience StateVar for inference tests (observable scalar or address-keyed mapping)."""
    t = f"mapping({key} => {value_abi})" if mapping else value_abi
    return StateVar(name, t, "public" if observable else "internal", slot, 0, 32, "C",
                    value_abi=value_abi, key_abis=[key] if mapping else [])
