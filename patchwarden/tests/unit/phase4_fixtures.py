"""Hand-built Phase 4 fixtures mirroring the Slither facts of the OwnedVault example (no external tools)."""

from __future__ import annotations

from patchwarden.analysis.facts import AuthPredicate, ContractFacts, FunctionFacts, Param, StateVar
from patchwarden.repair.task import Eligibility, RepairTask, ReplayEvidence, assess_eligibility

OWNED_VAULT = """
pragma solidity 0.8.28;









contract OwnedVault {
    address public owner;
    address public pendingOwner;
    uint256 public feeBps;

    constructor() {
        owner = msg.sender;
    }

    function proposeOwner(address next) external {
        pendingOwner = next;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not proposed");
        owner = pendingOwner;
        pendingOwner = address(0);
    }

    function setFee(uint256 bps) external {
        require(msg.sender == owner, "not owner");
        require(bps <= 1000, "fee too high");
        feeBps = bps;
    }
}
"""

ATTACKER = "0x0046850000040001118001000090000000000002"
DEPLOYER = "0x00000000000000000000000000000000000de910"


def _fn(name, sig, lines, writes=(), auth=(), guards=(), params=(), ctor=False):
    return FunctionFacts(
        name=name, signature=sig, selector=None if ctor else "0x12345678", visibility="public" if ctor else "external",
        state_mutability="nonpayable", is_constructor=ctor, is_fallback=False, is_receive=False, is_entry_point=True,
        modifiers=[], params=[Param(n, t) for n, t in params], abi_supported=True, state_reads=[],
        state_writes=[w["variable"] for w in writes], direct_state_writes=[w["variable"] for w in writes],
        internal_calls=[], external_calls=[], sends_eth=False, selfdestruct=False, authorization=list(auth),
        ledger_checks=[], conditions_read_vars=[], lines=list(lines), write_effects=list(writes),
        guard_comparisons=list(guards))


def _w(var, value, line, expr, op="assign", operator=None, operand=None, keys=()):
    return {"variable": var, "keys": list(keys), "op": op, "operator": operator, "operand": operand, "value": value,
            "via": "function", "line": line, "expression": expr, "unchecked": False}


def owned_vault_facts() -> ContractFacts:
    fns = [
        _fn("constructor", "", range(17, 20), [_w("owner", "msg.sender", 18, "owner = msg.sender")], ctor=True),
        _fn("proposeOwner", "proposeOwner(address)", range(21, 24),
            [_w("pendingOwner", "param:next", 22, "pendingOwner = next")], params=[("next", "address")]),
        _fn("acceptOwnership", "acceptOwnership()", range(25, 30),
            [_w("owner", "storage:pendingOwner", 27, "owner = pendingOwner"),
             _w("pendingOwner", "constant:0", 28, "pendingOwner = address(0)")],
            auth=[AuthPredicate("equals", "msg.sender", "pendingOwner", "function",
                                "require(bool,string)(msg.sender == pendingOwner,not proposed)", [26])],
            guards=[{"variable": "pendingOwner", "keys": [], "op": "==", "other": "msg.sender", "line": 26,
                     "expression": "msg.sender == pendingOwner"}]),
        _fn("setFee", "setFee(uint256)", range(31, 36), [_w("feeBps", "param:bps", 34, "feeBps = bps")],
            auth=[AuthPredicate("equals", "msg.sender", "owner", "function",
                                "require(bool,string)(msg.sender == owner,not owner)", [32])],
            guards=[{"variable": "owner", "keys": [], "op": "==", "other": "msg.sender", "line": 32,
                     "expression": "msg.sender == owner"}], params=[("bps", "uint256")]),
    ]
    svs = [StateVar("owner", "address", "public", 0, 0, 20, "OwnedVault", value_abi="address"),
           StateVar("pendingOwner", "address", "public", 1, 0, 20, "OwnedVault", value_abi="address"),
           StateVar("feeBps", "uint256", "public", 2, 0, 32, "OwnedVault", value_abi="uint256")]
    return ContractFacts(name="OwnedVault", kind="contract", file="Target.sol", lines=list(range(12, 37)),
                         inheritance=[], state_vars=svs, functions=fns, deployable=True, constructor_params=[],
                         constructor_payable=False, solc_version="0.8.28")


def owned_vault_sdg() -> dict:
    return {"edges": [
        {"src": "fn:proposeOwner(address)", "dst": "fn:acceptOwnership()", "kind": "enables",
         "variables": ["pendingOwner"]},
        {"src": "fn:acceptOwnership()", "dst": "fn:setFee(uint256)", "kind": "enables", "variables": ["owner"]},
        {"src": "fn:setFee(uint256)", "dst": "auth:equals:msg.sender:owner", "kind": "guarded_by", "lines": [32]}]}


def discovery_record(conclusion="confirmed_security_finding", status="independently_established", foundry=True,
                     anvil=True) -> dict:
    return {"candidate_id": "authorization_integrity.authority_integrity.4c102969", "conclusion": conclusion,
            "provenance": {"requirement_status": status, "validation_evidence": [
                {"statement": "Only the current owner may start an ownership transfer."}]},
            "replay": {"status": "CONFIRMED" if foundry else "UNCONFIRMED",
                       "records": [{"confirmation": {"status": "CONFIRMED" if foundry else "UNCONFIRMED"},
                                    "anvil_status": "reproduced" if anvil else "diverged"}]}}


def owned_vault_task(conclusion="confirmed_security_finding", research=False, eligibility: Eligibility | None = None,
                     tests=()) -> RepairTask:
    elig = eligibility or assess_eligibility(discovery_record(conclusion), research)
    return RepairTask(
        schema="patchwarden.repair_task/1", created_utc="2026-11-04T00:00:00Z", task_id="p2x-3c9e7696cb", mode="blind",
        contract="OwnedVault", source_file="Target.sol", source_sha256="x", source_text=OWNED_VAULT,
        compiler={"version": "0.8.28", "optimizer": False, "optimizer_runs": 200, "evm_version": "shanghai"},
        candidate_id="authorization_integrity.authority_integrity.4c102969",
        candidate_functions=["proposeOwner(address)", "acceptOwnership()", "setFee(uint256)"],
        candidate_variables=["owner"],
        requirement={"id": "authorization_integrity.authority_integrity.4c102969",
                     "title": "owner cannot be changed by an unauthorized caller", "template": "authority_integrity",
                     "params": {"variable": "owner"}, "kind": "access_control",
                     "statements": ["Only the current owner may start an ownership transfer."],
                     "requirement_status": "independently_established", "origin": "inferred_from_code"},
        property={"id": "authorization_integrity.authority_integrity.4c102969", "template": "authority_integrity"},
        conclusion=conclusion, verification={"status": "VIOLATED", "sequence_checks": []},
        witness={"deployment": {"deployer_addr": DEPLOYER}, "steps": [
            {"index": 0, "function": "proposeOwner(address)", "caller": ATTACKER, "value": "0",
             "args": [{"name": "next", "value": ATTACKER}]},
            {"index": 1, "function": "acceptOwnership()", "caller": ATTACKER, "value": "0", "args": []}]},
        replay=ReplayEvidence(foundry_status="CONFIRMED", anvil_status="reproduced",
                              pre_state={"pre.owner [o0@0]": "0xde910", "pre.pendingOwner [o2@0]": "0x0"},
                              post_state={"post.owner [o1@2]": ATTACKER}),
        discovery={"run_id": "r"}, allowed_files=["Target.sol"], regression_tests=list(tests), eligibility=elig)
