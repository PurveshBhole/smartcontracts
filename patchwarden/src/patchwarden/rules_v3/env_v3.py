"""Rules v3: environment stubs and symbolic-storage setup, patched into harness and replay generation.

Environment stubs. Many deployed contracts call other contracts at addresses written into their code (a DEX router
or a stablecoin, often from the constructor). Deployed alone, as v1/v2 do, such a contract cannot even be created
(the call to an address without code reverts), so nothing can be checked. v3 places one neutral stub contract at
every hard-coded address of the analysed file before the target is deployed (``vm.etch``). The stub answers every
external function declared in the file with neutral values: addresses -> the stub itself (so a router's
``factory()`` and a factory's ``createPair`` lead to stubs too), ``bool`` -> true, numbers -> 0, strings/bytes ->
empty, arrays -> two zero elements; anything else returns no data; ether is accepted. The stub holds nothing and
never calls back. It is an environment assumption recorded with every run, not part of any property: a finding
that depends on what a real router or token would do is out of reach either way.

The same lines are rendered into the symbolic harness and the concrete Foundry replay (the frozen code shares
``deploy_setup_lines``), so both run against the same environment. The independent Anvil replay does not install
stubs; for stubbed contracts it is expected to fail and is reported as such (confirmation is the Foundry replay,
as in v1).

Attacker contract (minimal). When an entry point calls an address its caller passes in (a token or a callee
parameter), v1/v2 could only pass externally owned addresses, so the call reverted and the function was
unreachable. v3 also places the neutral stub at a fixed address (``ATTACKER_ADDRESS``) that a symbolic address
argument may take: such functions become reachable with a contract that answers neutrally. It never calls back,
so re-entrancy and malicious callbacks remain outside the model.

Symbolic storage (tier 2 only, never replayed). A plan carrying ``v3_symbolic_storage`` gets
``svm.enableSymbolicStorage(target)`` at the end of its setUp: every storage slot of the target is then an
arbitrary value, which is PropertyGPT's checking criterion (a violation from some state, reachable or not).
"""

from __future__ import annotations

from typing import Any

ENV: dict[str, dict] = {}  # deployed contract name -> {"addresses": [int], "functions": {...}, "attacker": bool}
STUB_NAME = "AegisEnvStub"
ATTACKER_ADDRESS = 0xA77AC0DE  # a fixed address a symbolic address argument may take (holds the neutral stub)
_ORIG: dict[str, Any] = {}


def register(contract) -> dict:
    """Record the environment of the contract under analysis (from the v3 contract facts)."""
    v3 = getattr(contract, "v3", None) or {}
    rec = {"addresses": list(v3.get("address_literals") or []), "functions": dict(v3.get("stub_functions") or {}),
           "attacker": any(ec.destination_kind == "parameter" for f in contract.mutating_entry_points()
                           for ec in f.external_calls)}
    ENV[contract.name] = rec
    return rec


def environment_record(name: str) -> dict:
    rec = ENV.get(name) or {}
    return {"stubbed_addresses": [hex(a) for a in rec.get("addresses", [])],
            "attacker_stub_address": hex(ATTACKER_ADDRESS) if rec.get("attacker") else None,
            "stub_selectors": len(rec.get("functions", {})),
            "stub_semantics": "neutral: address -> the stub itself, bool -> true, numbers -> 0, strings/bytes -> "
                              "empty, arrays -> two zero elements, other calls -> no data; accepts ether; never "
                              "calls back"}


def _value(abi: str) -> str:
    if abi == "address":
        return "address(this)"
    if abi == "bool":
        return "true"
    if abi.startswith("int"):
        return "int256(0)"
    if abi.startswith("uint"):
        return "uint256(0)"
    if abi.startswith("bytes") and abi[5:].isdigit():
        return "bytes32(0)"
    if abi == "string":
        return 'string("")'
    if abi == "bytes":
        return 'bytes("")'
    if abi.endswith("[]"):
        return "new uint256[](2)"
    return "uint256(0)"


def stub_source(functions: dict[str, list[str]]) -> str:
    lines = [f"contract {STUB_NAME} {{",
             "    fallback(bytes calldata) external payable returns (bytes memory) {",
             "        bytes4 s = msg.sig;"]
    for sel in sorted(functions):
        rets = functions[sel]
        enc = "abi.encode(" + ", ".join(_value(a) for a in rets) + ")" if rets else '""'
        lines.append(f"        if (s == bytes4({sel})) return {enc};")
    lines += ['        return "";', "    }", "    receive() external payable {}", "}"]
    return "\n".join(lines) + "\n"


def _addresses(plan) -> list[int]:
    rec = ENV.get(getattr(plan, "deploy_contract", "") or "") or {}
    out = list(rec.get("addresses") or [])
    if rec.get("attacker") and ATTACKER_ADDRESS not in out:
        out.append(ATTACKER_ADDRESS)
    return out


def needs_stub(plan) -> bool:
    return bool(_addresses(plan))


def deploy_setup_lines(plan, target_file: str, indent: str = "        ") -> list[str]:
    lines = _ORIG["deploy_setup_lines"](plan, target_file, indent)
    pre: list[str] = []
    if needs_stub(plan):
        pre.append(indent + f"address aegisStub = address(new {STUB_NAME}());")
        for a in _addresses(plan):
            pre.append(indent + f"vm.etch(address(uint160({a})), aegisStub.code);")
    post: list[str] = []
    if getattr(plan, "v3_symbolic_storage", False):
        post.append(indent + "svm.enableSymbolicStorage(target);")
    return pre + lines + post


def _with_stub(src: str, plan) -> str:
    if not needs_stub(plan):
        return src
    return src + "\n" + stub_source(ENV[plan.deploy_contract]["functions"])


def harness_render(self) -> str:
    return _with_stub(_ORIG["render"](self), self.p)


def generate_replay_test(plan, witness: dict, token: str, target_file: str = "Target.sol",
                         harness_solc: str = "0.8.28") -> str:
    return _with_stub(_ORIG["generate_replay_test"](plan, witness, token, target_file, harness_solc), plan)


def install() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.replay import foundry_replay as FR

    if _ORIG:
        return
    _ORIG.update({"deploy_setup_lines": Hm.deploy_setup_lines, "render": Hm.HarnessWriter.__dict__["render"],
                  "generate_replay_test": FR.generate_replay_test, "fr_deploy": FR.deploy_setup_lines})
    Hm.deploy_setup_lines = deploy_setup_lines
    FR.deploy_setup_lines = deploy_setup_lines
    Hm.HarnessWriter.render = harness_render
    FR.generate_replay_test = generate_replay_test


def uninstall() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.replay import foundry_replay as FR

    if not _ORIG:
        return
    Hm.deploy_setup_lines = _ORIG["deploy_setup_lines"]
    FR.deploy_setup_lines = _ORIG["fr_deploy"]
    Hm.HarnessWriter.render = _ORIG["render"]
    FR.generate_replay_test = _ORIG["generate_replay_test"]
    _ORIG.clear()
    ENV.clear()
