"""Rules v4: the environment stub without a created instance.

v3 rendered ``address aegisStub = address(new AegisEnvStub());`` and then copied ``aegisStub.code`` to every stubbed
address. The created instance kept an address of its own: the first address the symbolic engine assigns (Halmos:
``0xaaaa0002``), which no assumption excluded from the values a symbolic address argument may take. A witness
could therefore pass that address (a contract answering every call neutrally) where the code needs a token, e.g.
``init(maintainer, baseToken = 0xaaaa0002, ...)`` calling ``baseToken.decimals()``; in the concrete Foundry replay
the instance is created at a different address, so ``0xaaaa0002`` is empty, the call reverts, and the violation is
not reproduced (DODO in the v3 run). v4 copies the stub's runtime code directly
(``vm.etch(<address>, type(AegisEnvStub).runtimeCode)``): no instance exists, the symbolic and the concrete
environments hold the same contracts at the same addresses, and a symbolic address argument can still take the
attacker address (which holds the stub) when a contract is needed.

Everything else is v3's (the stubbed addresses, the stub's answers, symbolic storage for the tiers).
"""

from __future__ import annotations

from typing import Any

_ORIG: dict[str, Any] = {}


def deploy_setup_lines(plan, target_file: str, indent: str = "        ") -> list[str]:
    from patchwarden.rules_v3 import env_v3 as E

    lines = E._ORIG["deploy_setup_lines"](plan, target_file, indent)  # the frozen v1 deployment lines
    pre = [indent + f"vm.etch(address(uint160({a})), type({E.STUB_NAME}).runtimeCode);"
           for a in E._addresses(plan)] if E.needs_stub(plan) else []
    post = [indent + "svm.enableSymbolicStorage(target);"] if getattr(plan, "v3_symbolic_storage", False) else []
    return pre + lines + post


def install() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.replay import foundry_replay as FR

    if _ORIG:
        return
    _ORIG.update({"hm": Hm.deploy_setup_lines, "fr": FR.deploy_setup_lines})
    Hm.deploy_setup_lines = deploy_setup_lines
    FR.deploy_setup_lines = deploy_setup_lines


def uninstall() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.replay import foundry_replay as FR

    if not _ORIG:
        return
    Hm.deploy_setup_lines = _ORIG["hm"]
    FR.deploy_setup_lines = _ORIG["fr"]
    _ORIG.clear()
