"""Phase 2 facts on real SlithIR: write effects and guard comparisons (analysis/effects.py)."""

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent.parent
FIXTURE = REPO / "tests" / "fixtures" / "phase2" / "EffectsProbe.sol"


@pytest.fixture(scope="module")
def functions():
    from slither import Slither

    from patchwarden.analysis.effects import collect_effects
    from patchwarden.toolchain.solc import ensure_solc

    try:
        solc = ensure_solc("0.8.28").path
    except Exception as exc:  # pragma: no cover - environment without solc 0.8.28
        pytest.skip(f"solc 0.8.28 unavailable: {exc}")
    sl = Slither(str(FIXTURE), solc=str(solc))
    (c,) = sl.get_contract_from_name("Probe")
    out = {}
    for f in c.functions:
        eff, guards = collect_effects(f)
        out[f.name] = (
            [{k: e[k] for k in ("variable", "keys", "op", "operator", "operand", "value")} for e in eff],
            [{k: g[k] for k in ("variable", "keys", "op", "other")} for g in guards])
    return out


def test_enum_state_machine_writes_and_guards(functions):
    eff, guards = functions["fund"]
    assert {"variable": "state", "keys": [], "op": "assign", "operator": None, "operand": None,
            "value": "constant:1"} in eff
    assert {"variable": "state", "keys": [], "op": "==", "other": "constant:0"} in guards
    assert {"variable": "balances", "keys": ["msg.sender"], "op": "rmw", "operator": "+", "operand": "msg.value",
            "value": None} in eff


def test_flag_marker_guard_polarity(functions):
    eff, guards = functions["claim"]
    assert {"variable": "claimed", "keys": ["msg.sender"], "op": "==", "other": "constant:false"} in guards
    assert any(e["variable"] == "claimed" and e["value"] == "constant:true" for e in eff)


def test_toggle_delete_param_assignment_and_nested_keys(functions):
    assert functions["toggle"][0][0]["op"] == "toggle"
    assert functions["resetFee"][0][0]["op"] == "delete"
    assert functions["setFee"][0][0]["value"] == "param:f"
    assert {"variable": "owner", "keys": [], "op": "==", "other": "msg.sender"} in functions["setFee"][1]
    eff, guards = functions["burnFrom"]
    assert {"variable": "allowance", "keys": ["param:who", "msg.sender"], "op": ">=", "other": "param:amt"} in guards
    assert any(e["variable"] == "balances" and e["keys"] == ["param:who"] and e["operator"] == "-" for e in eff)
