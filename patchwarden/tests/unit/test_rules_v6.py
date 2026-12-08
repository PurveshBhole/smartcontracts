"""Rules v6 (src/patchwarden/rules_v6): install/uninstall, the probe sites, the instrumented copy, the possible-wrap
exclusion and the seeded stores.

Synthetic contracts only (tests/fixtures/rules_v6; no benchmark input, no model call). Slither and solc are used for
the site and copy tests (skipped without solc); no forge, anvil or Halmos (see
tests/integration/test_rules_v6_synthetic.py). Tests that install the overlay restore the frozen state afterwards,
so the v1-v5 suites are unaffected."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rules_v6"


@pytest.fixture
def v6():
    from patchwarden import rules_v6

    h = rules_v6.install()
    try:
        yield h
    finally:
        rules_v6.uninstall()


def _solc(version: str) -> str:
    from patchwarden.toolchain.solc import ensure_solc

    try:
        return str(ensure_solc(version).path)
    except Exception as exc:  # pragma: no cover - environment without that compiler
        pytest.skip(f"solc {version} unavailable: {exc}")


def _sites(name: str, version: str, contract: str):
    from slither import Slither

    from patchwarden.rules_v6 import probe

    sl = Slither(str(FIX / name), solc=_solc(version))
    cs = list(sl.contracts)
    (c,) = [x for x in cs if x.name == contract]
    fns = [f for f in c.functions if not f.is_shadowed]
    v6 = probe.extract_sites(c, cs, version)
    by_fn = {fns[i].full_name: [v6["sites"][j] for j in ids] for i, ids in v6["functions"].items()}
    return v6, by_fn


def _compile(text: str, version: str, tmp_path: Path, name: str = "Copy.sol") -> subprocess.CompletedProcess:
    p = tmp_path / name
    p.write_text(text)
    return subprocess.run([_solc(version), "--bin", str(p)], capture_output=True, text=True, timeout=120,
                          check=False)


# ---------------------------------------------------------------- install
def test_install_chains_v5_and_uninstall_restores_the_frozen_state(v6):
    from patchwarden import rules_v6
    from patchwarden.bench import findings as F
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.pipeline import _replay_all
    from patchwarden.properties import model as M
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.rules_v4 import explore_v4
    from patchwarden.rules_v6 import infer_v6

    assert v6.startswith("f0acc0e40298cddf+v2.") and "+v5." in v6 and "+v6." in v6
    assert R.rules_hash() == v6 and R.infer_candidates is infer_v6.infer_candidates
    for f in (X.explore, X.order_units, R.prioritize, R.run_discovery, explore_v4._modular, _replay_all):
        assert f.__module__.endswith("explore_v6"), f
    assert M.TEMPLATES["no_wrap_probe"] == M.PropertyKind.FUNCTION_CONTRACT
    assert M.SEQUENCE_TEMPLATES["no_wrap_probe"] == 1 and F.TEMPLATE_FAMILY["no_wrap_probe"] == "arithmetic"
    assert "no_wrap_probe" in X.PREFIX_TEMPLATES and hasattr(TemplateCompiler, "_t_no_wrap_probe")
    rules_v6.uninstall()
    assert R.rules_hash() == "f0acc0e40298cddf" and X.explore.__module__ == "patchwarden.discovery.explore"
    assert "no_wrap_probe" not in M.TEMPLATES and "no_wrap_probe" not in F.TEMPLATE_FAMILY
    assert "no_wrap_probe" not in X.PREFIX_TEMPLATES and not hasattr(TemplateCompiler, "_t_no_wrap_probe")
    rules_v6.install()


# ---------------------------------------------------------------- sites
def test_sites_cover_every_form_an_entry_point_can_execute():
    v6, by_fn = _sites("forms.sol", "0.4.26", "Forms")
    forms = {(s["function"], s["op"], s["form"], s["bits"], s["expression"]) for s in v6["sites"]}
    # modifier, library and inherited internal function are sites of the entry points that execute them
    assert {(s["function"], s["expression"]) for s in by_fn["deposit()"]} == {
        ("deposit()", "balances[msg.sender] += msg.value"), ("bump()", "total + 1")}
    assert ("add(uint256,uint256)", "a + b") in {(s["function"], s["expression"]) for s in by_fn["give(address,uint256)"]}
    assert ("_inc(uint256)", "x * 3") in {(s["function"], s["expression"]) for s in by_fn["tick()"]}
    # prefix, postfix statement and compound forms on an 8-bit value; the loop counter is a site
    assert ("tick()", "+", "post_stmt", 8, "small++") in forms and ("tick()", "+", "pre", 8, "++small") in forms
    assert ("tick()", "+", "assign", 8, "small += 3") in forms and ("tick()", "+", "post_stmt", 256, "i++") in forms
    assert ("grow()", "+", "post_stmt", 256, "arr.length++") in forms
    # widths and nesting
    assert {(s["bits"], s["expression"]) for s in by_fn["widths(uint64,uint64,uint128,uint128)"]} == {
        (64, "a * b"), (128, "c * d")}
    assert {s["expression"] for s in by_fn["nested(uint256,uint256,uint256)"]} == {"a + b", "c - a",
                                                                                  "(a + b) * (c - a)"}
    # a postfix whose value is used is not rewritten (recorded as skipped)
    assert by_fn["post()"] == [] and [s["expression"] for s in v6["skipped"]] == ["total++"]
    # what the possible-wrap tier may seed
    assert v6["reads"] and any(e == {"var": "balances", "keys": [{"kind": "caller"}]}
                               for r in v6["reads"].values() for e in r.get("entries", []))


def test_a_location_with_a_side_effect_is_never_rewritten(tmp_path):
    from patchwarden.rules_v6 import probe

    v6, by_fn = _sites("lvalues.sol", "0.4.26", "Lvalues")
    assert {s["expression"] for s in v6["sites"]} == {"n += 1", "b[owners[i]]++", "a[v] += v"}
    assert {s["expression"]: s["reason"] for s in v6["skipped"]} == {
        "n++": "postfix increment/decrement whose value is used",
        "a[n++] += v": "compound assignment to a complex location",
        "a[next()]++": "increment/decrement of a complex location"}
    assert by_fn["sideIdx(uint256)"] == []
    assert [s["expression"] for s in by_fn["callIdx()"]] == ["n += 1"]  # inside next(), which callIdx() executes
    inst, _rec = probe.instrument((FIX / "lvalues.sol").read_bytes(), v6, set())
    assert "a[n++] += v;" in inst and "a[next()]++;" in inst  # left exactly as written
    r = _compile(inst, "0.4.26", tmp_path)
    assert r.returncode == 0, r.stderr[-2000:]


def test_a_function_the_compiler_rejects_in_the_copy_is_left_out(tmp_path):
    from patchwarden.rules_v6 import probe

    v6, _ = _sites("deep-copy.sol", "0.4.26", "Deep")
    text = (FIX / "deep-copy.sol").read_bytes()
    assert _compile(text.decode(), "0.4.26", tmp_path, "Orig.sol").returncode == 0
    inst, _rec = probe.instrument(text, v6, set())
    r = _compile(inst, "0.4.26", tmp_path)
    assert r.returncode != 0 and "Stack too deep" in r.stderr
    assert probe.failing_function(inst, r.stderr) == "heavy"
    forge = ("Error: Compiler run failed:\nError: Compiler error (/solidity/libsolidity/codegen/LValue.cpp:49):Stack "
             "too deep, try removing local variables.\nsrc/Target.sol:14:77: CompilerError: Stack too deep, try "
             "removing local variables.\n ... b2 ...\n")
    assert probe.failing_function(inst, forge) == "heavy"  # forge's form of the same error
    assert probe.failing_function(inst, "Error: something without a location") is None
    ids = probe.sites_of_function(v6["sites"], "heavy")
    assert ids and all(v6["sites"][i]["function"].startswith("heavy(") for i in ids)
    assert probe.sites_of_function(v6["sites"], f"{probe.HELPER}{min(ids)}") == {min(ids)}
    rest = {**v6, "sites": [s for s in v6["sites"] if s["id"] not in ids]}
    assert {s["function"] for s in rest["sites"]} == {"move(address,uint256)"}
    inst2, _rec = probe.instrument(text, rest, set())
    assert _compile(inst2, "0.4.26", tmp_path, "Copy2.sol").returncode == 0


def test_checked_arithmetic_is_not_a_site_but_unchecked_blocks_are():
    v6, by_fn = _sites("unchecked-08.sol", "0.8.28", "Batch")
    assert [s["expression"] for s in v6["sites"]] == ["++i"] and by_fn["push(uint256)"] == []


# ---------------------------------------------------------------- the copy
@pytest.mark.parametrize("name,version,contract", [("forms.sol", "0.4.26", "Forms"),
                                                   ("forms05.sol", "0.5.17", "Forms05"),
                                                   ("unchecked-08.sol", "0.8.28", "Batch"),
                                                   ("counter8.sol", "0.4.26", "Rounds")])
def test_copy_compiles_keeps_offsets_and_counts_every_site(name, version, contract, tmp_path):
    from patchwarden.rules_v6 import probe

    v6, _ = _sites(name, version, contract)
    text = (FIX / name).read_bytes()
    stripped = probe._strip_mutability(text, v6.get("function_ranges") or [])
    assert len(stripped) == len(text)  # keywords become spaces: every site offset still holds
    runs, i = [], 0  # each changed run: a whole keyword in the original, spaces in the copy
    while i < len(text):
        if text[i] != stripped[i]:
            j = i
            while j < len(text) and text[j] != stripped[j]:
                j += 1
            runs.append(text[i:j])
            assert stripped[i:j] == b" " * (j - i)
            i = j
        else:
            i += 1
    assert set(runs) <= {b"view", b"pure", b"constant"}
    if name == "forms05.sol":
        assert sorted(runs) == [b"pure", b"view"]  # the only header keywords (the comment's words are kept)
    inst, rec = probe.instrument(text, v6, set(range(len(v6["sites"]))))
    assert rec["sites"] == len(v6["sites"])
    for s in v6["sites"]:
        assert f"{probe.HELPER}{s['id']}(" in inst
    r = _compile(inst, version, tmp_path)
    assert r.returncode == 0, r.stderr[-2000:]


def test_multiplication_wider_than_64_bits_never_multiplies_two_unknowns():
    from patchwarden.rules_v6 import probe

    for bits in (72, 128, 256):
        h = probe._helper(0, "*", bits, False)
        cond = h.split("r = a * b;", 1)[1]
        assert "div(r" not in cond and "a * b" not in cond and "mul(x" not in cond and "mul(y" not in cond
        assert f"lt(k, {bits})" in cond
    assert "uint256(a) * uint256(b) > 18446744073709551615" in probe._helper(0, "*", 64, False)
    assert "bool w = r < a;" in probe._helper(0, "+", 256, False) and "bool w = b > a;" in probe._helper(0, "-", 8, True)
    h = probe._helper(3, "+", 256, True)
    assert hex(probe.SLOT_POSSIBLE) in h and hex(probe.SLOT_SITE_BASE + 3) in h
    assert hex(probe.SLOT_POSSIBLE) not in probe._helper(3, "+", 256, False)


def _log_wrap(a: int, b: int, bits: int) -> bool:
    """The helper's multiplication test, evaluated in Python (the loop of probe._helper)."""
    w, p = False, 2
    for k in range(1, bits):
        q = (1 << (bits - 1)) // (p // 2)
        w = w or (a >= p and b >= q)
        p *= 2
    return w


@pytest.mark.parametrize("a,b", [(2**128, 2**128), (2**255, 2), (3, 2**255), (2**200, 10**18), (2**128 - 1, 2**128),
                                 (1, 2**256 - 1), (0, 2**256 - 1), (2**127, 2**128), (2**196, 10**18)])
def test_multiplication_test_counts_only_certain_wraps(a, b):
    wraps = a * b >= 2**256
    counted = _log_wrap(a, b, 256)
    assert not counted or wraps  # never counts a wrap that did not happen
    if a and b and (a.bit_length() - 1) + (b.bit_length() - 1) >= 256:
        assert counted


# ---------------------------------------------------------------- possible-wrap tier
def _site(i, op, form, left, right, stored, bits=256):
    return {"id": i, "op": op, "form": form, "left": left, "right": right, "stored": stored, "bits": bits}


def test_possible_tier_excludes_small_literal_and_msg_value_additions_to_wide_values():
    from patchwarden.rules_v6.explore_v6 import possible_site_ids

    sites = [_site(0, "+", "assign", "storage:nonce", "constant:1", "nonce"),
             _site(1, "+", "assign", "other", "msg.value", "paid"),
             _site(2, "+", "post_stmt", "storage:round", "constant:1", "round", bits=8),
             _site(3, "+", "assign", "storage:big", "constant:1", "big", bits=128),
             _site(4, "+", "assign", "other", "msg.value", "small", bits=96),
             _site(5, "-", "assign", "storage:nonce", "constant:1", "nonce"),
             _site(6, "+", "assign", "storage:set", "constant:1", "set"),
             _site(7, "+", "binary", "param:a", "param:b", None),
             _site(8, "+", "pre", "storage:nonce", "constant:1", "nonce", bits=64)]
    setter = SimpleNamespace(write_effects=[{"op": "assign", "variable": "set", "value": "param:v"}])
    c = SimpleNamespace(v6={"sites": sites}, functions=[setter])
    assert possible_site_ids(c) == {2, 4, 5, 6, 7}


def test_seeded_store_of_a_packed_value_keeps_its_neighbours():
    from patchwarden.rules_v6.templates_v6 import _store_line

    full = _store_line({"leaf": "seed0", "slot": "bytes32(uint256(3))", "offset": 0, "size": 32})
    assert full == "vm.store(target, bytes32(uint256(3)), bytes32(uint256(seed0)));"
    packed = _store_line({"leaf": "seed1", "slot": "bytes32(uint256(0))", "offset": 20, "size": 1})
    keep = ((1 << 256) - 1) ^ (0xff << 160)
    assert f"& {keep})" in packed and "& 255) << 160" in packed and "vm.load(target, bytes32(uint256(0)))" in packed
