"""Unit tests of the ACFix track: the harness's pure helpers, the fragment integrator and the RPC relay's rules."""

from __future__ import annotations

import json

import pytest

from patchwarden.adapters import acfix_baseline as B
from patchwarden.adapters import acfix_harness as H
from patchwarden.adapters import rpc_relay as R

# --------------------------------------------------------------------------------------------- harness helpers


@pytest.mark.parametrize("m,before,after,expected", [
    ({"op": "inc"}, 0, 5, True),
    ({"op": "inc"}, 5, 5, False),
    ({"op": "inc", "threshold": "10"}, 0, 10, False),
    ({"op": "inc", "threshold": "10"}, 0, 11, True),
    ({"op": "dec"}, 7, 3, True),
    ({"op": "dec"}, 3, 3, False),
    ({"op": "set1"}, 0, 1, True),
    ({"op": "set1"}, 1, 1, False),
    ({"op": "inc"}, 0, 2 ** 256 - 2, False),       # a failed measurement never counts as an exploit
])
def test_predicate(m, before, after, expected):
    assert H.predicate_holds(m, before, after) is expected


def test_metadata_length_and_masking():
    cbor = bytes.fromhex("a2646970667358221220") + bytes(32) + bytes.fromhex("64736f6c6343000807") + bytes.fromhex("0033")
    code = bytes.fromhex("6080604052") + cbor
    assert H.metadata_length(code) == len(cbor)
    other = bytes.fromhex("6080604052") + cbor[:-12] + bytes(10) + bytes.fromhex("0033")
    assert H._masked(code, []) == H._masked(other, [])
    assert H.metadata_length(b"\x60\x80") == 0


def test_immutables_and_libraries_copied_from_the_deployed_code():
    onchain = bytes(range(64))
    original = H.Compiled(True, [], bytes(64), {"x": [(4, 32)]}, {"A.sol": {"Lib": [{"start": 40, "length": 20}]}})
    patched = H.Compiled(True, [], bytes(80), {"x": [(10, 32)]}, {"A.sol": {"Lib": [{"start": 50, "length": 20}]}})
    code, missing = H.with_immutables(patched, original, onchain)
    assert code[10:42] == onchain[4:36]
    assert code[50:70] == onchain[40:60]
    assert missing == []


def test_layout_changes_by_position():
    orig = [{"label": "a", "slot": "0", "offset": 0, "type": "t_uint256", "contract": "C"},
            {"label": "__gap", "slot": "1", "offset": 0, "type": "t_array(t_uint256)50_storage", "contract": "C"},
            {"label": "__gap", "slot": "51", "offset": 0, "type": "t_array(t_uint256)50_storage", "contract": "C"}]
    assert H.layout_changes(orig, orig + [{"label": "z", "slot": "101", "offset": 0, "type": "t_bool"}]) == []
    inserted = [orig[0], {"label": "n", "slot": "1", "offset": 0, "type": "t_bool"}] + orig[1:]
    assert H.layout_changes(orig, inserted)
    retyped = [dict(orig[0], type="t_address")] + orig[1:]
    assert H.layout_changes(orig, retyped)
    assert H.layout_changes(None, orig) == []


def test_transform_poc_hooks_the_fork_and_the_contract():
    poc = ('pragma solidity ^0.8.10;\nimport "forge-std/Test.sol";\ncontract ContractTest is DSTest {\n'
           '  function setUp() public { cheats.createSelectFork("https://eth.llamarpc.com", 123); }\n}\n')
    out = H.transform_poc(poc, {"chain": "mainnet", "poc": "X.sol", "poc_contract": "ContractTest"})
    assert 'aegisFork("mainnet", 123)' in out
    assert "contract ContractTest is AegisHook, DSTest" in out
    assert 'import "../AegisHook.sol";' in out
    with pytest.raises(ValueError):
        H.transform_poc(poc, {"chain": "mainnet", "poc": "X.sol", "poc_contract": "Missing"})


def test_transform_poc_applies_recorded_edits_or_refuses():
    poc = 'pragma solidity ^0.8.10;\ncontract T is DSTest {\n function setUp() public { vm.createSelectFork("arbitrum"); }\n}\n'
    case = {"chain": "arbitrum", "poc": "T.sol", "poc_contract": "T", "row": 1,
            "poc_edits": [['createSelectFork("arbitrum");', 'createSelectFork("arbitrum", 7);']]}
    assert 'aegisFork("arbitrum", 7)' in H.transform_poc(poc, case)
    case["poc_edits"] = [["not there", "x"]]
    with pytest.raises(ValueError):
        H.transform_poc(poc, case)


def test_legit_sol_renders_replays_and_authorized_calls():
    case = {"row": 3, "chain": "bsc", "block": 100}
    tx = {"block": 90, "timestamp": 1000, "from": "0x" + "11" * 20, "to": "0x" + "22" * 20, "value": "0x5",
          "gas": 21000, "input": "0xabcdef"}
    auth = {"from": "0x" + "33" * 20, "to": "0x" + "44" * 20, "data": "0x01"}
    sol = H.legit_sol(case, [tx], [auth])
    assert 'aegisReplay("bsc", 90, 1000,' in sol and 'hex"abcdef", "L0")' in sol
    assert 'aegisAuthorized("bsc", 100,' in sol and '"A0")' in sol
    assert "function test_none" in H.legit_sol(case, [], [])


def test_sanctuary_split_points_imports_at_unit_names(tmp_path, monkeypatch):
    raw = ("// SPDX-License-Identifier: MIT\npragma solidity 0.8.11;\nimport \"./interfaces/I.sol\";\n"
           "import {L} from \"./library/L.sol\";\ncontract Main is I {}\n"
           "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\ninterface I {}\n"
           "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\nlibrary L {}\n")
    monkeypatch.setenv("patchwarden_ACFIX_CACHE", str(tmp_path))
    src = {"repo": "r/x", "path": "contracts/m.sol"}
    (tmp_path / "sanctuary").mkdir()
    (tmp_path / "sanctuary" / "contracts_m.sol").write_text(raw)
    files = H.sanctuary_files(src)
    assert set(files) == {"Main.sol", "I.sol", "L.sol"}
    assert 'import "./I.sol";' in files["Main.sol"] and 'from "./L.sol";' in files["Main.sol"]


# --------------------------------------------------------------------------------------------- fragment integrator

TARGET = """pragma solidity ^0.8.0;

contract Base {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
}

contract Vault is Base {
    uint256 public total;

    /**
     * @notice withdraw
     * @param amount how much
     */
    function withdraw(uint256 amount) external {
        uint256 bal = total;
        total = bal - amount;
    }

    function other() external {}
}
"""


def test_split_and_kind():
    items = B.split_items("bytes32 public constant R = keccak256(\"R\");\nmodifier m() { _; }\n"
                          "function f() public { if (x) { a(); } else { b(); } }\nrequire(x > 0, \"no\");")
    assert [B.kind(i) for i in items] == ["variable", "modifier", "function", "statement"]


def test_members_replace_function_with_its_doc_and_keep_existing_modifier():
    frag = ("```solidity\nmodifier onlyOwner() { require(false); _; }\n"
            "function withdraw(uint256 amt) external onlyOwner {\n    total = total - amt;\n}\n```")
    out, info = B.integrate(TARGET, frag, "withdraw", "Vault", {"t": TARGET})
    assert info["mode"] == "members"
    assert "kept the existing onlyOwner (already declared)" in info["actions"]
    assert "@param amount" not in out                      # the old doc comment went with the old function
    assert "function withdraw(uint256 amt) external onlyOwner" in out
    assert out.count("modifier onlyOwner") == 1
    assert "function other()" in out


def test_members_add_new_items_to_the_contract_end():
    frag = "bool private done;\nfunction setDone() external { done = true; }"
    out, info = B.integrate(TARGET, frag, "withdraw", "Vault", {"t": TARGET})
    assert "added variable" in info["actions"] and "added function setDone" in info["actions"]
    vault = out[out.index("contract Vault"):]
    assert "bool private done;" in vault and "function setDone()" in vault


def test_statements_after_the_declaration_they_use_or_at_start():
    out, info = B.integrate(TARGET, "require(bal >= amount, \"low\");", "withdraw", "Vault", {"t": TARGET})
    assert info["actions"] == ["inserted after the last local declaration it uses"]
    assert out.index("uint256 bal = total;") < out.index("require(bal >= amount") < out.index("total = bal - amount;")
    out, info = B.integrate(TARGET, "require(amount > 0);", "withdraw", "Vault", {"t": TARGET})
    assert info["actions"] == ["inserted at the start of the body"]
    assert out.index("require(amount > 0);") < out.index("uint256 bal = total;")


def test_statements_reusing_the_body_replace_it():
    frag = "if (amount > 0) {\n uint256 bal = total;\n total = bal - amount;\n}"
    out, info = B.integrate(TARGET, frag, "withdraw", "Vault", {"t": TARGET})
    assert info["actions"] == ["replaced the body"]
    assert out.count("uint256 bal = total;") == 1


def test_unknown_function_or_empty_fragment_fails():
    assert B.integrate(TARGET, "require(x);", "nope", "Vault")[0] is None
    assert B.integrate(TARGET, "```solidity\n```", "withdraw", "Vault")[0] is None


# --------------------------------------------------------------------------------------------- relay rules

def test_relay_caches_only_fixed_history():
    assert R.cacheable("eth_getStorageAt", ["0x1", "0x0", "0x10"])
    assert not R.cacheable("eth_getStorageAt", ["0x1", "0x0", "latest"])
    assert R.cacheable("eth_getLogs", [{"fromBlock": "0x1", "toBlock": "0x2"}])
    assert not R.cacheable("eth_getLogs", [{"fromBlock": "0x1", "toBlock": "latest"}])
    assert R.cacheable("eth_getTransactionReceipt", ["0xab"])
    assert not R.cacheable("eth_blockNumber", [])


def test_relay_retry_classification():
    assert R.retryable({"code": 429, "message": "Too Many Requests"})
    assert R.retryable({"code": -16412, "message": "Requested range is over limit of 100"})
    assert R.retryable({"code": -32000, "message": "missing trie node abc"})
    assert not R.retryable({"code": 3, "message": "execution reverted"})
    assert not R.retryable(None)


def test_relay_refuses_writes(tmp_path):
    relay = R.Relay({"chains": {"x": ["http://127.0.0.1:9"]}}, R.Cache(tmp_path / "c.sqlite"))
    out = relay.call("x", {"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": ["0x00"]})
    assert out["error"]["code"] == -32601
    relay.cache.put("x", "eth_chainId", [], "0x1")
    assert relay.call("x", {"jsonrpc": "2.0", "id": 7, "method": "eth_chainId", "params": []}) == \
        {"jsonrpc": "2.0", "id": 7, "result": "0x1"}


def test_cases_file_is_consistent():
    doc = json.loads((H.BENCH / "cases.json").read_text())
    rows = [c["row"] for c in doc["cases"]]
    assert len(rows) == len(set(rows)) == 26
    for c in doc["cases"]:
        assert c["chain"] in H.CHAIN_IDS and c["measures"] and c["poc_test"].startswith("test")
    fixes = json.loads((H.BENCH / "reference_fixes.json").read_text())["fixes"]
    assert set(map(int, fixes)) <= set(rows)
