"""Dataset parsing helpers (no network / no cloned datasets required)."""

from pathlib import Path

from patchwarden.datasets.base import contract_declarations, deployment_candidates
from patchwarden.datasets.forge_curated import parse_location
from patchwarden.datasets.sbheists import (
    parse_annotations,
    parse_hardhat_config,
    parse_header,
    parse_not_exploitable,
)


HARDHAT = """
module.exports = {
  solidity: { compilers: [
    { version: "0.4.24", settings: { optimizer: { enabled: true, runs: 200 } } },
    { version: "0.4.25", settings: { optimizer: { enabled: true, runs: 200 } } },
    { version: "0.5.0" },
  ]},
  networks: { hardhat: { initialDate: "2018-12-31 11:59:00 PM", hardfork: "shanghai" } },
};
"""


def test_parse_hardhat_config():
    hh = parse_hardhat_config(HARDHAT)
    versions = [c["version"] for c in hh["compilers"]]
    assert versions == ["0.4.24", "0.4.25", "0.5.0"]
    assert hh["compilers"][0]["optimizer"] is True
    assert hh["compilers"][0]["optimizer_runs"] == 200
    assert hh["hardfork"] == "shanghai"


def test_parse_header_vulnerable_lines():
    src = "/*\n * @source: http://x\n * @vulnerable_at_lines: 19,20\n */\npragma solidity ^0.4.24;\n"
    h = parse_header(src)
    assert h["vulnerable_lines"] == [19, 20]
    assert h["source"] == "http://x"


def test_parse_annotations():
    src = "line1\n// <yes> <report> ACCESS_CONTROL\nfunction f(){}\n"
    ann = parse_annotations(src)
    assert ann[0]["category"] == "access_control"
    assert ann[0]["line"] == 2


def test_contract_declarations_and_deployment_candidates():
    src = ("contract Base {}\n"
           "contract Impl is Base { function f() public {} }\n"
           "library L {}\n"
           "interface I {}\n")
    decls = contract_declarations(src)
    names = {d.name: d.kind for d in decls}
    assert names["Base"] == "contract"
    assert names["L"] == "library"
    assert names["I"] == "interface"
    # Base is inherited by Impl, so only Impl is a deployment candidate.
    assert deployment_candidates(src) == ["Impl"]


def test_parse_location():
    assert parse_location("Vault.sol::deposit#1169-1172") == {
        "kind": "code", "file": "Vault.sol", "function": "deposit", "lines": [1169, 1172]}
    assert parse_location("https://github.com/x/y/pull/1")["kind"] == "url"
    assert parse_location("Just some prose")["kind"] == "text"


def test_parse_not_exploitable(tmp_path):
    md = tmp_path / "not-exploitable.md"
    md.write_text("| access control | rubixi.sol | wrong solidity version | note |\n"
                  "| arithmetic | x.sol | not exploitable | benign |\n")
    ne = parse_not_exploitable(md)
    assert ne[("access_control", "rubixi.sol")]["reason"] == "wrong solidity version"
