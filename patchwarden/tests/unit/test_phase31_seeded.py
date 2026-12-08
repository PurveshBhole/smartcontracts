"""Phase 3.1 held-out seeded faults: operators are line-preserving, mechanical and deterministic."""

from __future__ import annotations

from patchwarden.bench.seeded import apply, choose, sites

SRC = """pragma solidity ^0.8.0;
contract C {
    enum State { Active, Closed }
    mapping(address => uint256) private _balances;
    function transferOwnership(address n) public virtual onlyOwner {
        owner = n;
    }
    function bump() external onlyRole(OPERATOR_ROLE) {
        counter += 1;
    }
    function hit() external whenNotPaused {
        hits += 1;
    }
    function owner() public view onlyOwner returns (address) {
        return o;
    }
    function close() public virtual {
        require(state() == State.Active, "RefundEscrow: can only close while active");
        _state = State.Closed;
    }
    function _transfer(address from, address to, uint256 amount) internal {
        uint256 fromBalance = _balances[from];
        require(fromBalance >= amount, "ERC20: transfer amount exceeds balance");
        unchecked {
            _balances[from] = fromBalance - amount;
        }
    }
}
"""


def test_every_operator_finds_its_sites_and_skips_view_functions():
    s = sites(SRC)
    ops = {(x["operator"], x["function"]) for x in s}
    assert ("auth_modifier", "transferOwnership") in ops and ("auth_modifier", "bump") in ops
    assert ("pause_modifier", "hit") in ops and ("state_require", "close") in ops
    assert ("balance_check", "_transfer") in ops
    assert not any(x["function"] == "owner" for x in s)  # view functions are not mutated


def test_mutations_preserve_line_numbers_and_labels_point_at_the_mutant():
    lines = SRC.splitlines()
    for site in sites(SRC):
        mut = apply(SRC, site)
        assert len(mut.splitlines()) == len(lines)
        assert mut != SRC
        if site["operator"] == "balance_check":
            assert "fromBalance - amount" in mut.splitlines()[site["label_line"] - 1]
            assert "require(fromBalance >= amount" not in mut
        if site["operator"] in ("auth_modifier", "pause_modifier"):
            assert site["removed"] not in mut.splitlines()[site["line"] - 1]
            assert "function " in mut.splitlines()[site["label_line"] - 1]


def test_choice_is_deterministic_and_bounded():
    s = sites(SRC)
    a, b = choose("C", s), choose("C", s)
    assert a == b
    per_op = {}
    for x in a:
        per_op[x["operator"]] = per_op.get(x["operator"], 0) + 1
    assert all(v <= 2 for v in per_op.values())
