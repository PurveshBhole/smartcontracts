// SPDX-License-Identifier: MIT
pragma solidity 0.4.25;

/*
 * patchwarden Phase 3 controlled example (authored fixture, not a dataset contract).
 * Family: arithmetic / asset conservation. Variant: VULNERABLE.
 * Intended requirement: transfer() moves tokens between accounts without creating or destroying
 *   them (the total held by sender and recipient is conserved).
 * Seeded defect: the credit balances[_to] += _value is unchecked, so for a recipient already near
 *   2**256-1 the addition wraps and tokens are destroyed (conservation broken). Compiled with
 *   solc 0.4.25, whose arithmetic wraps instead of reverting.
 */
contract TokenLedger {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function transfer(address _to, uint256 _value) public {
        require(balances[msg.sender] >= _value);
        balances[msg.sender] -= _value;
        balances[_to] += _value;
    }
}
