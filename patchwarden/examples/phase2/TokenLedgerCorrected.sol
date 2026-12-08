// SPDX-License-Identifier: MIT
pragma solidity 0.4.25;

/*
 * patchwarden Phase 3 controlled example (authored fixture, not a dataset contract).
 * Family: arithmetic / asset conservation. Variant: CORRECTED.
 * The credit is guarded by an explicit overflow check, so transfer() conserves the total of
 * balances across sender and recipient.
 */
contract TokenLedger {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function transfer(address _to, uint256 _value) public {
        require(balances[msg.sender] >= _value);
        require(balances[_to] + _value >= balances[_to]);
        balances[msg.sender] -= _value;
        balances[_to] += _value;
    }
}
