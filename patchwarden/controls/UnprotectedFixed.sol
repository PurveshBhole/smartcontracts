/*
 * patchwarden benign control (authored test fixture, NOT a dataset contract).
 * Derived from sb-heists smartbugs-curated/0.4.x/contracts/dataset/access_control/unprotected0.sol
 * Change: changeOwner is guarded by the onlyowner modifier (the commented-out fix in the original).
 * A payable fallback is included so that unauthorized callers have at least one successful entry point.
 */
pragma solidity ^0.4.15;

contract UnprotectedFixed {
    address private owner;

    modifier onlyowner {
        require(msg.sender == owner);
        _;
    }

    function UnprotectedFixed()
        public
    {
        owner = msg.sender;
    }

    function changeOwner(address _newOwner)
        public
        onlyowner
    {
       owner = _newOwner;
    }

    function () public payable {}
}
