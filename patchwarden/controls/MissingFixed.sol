/*
 * patchwarden benign control (authored test fixture, NOT a dataset contract).
 * Derived from sb-heists smartbugs-curated/0.4.x/contracts/dataset/access_control/incorrect_constructor_name1.sol
 * Change: the owner-initialising function is a real constructor.
 */
pragma solidity ^0.4.24;

contract MissingFixed {
    address private owner;

    modifier onlyowner {
        require(msg.sender == owner);
        _;
    }

    constructor() public {
        owner = msg.sender;
    }

    function () payable {}

    function withdraw()
        public
        onlyowner
    {
       owner.transfer(this.balance);
    }
}
