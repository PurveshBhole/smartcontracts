
pragma solidity 0.4.25;








contract Counter {
    uint256 public total;

    function add(uint256 x) public {
        require(total + x >= total);
        total += x;
    }
}
