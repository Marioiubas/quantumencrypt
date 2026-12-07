// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// Withdrawals are authorised by an off-chain custody signer.
contract Vault {
    address public immutable custodian;

    constructor(address c) { custodian = c; }

    function withdraw(address to, uint256 amount, bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        require(ecrecover(h, v, r, s) == custodian, "bad signature");
        payable(to).transfer(amount);
    }
}
