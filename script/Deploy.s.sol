// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/TransKuroGate.sol";

/// @notice Deploy TransKuroGate on BSC. NOT executed yet — run only after the
///         gas top-up (~0.001 BNB) is confirmed. See DEPLOY.md.
///         forge script script/Deploy.s.sol --rpc-url bsc --broadcast --verify
contract Deploy is Script {
    /// SPACE ID Agent ID (ERC-721, non-transferable) on BSC.
    address constant AGENT_ID = 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F;

    function run() external returns (TransKuroGate gate) {
        vm.startBroadcast();
        gate = new TransKuroGate(AGENT_ID);
        vm.stopBroadcast();
    }
}
