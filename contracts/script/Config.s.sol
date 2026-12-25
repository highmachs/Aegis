// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Script} from "forge-std/Script.sol";
import {IAegisAccount, SessionConfig, TokenBudget} from "../src/interfaces/IAegisAccount.sol";

/// @title Config — Helper script for post-deploy session setup on Anvil/testnet.
contract Config is Script {
    function run() external {
        address acct = vm.envAddress("AEGIS_ACCOUNT");
        bytes32 merkleRoot = vm.envBytes32("AEGIS_MERKLE_ROOT");
        bytes32 policyRoot = vm.envBytes32("AEGIS_POLICY_ROOT");
        address sessionKey = vm.envAddress("AEGIS_SESSION_SIGNER");
        uint48 nowTs = uint48(block.timestamp);

        SessionConfig memory sc = SessionConfig({
            signer: abi.encodePacked(sessionKey),
            policyRoot: policyRoot,
            merkleRoot: merkleRoot,
            ruleCount: uint16(vm.envOr("AEGIS_RULE_COUNT", uint256(1))),
            policyVersion: 1,
            validAfter: nowTs,
            validUntil: nowTs + 7 days,
            callLimit: 100,
            maxStrikes: 3,
            flags: 0x05,
            windowSeconds: 1 hours,
            nativePerWindow: 0.5 ether,
            nativeLifetime: 1 ether,
            maxOpCost: 0.05 ether,
            tokenBudgets: new TokenBudget[](0),
            watchedAssets: new address[](0),
            signScopeDomain: bytes32(0),
            salt: keccak256("CONFIG_SCRIPT_V1"),
            policyBlob: ""
        });
        vm.startBroadcast();
        IAegisAccount(acct).createSession(sc);
        vm.stopBroadcast();
    }
}
