// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {DeployBase} from "./Deploy.s.sol";
import {AegisFactory} from "../src/core/AegisFactory.sol";
import {InitConfig} from "../src/interfaces/IAegisAccount.sol";
import {TokenA, RouterMock} from "../test/mocks/Mocks.sol";

/// @title DevChain — Spins up EntryPoint + AEGIS suite + sample account + TokenA + RouterMock on local Anvil.
contract DevChain is Script, DeployBase {
    function run() external {
        uint256 pk = vm.envOr(
            "PRIVATE_KEY", uint256(0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80)
        );
        address owner = vm.addr(pk);
        address g1 = vm.addr(0x101);
        address g2 = vm.addr(0x102);

        vm.startBroadcast(pk);
        EntryPoint ep = new EntryPoint();
        Deployment memory d = deployWithEntryPoint(address(ep));

        bytes[] memory guardians = new bytes[](2);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        InitConfig memory ic = InitConfig({
            ownerSigner: abi.encodePacked(owner),
            guardians: guardians,
            guardianThreshold: 2,
            adminDelay: 48 hours,
            recoveryDelay: 72 hours,
            recoveryExpiry: 14 days,
            lockDuration: 7 days,
            lockCooldown: 14 days,
            maxSessionLifetime: 30 days,
            accountWindowSeconds: 1 days,
            nativePerWindowCap: 10 ether,
            nativeLifetimeCap: 50 ether,
            defaultTokenPerWindowCap: 100_000e6,
            defaultTokenLifetimeCap: 1_000_000e6,
            allowWildcardTarget: false,
            allowWildcardSelector: false,
            allowSensitive: false,
            mode: 1
        });
        address account = AegisFactory(d.factory).createAccount(ic, bytes32(uint256(1)));
        ep.depositTo{value: 1 ether}(account);
        TokenA tokenA = new TokenA();
        RouterMock router = new RouterMock();
        tokenA.mint(account, 10_000e6);
        vm.stopBroadcast();

        console2.log("EntryPoint:", address(ep));
        console2.log("Account:", account);
        console2.log("TokenA:", address(tokenA));
        console2.log("Router:", address(router));
    }
}
