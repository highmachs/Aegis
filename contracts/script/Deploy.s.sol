// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {AegisAccount} from "../src/core/AegisAccount.sol";
import {AegisGovernance} from "../src/core/AegisGovernance.sol";
import {AegisHelper} from "../src/core/AegisHelper.sol";
import {AegisFactory} from "../src/core/AegisFactory.sol";
import {AegisDelegate7702} from "../src/core/AegisDelegate7702.sol";
import {P256Verifier} from "../src/verifiers/P256Verifier.sol";
import {WebAuthnVerifier} from "../src/verifiers/WebAuthnVerifier.sol";
import {WeightedMultiSigner} from "../src/verifiers/WeightedMultiSigner.sol";

/// @title Deploy — Deterministic CREATE2 deployment for AEGIS core & verifiers (PRD 8.4).
abstract contract DeployBase {
    bytes32 public constant DEPLOY_SALT = keccak256("AEGIS_V1_DETERMINISTIC_DEPLOY");

    struct Deployment {
        address governance;
        address helper;
        address implementation;
        address factory;
        address delegate7702;
        address p256Verifier;
        address webAuthnVerifier;
        address weightedMultiSigner;
    }

    function deployWithEntryPoint(address entryPoint) public returns (Deployment memory d) {
        d.governance = address(new AegisGovernance{salt: DEPLOY_SALT}());
        d.helper = address(new AegisHelper{salt: DEPLOY_SALT}());
        d.implementation = address(new AegisAccount{salt: DEPLOY_SALT}(entryPoint, d.governance, d.helper));
        d.factory = address(new AegisFactory{salt: DEPLOY_SALT}(d.implementation, entryPoint));
        d.delegate7702 = address(
            new AegisDelegate7702{salt: keccak256("AEGIS_V1_DELEGATE_7702")}(entryPoint, d.governance, d.helper)
        );
        d.p256Verifier = address(new P256Verifier{salt: DEPLOY_SALT}());
        d.webAuthnVerifier = address(new WebAuthnVerifier{salt: DEPLOY_SALT}());
        d.weightedMultiSigner = address(new WeightedMultiSigner{salt: DEPLOY_SALT}());
    }
}

contract Deploy is Script, DeployBase {
    address public constant ENTRYPOINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    function run() external returns (Deployment memory d) {
        address entryPoint = vm.envOr("AEGIS_ENTRY_POINT", ENTRYPOINT_V09);
        vm.startBroadcast();
        d = deployWithEntryPoint(entryPoint);
        vm.stopBroadcast();
        console2.log("AegisGovernance:", d.governance);
        console2.log("AegisHelper:", d.helper);
        console2.log("AegisAccount impl:", d.implementation);
        console2.log("AegisFactory:", d.factory);
        console2.log("AegisDelegate7702:", d.delegate7702);
    }
}
