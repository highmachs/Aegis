// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Call, CallAuth, Rule} from "../../src/interfaces/IAegisAccount.sol";
import {PolicyLib} from "../../src/libs/PolicyLib.sol";
import {MerkleLib} from "../../src/libs/MerkleLib.sol";

/// @notice Minimal differential harness exposing PolicyLib & MerkleLib to revm (INV-DIFF-1 / INV-DIFF-3).
contract PolicyHarness {
    function evalCheckCall(
        bytes32 merkleRoot,
        Call calldata c,
        CallAuth calldata auth,
        address entryPoint,
        uint8 hcFlags
    ) external view returns (uint8 reasonCode, address outflowAsset, uint256 outflowAmount) {
        return PolicyLib.checkCall(merkleRoot, c, auth, address(this), entryPoint, hcFlags);
    }

    function evalHashRule(Rule calldata r) external pure returns (bytes32) {
        return PolicyLib.hashRule(r);
    }

    function evalVerifyMerkle(bytes32 root, bytes32 leaf, bytes32[] calldata proof) external pure returns (bool) {
        return MerkleLib.verifyMerkle(root, leaf, proof);
    }
}
