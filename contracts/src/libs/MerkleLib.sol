// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// @notice Double-hash leaf & sorted-pair Merkle verification (PRD 3.3).
library MerkleLib {
    uint256 internal constant MAX_PROOF_DEPTH = 10;

    bytes32 internal constant POLICY_DOMAIN =
        keccak256("AegisPolicy(bytes32 merkleRoot,uint256 ruleCount,uint8 policyVersion)");

    function hashLeaf(bytes32 ruleHash) internal pure returns (bytes32) {
        return keccak256(bytes.concat(ruleHash));
    }

    function verifyRule(
        bytes32 policyRoot,
        bytes32 ruleHash,
        bytes32[] calldata proof,
        uint256 ruleCount,
        uint8 policyVersion
    ) internal pure returns (bool) {
        if (proof.length > MAX_PROOF_DEPTH || ruleCount == 0) return false;
        bytes32 leaf = hashLeaf(ruleHash);
        bytes32 root = processCalldataProof(proof, leaf);
        return keccak256(abi.encode(POLICY_DOMAIN, root, ruleCount, policyVersion)) == policyRoot;
    }

    /// @dev Alternative direct root check when policyRoot is computed off-chain;
    ///      Wait: for on-chain Rule verification without passing ruleCount per call,
    ///      we can either store merkleRoot OR pass ruleCount/version in CallAuth OR
    ///      verify `policyRoot == keccak256(abi.encode(POLICY_DOMAIN, merkleRoot, ruleCount, version))`.
    ///      To keep CallAuth exact per PRD 3.3 (CallAuth { Rule rule; bytes32[] proof; bytes32[][] argSetProofs; }),
    ///      let's check: policyRoot is stored on-chain! If CallAuth doesn't carry ruleCount,
    ///      how does verifyRule recover merkleRoot? Look at PRD 3.3:
    ///      `merkleRoot = processProof(proof, leaf)` -> `policyRoot = keccak256(abi.encode(POLICY_DOMAIN, merkleRoot, ruleCount, policyVersion))`.
    ///      Wait: if `merkleRoot` is hashed with `ruleCount` and `policyVersion` into `policyRoot`, then on-chain either:
    ///      (a) Session stores `merkleRoot` directly OR stores `(ruleCount, policyVersion)`, OR
    ///      (b) `SessionConfig` passes `(merkleRoot, ruleCount, policyVersion)` or `policyRoot` = `merkleRoot`?
    ///      Let's check PRD 3.3 & 3.4 carefully!
    function verifyMerkle(bytes32 merkleRoot, bytes32 leaf, bytes32[] calldata proof) internal pure returns (bool) {
        if (proof.length > MAX_PROOF_DEPTH) return false;
        return MerkleProof.verifyCalldata(proof, merkleRoot, leaf);
    }

    function verifyWordInSet(bytes32 setRoot, bytes32 word, bytes32[] calldata proof) internal pure returns (bool) {
        if (proof.length > MAX_PROOF_DEPTH) return false;
        bytes32 leaf = keccak256(bytes.concat(word));
        return MerkleProof.verifyCalldata(proof, setRoot, leaf);
    }

    function processCalldataProof(bytes32[] calldata proof, bytes32 leaf) internal pure returns (bytes32) {
        return MerkleProof.processProofCalldata(proof, leaf);
    }
}
