// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {ISignerVerifier} from "../interfaces/ISignerVerifier.sol";
import {SignerLib} from "../libs/SignerLib.sol";

/// @notice ERC-7913 weighted multisig verifier over heterogeneous member signers.
contract WeightedMultiSigner is ISignerVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (bytes[] memory members, uint256[] memory weights, uint256 threshold) =
            abi.decode(key, (bytes[], uint256[], uint256));
        (uint8[] memory indices, bytes[] memory sigs) = abi.decode(signature, (uint8[], bytes[]));
        if (indices.length != sigs.length || indices.length == 0 || members.length != weights.length) {
            return 0xffffffff;
        }
        uint256 accumulated;
        uint256 prevIdx;
        for (uint256 i = 0; i < indices.length; i++) {
            uint256 idx = indices[i];
            if (idx >= members.length) return 0xffffffff;
            if (i > 0 && idx <= prevIdx) return 0xffffffff;
            prevIdx = idx;
            if (!SignerLib.verify(members[idx], hash, sigs[i], SignerLib.Context.EXECUTION)) return 0xffffffff;
            accumulated += weights[idx];
            if (accumulated >= threshold) return ISignerVerifier.verify.selector;
        }
        return 0xffffffff;
    }
}
