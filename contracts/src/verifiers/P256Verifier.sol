// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {ISignerVerifier} from "../interfaces/ISignerVerifier.sol";

/// @notice ERC-7913 P-256 verifier (precompile 0x100 with Solidity fallback).
contract P256Verifier is ISignerVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 64 || signature.length != 64) return 0xffffffff;
        bytes32 qx = bytes32(key[0:32]);
        bytes32 qy = bytes32(key[32:64]);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        return P256.verify(hash, r, s, qx, qy) ? ISignerVerifier.verify.selector : bytes4(0xffffffff);
    }
}
