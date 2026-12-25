// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";
import {ISignerVerifier} from "../interfaces/ISignerVerifier.sol";

/// @notice ERC-7913 WebAuthn verifier checking rpIdHash, UP, UV, type, challenge, and P-256 signature.
contract WebAuthnVerifier is ISignerVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 96) return 0xffffffff;
        bytes32 qx = bytes32(key[0:32]);
        bytes32 qy = bytes32(key[32:64]);
        bytes32 expectedRpIdHash = bytes32(key[64:96]);
        try this.decodeAndVerify(qx, qy, expectedRpIdHash, hash, signature) returns (bool ok) {
            return ok ? ISignerVerifier.verify.selector : bytes4(0xffffffff);
        } catch {
            return 0xffffffff;
        }
    }

    function decodeAndVerify(
        bytes32 qx,
        bytes32 qy,
        bytes32 expectedRpIdHash,
        bytes32 hash,
        bytes calldata signature
    ) external view returns (bool) {
        WebAuthn.WebAuthnAuth memory auth = abi.decode(signature, (WebAuthn.WebAuthnAuth));
        if (auth.authenticatorData.length < 37) return false;
        bytes32 rpIdHash;
        bytes memory authData = auth.authenticatorData;
        assembly {
            rpIdHash := mload(add(authData, 32))
        }
        if (rpIdHash != expectedRpIdHash) return false;
        return WebAuthn.verify(abi.encodePacked(hash), auth, qx, qy, true);
    }
}
