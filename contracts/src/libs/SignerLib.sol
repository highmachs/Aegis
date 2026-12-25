// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ISignerVerifier} from "../interfaces/ISignerVerifier.sol";

/// @notice Unified ERC-7913-style signer validation & verification (PRD 6.1-6.3).
/// @dev ECDSA and P-256 (0x100 precompile) run inline; pre-Fusaka fallback/WebAuthn/WeightedMultiSigner
///      run as stateless ERC-7913 ISignerVerifier contracts so AegisAccount stays lean (< 22 KB).
library SignerLib {
    enum Context {
        VALIDATION,
        EXECUTION
    }

    address internal constant VERIFIER_P256 = address(0x0000000000000000000000000000000000005032);
    uint256 internal constant P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant P256_HALF_N = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 internal constant ERC1271_GAS_CAP = 150_000;

    function validate(bytes memory signer) internal view returns (bool) {
        if (signer.length == 20) return _extractAddress(signer) != address(0);
        if (signer.length < 21) return false;
        address verifier = _extractAddress(signer);
        if (verifier == address(0)) return false;
        if (verifier == VERIFIER_P256) {
            if (signer.length != 84) return false;
            (bytes32 qx, bytes32 qy) = _slice64(signer, 20);
            return uint256(qx) < P256_P && uint256(qy) < P256_P && (qx != 0 || qy != 0);
        }
        return verifier.code.length > 0;
    }

    function verifyValidation(bytes memory signer, bytes32 hash, bytes memory sig) internal view returns (bool) {
        if (signer.length == 20) {
            address addr = _extractAddress(signer);
            if (addr == address(0) || sig.length != 65) return false;
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, sig);
            return err == ECDSA.RecoverError.NoError && recovered == addr;
        }
        return _verifyVerifier(signer, hash, sig);
    }

    function verify(bytes memory signer, bytes32 hash, bytes memory sig, Context ctx) internal view returns (bool) {
        if (signer.length == 20) {
            address addr = _extractAddress(signer);
            if (addr == address(0)) return false;
            if (ctx == Context.EXECUTION && addr != address(this) && addr.code.length > 0) {
                (bool ok1271, bytes memory ret1271) = addr.staticcall{gas: ERC1271_GAS_CAP}(
                    abi.encodeCall(IERC1271.isValidSignature, (hash, sig))
                );
                return ok1271 && ret1271.length >= 32 && bytes4(ret1271) == IERC1271.isValidSignature.selector;
            }
            if (sig.length != 65) return false;
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, sig);
            return err == ECDSA.RecoverError.NoError && recovered == addr;
        }
        return _verifyVerifier(signer, hash, sig);
    }

    function _verifyVerifier(bytes memory signer, bytes32 hash, bytes memory sig) private view returns (bool) {
        if (signer.length < 21) return false;
        address verifier = _extractAddress(signer);
        bytes memory key = _sliceTail(signer, 20);

        if (verifier == VERIFIER_P256) {
            if (key.length != 64 || sig.length != 64) return false;
            (bytes32 qx, bytes32 qy) = _slice64(key, 0);
            (bytes32 r, bytes32 s) = _slice64(sig, 0);
            if (uint256(r) == 0 || uint256(r) >= P256_N || uint256(s) == 0 || uint256(s) > P256_HALF_N) return false;
            (bool okP, bytes memory retP) = address(0x100).staticcall(abi.encodePacked(hash, r, s, qx, qy));
            return okP && retP.length == 32 && uint256(bytes32(retP)) == 1;
        }
        if (verifier.code.length == 0) return false;
        (bool ok, bytes memory ret) = verifier.staticcall{gas: ERC1271_GAS_CAP}(
            abi.encodeCall(ISignerVerifier.verify, (key, hash, sig))
        );
        return ok && ret.length >= 32 && bytes4(ret) == ISignerVerifier.verify.selector;
    }

    function _extractAddress(bytes memory data) private pure returns (address addr) {
        assembly ("memory-safe") {
            addr := shr(96, mload(add(data, 32)))
        }
    }

    function _slice64(bytes memory data, uint256 offset) private pure returns (bytes32 a, bytes32 b) {
        assembly ("memory-safe") {
            let ptr := add(add(data, 32), offset)
            a := mload(ptr)
            b := mload(add(ptr, 32))
        }
    }

    function _sliceTail(bytes memory data, uint256 start) private pure returns (bytes memory out) {
        uint256 len = data.length - start;
        out = new bytes(len);
        for (uint256 i = 0; i < len; ++i) out[i] = data[start + i];
    }
}
