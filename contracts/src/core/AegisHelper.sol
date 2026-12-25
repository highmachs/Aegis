// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ERC7739Utils} from "@openzeppelin/contracts/utils/cryptography/draft-ERC7739Utils.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Call, CallAuth, SessionConfig, SessionExec, TokenBudget} from "../interfaces/IAegisAccount.sol";
import {Errors} from "../libs/Errors.sol";
import {MerkleLib} from "../libs/MerkleLib.sol";
import {PolicyLib} from "../libs/PolicyLib.sol";
import {SignerLib} from "../libs/SignerLib.sol";

/// @title AegisHelper — Stateless pure/view verifier for ERC-7739, Mode B init, and SessionConfig validation.
contract AegisHelper {
    using ERC7739Utils for *;
    using MessageHashUtils for bytes32;

    uint8 internal constant HARD_MAX_STRIKES = 10;
    uint16 internal constant MAX_RULES_PER_POLICY = 1024;
    uint8 internal constant POLICY_VERSION = 1;
    uint8 internal constant FLAG_SIG_ONLY = 1 << 0;
    uint8 internal constant FLAG_SIGN_SCOPE = 1 << 1;

    bytes32 internal constant AEGIS_INIT_TYPEHASH =
        keccak256("AegisInit(address implementation,bytes32 configHash,uint256 initNonce)");

    function validateSigner(bytes calldata signer) external view returns (bool) {
        return SignerLib.validate(signer);
    }

    function verifyValidation(bytes calldata signer, bytes32 digest, bytes calldata sig) external view returns (bool) {
        return SignerLib.verifyValidation(signer, digest, sig);
    }

    function verify7702Init(
        address impl,
        bytes32 domSep,
        bytes32 configHash,
        address expectedEoa,
        bytes calldata eoaSig
    ) external pure returns (bool) {
        if (eoaSig.length != 65) return false;
        bytes32 structHash = keccak256(abi.encode(AEGIS_INIT_TYPEHASH, impl, configHash, uint256(0)));
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(domSep.toTypedDataHash(structHash), eoaSig);
        return err == ECDSA.RecoverError.NoError && recovered == expectedEoa;
    }

    function validateSessionCreate(
        SessionConfig calldata cfg,
        uint48 maxSessionLifetime,
        uint128 hcNativeWin,
        uint128 hcNativeLife
    ) external view returns (bytes32 signerHash) {
        if (cfg.validUntil == 0 || cfg.validUntil < cfg.validAfter) revert Errors.InvalidConfig();
        if (uint256(cfg.validUntil) > block.timestamp + maxSessionLifetime) revert Errors.InvalidConfig();
        if (cfg.policyVersion != POLICY_VERSION) revert Errors.AegisDeny(Errors.CODE_UNKNOWN_FLAG_OR_OP);
        if (cfg.ruleCount == 0 || cfg.ruleCount > MAX_RULES_PER_POLICY) revert Errors.InvalidConfig();
        if ((cfg.flags & ~uint8(FLAG_SIG_ONLY | FLAG_SIGN_SCOPE)) != 0) {
            revert Errors.AegisDeny(Errors.CODE_UNKNOWN_FLAG_OR_OP);
        }
        if ((cfg.flags & FLAG_SIGN_SCOPE) != 0 && cfg.signScopeDomain == bytes32(0)) revert Errors.InvalidConfig();
        if (cfg.maxStrikes == 0 || cfg.maxStrikes > HARD_MAX_STRIKES || cfg.callLimit == 0) {
            revert Errors.InvalidConfig();
        }
        bytes32 derivedRoot = keccak256(
            abi.encode(MerkleLib.POLICY_DOMAIN, cfg.merkleRoot, uint256(cfg.ruleCount), cfg.policyVersion)
        );
        if (derivedRoot != cfg.policyRoot) revert Errors.InvalidConfig();
        if (!SignerLib.validate(cfg.signer)) revert Errors.InvalidConfig();
        if (cfg.nativePerWindow > hcNativeWin || cfg.nativeLifetime > hcNativeLife) {
            revert Errors.AegisDeny(Errors.CODE_ACCOUNT_HARD_CAP_EXCEEDED);
        }
        for (uint256 i = 0; i < cfg.tokenBudgets.length; ++i) {
            TokenBudget calldata tb = cfg.tokenBudgets[i];
            if (tb.token == address(0)) revert Errors.InvalidConfig();
            bool found = false;
            for (uint256 j = 0; j < cfg.watchedAssets.length; ++j) {
                if (cfg.watchedAssets[j] == tb.token) {
                    found = true;
                    break;
                }
            }
            if (!found) revert Errors.InvalidConfig();
        }
        return keccak256(cfg.signer);
    }

    function verify1271(
        bytes calldata signer,
        bytes32 domSep,
        bytes32 hash,
        bytes calldata sig,
        bytes32 requiredAppSep,
        bool checkAppSep
    ) external view returns (bool) {
        (bytes calldata innerSig, bytes32 appSep, bytes32 contentsHash, string calldata contentsDescr) =
            sig.decodeTypedDataSig();
        if (bytes(contentsDescr).length > 0 && hash == appSep.toTypedDataHash(contentsHash)) {
            if (checkAppSep && appSep != requiredAppSep) return false;
            (string calldata contentsName, string calldata contentsType) = contentsDescr.decodeContentsDescr();
            if (bytes(contentsName).length == 0) return false;
            bytes memory domainBytes =
                abi.encode(keccak256("AegisAccount"), keccak256("1"), block.chainid, msg.sender, bytes32(0));
            bytes32 structHash =
                ERC7739Utils.typedDataSignStructHash(contentsName, contentsType, contentsHash, domainBytes);
            if (structHash != bytes32(0)) {
                return SignerLib.verify(signer, appSep.toTypedDataHash(structHash), innerSig, SignerLib.Context.EXECUTION);
            }
        }
        if (checkAppSep) return false;
        bytes32 personalDigest = domSep.toTypedDataHash(hash.personalSignStructHash());
        return SignerLib.verify(signer, personalDigest, sig, SignerLib.Context.EXECUTION);
    }

    function checkBatchExec(
        bytes32 merkleRoot,
        SessionExec calldata exec,
        address acct,
        address entryPoint,
        uint8 hcFlags
    )
        external
        pure
        returns (uint8 softFail, address[] memory spendTokens, uint256[] memory spendAmounts, uint256 uniqueTokens)
    {
        uint256 n = exec.calls.length;
        if (n == 0 || n > 16 || n != exec.auths.length) {
            return (Errors.CODE_CALL_LIMIT_EXCEEDED, spendTokens, spendAmounts, 0);
        }
        spendTokens = new address[](n + 1);
        spendAmounts = new uint256[](n + 1);
        uniqueTokens = 1;
        for (uint256 i = 0; i < n;) {
            (uint8 rc, address asset, uint256 amt) =
                PolicyLib.checkCall(merkleRoot, exec.calls[i], exec.auths[i], acct, entryPoint, hcFlags);
            if (rc != 0) return (rc, spendTokens, spendAmounts, uniqueTokens);
            spendAmounts[0] += exec.calls[i].value;
            if (asset != address(0) && amt > 0) {
                bool merged = false;
                for (uint256 j = 1; j < uniqueTokens;) {
                    if (spendTokens[j] == asset) {
                        spendAmounts[j] += amt;
                        merged = true;
                        break;
                    }
                    unchecked { ++j; }
                }
                if (!merged) {
                    spendTokens[uniqueTokens] = asset;
                    spendAmounts[uniqueTokens] = amt;
                    uniqueTokens++;
                }
            }
            unchecked { ++i; }
        }
    }

    function snapshotWatched(address[] calldata watchedAssets, address acct)
        external
        view
        returns (uint256 nativeBefore, uint256[] memory tokenBefores)
    {
        nativeBefore = acct.balance;
        uint256 len = watchedAssets.length;
        tokenBefores = new uint256[](len);
        for (uint256 i = 0; i < len; ++i) {
            tokenBefores[i] = _balanceOf(watchedAssets[i], acct);
        }
    }

    function verifyPostConditions(
        address[] calldata watchedAssets,
        address acct,
        uint256 nativeBefore,
        uint256[] calldata tokenBefores,
        uint256 declaredNative,
        address[] calldata spendTokens,
        uint256[] calldata spendAmounts,
        uint256 uniqueTokens
    ) external view {
        uint256 nativeAfter = acct.balance;
        if (nativeBefore > nativeAfter && nativeBefore - nativeAfter > declaredNative) {
            revert Errors.AegisDeny(Errors.CODE_POST_CONDITION_VIOLATED);
        }
        uint256 len = watchedAssets.length;
        for (uint256 i = 0; i < len; ++i) {
            uint256 afterBal = _balanceOf(watchedAssets[i], acct);
            if (tokenBefores[i] > afterBal) {
                uint256 delta = tokenBefores[i] - afterBal;
                uint256 declared = 0;
                for (uint256 j = 0; j < uniqueTokens; ++j) {
                    if (spendTokens[j] == watchedAssets[i]) {
                        declared = spendAmounts[j];
                        break;
                    }
                }
                if (delta > declared) revert Errors.AegisDeny(Errors.CODE_POST_CONDITION_VIOLATED);
            }
        }
    }

    function _balanceOf(address token, address acct) private view returns (uint256 bal) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, acct));
        if (!ok || ret.length < 32) revert Errors.AegisDeny(Errors.CODE_POST_CONDITION_VIOLATED);
        bal = abi.decode(ret, (uint256));
    }
}
