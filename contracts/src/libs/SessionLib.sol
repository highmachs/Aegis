// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {AegisHelper} from "../core/AegisHelper.sol";
import {AegisStorage} from "../core/AegisStorage.sol";
import {SessionConfig, TokenBudget} from "../interfaces/IAegisAccount.sol";
import {Errors} from "./Errors.sol";
import {Events} from "./Events.sol";

/// @notice Session creation, revocation, strikes, and epoch lifecycle (PRD 3.4, AD-16, HF-4).
library SessionLib {
    uint256 internal constant MAX_ACTIVE_SESSIONS = 64;
    uint8 internal constant FLAG_SIG_ONLY = 1 << 0;
    uint8 internal constant FLAG_SIGN_SCOPE = 1 << 1;

    function create(SessionConfig calldata cfg, address helper) internal returns (uint184 sessionId) {
        AegisStorage.CoreState storage core = AegisStorage.core();
        if (core.lockedUntil > block.timestamp) revert Errors.AegisDeny(Errors.CODE_LOCKED);

        AegisStorage.SessionsState storage ss = AegisStorage.sessions();
        if (ss.activeSessionCount >= MAX_ACTIVE_SESSIONS) revert Errors.MaxActiveSessions();

        AegisStorage.HardCaps storage hc = AegisStorage.admin().hardCaps;
        bytes4 valSel = AegisHelper.validateSessionCreate.selector;
        uint48 maxLife = hc.maxSessionLifetime;
        uint128 nw = hc.nativePerWindow;
        uint128 nl = hc.nativeLifetimePerSession;
        bytes32 signerHash;
        assembly ("memory-safe") {
            // Forward msg.data[4..] (SessionConfig) directly without Solidity ABI re-encode!
            let ptr := mload(0x40)
            mstore(ptr, valSel)
            mstore(add(ptr, 4), 0x80)
            mstore(add(ptr, 36), maxLife)
            mstore(add(ptr, 68), nw)
            mstore(add(ptr, 100), nl)
            let cfgOff := add(4, calldataload(4))
            let cfgLen := sub(calldatasize(), cfgOff)
            calldatacopy(add(ptr, 132), cfgOff, cfgLen)
            let ok := staticcall(gas(), helper, ptr, add(132, cfgLen), ptr, 32)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            signerHash := mload(ptr)
        }
        sessionId = uint184(uint256(keccak256(abi.encode(signerHash, cfg.policyRoot, cfg.salt, core.ownerEpoch))));
        AegisStorage.SessionData storage s = ss.sessions[sessionId];
        if (s.hot.status != AegisStorage.STATUS_NONE) revert Errors.SessionCollision();

        s.hot = AegisStorage.SessionHot({
            status: AegisStorage.STATUS_ACTIVE,
            maxStrikes: cfg.maxStrikes,
            strikes: 0,
            flags: cfg.flags,
            epoch: core.sessionEpoch,
            validAfter: cfg.validAfter,
            validUntil: cfg.validUntil,
            callLimit: cfg.callLimit,
            callsUsed: 0,
            merkleRoot: cfg.merkleRoot
        });
        s.policyRoot = cfg.policyRoot;
        s.signer = cfg.signer;
        s.anchor = uint48(block.timestamp);
        s.windowSeconds = cfg.windowSeconds;
        s.maxOpCost = cfg.maxOpCost;
        s.signScopeDomain = cfg.signScopeDomain;
        s.watchedAssets = cfg.watchedAssets;

        ss.tokenBudgets[sessionId][address(0)] = AegisStorage.TokenBudgetState({
            perWindow: cfg.nativePerWindow,
            lifetime: cfg.nativeLifetime,
            windowSpent: 0,
            lifetimeSpent: 0,
            windowIndex: 0,
            allowed: true
        });

        for (uint256 i = 0; i < cfg.tokenBudgets.length; ++i) {
            TokenBudget calldata tb = cfg.tokenBudgets[i];
            AegisStorage.AssetCap storage ac = hc.assetCaps[tb.token];
            uint128 maxW = ac.configured ? ac.perWindow : hc.defaultTokenPerWindow;
            uint128 maxL = ac.configured ? ac.lifetimePerSession : hc.defaultTokenLifetimePerSession;
            if (tb.perWindow > maxW || tb.lifetime > maxL) {
                revert Errors.AegisDeny(Errors.CODE_ACCOUNT_HARD_CAP_EXCEEDED);
            }
            ss.tokenBudgets[sessionId][tb.token] = AegisStorage.TokenBudgetState({
                perWindow: tb.perWindow,
                lifetime: tb.lifetime,
                windowSpent: 0,
                lifetimeSpent: 0,
                windowIndex: 0,
                allowed: true
            });
        }

        ss.activeSessionCount++;
        emit Events.SessionCreated(
            sessionId,
            signerHash,
            cfg.policyRoot,
            cfg.validAfter,
            cfg.validUntil,
            core.sessionEpoch,
            cfg.callLimit,
            cfg.flags,
            cfg.policyBlob
        );
    }

    function revoke(uint184 sessionId, uint8 by) internal {
        AegisStorage.CoreState storage core = AegisStorage.core();
        AegisStorage.SessionsState storage ss = AegisStorage.sessions();
        AegisStorage.SessionData storage s = ss.sessions[sessionId];
        uint8 st = s.hot.status;
        if (st == AegisStorage.STATUS_ACTIVE || st == AegisStorage.STATUS_SUSPENDED) {
            s.hot.status = AegisStorage.STATUS_REVOKED;
            if (s.hot.epoch == core.sessionEpoch && ss.activeSessionCount > 0) {
                ss.activeSessionCount--;
            }
            emit Events.SessionRevoked(sessionId, by);
        }
    }

    function revokeAll(uint8 reason) internal {
        AegisStorage.CoreState storage core = AegisStorage.core();
        core.sessionEpoch++;
        AegisStorage.sessions().activeSessionCount = 0;
        emit Events.SessionsInvalidated(core.sessionEpoch, reason);
    }

    function recordStrike(uint184 sessionId, AegisStorage.SessionData storage s, uint8 reasonCode, bytes32 userOpHash)
        internal
    {
        uint8 nextStrikes = s.hot.strikes + 1;
        s.hot.strikes = nextStrikes;
        emit Events.SessionStrike(sessionId, reasonCode, nextStrikes, userOpHash);
        if (nextStrikes >= s.hot.maxStrikes) {
            s.hot.status = AegisStorage.STATUS_SUSPENDED;
            emit Events.SessionSuspended(sessionId);
        }
    }
}
