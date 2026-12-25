// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {AegisStorage} from "../core/AegisStorage.sol";
import {Errors} from "./Errors.sol";
import {Events} from "./Events.sol";

/// @notice Unified native (address(0)) & token budget accounting + post-condition checks (PRD 2.5, 3.4, 11.3).
library SpendLib {
    function computeWindowIndex(uint48 anchor, uint32 windowSeconds, uint256 nowTs) internal pure returns (uint64) {
        if (windowSeconds == 0 || nowTs <= anchor) return 0;
        return uint64((nowTs - anchor) / windowSeconds);
    }

    function _evalAsset(
        AegisStorage.SessionData storage s,
        AegisStorage.TokenBudgetState storage tb,
        AegisStorage.HardCaps storage hc,
        AegisStorage.BudgetState storage bs,
        AegisStorage.WindowCounter storage aw,
        address asset,
        uint256 amount
    ) private view returns (uint8 failCode, uint64 sWinIdx, uint256 nextSWin, uint64 aWinIdx, uint256 nextAWin) {
        if (amount == 0) return (0, 0, 0, 0, 0);
        bool isNative = asset == address(0);
        if (!tb.allowed) {
            return (isNative ? Errors.CODE_NATIVE_BUDGET_EXCEEDED : Errors.CODE_TOKEN_BUDGET_EXCEEDED, 0, 0, 0, 0);
        }

        uint128 hcPerWin;
        uint128 hcLife;
        if (isNative) {
            hcPerWin = hc.nativePerWindow;
            hcLife = hc.nativeLifetimePerSession;
        } else {
            AegisStorage.AssetCap storage ac = hc.assetCaps[asset];
            hcPerWin = ac.configured ? ac.perWindow : hc.defaultTokenPerWindow;
            hcLife = ac.configured ? ac.lifetimePerSession : hc.defaultTokenLifetimePerSession;
        }

        uint8 overSessionErr = isNative ? Errors.CODE_NATIVE_BUDGET_EXCEEDED : Errors.CODE_TOKEN_BUDGET_EXCEEDED;
        uint256 nextLife = uint256(tb.lifetimeSpent) + amount;
        if (nextLife > tb.lifetime) return (overSessionErr, 0, 0, 0, 0);
        if (nextLife > hcLife) return (Errors.CODE_ACCOUNT_HARD_CAP_EXCEEDED, 0, 0, 0, 0);

        sWinIdx = computeWindowIndex(s.anchor, s.windowSeconds, block.timestamp);
        uint256 sWinSpent = (s.windowSeconds == 0 || sWinIdx == tb.windowIndex) ? tb.windowSpent : 0;
        nextSWin = sWinSpent + amount;
        if (s.windowSeconds > 0 && nextSWin > tb.perWindow) return (overSessionErr, 0, 0, 0, 0);
        if (nextSWin > hcPerWin) return (Errors.CODE_ACCOUNT_HARD_CAP_EXCEEDED, 0, 0, 0, 0);

        aWinIdx = computeWindowIndex(bs.anchor, bs.windowSeconds, block.timestamp);
        uint256 aWinSpent = (bs.windowSeconds == 0 || aWinIdx == aw.windowIndex) ? aw.spent : 0;
        nextAWin = aWinSpent + amount;
        if (nextAWin > hcPerWin) return (Errors.CODE_ACCOUNT_HARD_CAP_EXCEEDED, 0, 0, 0, 0);
    }

    function _writeAsset(
        uint184 sessionId,
        AegisStorage.TokenBudgetState storage tb,
        AegisStorage.WindowCounter storage aw,
        address asset,
        uint256 amount,
        uint64 sWinIdx,
        uint256 nextSWin,
        uint64 aWinIdx,
        uint256 nextAWin
    ) private {
        if (amount == 0) return;
        tb.lifetimeSpent += uint128(amount);
        tb.windowIndex = sWinIdx;
        tb.windowSpent = uint128(nextSWin);
        aw.windowIndex = aWinIdx;
        aw.spent = uint128(nextAWin);
        emit Events.BudgetConsumed(sessionId, asset, amount, sWinIdx, nextSWin);
    }

    function checkAndCommitSingle(
        uint184 sessionId,
        AegisStorage.SessionData storage s,
        AegisStorage.TokenBudgetState storage tb,
        AegisStorage.HardCaps storage hc,
        address asset,
        uint256 amount
    ) internal returns (uint8 failCode) {
        AegisStorage.BudgetState storage bs = AegisStorage.budget();
        AegisStorage.WindowCounter storage aw = bs.accountWindow[asset];
        uint64 sWinIdx;
        uint256 nextSWin;
        uint64 aWinIdx;
        uint256 nextAWin;
        (failCode, sWinIdx, nextSWin, aWinIdx, nextAWin) = _evalAsset(s, tb, hc, bs, aw, asset, amount);
        if (failCode == 0) {
            _writeAsset(sessionId, tb, aw, asset, amount, sWinIdx, nextSWin, aWinIdx, nextAWin);
        }
    }

    function checkAsset(
        AegisStorage.SessionData storage s,
        AegisStorage.TokenBudgetState storage tb,
        AegisStorage.HardCaps storage hc,
        address asset,
        uint256 amount
    ) internal view returns (uint8 failCode) {
        AegisStorage.BudgetState storage bs = AegisStorage.budget();
        (failCode,,,,) = _evalAsset(s, tb, hc, bs, bs.accountWindow[asset], asset, amount);
    }

    function commitAsset(
        uint184 sessionId,
        AegisStorage.SessionData storage s,
        AegisStorage.TokenBudgetState storage tb,
        address asset,
        uint256 amount
    ) internal {
        if (amount == 0) return;
        uint64 sWinIdx = computeWindowIndex(s.anchor, s.windowSeconds, block.timestamp);
        uint256 sWinSpent = (s.windowSeconds == 0 || sWinIdx == tb.windowIndex) ? tb.windowSpent : 0;
        uint256 nextSWin = sWinSpent + amount;

        AegisStorage.BudgetState storage bs = AegisStorage.budget();
        uint64 aWinIdx = computeWindowIndex(bs.anchor, bs.windowSeconds, block.timestamp);
        AegisStorage.WindowCounter storage aw = bs.accountWindow[asset];
        uint256 aWinSpent = (bs.windowSeconds == 0 || aWinIdx == aw.windowIndex) ? aw.spent : 0;
        _writeAsset(sessionId, tb, aw, asset, amount, sWinIdx, nextSWin, aWinIdx, aWinSpent + amount);
    }
}
