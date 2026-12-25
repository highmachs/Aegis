// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {IAccount} from "@account-abstraction/interfaces/IAccount.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";

import {AegisGovernance} from "./AegisGovernance.sol";
import {AegisHelper} from "./AegisHelper.sol";
import {AegisStorage} from "./AegisStorage.sol";
import {Call, InitConfig, SessionConfig, SessionExec} from "../interfaces/IAegisAccount.sol";
import {IEngine} from "../interfaces/IEngine.sol";
import {Errors} from "../libs/Errors.sol";
import {Events} from "../libs/Events.sol";
import {NonceLib} from "../libs/NonceLib.sol";
import {SessionLib} from "../libs/SessionLib.sol";
import {SpendLib} from "../libs/SpendLib.sol";

/// @title AegisAccount — Formally Tested Smart Account & Policy Engine (Mode A & Mode B).
/// @dev Governance (timelock, lock, recovery) & ERC-7739 helper live in immutable GOVERNANCE/HELPER (CALL only, zero DELEGATECALL).
contract AegisAccount is IAccount, IERC1271 {

    address public immutable ENTRY_POINT;
    address public immutable GOVERNANCE;
    address public immutable HELPER;
    address internal immutable SELF_IMPL;

    uint256 internal constant MAX_BATCH = 16;
    uint8 internal constant MODE_A = 1;
    uint8 internal constant MODE_B = 2;

    bytes32 internal constant ERC7821_BATCH_MODE = bytes32(uint256(0x01) << 248);
    bytes32 internal constant REENTRANCY_SLOT = keccak256("aegis.reentrancy.transient.v1");
    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    struct SpendPlan {
        uint8 softFail;
        uint256 declaredNative;
        address[] spendTokens;
        uint256[] spendAmounts;
        uint256 uniqueTokens;
    }

    modifier onlyEntryPoint() {
        if (msg.sender != ENTRY_POINT) revert Errors.NotEntryPoint();
        _;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert Errors.NotSelf();
        _;
    }

    modifier onlyGovernance() {
        if (msg.sender != GOVERNANCE) revert Errors.NotSelf();
        _;
    }

    modifier nonReentrantAegis() {
        bytes32 slot = REENTRANCY_SLOT;
        uint256 entered;
        assembly ("memory-safe") {
            entered := tload(slot)
        }
        if (entered != 0) revert Errors.AegisDeny(Errors.CODE_REENTRANT_ENTRY);
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
        _;
        assembly ("memory-safe") {
            tstore(slot, 0)
        }
    }

    modifier checkLayout() {
        AegisStorage.CoreState storage core = AegisStorage.core();
        if (!core.initialized) revert Errors.NotInitialized();
        if (core.layoutVersion != AegisStorage.LAYOUT_VERSION) revert Errors.LayoutVersionMismatch();
        _;
    }

    constructor(address entryPoint_, address governance_, address helper_) {
        if (entryPoint_ == address(0) || governance_ == address(0) || helper_ == address(0)) {
            revert Errors.InvalidConfig();
        }
        ENTRY_POINT = entryPoint_;
        GOVERNANCE = governance_;
        HELPER = helper_;
        SELF_IMPL = address(this);
        AegisStorage.CoreState storage core = AegisStorage.core();
        core.initialized = true;
        core.layoutVersion = AegisStorage.LAYOUT_VERSION;
    }

    function initialize(InitConfig calldata cfg, bytes calldata eoaSig) external {
        AegisStorage.CoreState storage core = AegisStorage.core();
        if (core.initialized) revert Errors.AlreadyInitialized();
        if (core.layoutVersion != 0 && core.layoutVersion != AegisStorage.LAYOUT_VERSION) {
            revert Errors.LayoutVersionMismatch();
        }

        bytes32 configHash = keccak256(abi.encode(cfg));
        if (cfg.mode == MODE_B) {
            if (!AegisHelper(HELPER).verify7702Init(SELF_IMPL, _domainSeparator(), configHash, address(this), eoaSig)) {
                revert Errors.BadInitSignature();
            }
            emit Events.DelegateInitialized(SELF_IMPL, configHash);
        } else if (cfg.mode != MODE_A) {
            revert Errors.InvalidConfig();
        }

        if (!AegisHelper(HELPER).validateSigner(cfg.ownerSigner) || cfg.maxSessionLifetime == 0) {
            revert Errors.InvalidConfig();
        }

        core.ownerSigner = cfg.ownerSigner;
        core.ownerEpoch = 1;
        core.sessionEpoch = 1;
        core.adminEpoch = 1;
        core.mode = cfg.mode;
        core.layoutVersion = AegisStorage.LAYOUT_VERSION;
        core.initialized = true;

        AegisStorage.HardCaps storage hc = AegisStorage.admin().hardCaps;
        hc.nativePerWindow = cfg.nativePerWindowCap;
        hc.nativeLifetimePerSession = cfg.nativeLifetimeCap;
        hc.defaultTokenPerWindow = cfg.defaultTokenPerWindowCap;
        hc.defaultTokenLifetimePerSession = cfg.defaultTokenLifetimeCap;
        hc.maxSessionLifetime = cfg.maxSessionLifetime;
        hc.allowWildcardTarget = cfg.allowWildcardTarget;
        hc.allowWildcardSelector = cfg.allowWildcardSelector;
        hc.allowSensitive = cfg.allowSensitive;

        AegisStorage.BudgetState storage bs = AegisStorage.budget();
        bs.anchor = uint48(block.timestamp);
        bs.windowSeconds = cfg.accountWindowSeconds == 0 ? 1 days : cfg.accountWindowSeconds;

        // Forward cfg directly to GOVERNANCE.initAccount(InitConfig) without re-encoding in Solidity
        address gov = GOVERNANCE;
        bytes4 initSel = AegisGovernance.initAccount.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, initSel)
            mstore(add(ptr, 4), 0x20)
            let cfgOff := add(4, calldataload(4))
            let copyLen := sub(calldatasize(), cfgOff)
            calldatacopy(add(ptr, 36), cfgOff, copyLen)
            let ok := call(gas(), gov, 0, ptr, add(36, copyLen), 0, 0)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
        }
        emit Events.AccountInitialized(configHash, cfg.ownerSigner, cfg.mode, AegisStorage.LAYOUT_VERSION);
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        checkLayout
        returns (uint256 validationData)
    {
        validationData = _validateOp(op, userOpHash);
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(ENTRY_POINT).call{value: missingAccountFunds}("");
            ok;
        }
    }

    function _validateOp(PackedUserOperation calldata op, bytes32 userOpHash) private returns (uint256) {
        if (op.signature.length == 0) return 1;
        uint8 sigType = uint8(op.signature[0]);
        (uint8 laneType, uint184 laneId,) = NonceLib.decode(op.nonce);
        AegisStorage.CoreState storage core = AegisStorage.core();

        if (NonceLib.isEngineLane(laneType)) {
            address eng = core.engines[laneType];
            return eng == address(0) ? 1 : IEngine(eng).validateEngineOp(laneType, laneId, op, userOpHash);
        }
        if (sigType == 0x00) {
            if (laneType != NonceLib.LANE_OWNER) return 1;
            return AegisHelper(HELPER).verifyValidation(core.ownerSigner, userOpHash, op.signature[1:]) ? 0 : 1;
        }
        if (sigType == 0x01) {
            if (laneType != NonceLib.LANE_SESSION) return 1;
            return _validateSessionOp(op, userOpHash, laneId, core.sessionEpoch);
        }
        return 1;
    }

    function _recoverEq20(bytes32 h, uint8 v, bytes32 r, bytes32 s, address expected) private pure returns (bool) {
        if (
            expected == address(0)
                || uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
                || (v != 27 && v != 28)
        ) return false;
        return ecrecover(h, v, r, s) == expected;
    }

    function _validateSessionOp(
        PackedUserOperation calldata op,
        bytes32 userOpHash,
        uint184 laneId,
        uint64 currentEpoch
    ) private view returns (uint256) {
        bytes calldata sig = op.signature;
        if (sig.length < 97) return 1;
        uint184 sessionId;
        uint256 relOff;
        uint256 sOff;
        uint256 sLen;
        assembly ("memory-safe") {
            let base := add(sig.offset, 1)
            sessionId := calldataload(base)
            relOff := calldataload(add(base, 32))
            sOff := add(base, relOff)
            sLen := calldataload(sOff)
        }
        if (sessionId != laneId) return 1;

        AegisStorage.SessionData storage s = AegisStorage.sessions().sessions[sessionId];
        if (
            s.hot.status != AegisStorage.STATUS_ACTIVE || s.hot.epoch != currentEpoch
                || s.hot.strikes >= s.hot.maxStrikes
        ) return 1;

        if (s.signer.length == 20) {
            if (sLen != 65 || relOff > sig.length - 98) return 1;
            bytes storage signerSlot = s.signer;
            address expected;
            bytes32 r;
            bytes32 sv;
            uint8 v;
            assembly ("memory-safe") {
                expected := shr(96, sload(signerSlot.slot))
                let sigPtr := add(sOff, 32)
                r := calldataload(sigPtr)
                sv := calldataload(add(sigPtr, 32))
                v := byte(0, calldataload(add(sigPtr, 64)))
            }
            if (!_recoverEq20(userOpHash, v, r, sv, expected)) return 1;
        } else {
            bytes memory sessionSig;
            assembly ("memory-safe") {
                sessionSig := mload(0x40)
                mstore(sessionSig, sLen)
                calldatacopy(add(sessionSig, 32), add(sOff, 32), sLen)
                mstore(0x40, add(add(sessionSig, 32), sLen))
            }
            if (!AegisHelper(HELPER).verifyValidation(s.signer, userOpHash, sessionSig)) return 1;
        }

        bytes calldata cd = op.callData;
        if (cd.length < 132 || bytes4(cd[0:4]) != this.executeSession.selector) return 1;
        uint256 execHeadOffset;
        uint256 execSessionId;
        assembly ("memory-safe") {
            execHeadOffset := calldataload(add(cd.offset, 4))
            execSessionId := calldataload(add(cd.offset, 36))
        }
        if (execHeadOffset != 0x20 || execSessionId != uint256(sessionId)) return 1;
        if (s.maxOpCost > 0 && _maxOpCost(op) > s.maxOpCost) return 1;
        if ((s.hot.flags & SessionLib.FLAG_SIG_ONLY) == 0) {
            AegisStorage.HardCaps storage hc = AegisStorage.admin().hardCaps;
            uint8 hcFlags = (hc.allowWildcardTarget ? 1 : 0) | (hc.allowWildcardSelector ? 2 : 0)
                | (hc.allowSensitive ? 4 : 0);
            if (!_runStaticCheck(s.hot.merkleRoot, cd[4:], hcFlags)) return 1;
        }

        uint48 epValidAfter = s.hot.validAfter > 0 ? s.hot.validAfter - 1 : 0;
        return (uint256(s.hot.validUntil) << 160) | (uint256(epValidAfter) << 208);
    }

    function _runStaticCheck(bytes32 mRoot, bytes calldata payload, uint8 hcFlags) private view returns (bool) {
        address helper = HELPER;
        address entryPoint = ENTRY_POINT;
        bytes4 checkSel = AegisHelper.checkBatchExec.selector;
        bool callOk;
        uint8 rc;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, checkSel)
            mstore(add(ptr, 4), mRoot)
            mstore(add(ptr, 36), 0xa0)
            mstore(add(ptr, 68), address())
            mstore(add(ptr, 100), entryPoint)
            mstore(add(ptr, 132), hcFlags)
            let bodyLen := sub(payload.length, 32)
            calldatacopy(add(ptr, 164), add(payload.offset, 32), bodyLen)
            callOk := staticcall(gas(), helper, ptr, add(164, bodyLen), ptr, 32)
            if gt(returndatasize(), 31) { rc := mload(ptr) }
        }
        return callOk && rc == 0;
    }

    function _maxOpCost(PackedUserOperation calldata op) private pure returns (uint256) {
        uint256 verifGas = uint128(bytes16(op.accountGasLimits));
        uint256 callGas = uint128(uint256(op.accountGasLimits));
        uint256 maxFee = uint128(uint256(op.gasFees));
        return (verifGas + callGas + op.preVerificationGas) * maxFee;
    }

    function execute(bytes32 mode, bytes calldata executionData)
        external
        payable
        nonReentrantAegis
        checkLayout
    {
        if (msg.sender != ENTRY_POINT && msg.sender != address(this)) revert Errors.NotEntryPoint();
        if (mode != ERC7821_BATCH_MODE) revert Errors.UnsupportedExecutionMode();
        if (AegisStorage.core().lockedUntil > block.timestamp) revert Errors.AegisDeny(Errors.CODE_LOCKED);

        bytes32 opHash = msg.sender == ENTRY_POINT ? _tryGetOpHash() : bytes32(0);
        // Delegate calldata decoding to this._execCalldataBatch? Even simpler: read Call[] directly from executionData!
        uint256 arrOff;
        uint256 count;
        assembly ("memory-safe") {
            arrOff := add(executionData.offset, calldataload(executionData.offset))
            count := calldataload(arrOff)
        }
        if (count > MAX_BATCH) revert Errors.BatchTooLarge();
        emit Events.OwnerExecuted(opHash, keccak256(executionData), uint32(count));

        uint256 headsBase;
        assembly ("memory-safe") {
            headsBase := add(arrOff, 32)
        }
        for (uint256 i = 0; i < count;) {
            address target;
            uint256 val;
            bytes memory callData;
            assembly ("memory-safe") {
                let elemBase := add(headsBase, calldataload(add(headsBase, mul(i, 32))))
                target := calldataload(elemBase)
                val := calldataload(add(elemBase, 32))
                let dOff := add(elemBase, calldataload(add(elemBase, 64)))
                let dLen := calldataload(dOff)
                callData := mload(0x40)
                mstore(callData, dLen)
                calldatacopy(add(callData, 32), add(dOff, 32), dLen)
                mstore(0x40, add(add(callData, 32), dLen))
            }
            (bool ok, bytes memory ret) = target.call{value: val}(callData);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
            unchecked { ++i; }
        }
    }

    function executeSession(SessionExec calldata exec) external onlyEntryPoint nonReentrantAegis checkLayout {
        if (AegisStorage.core().lockedUntil > block.timestamp) revert Errors.AegisDeny(Errors.CODE_LOCKED);

        AegisStorage.SessionsState storage ss = AegisStorage.sessions();
        AegisStorage.SessionData storage s = ss.sessions[exec.sessionId];
        if (s.hot.status == AegisStorage.STATUS_NONE) revert Errors.InvalidConfig();
        if (exec.calls.length == 0 || exec.calls.length > MAX_BATCH || exec.calls.length != exec.auths.length) {
            revert Errors.BatchTooLarge();
        }

        bytes32 opHash = _tryGetOpHash();
        uint256 n = exec.calls.length;
        address[] memory spendTokens;
        uint256[] memory spendAmounts;
        uint256 uniqueTokens;
        uint8 softFail = 0;

        {
            AegisStorage.CoreState storage core = AegisStorage.core();
            if (s.hot.status != AegisStorage.STATUS_ACTIVE) softFail = Errors.CODE_SESSION_NOT_ACTIVE;
            else if (s.hot.epoch != core.sessionEpoch) softFail = Errors.CODE_EPOCH_MISMATCH;
            else if (block.timestamp < s.hot.validAfter || block.timestamp > s.hot.validUntil) {
                softFail = Errors.CODE_OUTSIDE_TIME_WINDOW;
            } else if (s.hot.strikes >= s.hot.maxStrikes) softFail = Errors.CODE_STRIKES_EXCEEDED;
            else if (uint256(s.hot.callsUsed) + n > s.hot.callLimit) softFail = Errors.CODE_CALL_LIMIT_EXCEEDED;
        }

        AegisStorage.HardCaps storage hc = AegisStorage.admin().hardCaps;
        if (softFail == 0) {
            uint8 hcFlags = (hc.allowWildcardTarget ? 1 : 0) | (hc.allowWildcardSelector ? 2 : 0)
                | (hc.allowSensitive ? 4 : 0);
            (softFail, spendTokens, spendAmounts, uniqueTokens) =
                AegisHelper(HELPER).checkBatchExec(s.hot.merkleRoot, exec, address(this), ENTRY_POINT, hcFlags);
        }

        if (softFail == 0 && uniqueTokens == 1) {
            address asset0 = spendTokens[0];
            softFail = SpendLib.checkAndCommitSingle(
                exec.sessionId, s, ss.tokenBudgets[exec.sessionId][asset0], hc, asset0, spendAmounts[0]
            );
            if (softFail != 0) {
                SessionLib.recordStrike(exec.sessionId, s, softFail, opHash);
                return;
            }
            s.hot.callsUsed += uint32(n);
        } else {
            for (uint256 j = 0; j < uniqueTokens && softFail == 0;) {
                address asset = spendTokens[j];
                softFail = SpendLib.checkAsset(s, ss.tokenBudgets[exec.sessionId][asset], hc, asset, spendAmounts[j]);
                unchecked { ++j; }
            }

            if (softFail != 0) {
                SessionLib.recordStrike(exec.sessionId, s, softFail, opHash);
                return;
            }

            s.hot.callsUsed += uint32(n);
            for (uint256 j = 0; j < uniqueTokens;) {
                address asset = spendTokens[j];
                SpendLib.commitAsset(exec.sessionId, s, ss.tokenBudgets[exec.sessionId][asset], asset, spendAmounts[j]);
                unchecked { ++j; }
            }
        }

        bool hasWatched = s.watchedAssets.length > 0;
        uint256 nativeBefore;
        uint256[] memory tokenBefores;
        if (hasWatched) {
            (nativeBefore, tokenBefores) = AegisHelper(HELPER).snapshotWatched(s.watchedAssets, address(this));
        } else {
            nativeBefore = address(this).balance;
        }
        for (uint256 i = 0; i < n;) {
            (bool ok, bytes memory ret) = exec.calls[i].target.call{value: exec.calls[i].value}(exec.calls[i].data);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
            unchecked { ++i; }
        }
        if (hasWatched) {
            AegisHelper(HELPER).verifyPostConditions(
                s.watchedAssets,
                address(this),
                nativeBefore,
                tokenBefores,
                spendAmounts[0],
                spendTokens,
                spendAmounts,
                uniqueTokens
            );
        } else {
            uint256 nativeAfter = address(this).balance;
            if (nativeBefore > nativeAfter && nativeBefore - nativeAfter > spendAmounts[0]) {
                revert Errors.AegisDeny(Errors.CODE_POST_CONDITION_VIOLATED);
            }
        }
        emit Events.SessionExecuted(
            exec.sessionId, opHash, keccak256(abi.encode(exec.calls)), uint32(n), spendAmounts[0]
        );
    }

    function createSession(SessionConfig calldata cfg) external onlySelf checkLayout returns (uint184) {
        return SessionLib.create(cfg, HELPER);
    }

    function revokeSession(uint184 id) external onlySelf checkLayout {
        SessionLib.revoke(id, 0);
    }

    function revokeAllSessions() external onlySelf checkLayout {
        SessionLib.revokeAll(0);
    }

    // Reentrancy-guarded governance entry points; all other governance calls forward via fallback()
    function executeAdmin(bytes32 opId, bytes calldata params) external nonReentrantAegis checkLayout {
        AegisGovernance(GOVERNANCE).executeAdmin(opId, params);
    }

    function executeRecovery() external nonReentrantAegis checkLayout {
        AegisGovernance(GOVERNANCE).executeRecovery();
    }

    function setEngine(uint8 laneType, address engine) external onlySelf checkLayout {
        if (!NonceLib.isEngineLane(laneType)) revert Errors.InvalidConfig();
        AegisStorage.core().engines[laneType] = engine;
    }

    // Compact governance bridge (onlyGovernance)
    function govState()
        external
        view
        returns (
            bytes memory ownerSigner,
            uint64 adminEpoch,
            uint48 lockedUntil,
            bytes32 domSep,
            uint128 nativeWin,
            uint128 nativeLife,
            uint128 defTokWin,
            uint128 defTokLife,
            uint48 maxSessionLife
        )
    {
        AegisStorage.CoreState storage c = AegisStorage.core();
        AegisStorage.HardCaps storage hc = AegisStorage.admin().hardCaps;
        return (
            c.ownerSigner,
            c.adminEpoch,
            c.lockedUntil,
            _domainSeparator(),
            hc.nativePerWindow,
            hc.nativeLifetimePerSession,
            hc.defaultTokenPerWindow,
            hc.defaultTokenLifetimePerSession,
            hc.maxSessionLifetime
        );
    }

    function govGetAssetCap(address asset) external view returns (uint128 perWindow, uint128 lifetime, bool configured) {
        AegisStorage.AssetCap storage ac = AegisStorage.admin().hardCaps.assetCaps[asset];
        return (ac.perWindow, ac.lifetimePerSession, ac.configured);
    }

    function govApply(uint8 op, bytes32 a, bytes32 b, bytes calldata data) external onlyGovernance {
        AegisStorage.CoreState storage core = AegisStorage.core();
        if (op == 0) {
            bytes32 oldHash = keccak256(core.ownerSigner);
            core.ownerSigner = data;
            core.ownerEpoch++;
            core.sessionEpoch++;
            AegisStorage.sessions().activeSessionCount = 0;
            bool fromRecovery = a != bytes32(0);
            if (fromRecovery) {
                core.adminEpoch++;
                if (core.lockedUntil > 0) {
                    core.lockedUntil = 0;
                    emit Events.Unlocked(2);
                }
            }
            emit Events.OwnerRotated(oldHash, keccak256(data), core.ownerEpoch, core.sessionEpoch);
            emit Events.SessionsInvalidated(core.sessionEpoch, fromRecovery ? 2 : 1);
        } else if (op == 1) {
            uint48 until = uint48(uint256(a));
            core.lockedUntil = until;
            if (until > 0 && b != bytes32(uint256(255))) emit Events.Locked(b, until);
            else if (until == 0) emit Events.Unlocked(uint8(uint256(b)));
        } else if (op == 2) {
            AegisStorage.HardCaps storage hc = AegisStorage.admin().hardCaps;
            uint8 flagsOp = uint8(uint256(b));
            uint128 pw;
            uint128 lf;
            uint48 ml;
            uint8 fm;
            assembly ("memory-safe") {
                pw := calldataload(data.offset)
            }
            if (flagsOp <= 1) {
                assembly ("memory-safe") {
                    lf := calldataload(add(data.offset, 32))
                    ml := calldataload(add(data.offset, 64))
                    fm := calldataload(add(data.offset, 96))
                }
            }
            address asset = address(uint160(uint256(a)));
            if (flagsOp <= 1) {
                if (ml != 0) hc.maxSessionLifetime = ml;
                if (asset == address(0)) {
                    hc.nativePerWindow = pw;
                    hc.nativeLifetimePerSession = lf;
                } else {
                    hc.assetCaps[asset] = AegisStorage.AssetCap(pw, lf, true);
                }
                if (flagsOp == 1) {
                    if ((fm & 0x01) != 0) hc.allowWildcardTarget = false;
                    if ((fm & 0x02) != 0) hc.allowWildcardSelector = false;
                    if ((fm & 0x04) != 0) hc.allowSensitive = false;
                }
            } else if (flagsOp == 2) {
                hc.allowWildcardTarget = (pw & 1) != 0;
                hc.allowWildcardSelector = (pw & 2) != 0;
            } else {
                hc.allowSensitive = pw != 0;
            }
            emit Events.HardCapSet(asset, pw, lf, fm);
        } else if (op == 3) {
            address to = address(uint160(uint256(a)));
            uint256 amount = uint256(b);
            IEntryPoint(ENTRY_POINT).withdrawTo(payable(to), amount);
            emit Events.DepositWithdrawn(to, amount);
        }
    }

    function govEmit(bytes32 t0, bytes32 t1, bytes32 t2, uint8 nTopics, bytes calldata data) external onlyGovernance {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            switch nTopics
            case 2 { log2(ptr, data.length, t0, t1) }
            case 3 { log3(ptr, data.length, t0, t1, t2) }
            default { log1(ptr, data.length, t0) }
        }
    }

    /// @inheritdoc IERC1271
    function isValidSignature(bytes32 hash, bytes calldata sig) external view checkLayout returns (bytes4) {
        if (hash == 0x7739773977397739773977397739773977397739773977397739773977397739 && sig.length == 0) {
            return bytes4(0x77390001);
        }
        AegisStorage.CoreState storage core = AegisStorage.core();
        bytes memory signerBytes = core.ownerSigner;
        bytes calldata checkSig = sig;
        bytes32 appSep = bytes32(0);
        bool checkAppSep = false;

        if (sig.length > 24 && uint8(sig[0]) == 0x01) {
            if (core.lockedUntil > block.timestamp) return bytes4(0xffffffff);
            uint184 sessionId = uint184(bytes23(sig[1:24]));
            AegisStorage.SessionData storage s = AegisStorage.sessions().sessions[sessionId];
            if (
                s.hot.status != AegisStorage.STATUS_ACTIVE || s.hot.epoch != core.sessionEpoch
                    || block.timestamp < s.hot.validAfter || block.timestamp > s.hot.validUntil
                    || (s.hot.flags & SessionLib.FLAG_SIGN_SCOPE) == 0
            ) return bytes4(0xffffffff);
            signerBytes = s.signer;
            checkSig = sig[24:];
            appSep = s.signScopeDomain;
            checkAppSep = true;
        }

        return AegisHelper(HELPER).verify1271(signerBytes, _domainSeparator(), hash, checkSig, appSep, checkAppSep)
            ? IERC1271.isValidSignature.selector
            : bytes4(0xffffffff);
    }

    function getCoreState()
        external
        view
        returns (
            bytes memory ownerSigner,
            uint64 ownerEpoch,
            uint64 sessionEpoch,
            uint64 adminEpoch,
            uint48 lockedUntil,
            uint8 mode,
            uint8 layoutVersion,
            bool initialized
        )
    {
        AegisStorage.CoreState storage c = AegisStorage.core();
        return (
            c.ownerSigner, c.ownerEpoch, c.sessionEpoch, c.adminEpoch, c.lockedUntil, c.mode, c.layoutVersion, c.initialized
        );
    }

    function getSession(uint184 id) external view returns (AegisStorage.SessionHot memory hot, bytes32 policyRoot) {
        AegisStorage.SessionData storage s = AegisStorage.sessions().sessions[id];
        return (s.hot, s.policyRoot);
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparator();
    }

    function _domainSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, keccak256("AegisAccount"), keccak256("1"), block.chainid, address(this))
        );
    }

    function _tryGetOpHash() private view returns (bytes32 h) {
        address ep = ENTRY_POINT;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0xb0a398d1))
            let ok := staticcall(gas(), ep, ptr, 4, ptr, 32)
            if and(ok, gt(returndatasize(), 31)) { h := mload(ptr) }
        }
    }

    fallback() external payable checkLayout {
        address gov = GOVERNANCE;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, calldatasize())
            // Append original msg.sender (20 bytes) so AegisGovernance can verify onlySelf / guardian identity
            mstore(add(ptr, calldatasize()), shl(96, caller()))
            let ok := call(gas(), gov, 0, ptr, add(calldatasize(), 20), 0, 0)
            returndatacopy(ptr, 0, returndatasize())
            if ok { return(ptr, returndatasize()) }
            revert(ptr, returndatasize())
        }
    }

    receive() external payable {
        emit Events.EthReceived(msg.sender, msg.value);
    }
}
