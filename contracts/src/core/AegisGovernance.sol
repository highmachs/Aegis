// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {IAccount} from "@account-abstraction/interfaces/IAccount.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {AegisStorage} from "./AegisStorage.sol";
import {InitConfig, RecoveryRequest} from "../interfaces/IAegisAccount.sol";
import {Errors} from "../libs/Errors.sol";
import {Events} from "../libs/Events.sol";
import {SignerLib} from "../libs/SignerLib.sol";

interface IAegisCoreBridge {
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
        );

    function govGetAssetCap(address asset) external view returns (uint128 perWindow, uint128 lifetime, bool configured);
    function govApply(uint8 op, bytes32 a, bytes32 b, bytes calldata data) external;
    function govEmit(bytes32 t0, bytes32 t1, bytes32 t2, uint8 nTopics, bytes calldata data) external;
}

/// @title AegisGovernance — Immutable Admin Timelock, Guardian Lock, Social Recovery & ERC-7739 Helper.
contract AegisGovernance {

    uint48 internal constant MIN_ADMIN_DELAY = 24 hours;
    uint48 internal constant ADMIN_EXPIRY = 14 days;
    uint256 internal constant MAX_GUARDIANS = 9;

    uint8 internal constant KIND_ROTATE_OWNER = 0;
    uint8 internal constant KIND_ADD_GUARDIAN = 1;
    uint8 internal constant KIND_REMOVE_GUARDIAN = 2;
    uint8 internal constant KIND_RAISE_THRESHOLD = 3;
    uint8 internal constant KIND_LOWER_THRESHOLD = 4;
    uint8 internal constant KIND_TIGHTEN_DELAY = 5;
    uint8 internal constant KIND_LOOSEN_DELAY = 6;
    uint8 internal constant KIND_LOWER_HARDCAP = 7;
    uint8 internal constant KIND_RAISE_HARDCAP = 8;
    uint8 internal constant KIND_ALLOW_WILDCARD = 9;
    uint8 internal constant KIND_ALLOW_SENSITIVE = 10;
    uint8 internal constant KIND_WITHDRAW_DEPOSIT = 11;

    bytes32 internal constant RECOVERY_APPROVAL_TYPEHASH = keccak256(
        "RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"
    );
    bytes32 internal constant RECOVERY_CANCEL_TYPEHASH =
        keccak256("RecoveryCancel(uint64 recoveryNonce,bytes32 pendingHash)");
    bytes32 internal constant UNLOCK_TYPEHASH = keccak256("Unlock(uint48 lockedUntil,uint64 recoveryNonce)");
    bytes32 internal constant GUARDIAN_CANCEL_ADMIN_TYPEHASH =
        keccak256("GuardianCancelAdmin(bytes32 opId,uint64 recoveryNonce)");

    mapping(address => AegisStorage.AdminState) private _admin;
    mapping(address => AegisStorage.RecoveryState) private _recovery;
    mapping(address => bool) private _initialized;

    modifier onlyRegistered() {
        if (!_initialized[msg.sender]) revert Errors.NotInitialized();
        _;
    }

    function initAccount(InitConfig calldata cfg) external {
        address account = msg.sender;
        if (_initialized[account]) revert Errors.AlreadyInitialized();
        if (cfg.guardians.length == 0 || cfg.guardians.length > MAX_GUARDIANS) revert Errors.InvalidConfig();
        if (cfg.guardianThreshold == 0 || cfg.guardianThreshold > cfg.guardians.length) revert Errors.InvalidConfig();
        if (cfg.guardians.length >= 3 && cfg.guardianThreshold <= cfg.guardians.length / 2) {
            revert Errors.InvalidConfig();
        }
        if (cfg.adminDelay < MIN_ADMIN_DELAY || cfg.recoveryDelay < MIN_ADMIN_DELAY) revert Errors.DelayBelowFloor();
        if (cfg.recoveryExpiry < 1 hours || cfg.lockDuration < 1 hours || cfg.lockCooldown < cfg.lockDuration) {
            revert Errors.InvalidConfig();
        }

        _initialized[account] = true;
        AegisStorage.RecoveryState storage rec = _recovery[account];
        bytes32[] memory gHashes = new bytes32[](cfg.guardians.length);
        for (uint256 i = 0; i < cfg.guardians.length; ++i) {
            if (!SignerLib.validate(cfg.guardians[i])) revert Errors.InvalidConfig();
            bytes32 gh = keccak256(cfg.guardians[i]);
            for (uint256 j = 0; j < i; ++j) {
                if (gHashes[j] == gh) revert Errors.InvalidConfig();
            }
            gHashes[i] = gh;
            rec.guardians.push(cfg.guardians[i]);
        }
        rec.threshold = cfg.guardianThreshold;
        rec.guardianSetHash = keccak256(abi.encode(rec.guardians, rec.threshold));

        _admin[account].params = AegisStorage.AdminParams({
            adminDelay: cfg.adminDelay,
            recoveryDelay: cfg.recoveryDelay,
            recoveryExpiry: cfg.recoveryExpiry,
            lockDuration: cfg.lockDuration,
            lockCooldown: cfg.lockCooldown
        });
    }

    // Forwarded via AegisAccount.fallback() with 20-byte caller appended at end of calldata
    function _origCaller() private pure returns (address orig) {
        assembly ("memory-safe") {
            orig := shr(96, calldataload(sub(calldatasize(), 20)))
        }
    }

    function queueAdmin(uint8 kind, bytes calldata params) external onlyRegistered returns (bytes32 opId) {
        address account = msg.sender;
        if (_origCaller() != account) revert Errors.NotSelf();
        (, uint64 adminEpoch, uint48 lockedUntil,,,,,,) = IAegisCoreBridge(account).govState();
        if (lockedUntil > block.timestamp) revert Errors.AegisDeny(Errors.CODE_LOCKED);
        if (kind > KIND_WITHDRAW_DEPOSIT) revert Errors.AegisDeny(Errors.CODE_UNKNOWN_FLAG_OR_OP);

        AegisStorage.AdminState storage adm = _admin[account];
        bytes32 paramsHash = keccak256(params);
        opId = keccak256(abi.encode(kind, paramsHash, adm.adminNonce++));

        bool instant = (kind == KIND_RAISE_THRESHOLD || kind == KIND_TIGHTEN_DELAY || kind == KIND_LOWER_HARDCAP);
        uint48 readyAt = uint48(block.timestamp) + (instant ? 0 : adm.params.adminDelay);
        uint48 expiresAt = readyAt + ADMIN_EXPIRY;

        adm.queue[opId] = AegisStorage.QueuedOp({
            paramsHash: paramsHash,
            readyAt: readyAt,
            expiresAt: expiresAt,
            epoch: adminEpoch,
            kind: kind,
            cancelled: false,
            executed: instant
        });
        _emitAdminQueued(account, opId, kind, paramsHash, readyAt, expiresAt);
        _runOp(account, kind, params, instant);
        if (instant) {
            IAegisCoreBridge(account).govEmit(
                Events.AdminExecuted.selector, opId, 0, 2, abi.encode(kind, paramsHash)
            );
        }
    }

    function _emitAdminQueued(
        address account,
        bytes32 opId,
        uint8 kind,
        bytes32 paramsHash,
        uint48 readyAt,
        uint48 expiresAt
    ) private {
        IAegisCoreBridge(account).govEmit(
            Events.AdminQueued.selector, opId, 0, 2, abi.encode(kind, paramsHash, readyAt, expiresAt)
        );
    }

    function executeAdmin(bytes32 opId, bytes calldata params) external onlyRegistered {
        address account = msg.sender;
        (, uint64 adminEpoch, uint48 lockedUntil,,,,,,) = IAegisCoreBridge(account).govState();
        if (lockedUntil > block.timestamp) revert Errors.AegisDeny(Errors.CODE_LOCKED);

        AegisStorage.QueuedOp storage op = _admin[account].queue[opId];
        if (op.paramsHash == bytes32(0)) revert Errors.InvalidConfig();
        if (op.cancelled) revert Errors.AlreadyCancelled();
        if (op.executed) revert Errors.AlreadyExecuted();
        if (op.epoch != adminEpoch) revert Errors.AegisDeny(Errors.CODE_EPOCH_MISMATCH);
        if (block.timestamp < op.readyAt) revert Errors.NotReady();
        if (block.timestamp > op.expiresAt) revert Errors.Expired();

        bytes32 paramsHash = keccak256(params);
        if (paramsHash != op.paramsHash) revert Errors.ParamsMismatch();

        op.executed = true;
        if (op.executed) _runOp(account, op.kind, params, true);
        IAegisCoreBridge(account).govEmit(Events.AdminExecuted.selector, opId, 0, 2, abi.encode(op.kind, paramsHash));
    }

    function cancelAdmin(bytes32 opId) external onlyRegistered {
        address account = msg.sender;
        if (_origCaller() != account) revert Errors.NotSelf();
        _cancelOp(account, opId, 0);
    }

    function cancelAdminByGuardians(bytes32 opId, bytes[] calldata sigs) external onlyRegistered {
        address account = msg.sender;
        (,, uint48 lockedUntil, bytes32 domSep,,,,,) = IAegisCoreBridge(account).govState();
        if (lockedUntil <= block.timestamp) revert Errors.InvalidConfig();
        AegisStorage.RecoveryState storage rec = _recovery[account];
        bytes32 digest = _toTypedDataHash(
            domSep, keccak256(abi.encode(GUARDIAN_CANCEL_ADMIN_TYPEHASH, opId, rec.recoveryNonce))
        );
        if (_countValidApprovals(rec, digest, sigs) < rec.threshold) revert Errors.InsufficientApprovals();
        _cancelOp(account, opId, 1);
    }

    function _cancelOp(address account, bytes32 opId, uint8 by) private {
        AegisStorage.QueuedOp storage op = _admin[account].queue[opId];
        if (op.paramsHash == bytes32(0)) revert Errors.InvalidConfig();
        if (op.cancelled) revert Errors.AlreadyCancelled();
        if (op.executed) revert Errors.AlreadyExecuted();
        op.cancelled = true;
        IAegisCoreBridge(account).govEmit(Events.AdminCancelled.selector, opId, 0, 2, abi.encode(by));
    }

    function lock() external onlyRegistered {
        address account = msg.sender;
        address caller = _origCaller();
        _pruneExpired(account);
        (,, uint48 lockedUntil,,,,,,) = IAegisCoreBridge(account).govState();
        if (lockedUntil > block.timestamp) revert Errors.AlreadyLocked();

        AegisStorage.RecoveryState storage rec = _recovery[account];
        bytes32 callerHash = keccak256(abi.encodePacked(caller));
        bool found = false;
        for (uint256 i = 0; i < rec.guardians.length; ++i) {
            if (rec.guardians[i].length == 20 && keccak256(rec.guardians[i]) == callerHash) {
                found = true;
                break;
            }
        }
        if (!found) revert Errors.NotGuardian();

        AegisStorage.AdminParams storage ap = _admin[account].params;
        uint48 last = rec.lastLockBy[callerHash];
        if (last != 0 && block.timestamp < uint256(last) + ap.lockCooldown) revert Errors.Cooldown();

        uint48 until = uint48(block.timestamp) + ap.lockDuration;
        rec.lastLockBy[callerHash] = uint48(block.timestamp);
        IAegisCoreBridge(account).govApply(1, bytes32(uint256(until)), callerHash, "");
    }

    function unlock(bytes[] calldata sigs) external onlyRegistered {
        address account = msg.sender;
        _pruneExpired(account);
        (,, uint48 lockedUntil, bytes32 domSep,,,,,) = IAegisCoreBridge(account).govState();
        if (lockedUntil <= block.timestamp) revert Errors.InvalidConfig();

        AegisStorage.RecoveryState storage rec = _recovery[account];
        bytes32 digest = _toTypedDataHash(domSep, keccak256(abi.encode(UNLOCK_TYPEHASH, lockedUntil, rec.recoveryNonce)));
        if (_countValidApprovals(rec, digest, sigs) < rec.threshold) revert Errors.InsufficientApprovals();
        IAegisCoreBridge(account).govApply(1, bytes32(0), bytes32(uint256(1)), "");
    }

    function initiateRecovery(RecoveryRequest calldata r, bytes[] calldata sigs) external onlyRegistered {
        address account = msg.sender;
        _pruneExpired(account);
        (bytes memory ownerSigner,, uint48 lockedUntil, bytes32 domSep,,,,,) = IAegisCoreBridge(account).govState();
        AegisStorage.RecoveryState storage rec = _recovery[account];
        if (rec.pending.exists) revert Errors.InvalidConfig();
        if (r.recoveryNonce != rec.recoveryNonce) revert Errors.AegisDeny(Errors.CODE_EPOCH_MISMATCH);
        if (r.guardianSetHash != rec.guardianSetHash) revert Errors.GuardianSetMismatch();
        if (r.deadline < block.timestamp) revert Errors.Expired();
        if (!SignerLib.validate(r.newOwner)) revert Errors.InvalidConfig();
        if (keccak256(r.newOwner) == keccak256(ownerSigner)) revert Errors.NoChange();

        bytes32 newOwnerHash = keccak256(r.newOwner);
        bytes32 digest = _toTypedDataHash(
            domSep,
            keccak256(abi.encode(RECOVERY_APPROVAL_TYPEHASH, newOwnerHash, r.recoveryNonce, r.guardianSetHash, r.deadline))
        );
        uint8 valid = _countValidApprovals(rec, digest, sigs);
        if (valid < rec.threshold) revert Errors.InsufficientApprovals();

        AegisStorage.AdminParams storage ap = _admin[account].params;
        uint48 executeAfter = uint48(block.timestamp) + ap.recoveryDelay;
        uint48 expiresAt = executeAfter + ap.recoveryExpiry;
        rec.pending = AegisStorage.PendingRecovery({
            newOwnerHash: newOwnerHash,
            newOwner: r.newOwner,
            executeAfter: executeAfter,
            expiresAt: expiresAt,
            approvals: valid,
            exists: true
        });

        bool lockedAtInit = lockedUntil > block.timestamp;
        if (lockedAtInit && expiresAt + 1 > lockedUntil) {
            IAegisCoreBridge(account).govApply(1, bytes32(uint256(expiresAt + 1)), bytes32(uint256(255)), "");
        }
        IAegisCoreBridge(account).govEmit(
            Events.RecoveryInitiated.selector,
            bytes32(uint256(r.recoveryNonce)),
            newOwnerHash,
            3,
            abi.encode(executeAfter, expiresAt, valid, lockedAtInit)
        );
    }

    function executeRecovery() external onlyRegistered {
        address account = msg.sender;
        AegisStorage.RecoveryState storage rec = _recovery[account];
        if (!rec.pending.exists) revert Errors.NoPendingRecovery();
        if (block.timestamp < rec.pending.executeAfter) revert Errors.TooEarly();
        if (_pruneExpired(account)) return;

        bytes memory newOwner = rec.pending.newOwner;
        bytes32 newOwnerHash = rec.pending.newOwnerHash;
        uint64 nonce = rec.recoveryNonce++;
        delete rec.pending;

        IAegisCoreBridge(account).govApply(0, bytes32(uint256(1)), bytes32(0), newOwner);
        IAegisCoreBridge(account).govEmit(
            Events.RecoveryExecuted.selector, bytes32(uint256(nonce)), newOwnerHash, 3, ""
        );
    }

    function cancelRecovery() external onlyRegistered {
        address account = msg.sender;
        if (_origCaller() != account) revert Errors.NotSelf();
        _cancelRec(account, false, new bytes[](0));
    }

    function cancelRecoverySigs(bytes[] calldata sigs) external onlyRegistered {
        _cancelRec(msg.sender, true, sigs);
    }

    function _cancelRec(address account, bool byGuardians, bytes[] memory sigs) private {
        _pruneExpired(account);
        AegisStorage.RecoveryState storage rec = _recovery[account];
        if (!rec.pending.exists) revert Errors.NoPendingRecovery();
        if (!byGuardians) {
            (,, uint48 lockedUntil,,,,,,) = IAegisCoreBridge(account).govState();
            if (lockedUntil > block.timestamp) revert Errors.AegisDeny(Errors.CODE_LOCKED);
        } else {
            (,,, bytes32 domSep,,,,,) = IAegisCoreBridge(account).govState();
            bytes32 pendingHash =
                keccak256(abi.encode(rec.pending.newOwnerHash, rec.pending.executeAfter, rec.pending.expiresAt));
            bytes32 digest = _toTypedDataHash(
                domSep, keccak256(abi.encode(RECOVERY_CANCEL_TYPEHASH, rec.recoveryNonce, pendingHash))
            );
            if (_countValidApprovalsMem(rec, digest, sigs) < rec.threshold) revert Errors.InsufficientApprovals();
        }
        uint64 nonce = rec.recoveryNonce++;
        delete rec.pending;
        IAegisCoreBridge(account).govEmit(
            Events.RecoveryCancelled.selector,
            bytes32(uint256(nonce)),
            0,
            2,
            abi.encode(byGuardians ? uint8(1) : uint8(0))
        );
    }

    function getRecoveryState()
        external
        view
        returns (
            uint8 threshold,
            bytes32 guardianSetHash,
            uint64 recoveryNonce,
            bool pendingExists,
            uint48 executeAfter,
            uint48 expiresAt,
            bytes32 newOwnerHash
        )
    {
        AegisStorage.RecoveryState storage r = _recovery[msg.sender];
        return (
            r.threshold,
            r.guardianSetHash,
            r.recoveryNonce,
            r.pending.exists,
            r.pending.executeAfter,
            r.pending.expiresAt,
            r.pending.newOwnerHash
        );
    }

    function getAdminParams() external view returns (AegisStorage.AdminParams memory) {
        return _admin[msg.sender].params;
    }

    function supportsExecutionMode(bytes32 mode) external pure returns (bool) {
        return mode == bytes32(uint256(0x01) << 248);
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC721Receiver.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC1155Receiver.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return IERC1155Receiver.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IAccount).interfaceId || interfaceId == type(IERC7821).interfaceId
            || interfaceId == type(IERC1271).interfaceId || interfaceId == type(IERC721Receiver).interfaceId
            || interfaceId == type(IERC1155Receiver).interfaceId || interfaceId == type(IERC165).interfaceId;
    }

    function _pruneExpired(address account) private returns (bool) {
        AegisStorage.RecoveryState storage rec = _recovery[account];
        if (rec.pending.exists && block.timestamp > rec.pending.expiresAt) {
            uint64 oldNonce = rec.recoveryNonce++;
            delete rec.pending;
            IAegisCoreBridge(account).govEmit(
                Events.RecoveryExpired.selector, bytes32(uint256(oldNonce)), 0, 2, ""
            );
            return true;
        }
        return false;
    }

    function _word(bytes calldata p, uint256 idx) private pure returns (uint256 w) {
        if (p.length < (idx + 1) * 32) revert Errors.InvalidConfig();
        assembly ("memory-safe") {
            w := calldataload(add(p.offset, mul(idx, 32)))
        }
    }

    function _runOp(address account, uint8 kind, bytes calldata params, bool applyChanges) private {
        AegisStorage.AdminState storage adm = _admin[account];
        AegisStorage.RecoveryState storage rec = _recovery[account];

        if (kind == KIND_ROTATE_OWNER) {
            (bytes memory curOwner,,,,,,,,) = IAegisCoreBridge(account).govState();
            bytes memory newOwner = abi.decode(params, (bytes));
            if (!SignerLib.validate(newOwner)) revert Errors.InvalidConfig();
            if (keccak256(newOwner) == keccak256(curOwner)) revert Errors.NoChange();
            if (applyChanges) IAegisCoreBridge(account).govApply(0, bytes32(0), bytes32(0), newOwner);
        } else if (kind == KIND_ADD_GUARDIAN) {
            bytes memory g = abi.decode(params, (bytes));
            if (!SignerLib.validate(g) || rec.guardians.length >= MAX_GUARDIANS) revert Errors.InvalidConfig();
            bytes32 gh = keccak256(g);
            for (uint256 i = 0; i < rec.guardians.length; ++i) {
                if (keccak256(rec.guardians[i]) == gh) revert Errors.InvalidConfig();
            }
            if (!applyChanges) return;
            rec.guardians.push(g);
            _recomputeGuardianSet(account, rec);
        } else if (kind == KIND_REMOVE_GUARDIAN) {
            uint8 idx = uint8(_word(params, 0));
            if (idx >= rec.guardians.length) revert Errors.InvalidConfig();
            uint256 newLen = rec.guardians.length - 1;
            if (newLen == 0 || rec.threshold > newLen || (newLen >= 3 && rec.threshold <= newLen / 2)) {
                revert Errors.InvalidConfig();
            }
            if (!applyChanges) return;
            if (idx != newLen) rec.guardians[idx] = rec.guardians[newLen];
            rec.guardians.pop();
            _recomputeGuardianSet(account, rec);
        } else if (kind == KIND_RAISE_THRESHOLD || kind == KIND_LOWER_THRESHOLD) {
            uint8 t = uint8(_word(params, 0));
            if (kind == KIND_RAISE_THRESHOLD) {
                if (t <= rec.threshold || t > rec.guardians.length) revert Errors.InvalidConfig();
            } else if (t == 0 || t >= rec.threshold || (rec.guardians.length >= 3 && t <= rec.guardians.length / 2)) {
                revert Errors.InvalidConfig();
            }
            if (!applyChanges) return;
            rec.threshold = t;
            _recomputeGuardianSet(account, rec);
        } else if (kind == KIND_TIGHTEN_DELAY || kind == KIND_LOOSEN_DELAY) {
            uint8 p = uint8(_word(params, 0));
            uint48 v = uint48(_word(params, 1));
            _checkTimingBounds(p, v, kind == KIND_TIGHTEN_DELAY, adm.params);
            if (!applyChanges) return;
            if (p == 0) adm.params.adminDelay = v;
            else if (p == 1) adm.params.recoveryDelay = v;
            else if (p == 2) adm.params.recoveryExpiry = v;
            else if (p == 3) adm.params.lockDuration = v;
            else adm.params.lockCooldown = v;
        } else if (kind == KIND_LOWER_HARDCAP || kind == KIND_RAISE_HARDCAP) {
            address asset = address(uint160(_word(params, 0)));
            uint128 perWindow = uint128(_word(params, 1));
            uint128 lifetime = uint128(_word(params, 2));
            uint48 extra = uint48(_word(params, 3));
            (,,,, uint128 nw, uint128 nl, uint128 dtw, uint128 dtl, uint48 maxLife) =
                IAegisCoreBridge(account).govState();
            if (kind == KIND_LOWER_HARDCAP) {
                if (extra > 0x07) revert Errors.InvalidConfig();
                if (asset == address(0)) {
                    if (perWindow > nw || lifetime > nl) revert Errors.InvalidConfig();
                } else {
                    (uint128 cw, uint128 cl, bool conf) = IAegisCoreBridge(account).govGetAssetCap(asset);
                    if (perWindow > (conf ? cw : dtw) || lifetime > (conf ? cl : dtl)) revert Errors.InvalidConfig();
                }
            } else if (extra != 0 && extra < maxLife) {
                revert Errors.InvalidConfig();
            }
            if (applyChanges) {
                IAegisCoreBridge(account).govApply(
                    2,
                    bytes32(uint256(uint160(asset))),
                    bytes32(uint256(kind == KIND_LOWER_HARDCAP ? 1 : 0)),
                    abi.encode(perWindow, lifetime, kind == KIND_RAISE_HARDCAP ? extra : 0, uint8(extra))
                );
            }
        } else if (kind == KIND_ALLOW_WILDCARD) {
            uint8 val = (_word(params, 0) != 0 ? 1 : 0) | (_word(params, 1) != 0 ? 2 : 0);
            if (applyChanges) IAegisCoreBridge(account).govApply(2, bytes32(0), bytes32(uint256(2)), abi.encode(val));
        } else if (kind == KIND_ALLOW_SENSITIVE) {
            uint8 val = _word(params, 0) != 0 ? 1 : 0;
            if (applyChanges) IAegisCoreBridge(account).govApply(2, bytes32(0), bytes32(uint256(3)), abi.encode(val));
        } else if (kind == KIND_WITHDRAW_DEPOSIT) {
            address to = address(uint160(_word(params, 0)));
            uint256 amount = _word(params, 1);
            if (to == address(0) || amount == 0) revert Errors.InvalidConfig();
            if (applyChanges) {
                IAegisCoreBridge(account).govApply(3, bytes32(uint256(uint160(to))), bytes32(amount), "");
            }
        }
    }

    function _checkTimingBounds(uint8 p, uint48 v, bool tighten, AegisStorage.AdminParams storage ap) private view {
        if (p == 0) {
            if (v < MIN_ADMIN_DELAY) revert Errors.DelayBelowFloor();
            if (tighten ? v <= ap.adminDelay : v >= ap.adminDelay) revert Errors.InvalidConfig();
        } else if (p == 1) {
            if (v < MIN_ADMIN_DELAY) revert Errors.DelayBelowFloor();
            if (tighten ? v <= ap.recoveryDelay : v >= ap.recoveryDelay) revert Errors.InvalidConfig();
        } else if (p == 2) {
            if (v < 1 hours) revert Errors.DelayBelowFloor();
            if (tighten ? v >= ap.recoveryExpiry : v <= ap.recoveryExpiry) revert Errors.InvalidConfig();
        } else if (p == 3) {
            if (v < 1 hours) revert Errors.DelayBelowFloor();
            if (tighten ? v >= ap.lockDuration : v <= ap.lockDuration) revert Errors.InvalidConfig();
        } else if (p == 4) {
            if (v < ap.lockDuration) revert Errors.DelayBelowFloor();
            if (tighten ? v <= ap.lockCooldown : v >= ap.lockCooldown) revert Errors.InvalidConfig();
        } else {
            revert Errors.InvalidConfig();
        }
    }

    function _recomputeGuardianSet(address account, AegisStorage.RecoveryState storage rec) private {
        rec.guardianSetHash = keccak256(abi.encode(rec.guardians, rec.threshold));
        if (rec.pending.exists) {
            uint64 oldNonce = rec.recoveryNonce++;
            delete rec.pending;
            IAegisCoreBridge(account).govEmit(
                Events.RecoveryCancelled.selector, bytes32(uint256(oldNonce)), 0, 2, abi.encode(uint8(2))
            );
        }
        IAegisCoreBridge(account).govEmit(
            Events.GuardianSetChanged.selector,
            rec.guardianSetHash,
            0,
            2,
            abi.encode(rec.threshold, uint8(rec.guardians.length))
        );
    }

    function _countValidApprovals(AegisStorage.RecoveryState storage rec, bytes32 digest, bytes[] calldata sigs)
        private
        view
        returns (uint8 valid)
    {
        uint256 gLen = rec.guardians.length;
        uint256 prevId = 0;
        for (uint256 i = 0; i < sigs.length; ++i) {
            bytes calldata item = sigs[i];
            if (item.length < 2) continue;
            uint8 gid = uint8(item[0]);
            if (gid >= gLen) revert Errors.InvalidConfig();
            if (i > 0 && gid <= prevId) revert Errors.InvalidConfig();
            prevId = gid;
            if (SignerLib.verify(rec.guardians[gid], digest, item[1:], SignerLib.Context.EXECUTION)) valid++;
        }
    }

    function _countValidApprovalsMem(AegisStorage.RecoveryState storage rec, bytes32 digest, bytes[] memory sigs)
        private
        view
        returns (uint8 valid)
    {
        uint256 gLen = rec.guardians.length;
        uint256 prevId = 0;
        for (uint256 i = 0; i < sigs.length; ++i) {
            bytes memory item = sigs[i];
            if (item.length < 2) continue;
            uint8 gid = uint8(item[0]);
            if (gid >= gLen) revert Errors.InvalidConfig();
            if (i > 0 && gid <= prevId) revert Errors.InvalidConfig();
            prevId = gid;
            bytes memory raw = new bytes(item.length - 1);
            for (uint256 k = 0; k < raw.length; ++k) raw[k] = item[k + 1];
            if (SignerLib.verify(rec.guardians[gid], digest, raw, SignerLib.Context.EXECUTION)) valid++;
        }
    }

    function _toTypedDataHash(bytes32 domainSeparator, bytes32 structHash) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, hex"1901")
            mstore(add(ptr, 2), domainSeparator)
            mstore(add(ptr, 34), structHash)
            digest := keccak256(ptr, 66)
        }
    }
}
