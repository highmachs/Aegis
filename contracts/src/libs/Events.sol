// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

library Events {
    event AccountInitialized(bytes32 indexed configHash, bytes ownerSigner, uint8 mode, uint8 layoutVersion);
    event OwnerExecuted(bytes32 indexed userOpHash, bytes32 callsHash, uint32 callCount);
    event SessionCreated(
        uint184 indexed sessionId,
        bytes32 indexed signerHash,
        bytes32 policyRoot,
        uint48 validAfter,
        uint48 validUntil,
        uint64 sessionEpoch,
        uint32 callLimit,
        uint8 flags,
        bytes policyBlob
    );
    event SessionRevoked(uint184 indexed sessionId, uint8 by);
    event SessionsInvalidated(uint64 newSessionEpoch, uint8 reason);
    event SessionExecuted(
        uint184 indexed sessionId, bytes32 indexed userOpHash, bytes32 callsHash, uint32 callCount, uint256 nativeSpent
    );
    event BudgetConsumed(
        uint184 indexed sessionId, address indexed asset, uint256 amount, uint64 windowIndex, uint256 windowTotal
    );
    event SessionStrike(uint184 indexed sessionId, uint8 reasonCode, uint8 strikes, bytes32 indexed userOpHash);
    event SessionSuspended(uint184 indexed sessionId);
    event AdminQueued(bytes32 indexed opId, uint8 kind, bytes32 paramsHash, uint48 readyAt, uint48 expiresAt);
    event AdminExecuted(bytes32 indexed opId, uint8 kind, bytes32 paramsHash);
    event AdminCancelled(bytes32 indexed opId, uint8 by);
    event OwnerRotated(
        bytes32 indexed oldSignerHash, bytes32 indexed newSignerHash, uint64 ownerEpoch, uint64 sessionEpoch
    );
    event GuardianSetChanged(bytes32 indexed guardianSetHash, uint8 threshold, uint8 count);
    event Locked(bytes32 indexed guardianHash, uint48 until);
    event Unlocked(uint8 how);
    event RecoveryInitiated(
        uint64 indexed recoveryNonce,
        bytes32 indexed newOwnerHash,
        uint48 executeAfter,
        uint48 expiresAt,
        uint8 approvals,
        bool lockedAtInit
    );
    event RecoveryExecuted(uint64 indexed recoveryNonce, bytes32 indexed newOwnerHash);
    event RecoveryCancelled(uint64 indexed recoveryNonce, uint8 by);
    event RecoveryExpired(uint64 indexed recoveryNonce);
    event HardCapSet(address indexed asset, uint256 perWindow, uint256 lifetime, uint8 flagsChanged);
    event DelegateInitialized(address indexed implementation, bytes32 configHash);
    event DepositWithdrawn(address indexed to, uint256 amount);
    event EthReceived(address indexed sender, uint256 amount);
}
