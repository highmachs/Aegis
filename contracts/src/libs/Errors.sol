// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

library Errors {
    // Shared 1-byte deny/revert reason registry (PRD 7.4)
    uint8 internal constant CODE_LOCKED = 0x01;
    uint8 internal constant CODE_SESSION_NOT_ACTIVE = 0x02;
    uint8 internal constant CODE_EPOCH_MISMATCH = 0x03;
    uint8 internal constant CODE_OUTSIDE_TIME_WINDOW = 0x04;
    uint8 internal constant CODE_CALL_LIMIT_EXCEEDED = 0x05;
    uint8 internal constant CODE_STRIKES_EXCEEDED = 0x06;

    uint8 internal constant CODE_BAD_PROOF = 0x10;
    uint8 internal constant CODE_TARGET_MISMATCH = 0x11;
    uint8 internal constant CODE_SELECTOR_MISMATCH = 0x12;
    uint8 internal constant CODE_VALUE_EXCEEDS_RULE = 0x13;
    uint8 internal constant CODE_CALLDATA_LENGTH_MISMATCH = 0x14;
    uint8 internal constant CODE_ARG_CONSTRAINT_FAILED = 0x15;
    uint8 internal constant CODE_HARD_FLOOR_VIOLATION = 0x16;
    uint8 internal constant CODE_SENSITIVE_SELECTOR = 0x17;
    uint8 internal constant CODE_UNKNOWN_FLAG_OR_OP = 0x18;

    uint8 internal constant CODE_NATIVE_BUDGET_EXCEEDED = 0x20;
    uint8 internal constant CODE_TOKEN_BUDGET_EXCEEDED = 0x21;
    uint8 internal constant CODE_ACCOUNT_HARD_CAP_EXCEEDED = 0x22;

    uint8 internal constant CODE_POST_CONDITION_VIOLATED = 0x30;
    uint8 internal constant CODE_REENTRANT_ENTRY = 0x31;

    error AegisDeny(uint8 code);

    error NotEntryPoint();
    error NotSelf();
    error NotFactory();
    error AlreadyInitialized();
    error NotInitialized();
    error BadInitSignature();
    error LayoutVersionMismatch();
    error InvalidConfig();
    error UnsupportedExecutionMode();
    error CallFailed(uint256 index, bytes reason);
    error BatchTooLarge();
    error SessionCollision();
    error MaxActiveSessions();
    error TooEarly();
    error Expired();
    error AlreadyLocked();
    error Cooldown();
    error NotGuardian();
    error InsufficientApprovals();
    error NoPendingRecovery();
    error NoChange();
    error GuardianSetMismatch();
    error NotReady();
    error AlreadyCancelled();
    error AlreadyExecuted();
    error ParamsMismatch();
    error DelayBelowFloor();
    error EngineNotConfigured();
}
