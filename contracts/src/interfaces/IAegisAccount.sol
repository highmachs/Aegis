// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";

struct ArgConstraint {
    uint8 index;
    uint8 op;
    bytes32 operand;
    bytes32 operand2;
}

struct Rule {
    address target;
    bytes4 selector;
    uint128 maxValue;
    uint16 flags;
    uint8 words;
    uint8 outflowKind;
    uint8 amountArg;
    ArgConstraint[] args;
}

struct Call {
    address target;
    uint256 value;
    bytes data;
}

struct CallAuth {
    Rule rule;
    bytes32[] proof;
    bytes32[][] argSetProofs;
}

struct SessionExec {
    uint184 sessionId;
    Call[] calls;
    CallAuth[] auths;
}

struct TokenBudget {
    address token;
    uint128 perWindow;
    uint128 lifetime;
}

struct SessionConfig {
    bytes signer;
    bytes32 policyRoot;
    bytes32 merkleRoot;
    uint16 ruleCount;
    uint8 policyVersion;
    uint48 validAfter;
    uint48 validUntil;
    uint32 callLimit;
    uint8 maxStrikes;
    uint8 flags;
    uint32 windowSeconds;
    uint128 nativePerWindow;
    uint128 nativeLifetime;
    uint128 maxOpCost;
    TokenBudget[] tokenBudgets;
    address[] watchedAssets;
    bytes32 signScopeDomain;
    bytes32 salt;
    bytes policyBlob;
}

struct RecoveryRequest {
    bytes newOwner;
    uint64 recoveryNonce;
    bytes32 guardianSetHash;
    uint48 deadline;
}

struct InitConfig {
    bytes ownerSigner;
    bytes[] guardians;
    uint8 guardianThreshold;
    uint48 adminDelay;
    uint48 recoveryDelay;
    uint48 recoveryExpiry;
    uint48 lockDuration;
    uint48 lockCooldown;
    uint48 maxSessionLifetime;
    uint32 accountWindowSeconds;
    uint128 nativePerWindowCap;
    uint128 nativeLifetimeCap;
    uint128 defaultTokenPerWindowCap;
    uint128 defaultTokenLifetimeCap;
    bool allowWildcardTarget;
    bool allowWildcardSelector;
    bool allowSensitive;
    uint8 mode;
}

interface IAegisAccount {
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData);
    function execute(bytes32 mode, bytes calldata executionData) external payable;
    function executeSession(SessionExec calldata exec) external;
    function createSession(SessionConfig calldata cfg) external returns (uint184 sessionId);
    function revokeSession(uint184 id) external;
    function revokeAllSessions() external;
    function queueAdmin(uint8 kind, bytes calldata params) external returns (bytes32 opId);
    function executeAdmin(bytes32 opId, bytes calldata params) external;
    function cancelAdmin(bytes32 opId) external;
    function cancelAdminByGuardians(bytes32 opId, bytes[] calldata sigs) external;
    function lock() external;
    function unlock(bytes[] calldata sigs) external;
    function initiateRecovery(RecoveryRequest calldata r, bytes[] calldata sigs) external;
    function executeRecovery() external;
    function cancelRecovery() external;
    function cancelRecoverySigs(bytes[] calldata sigs) external;
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4);
    function initialize(InitConfig calldata cfg, bytes calldata eoaSig) external;
}
