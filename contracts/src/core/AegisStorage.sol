// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

/// @notice ERC-7201 namespaced storage layout for AegisAccount (Mode A & Mode B).
library AegisStorage {
    // keccak256(abi.encode(uint256(keccak256("aegis.core.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant CORE_SLOT =
        0x34a26952408729403c4e24eb7bd12369c32145966789151aa187d8a324505000;
    // keccak256(abi.encode(uint256(keccak256("aegis.sessions.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant SESSIONS_SLOT =
        0x798f888565d75c15f52b976b7f03923479a5b62b90c6404a4221265fb8cb0c00;
    // keccak256(abi.encode(uint256(keccak256("aegis.admin.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant ADMIN_SLOT =
        0x9d99326133a69128d182ef28d88a8cc8b5f5c6443d32477d9e4a1f865d4f6a00;
    // keccak256(abi.encode(uint256(keccak256("aegis.recovery.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant RECOVERY_SLOT =
        0x5a7f910ef028f7c3b208f71892e954f6f1b43b15466d02581d07a495674e8c00;
    // keccak256(abi.encode(uint256(keccak256("aegis.budget.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant BUDGET_SLOT =
        0x038b7d42e235c048cf3bbdf1f36765d038bd87e919a07b292cf24171cd426800;

    uint8 internal constant LAYOUT_VERSION = 1;

    uint8 internal constant STATUS_NONE = 0;
    uint8 internal constant STATUS_ACTIVE = 1;
    uint8 internal constant STATUS_REVOKED = 2;
    uint8 internal constant STATUS_SUSPENDED = 3;

    struct CoreState {
        bytes ownerSigner;
        uint64 ownerEpoch;
        uint64 sessionEpoch;
        uint64 adminEpoch;
        uint48 lockedUntil;
        uint8 mode;
        uint8 layoutVersion;
        bool initialized;
        address factory;
        mapping(uint8 => address) engines;
    }

    struct SessionHot {
        // Slot 1 (32 bytes)
        uint8 status;
        uint8 maxStrikes;
        uint8 strikes;
        uint8 flags;
        uint64 epoch;
        uint48 validAfter;
        uint48 validUntil;
        uint32 callLimit;
        uint32 callsUsed;
        // Slot 2 (32 bytes)
        bytes32 merkleRoot;
    }

    struct TokenBudgetState {
        uint128 perWindow;
        uint128 lifetime;
        uint128 windowSpent;
        uint128 lifetimeSpent;
        uint64 windowIndex;
        bool allowed;
    }

    struct SessionData {
        SessionHot hot;
        bytes32 policyRoot;
        bytes signer;
        uint48 anchor;
        uint32 windowSeconds;
        uint128 maxOpCost;
        bytes32 signScopeDomain;
        address[] watchedAssets;
    }

    struct SessionsState {
        mapping(uint184 => SessionData) sessions;
        mapping(uint184 => mapping(address => TokenBudgetState)) tokenBudgets;
        uint32 activeSessionCount;
    }

    struct QueuedOp {
        bytes32 paramsHash;
        uint48 readyAt;
        uint48 expiresAt;
        uint64 epoch;
        uint8 kind;
        bool cancelled;
        bool executed;
    }

    struct AdminParams {
        uint48 adminDelay;
        uint48 recoveryDelay;
        uint48 recoveryExpiry;
        uint48 lockDuration;
        uint48 lockCooldown;
    }

    struct AssetCap {
        uint128 perWindow;
        uint128 lifetimePerSession;
        bool configured;
    }

    struct HardCaps {
        uint128 nativePerWindow;
        uint128 nativeLifetimePerSession;
        uint128 defaultTokenPerWindow;
        uint128 defaultTokenLifetimePerSession;
        uint48 maxSessionLifetime;
        bool allowWildcardTarget;
        bool allowWildcardSelector;
        bool allowSensitive;
        bool slidingWindow;
        mapping(address => AssetCap) assetCaps;
    }

    struct AdminState {
        uint64 adminNonce;
        mapping(bytes32 => QueuedOp) queue;
        AdminParams params;
        HardCaps hardCaps;
    }

    struct PendingRecovery {
        bytes32 newOwnerHash;
        bytes newOwner;
        uint48 executeAfter;
        uint48 expiresAt;
        uint8 approvals;
        bool exists;
    }

    struct RecoveryState {
        bytes[] guardians;
        uint8 threshold;
        bytes32 guardianSetHash;
        uint64 recoveryNonce;
        PendingRecovery pending;
        mapping(bytes32 => uint48) lastLockBy;
    }

    struct WindowCounter {
        uint128 spent;
        uint64 windowIndex;
    }

    struct BudgetState {
        uint48 anchor;
        uint32 windowSeconds;
        mapping(address => WindowCounter) accountWindow;
    }

    function core() internal pure returns (CoreState storage s) {
        bytes32 slot = CORE_SLOT;
        assembly {
            s.slot := slot
        }
    }

    function sessions() internal pure returns (SessionsState storage s) {
        bytes32 slot = SESSIONS_SLOT;
        assembly {
            s.slot := slot
        }
    }

    function admin() internal pure returns (AdminState storage s) {
        bytes32 slot = ADMIN_SLOT;
        assembly {
            s.slot := slot
        }
    }

    function recovery() internal pure returns (RecoveryState storage s) {
        bytes32 slot = RECOVERY_SLOT;
        assembly {
            s.slot := slot
        }
    }

    function budget() internal pure returns (BudgetState storage s) {
        bytes32 slot = BUDGET_SLOT;
        assembly {
            s.slot := slot
        }
    }
}
