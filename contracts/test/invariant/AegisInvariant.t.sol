// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {StdInvariant} from "forge-std/StdInvariant.sol";
import {AegisBaseTest} from "../AegisBaseTest.sol";
import {AegisGovernance} from "../../src/core/AegisGovernance.sol";
import {AegisStorage} from "../../src/core/AegisStorage.sol";
import {AegisHandler} from "./handlers/AegisHandler.sol";

/// @notice Stateful invariant properties mapping PRD INV-* IDs across Foundry, Echidna & Medusa (PRD 11.3, 12.3).
contract AegisInvariantTest is StdInvariant, AegisBaseTest {
    AegisHandler internal handler;

    function setUp() public override {
        super.setUp();
        handler = new AegisHandler(ep, account, tokenA, tokenC, sink, ownerPk, sessionPk, g1Pk, g2Pk);
        targetContract(address(handler));
    }

    /// @dev INV-AUTH-1: Every sink record corresponds to an authorized op execution.
    function invariant_AUTH_1_CallProvenance() public view {
        assertEq(sink.count(), handler.ghostAuthorizedSinkCalls());
    }

    /// @dev INV-AUTH-5 / INV-ROT-3: Revoked or stale-epoch sessions never execute.
    function invariant_AUTH_5_ROT_3_RevocationAndEpoch() public view {
        assertFalse(handler.ghostStaleSessionExecuted());
    }

    /// @dev INV-AUTH-6: Locked state blocks owner, session, and admin execution.
    function invariant_AUTH_6_LockSupremacy() public view {
        assertFalse(handler.ghostExecutedWhileLocked());
    }

    /// @dev INV-AUTH-9: Soft-failed session ops move zero funds and change only strikes.
    function invariant_AUTH_9_SoftFailPurity() public view {
        assertFalse(handler.ghostSoftFailMutatedSink());
    }

    /// @dev INV-ADM-1 / INV-ADM-3 / INV-ADM-7: Delayed execution, replay, and epoch fencing.
    function invariant_ADM_1_3_7_AdminFencing() public view {
        assertFalse(handler.ghostEarlyAdminExec());
    }

    /// @dev INV-ADM-4: adminDelay >= MIN_ADMIN_DELAY & recoveryDelay >= MIN_ADMIN_DELAY.
    function invariant_ADM_4_DelayFloors() public view {
        assertFalse(handler.ghostDelayBelowFloor());
        AegisStorage.AdminParams memory ap = AegisGovernance(payable(address(account))).getAdminParams();
        assertGe(ap.adminDelay, 12 hours);
        assertGe(ap.recoveryDelay, 12 hours);
    }

    /// @dev INV-REC-9 / INV-ROT-2 / INV-NONCE-4: Epochs & nonces strictly monotonic; lock persists across locked recovery.
    function invariant_REC_9_ROT_2_NONCE_4_MonotonicityAndLockPersistence() public view {
        assertFalse(handler.ghostEpochDecreased());
        assertFalse(handler.ghostRecoveryInitiatedViolation());
    }

    /// @dev INV-SPEND-3: Total sink ETH received stays <= owner + active session allowances.
    function invariant_SPEND_3_AccountSolvency() public view {
        assertLe(sink.totalEth(), 20 ether);
    }
}
