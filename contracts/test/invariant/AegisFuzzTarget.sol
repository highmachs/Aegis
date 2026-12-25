// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {CommonBase} from "forge-std/Base.sol";
import {StdCheats} from "forge-std/StdCheats.sol";
import {StdUtils} from "forge-std/StdUtils.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {Deploy, DeployBase} from "../../script/Deploy.s.sol";
import {AegisAccount} from "../../src/core/AegisAccount.sol";
import {AegisFactory} from "../../src/core/AegisFactory.sol";
import {AegisGovernance} from "../../src/core/AegisGovernance.sol";
import {AegisStorage} from "../../src/core/AegisStorage.sol";
import {InitConfig} from "../../src/interfaces/IAegisAccount.sol";
import {RecordingSink, TokenA, TokenC} from "../mocks/Mocks.sol";
import {AegisHandler} from "./handlers/AegisHandler.sol";

/// @notice Constructor-initialized fuzz target exposing handler actions and boolean properties for Medusa & Echidna.
contract AegisFuzzTarget is CommonBase, StdUtils, StdCheats {
    bool public constant IS_TEST = true;
    EntryPoint public immutable ep;
    AegisAccount public immutable account;
    TokenA public immutable tokenA;
    TokenC public immutable tokenC;
    RecordingSink public immutable sink;
    AegisHandler public immutable handler;

    constructor() {
        uint256 ownerPk = 0xA11CE;
        uint256 sessionPk = 0xB0B;
        uint256 g1Pk = 0x101;
        uint256 g2Pk = 0x102;
        uint256 g3Pk = 0x103;
        address ownerAddr = vm.addr(ownerPk);
        address g1 = vm.addr(g1Pk);
        address g2 = vm.addr(g2Pk);
        address g3 = vm.addr(g3Pk);

        ep = new EntryPoint();
        Deploy dScript = new Deploy();
        DeployBase.Deployment memory dep = dScript.deployWithEntryPoint(address(ep));
        tokenA = new TokenA();
        tokenC = new TokenC();
        sink = new RecordingSink();

        bytes[] memory guardians = new bytes[](3);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        guardians[2] = abi.encodePacked(g3);

        InitConfig memory cfg = InitConfig({
            ownerSigner: abi.encodePacked(ownerAddr),
            guardians: guardians,
            guardianThreshold: 2,
            adminDelay: 48 hours,
            recoveryDelay: 72 hours,
            recoveryExpiry: 14 days,
            lockDuration: 7 days,
            lockCooldown: 14 days,
            maxSessionLifetime: 30 days,
            accountWindowSeconds: 1 days,
            nativePerWindowCap: 5 ether,
            nativeLifetimeCap: 20 ether,
            defaultTokenPerWindowCap: 50_000e6,
            defaultTokenLifetimeCap: 200_000e6,
            allowWildcardTarget: false,
            allowWildcardSelector: false,
            allowSensitive: false,
            mode: 1
        });
        address acctAddr = AegisFactory(dep.factory).createAccount(cfg, bytes32(uint256(1)));
        account = AegisAccount(payable(acctAddr));

        vm.deal(address(this), 100 ether);
        vm.deal(acctAddr, 20 ether);
        ep.depositTo{value: 5 ether}(acctAddr);
        tokenA.mint(acctAddr, 100_000e6);
        tokenC.mint(acctAddr, 10_000e6);

        handler = new AegisHandler(ep, account, tokenA, tokenC, sink, ownerPk, sessionPk, g1Pk, g2Pk);
    }

    function op_warp(uint32 delta) external { handler.op_warp(delta); }
    function op_ownerExecuteSink(uint256 amtSeed) external { handler.op_ownerExecuteSink(amtSeed); }
    function op_createSession(uint32 lifetimeSeed) external { handler.op_createSession(lifetimeSeed); }
    function op_sessionExec(uint256 idxSeed, uint256 valSeed) external { handler.op_sessionExec(idxSeed, valSeed); }
    function op_revokeSession(uint256 idxSeed) external { handler.op_revokeSession(idxSeed); }
    function op_guardianLock(bool useFirst) external { handler.op_guardianLock(useFirst); }
    function op_queueLowerDelay(uint48 newDelaySeed) external { handler.op_queueLowerDelay(newDelaySeed); }
    function op_executeAdmin(uint256 idxSeed) external { handler.op_executeAdmin(idxSeed); }
    function op_initiateRecovery() external { handler.op_initiateRecovery(); }
    function op_executeRecovery() external { handler.op_executeRecovery(); }
    function op_cancelRecovery() external { handler.op_cancelRecovery(); }

    function property_AUTH_1_CallProvenance() public view returns (bool) {
        return sink.count() == handler.ghostAuthorizedSinkCalls();
    }

    function property_AUTH_5_ROT_3_RevocationAndEpoch() public view returns (bool) {
        return !handler.ghostStaleSessionExecuted();
    }

    function property_AUTH_6_LockSupremacy() public view returns (bool) {
        return !handler.ghostExecutedWhileLocked();
    }

    function property_AUTH_9_SoftFailPurity() public view returns (bool) {
        return !handler.ghostSoftFailMutatedSink();
    }

    function property_ADM_1_3_7_AdminFencing() public view returns (bool) {
        return !handler.ghostEarlyAdminExec();
    }

    function property_ADM_4_DelayFloors() public view returns (bool) {
        AegisStorage.AdminParams memory ap = AegisGovernance(payable(address(account))).getAdminParams();
        return !handler.ghostDelayBelowFloor() && ap.adminDelay >= 12 hours && ap.recoveryDelay >= 12 hours;
    }

    function property_REC_9_ROT_2_NONCE_4_MonotonicityAndLockPersistence() public view returns (bool) {
        return !handler.ghostEpochDecreased() && !handler.ghostRecoveryInitiatedViolation();
    }

    function property_SPEND_3_AccountSolvency() public view returns (bool) {
        return sink.totalEth() <= 20 ether;
    }
}
