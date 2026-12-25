// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {CommonBase} from "forge-std/Base.sol";
import {StdUtils} from "forge-std/StdUtils.sol";
import {StdCheats} from "forge-std/StdCheats.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {AegisAccount} from "../../../src/core/AegisAccount.sol";
import {AegisGovernance} from "../../../src/core/AegisGovernance.sol";
import {AegisStorage} from "../../../src/core/AegisStorage.sol";
import {
    ArgConstraint,
    Call,
    CallAuth,
    IAegisAccount,
    RecoveryRequest,
    Rule,
    SessionConfig,
    SessionExec,
    TokenBudget
} from "../../../src/interfaces/IAegisAccount.sol";
import {MerkleLib} from "../../../src/libs/MerkleLib.sol";
import {NonceLib} from "../../../src/libs/NonceLib.sol";
import {PolicyLib} from "../../../src/libs/PolicyLib.sol";
import {RecordingSink, TokenA, TokenC} from "../../mocks/Mocks.sol";

/// @notice Engine-neutral stateful handler for Foundry invariant, Echidna, and Medusa (PRD 12.1).
contract AegisHandler is CommonBase, StdUtils, StdCheats {
    EntryPoint public immutable ep;
    AegisAccount public immutable account;
    TokenA public immutable tokenA;
    TokenC public immutable tokenC;
    RecordingSink public immutable sink;

    uint256 public ownerPk;
    uint256 public sessionPk;
    uint256 public g1Pk;
    uint256 public g2Pk;
    address public ownerAddr;
    address public sessionAddr;
    address public g1;
    address public g2;

    uint184[] public createdSessions;
    mapping(uint184 => bool) public ghostRevoked;
    mapping(uint184 => Rule) public ghostEthRule;
    mapping(uint184 => bytes32[]) public ghostProof;

    bytes32[] public queuedOps;
    mapping(bytes32 => bytes) public queuedParams;
    mapping(bytes32 => uint48) public queuedReadyAt;
    mapping(bytes32 => uint64) public queuedEpoch;
    mapping(bytes32 => bool) public opExecuted;
    mapping(bytes32 => bool) public opCancelled;

    // Ghost metrics for invariants
    uint256 public ghostAuthorizedSinkCalls;
    uint64 public ghostMinOwnerEpoch = 1;
    uint64 public ghostMinSessionEpoch = 1;
    uint64 public ghostMinRecoveryNonce;
    bool public ghostLockedDuringPendingRec;
    bool public ghostRecoveryInitiatedViolation;
    bool public ghostEpochDecreased;
    bool public ghostDelayBelowFloor;
    bool public ghostSoftFailMutatedSink;
    bool public ghostExecutedWhileLocked;
    bool public ghostEarlyAdminExec;
    bool public ghostStaleSessionExecuted;

    bytes32 internal constant ERC7821_BATCH_MODE =
        0x0100000000000000000000000000000000000000000000000000000000000000;

    constructor(
        EntryPoint ep_,
        AegisAccount account_,
        TokenA tokenA_,
        TokenC tokenC_,
        RecordingSink sink_,
        uint256 ownerPk_,
        uint256 sessionPk_,
        uint256 g1Pk_,
        uint256 g2Pk_
    ) {
        ep = ep_;
        account = account_;
        tokenA = tokenA_;
        tokenC = tokenC_;
        sink = sink_;
        ownerPk = ownerPk_;
        sessionPk = sessionPk_;
        g1Pk = g1Pk_;
        g2Pk = g2Pk_;
        ownerAddr = vm.addr(ownerPk_);
        sessionAddr = vm.addr(sessionPk_);
        g1 = vm.addr(g1Pk_);
        g2 = vm.addr(g2Pk_);
    }

    function op_warp(uint32 delta) external {
        uint256 step = bound(delta, 1, 7 days);
        vm.warp(block.timestamp + step);
    }

    function op_ownerExecuteSink(uint256 amtSeed) external {
        uint256 val = bound(amtSeed, 0, 0.2 ether);
        (,,,, uint48 lockedUntil,,,) = account.getCoreState();
        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(sink), value: val, data: abi.encodeCall(sink.record, (amtSeed, ownerAddr))});
        uint256 nonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_OWNER, 0));
        PackedUserOperation memory op = PackedUserOperation({
            sender: address(account),
            nonce: nonce,
            initCode: "",
            callData: abi.encodeCall(IAegisAccount.execute, (ERC7821_BATCH_MODE, abi.encode(calls))),
            accountGasLimits: bytes32((uint256(500_000) << 128) | uint256(500_000)),
            preVerificationGas: 50_000,
            gasFees: bytes32((uint256(1 gwei) << 128) | uint256(2 gwei)),
            paymasterAndData: "",
            signature: ""
        });
        bytes32 h = ep.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerPk, h);
        op.signature = abi.encodePacked(uint8(0x00), r, s, v);

        uint256 beforeCount = sink.count();
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(address(0xBEEF), address(0xBEEF));
        try ep.handleOps(ops, payable(address(0xBEEF))) {} catch {}
        uint256 afterCount = sink.count();
        if (afterCount > beforeCount) {
            ghostAuthorizedSinkCalls += (afterCount - beforeCount);
            if (lockedUntil > block.timestamp) ghostExecutedWhileLocked = true;
        }
        _checkMonotonicity();
    }

    function op_createSession(uint32 lifetimeSeed) external {
        uint48 life = uint48(bound(lifetimeSeed, 600, 10 days));
        Rule memory r = Rule({
            target: address(sink),
            selector: bytes4(0),
            maxValue: 0.5 ether,
            flags: PolicyLib.FLAG_ETH_TRANSFER,
            words: 0,
            outflowKind: 0,
            amountArg: 0,
            args: new ArgConstraint[](0)
        });
        bytes32 ahHash = keccak256(abi.encode(new bytes32[](0)));
        bytes32 rHash = keccak256(
            abi.encode(PolicyLib.RULE_TYPEHASH, r.target, r.selector, r.maxValue, r.flags, r.words, r.outflowKind, r.amountArg, ahHash)
        );
        bytes32 mRoot = keccak256(bytes.concat(rHash));
        bytes32 pRoot = keccak256(abi.encode(MerkleLib.POLICY_DOMAIN, mRoot, uint256(1), uint8(1)));

        SessionConfig memory sc = SessionConfig({
            signer: abi.encodePacked(sessionAddr),
            policyRoot: pRoot,
            merkleRoot: mRoot,
            ruleCount: 1,
            policyVersion: 1,
            validAfter: uint48(block.timestamp),
            validUntil: uint48(block.timestamp) + life,
            callLimit: 10,
            maxStrikes: 3,
            flags: 0,
            windowSeconds: 1 hours,
            nativePerWindow: 1 ether,
            nativeLifetime: 3 ether,
            maxOpCost: 0.5 ether,
            tokenBudgets: new TokenBudget[](0),
            watchedAssets: new address[](0),
            signScopeDomain: 0,
            salt: keccak256(abi.encode(createdSessions.length, block.timestamp, lifetimeSeed)),
            policyBlob: ""
        });
        vm.prank(address(account));
        try account.createSession(sc) returns (uint184 sid) {
            createdSessions.push(sid);
            ghostEthRule[sid] = r;
            ghostProof[sid] = new bytes32[](0);
        } catch {}
        _checkMonotonicity();
    }

    function op_sessionExec(uint256 idxSeed, uint256 valSeed) external {
        if (createdSessions.length == 0) return;
        uint184 sid = createdSessions[idxSeed % createdSessions.length];
        uint256 val = bound(valSeed, 0, 1.5 ether);

        (, , uint64 curEpoch, , uint48 lockedUntil, , , ) = account.getCoreState();
        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        uint8 prevStrikes = hot.strikes;

        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(sink), value: val, data: ""});
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: ghostEthRule[sid], proof: ghostProof[sid], argSetProofs: new bytes32[][](0)});

        uint256 nonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sid));
        PackedUserOperation memory op = PackedUserOperation({
            sender: address(account),
            nonce: nonce,
            initCode: "",
            callData: abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sid, calls, auths))),
            accountGasLimits: bytes32((uint256(500_000) << 128) | uint256(500_000)),
            preVerificationGas: 50_000,
            gasFees: bytes32((uint256(1 gwei) << 128) | uint256(2 gwei)),
            paymasterAndData: "",
            signature: ""
        });
        bytes32 h = ep.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sessionPk, h);
        op.signature = abi.encodePacked(uint8(0x01), abi.encode(sid, abi.encodePacked(r, s, v)));

        uint256 beforeCount = sink.count();
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(address(0xBEEF), address(0xBEEF));
        try ep.handleOps(ops, payable(address(0xBEEF))) {} catch {}
        uint256 afterCount = sink.count();
        (AegisStorage.SessionHot memory hotAfter,) = account.getSession(sid);

        if (afterCount > beforeCount) {
            ghostAuthorizedSinkCalls += (afterCount - beforeCount);
            if (lockedUntil > block.timestamp) ghostExecutedWhileLocked = true;
            if (hot.epoch != curEpoch || ghostRevoked[sid]) ghostStaleSessionExecuted = true;
        } else if (hotAfter.strikes > prevStrikes) {
            if (afterCount != beforeCount) ghostSoftFailMutatedSink = true;
        }
        _checkMonotonicity();
    }

    function op_revokeSession(uint256 idxSeed) external {
        if (createdSessions.length == 0) return;
        uint184 sid = createdSessions[idxSeed % createdSessions.length];
        vm.prank(address(account));
        try account.revokeSession(sid) {
            ghostRevoked[sid] = true;
        } catch {}
    }

    function op_guardianLock(bool useFirst) external {
        vm.prank(useFirst ? g1 : g2);
        try AegisGovernance(payable(address(account))).lock() {} catch {}
    }

    function op_queueLowerDelay(uint48 newDelaySeed) external {
        uint48 nd = uint48(bound(newDelaySeed, 24 hours, 72 hours));
        bytes memory p = abi.encode(uint8(0), nd);
        vm.prank(address(account));
        try AegisGovernance(payable(address(account))).queueAdmin(6, p) returns (bytes32 opId) {
            AegisStorage.AdminParams memory ap = AegisGovernance(payable(address(account))).getAdminParams();
            queuedOps.push(opId);
            queuedParams[opId] = p;
            queuedReadyAt[opId] = uint48(block.timestamp) + ap.adminDelay;
            (, , , uint64 ae,,,,) = account.getCoreState();
            queuedEpoch[opId] = ae;
        } catch {}
        _checkMonotonicity();
    }

    function op_executeAdmin(uint256 idxSeed) external {
        if (queuedOps.length == 0) return;
        bytes32 opId = queuedOps[idxSeed % queuedOps.length];
        (,,, uint64 ae, uint48 lockedUntil,,,) = account.getCoreState();
        try AegisGovernance(payable(address(account))).executeAdmin(opId, queuedParams[opId]) {
            if (block.timestamp < queuedReadyAt[opId] || opExecuted[opId] || opCancelled[opId]) {
                ghostEarlyAdminExec = true;
            }
            if (lockedUntil > block.timestamp || queuedEpoch[opId] != ae) ghostEarlyAdminExec = true;
            opExecuted[opId] = true;
        } catch {}
        _checkMonotonicity();
    }

    function op_initiateRecovery() external {
        (, bytes32 gsh, uint64 rn, bool pe,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        if (pe) return;
        address newOwner = ownerAddr; // toggle or fresh deterministic key
        uint256 nextPk = ownerPk == 0xA11CE ? 0xA11CF : 0xA11CE;
        newOwner = vm.addr(nextPk);
        uint48 dl = uint48(block.timestamp + 1 days);
        bytes32 d = keccak256(
            abi.encodePacked(
                "\x19\x01",
                account.domainSeparator(),
                keccak256(
                    abi.encode(
                        keccak256("RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"),
                        keccak256(abi.encodePacked(newOwner)),
                        rn,
                        gsh,
                        dl
                    )
                )
            )
        );
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(g1Pk, d);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(g2Pk, d);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(uint8(0), r1, s1, v1);
        sigs[1] = abi.encodePacked(uint8(1), r2, s2, v2);
        (,,,, uint48 lu,,,) = account.getCoreState();
        try AegisGovernance(payable(address(account))).initiateRecovery(
            RecoveryRequest(abi.encodePacked(newOwner), rn, gsh, dl), sigs
        ) {
            ghostLockedDuringPendingRec = lu > block.timestamp;
        } catch {}
        _checkMonotonicity();
    }

    function op_executeRecovery() external {
        uint256 nextPk = ownerPk == 0xA11CE ? 0xA11CF : 0xA11CE;
        try AegisGovernance(payable(address(account))).executeRecovery() {
            (bytes memory o,,,,,,,) = account.getCoreState();
            if (keccak256(o) == keccak256(abi.encodePacked(vm.addr(nextPk)))) {
                ownerPk = nextPk;
                ownerAddr = vm.addr(nextPk);
                ghostLockedDuringPendingRec = false;
            }
        } catch {}
        _checkMonotonicity();
    }

    function op_cancelRecovery() external {
        vm.prank(address(account));
        try AegisGovernance(payable(address(account))).cancelRecovery() {
            ghostLockedDuringPendingRec = false;
        } catch {}
        _checkMonotonicity();
    }

    function _checkMonotonicity() private {
        (, uint64 oe, uint64 se, , uint48 lu,,,) = account.getCoreState();
        (, , uint64 rn, bool pe, , uint48 exp, ) = AegisGovernance(payable(address(account))).getRecoveryState();
        if (oe < ghostMinOwnerEpoch || se < ghostMinSessionEpoch || rn < ghostMinRecoveryNonce) {
            ghostEpochDecreased = true;
        }
        ghostMinOwnerEpoch = oe;
        ghostMinSessionEpoch = se;
        ghostMinRecoveryNonce = rn;
        if (!pe) ghostLockedDuringPendingRec = false;
        if (pe && block.timestamp <= exp && ghostLockedDuringPendingRec && lu <= block.timestamp) {
            ghostRecoveryInitiatedViolation = true;
        }
        AegisStorage.AdminParams memory ap = AegisGovernance(payable(address(account))).getAdminParams();
        if (ap.adminDelay < 24 hours || ap.recoveryDelay < 24 hours) {
            ghostDelayBelowFloor = true;
        }
    }
}
