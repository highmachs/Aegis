// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {ERC7739Utils} from "@openzeppelin/contracts/utils/cryptography/draft-ERC7739Utils.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {AegisBaseTest} from "../AegisBaseTest.sol";
import {AegisAccount} from "../../src/core/AegisAccount.sol";
import {AegisGovernance} from "../../src/core/AegisGovernance.sol";
import {AegisStorage} from "../../src/core/AegisStorage.sol";
import {MockEntryPointNoGuard} from "../mocks/Mocks.sol";
import {
    ArgConstraint,
    Call,
    CallAuth,
    IAegisAccount,
    InitConfig,
    RecoveryRequest,
    Rule,
    SessionConfig,
    SessionExec,
    TokenBudget
} from "../../src/interfaces/IAegisAccount.sol";
import {Errors} from "../../src/libs/Errors.sol";
import {Events} from "../../src/libs/Events.sol";
import {NonceLib} from "../../src/libs/NonceLib.sol";
import {PolicyLib} from "../../src/libs/PolicyLib.sol";
import {SessionLib} from "../../src/libs/SessionLib.sol";

contract AdversarialTest is AegisBaseTest {
    using MessageHashUtils for bytes32;

    function test_S01_ApprovalSmuggling() public {
        ArgConstraint[] memory args = new ArgConstraint[](2);
        args[0] = ArgConstraint({index: 0, op: PolicyLib.OP_ADDR_EQ, operand: bytes32(uint256(uint160(address(router)))), operand2: 0});
        args[1] = ArgConstraint({index: 1, op: PolicyLib.OP_LTE, operand: bytes32(uint256(1000e6)), operand2: 0});
        Rule memory r = Rule({
            target: address(tokenA),
            selector: tokenA.approve.selector,
            maxValue: 0,
            flags: PolicyLib.FLAG_ASSET_OUTFLOW,
            words: 2,
            outflowKind: PolicyLib.OUTFLOW_ERC20_APPROVE,
            amountArg: 1,
            args: args
        });
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        TokenBudget[] memory tb = new TokenBudget[](1);
        tb[0] = TokenBudget({token: address(tokenA), perWindow: 1000e6, lifetime: 5000e6});
        address[] memory watched = new address[](1);
        watched[0] = address(tokenA);
        uint184 sid = _createSessionFull(sessionAddr, mRoot, pRoot, 1, 0, 7 days, 20, 3, 0, 0, tb, watched, 0);

        Call[] memory calls = new Call[](1);
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});

        // Step 1: approve(router, 1000e6) succeeds
        calls[0] = Call({target: address(tokenA), value: 0, data: abi.encodeCall(tokenA.approve, (address(router), 1000e6))});
        _execSession(sid, calls, auths, sessionPk);
        assertEq(tokenA.allowance(address(account), address(router)), 1000e6);

        // Step 2: approve(router, 1) same window -> soft-fail TokenBudgetExceeded, strikes = 1
        calls[0] = Call({target: address(tokenA), value: 0, data: abi.encodeCall(tokenA.approve, (address(router), 1))});
        _execSession(sid, calls, auths, sessionPk);
        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        assertEq(hot.strikes, 1);
        assertEq(tokenA.allowance(address(account), address(router)), 1000e6);

        // Step 3 & 4: warp 1 hours (windowSeconds = 1h), approve(router, 1000e6) succeeds
        vm.warp(block.timestamp + 1 hours + 1);
        calls[0] = Call({target: address(tokenA), value: 0, data: abi.encodeCall(tokenA.approve, (address(router), 1000e6))});
        _execSession(sid, calls, auths, sessionPk);

        // Step 5: approve(attacker, 1) -> rejected in validation (full_static)
        calls[0] = Call({target: address(tokenA), value: 0, data: abi.encodeCall(tokenA.approve, (address(0xBAD), 1))});
        uint256 nonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sid));
        PackedUserOperation memory badOp = _signSessionOp(
            _makeOp(address(account), nonce, abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sid, calls, auths)))),
            sid,
            sessionPk
        );
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = badOp;
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));
        assertEq(tokenA.allowance(address(account), address(0xBAD)), 0);
    }

    function test_S02_BatchAccumulation() public {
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
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSessionFull(
            sessionAddr, mRoot, pRoot, 1, 0, 1 days, 20, 3, 1 ether, 2 ether, new TokenBudget[](0), new address[](0), 0
        );
        Call[] memory calls = new Call[](4);
        CallAuth[] memory auths = new CallAuth[](4);
        for (uint256 i = 0; i < 4; ++i) {
            calls[i] = Call({target: address(sink), value: 0.3 ether, data: ""});
            auths[i] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});
        }
        uint256 balBefore = address(account).balance;
        _execSession(sid, calls, auths, sessionPk);
        assertEq(address(account).balance, balBefore);
        assertEq(sink.count(), 0);
        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        assertEq(hot.strikes, 1);
    }

    function test_S03_RevocationRaceInSingleBundle() public {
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
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSimpleSession(sessionAddr, mRoot, pRoot, 1, 0, 1 days);

        // op1: owner revokes session; op2: session op validated before op1 runs, soft-fails cleanly in execution!
        Call[] memory revokeCalls = new Call[](1);
        revokeCalls[0] = Call({target: address(account), value: 0, data: abi.encodeCall(IAegisAccount.revokeSession, (sid))});
        // Owner calls execute directly? Note HF-1 blocks session self-call; owner batch can call self-revoke? Wait: revokeSession is onlySelf!
        // In owner.execute: target.call runs with msg.sender == address(account), so revokeSession IS allowed via owner execute!
        uint256 ownerNonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_OWNER, 0));
        PackedUserOperation memory op1 = _signOwnerOp(
            _makeOp(address(account), ownerNonce, abi.encodeCall(IAegisAccount.execute, (ERC7821_BATCH_MODE, abi.encode(revokeCalls)))),
            ownerPk
        );

        Call[] memory sCalls = new Call[](1);
        sCalls[0] = Call({target: address(sink), value: 0.1 ether, data: ""});
        CallAuth[] memory sAuths = new CallAuth[](1);
        sAuths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});
        uint256 sessNonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sid));
        PackedUserOperation memory op2 = _signSessionOp(
            _makeOp(address(account), sessNonce, abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sid, sCalls, sAuths)))),
            sid,
            sessionPk
        );

        PackedUserOperation[] memory bundle = new PackedUserOperation[](2);
        bundle[0] = op1;
        bundle[1] = op2;
        vm.prank(beneficiary, beneficiary);
        ep.handleOps(bundle, payable(beneficiary));

        assertEq(sink.count(), 0);
        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        assertEq(hot.status, AegisStorage.STATUS_REVOKED);
    }

    function test_S04_OwnerKeyTheftTimeline() public {
        address attackerKey = vm.addr(0xBAD);
        bytes memory rotParams = abi.encode(abi.encodePacked(attackerKey));
        vm.prank(address(account));
        bytes32 opId = AegisGovernance(payable(address(account))).queueAdmin(0, rotParams);

        vm.warp(block.timestamp + 1 hours);
        vm.prank(g1);
        AegisGovernance(payable(address(account))).lock();

        // Owner op reverts Locked during execution
        vm.warp(block.timestamp + 1 hours);
        vm.prank(address(ep));
        vm.expectRevert(abi.encodeWithSelector(Errors.AegisDeny.selector, Errors.CODE_LOCKED));
        account.execute(ERC7821_BATCH_MODE, abi.encode(new Call[](0)));

        // G1 + G2 initiate recovery to safe key -> extends lock to expiresAt
        vm.warp(block.timestamp + 1 hours);
        address safeOwner = vm.addr(0x7777);
        (, bytes32 gsh, uint64 rn,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        uint48 dl = uint48(block.timestamp + 2 hours);
        bytes32 d = _eip712Hash(
            account.domainSeparator(),
            keccak256(
                abi.encode(
                    keccak256("RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"),
                    keccak256(abi.encodePacked(safeOwner)),
                    rn,
                    gsh,
                    dl
                )
            )
        );
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signGuardian(0, g1Pk, d);
        sigs[1] = _signGuardian(1, g2Pk, d);
        AegisGovernance(payable(address(account))).initiateRecovery(
            RecoveryRequest(abi.encodePacked(safeOwner), rn, gsh, dl), sigs
        );

        // Attacker cancels recovery -> reverts Locked
        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(Errors.AegisDeny.selector, Errors.CODE_LOCKED));
        AegisGovernance(payable(address(account))).cancelRecovery();

        // At lockDuration (7d) lock is STILL held because recovery expiresAt (72h + 14d) > initial 7d lock
        vm.warp(block.timestamp + 7 days);
        (,, uint48 lockedUntil,,,,,,) = account.govState();
        assertGt(lockedUntil, block.timestamp);
        // executeRecovery succeeds (already past 72h recoveryDelay)
        AegisGovernance(payable(address(account))).executeRecovery();

        // Verify new owner, bumped epochs, unlocked, stale admin queued op reverts epoch mismatch
        (bytes memory curOwner, uint64 oe, uint64 se, uint64 ae, uint48 lu,,,) = account.getCoreState();
        assertEq(keccak256(curOwner), keccak256(abi.encodePacked(safeOwner)));
        assertEq(oe, 2);
        assertEq(se, 2);
        assertEq(ae, 2);
        assertEq(lu, 0);

        vm.expectRevert(abi.encodeWithSelector(Errors.AegisDeny.selector, Errors.CODE_EPOCH_MISMATCH));
        AegisGovernance(payable(address(account))).executeAdmin(opId, rotParams);
    }

    function test_S05_S06_CancellationAndGuardianCollusion() public {
        address fakeOwner = vm.addr(0x6666);
        (, bytes32 gsh, uint64 rn,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        uint48 dl = uint48(block.timestamp + 1 days);
        bytes32 d = _eip712Hash(
            account.domainSeparator(),
            keccak256(
                abi.encode(
                    keccak256("RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"),
                    keccak256(abi.encodePacked(fakeOwner)),
                    rn,
                    gsh,
                    dl
                )
            )
        );
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signGuardian(0, g1Pk, d);
        sigs[1] = _signGuardian(1, g2Pk, d);
        AegisGovernance(payable(address(account))).initiateRecovery(
            RecoveryRequest(abi.encodePacked(fakeOwner), rn, gsh, dl), sigs
        );

        // Case A: unlocked -> owner cancels successfully
        vm.prank(address(account));
        AegisGovernance(payable(address(account))).cancelRecovery();
        (, bytes32 gsh2, uint64 rn2,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        assertEq(rn2, rn + 1);

        // Case B: G1 locks first, then G1+G2 initiate -> owner blocked, guardians must cancel
        vm.prank(g1);
        AegisGovernance(payable(address(account))).lock();
        bytes32 d2 = _eip712Hash(
            account.domainSeparator(),
            keccak256(
                abi.encode(
                    keccak256("RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"),
                    keccak256(abi.encodePacked(fakeOwner)),
                    rn2,
                    gsh2,
                    dl
                )
            )
        );
        sigs[0] = _signGuardian(0, g1Pk, d2);
        sigs[1] = _signGuardian(1, g2Pk, d2);
        AegisGovernance(payable(address(account))).initiateRecovery(
            RecoveryRequest(abi.encodePacked(fakeOwner), rn2, gsh2, dl), sigs
        );
        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(Errors.AegisDeny.selector, Errors.CODE_LOCKED));
        AegisGovernance(payable(address(account))).cancelRecovery();

        // Guardians cancel via EIP-712 RecoveryCancel
        (,,,, uint48 ea, uint48 exp, bytes32 noh) = AegisGovernance(payable(address(account))).getRecoveryState();
        bytes32 pendingHash = keccak256(abi.encode(noh, ea, exp));
        bytes32 cancelD = _eip712Hash(
            account.domainSeparator(),
            keccak256(abi.encode(keccak256("RecoveryCancel(uint64 recoveryNonce,bytes32 pendingHash)"), rn2, pendingHash))
        );
        sigs[0] = _signGuardian(0, g1Pk, cancelD);
        sigs[1] = _signGuardian(1, g2Pk, cancelD);
        AegisGovernance(payable(address(account))).cancelRecoverySigs(sigs);
        (,, uint64 rn3, bool pe,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        assertEq(rn3, rn2 + 1);
        assertFalse(pe);
    }

    function test_S07_DelayShorteningFixedReadyAt() public {
        vm.prank(address(account));
        vm.expectRevert(Errors.DelayBelowFloor.selector);
        AegisGovernance(payable(address(account))).queueAdmin(6, abi.encode(uint8(0), uint48(1 hours)));

        uint256 t0 = vm.getBlockTimestamp();
        vm.prank(address(account));
        bytes32 opDelay = AegisGovernance(payable(address(account))).queueAdmin(6, abi.encode(uint8(0), uint48(24 hours)));
        vm.warp(t0 + 60);
        bytes memory rotP = abi.encode(abi.encodePacked(vm.addr(0x888)));
        vm.prank(address(account));
        bytes32 opRot = AegisGovernance(payable(address(account))).queueAdmin(0, rotP);

        vm.warp(t0 + 48 hours);
        AegisGovernance(payable(address(account))).executeAdmin(opDelay, abi.encode(uint8(0), uint48(24 hours)));
        // opRot's readyAt was fixed at t0 + 48h + 60, so still NotReady!
        vm.expectRevert(Errors.NotReady.selector);
        AegisGovernance(payable(address(account))).executeAdmin(opRot, rotP);

        vm.warp(t0 + 48 hours + 60);
        AegisGovernance(payable(address(account))).executeAdmin(opRot, rotP);
    }

    function test_S08_ReentrancyThroughHooks() public {
        Rule memory r = Rule({
            target: address(tokenC),
            selector: tokenC.transfer.selector,
            maxValue: 0,
            flags: PolicyLib.FLAG_ASSET_OUTFLOW,
            words: 2,
            outflowKind: PolicyLib.OUTFLOW_ERC20_TRANSFER,
            amountArg: 1,
            args: new ArgConstraint[](0)
        });
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        TokenBudget[] memory tb = new TokenBudget[](1);
        tb[0] = TokenBudget(address(tokenC), 1000e6, 5000e6);
        address[] memory watched = new address[](1);
        watched[0] = address(tokenC);
        uint184 sid = _createSessionFull(sessionAddr, mRoot, pRoot, 1, 0, 1 days, 20, 3, 0, 0, tb, watched, 0);

        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(tokenC), value: 0, data: abi.encodeCall(tokenC.transfer, (address(sink), 100e6))});
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});

        // Variant A: MockEntryPointNoGuard proves AegisAccount's nonReentrantAegis blocks nested executeSession
        MockEntryPointNoGuard noGuardEp = new MockEntryPointNoGuard();
        bytes[] memory g = new bytes[](1);
        g[0] = abi.encodePacked(g1);
        AegisAccount acc2 = AegisAccount(payable(deployClone(address(noGuardEp), _defaultInitConfig(abi.encodePacked(ownerAddr), g, 1))));
        tokenC.mint(address(acc2), 1000e6);
        vm.prank(address(acc2));
        uint184 sid2 = acc2.createSession(
            SessionConfig({
                signer: abi.encodePacked(sessionAddr),
                policyRoot: pRoot,
                merkleRoot: mRoot,
                ruleCount: 1,
                policyVersion: 1,
                validAfter: uint48(block.timestamp),
                validUntil: uint48(block.timestamp + 1 days),
                callLimit: 10,
                maxStrikes: 3,
                flags: 0,
                windowSeconds: 1 hours,
                nativePerWindow: 0,
                nativeLifetime: 0,
                maxOpCost: 0,
                tokenBudgets: tb,
                watchedAssets: watched,
                signScopeDomain: 0,
                salt: keccak256("NO_GUARD"),
                policyBlob: ""
            })
        );
        SessionExec memory sx = SessionExec(sid2, calls, auths);
        bytes memory rePayload = abi.encodeCall(IAegisAccount.executeSession, (sx));
        reenterer.arm(address(noGuardEp), abi.encodeCall(noGuardEp.callExecuteSession, (IAegisAccount(address(acc2)), rePayload, keccak256("RE"))));
        tokenC.setHook(address(reenterer), abi.encodeCall(reenterer.ping, ()));

        noGuardEp.callExecuteSession(IAegisAccount(address(acc2)), rePayload, keccak256("OUTER"));
        assertFalse(reenterer.lastSuccess()); // Inner nested entry failed with ReentrantEntry(0x31)!

        // Real EntryPoint outer exec works too and hook to account direct reverts NotEntryPoint
        tokenC.setHook(address(account), rePayload);
        _execSession(sid, calls, auths, sessionPk);
    }

    function deployClone(address entryPt, InitConfig memory cfg) internal returns (address) {
        AegisAccount fresh = new AegisAccount(entryPt, dep.governance, dep.helper);
        address cAddr = Clones.clone(address(fresh));
        IAegisAccount(cAddr).initialize(cfg, "");
        return cAddr;
    }

    function test_S09_DirtyBitDenylistBypass() public {
        address forbidden = address(0xDEAD);
        address allowed = address(0x1234);
        ArgConstraint[] memory args = new ArgConstraint[](1);
        args[0] = ArgConstraint({index: 0, op: PolicyLib.OP_ADDR_NEQ, operand: bytes32(uint256(uint160(forbidden))), operand2: 0});
        Rule memory r = Rule({
            target: address(tokenA),
            selector: tokenA.transfer.selector,
            maxValue: 0,
            flags: PolicyLib.FLAG_ASSET_OUTFLOW,
            words: 2,
            outflowKind: PolicyLib.OUTFLOW_ERC20_TRANSFER,
            amountArg: 1,
            args: args
        });
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSimpleSession(sessionAddr, mRoot, pRoot, 1, SessionLib.FLAG_SIG_ONLY, 1 days);

        Call[] memory calls = new Call[](1);
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});

        // Clean forbidden
        calls[0] = Call({target: address(tokenA), value: 0, data: abi.encodeCall(tokenA.transfer, (forbidden, 10))});
        _execSession(sid, calls, auths, sessionPk);
        // Dirty-bit forbidden (upper 96 bits set)
        bytes memory dirtyCd = abi.encodePacked(tokenA.transfer.selector, bytes32((uint256(1) << 200) | uint256(uint160(forbidden))), uint256(10));
        calls[0] = Call({target: address(tokenA), value: 0, data: dirtyCd});
        _execSession(sid, calls, auths, sessionPk);

        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        assertEq(hot.strikes, 2);
        assertEq(tokenA.balanceOf(forbidden), 0);

        // Clean allowed succeeds (must run before 3rd strike suspends session)
        calls[0] = Call({target: address(tokenA), value: 0, data: abi.encodeCall(tokenA.transfer, (allowed, 10))});
        _execSession(sid, calls, auths, sessionPk);
        assertEq(tokenA.balanceOf(allowed), 10);

        // Dirty-bit allowed (upper 96 bits set on a non-forbidden address) — kills M-15
        bytes memory dirtyAllowedCd = abi.encodePacked(tokenA.transfer.selector, bytes32((uint256(1) << 200) | uint256(uint160(allowed))), uint256(10));
        calls[0] = Call({target: address(tokenA), value: 0, data: dirtyAllowedCd});
        _execSession(sid, calls, auths, sessionPk);
        (hot,) = account.getSession(sid);
        assertEq(hot.strikes, 3);
        assertEq(tokenA.balanceOf(allowed), 10);
    }

    function test_S10_ProofForgery() public {
        Rule memory r0 = Rule(address(sink), bytes4(0), 1 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        Rule memory r1 = Rule(address(router), bytes4(0), 1 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory p0, bytes32[] memory p1) = _twoRuleTree(r0, r1);
        uint184 sid = _createSimpleSession(sessionAddr, mRoot, pRoot, 2, SessionLib.FLAG_SIG_ONLY, 1 days);

        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(sink), value: 0.1 ether, data: ""});
        CallAuth[] memory auths = new CallAuth[](1);

        // Wrong proof (r0 with p0 modified / wrong sibling)
        bytes32[] memory badP = new bytes32[](1);
        badP[0] = p1[0]; // p1[0] is leaf(r0), not leaf(r1)!
        auths[0] = CallAuth({rule: r0, proof: badP, argSetProofs: new bytes32[][](0)});
        _execSession(sid, calls, auths, sessionPk);

        // Depth > MAX_PROOF_DEPTH (13 siblings)
        auths[0] = CallAuth({rule: r0, proof: new bytes32[](13), argSetProofs: new bytes32[][](0)});
        _execSession(sid, calls, auths, sessionPk);

        assertEq(sink.count(), 0);
        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        assertEq(hot.strikes, 2);
        p0;
    }

    function test_S11_WindowBoundary2xBound() public {
        Rule memory r = Rule(address(sink), bytes4(0), 1 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSessionFull(
            sessionAddr, mRoot, pRoot, 1, 0, 1 days, 20, 3, 1 ether, 5 ether, new TokenBudget[](0), new address[](0), 0
        );
        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(sink), value: 1 ether, data: ""});
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});

        uint256 anchor = vm.getBlockTimestamp();
        vm.warp(anchor + 3599);
        _execSession(sid, calls, auths, sessionPk);
        vm.warp(anchor + 3600);
        _execSession(sid, calls, auths, sessionPk);
        assertEq(sink.totalEth(), 2 ether);

        vm.warp(anchor + 3601);
        calls[0].value = 0.1 ether;
        _execSession(sid, calls, auths, sessionPk);
        assertEq(sink.totalEth(), 2 ether);
    }

    function test_S12_MultiSessionSplitAgainstAccountHardCap() public {
        Rule memory r = Rule(address(sink), bytes4(0), 2 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);

        // Lower account native per-window cap to 2 ETH (KIND_LOWER_HARDCAP = 7, instant)
        vm.prank(address(account));
        AegisGovernance(payable(address(account))).queueAdmin(
            7, abi.encode(address(0), uint128(2 ether), uint128(10 ether), uint48(0))
        );

        // Creating session with 3 ETH nativePerWindow reverts AccountHardCapExceeded
        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(Errors.AegisDeny.selector, Errors.CODE_ACCOUNT_HARD_CAP_EXCEEDED));
        account.createSession(
            SessionConfig(
                abi.encodePacked(sessionAddr), pRoot, mRoot, 1, 1, uint48(block.timestamp), uint48(block.timestamp + 1 days),
                10, 3, 0, 1 hours, 3 ether, 5 ether, 0.5 ether, new TokenBudget[](0), new address[](0), 0, keccak256("OVER"), ""
            )
        );

        uint184 s1 = _createSessionFull(sessionAddr, mRoot, pRoot, 1, 0, 1 days, 10, 3, 1 ether, 2 ether, new TokenBudget[](0), new address[](0), 0);
        vm.warp(vm.getBlockTimestamp() + 1);
        uint184 s2 = _createSessionFull(sessionAddr, mRoot, pRoot, 1, 0, 1 days, 10, 3, 1 ether, 2 ether, new TokenBudget[](0), new address[](0), 0);
        vm.warp(vm.getBlockTimestamp() + 1);
        uint184 s3 = _createSessionFull(sessionAddr, mRoot, pRoot, 1, 0, 1 days, 10, 3, 1 ether, 2 ether, new TokenBudget[](0), new address[](0), 0);

        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(sink), value: 1 ether, data: ""});
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});

        _execSession(s1, calls, auths, sessionPk);
        _execSession(s2, calls, auths, sessionPk);
        _execSession(s3, calls, auths, sessionPk);
        assertEq(sink.totalEth(), 2 ether);
        (AegisStorage.SessionHot memory hot3,) = account.getSession(s3);
        assertEq(hot3.strikes, 1);
    }

    function _attachDelegationExt(Vm.SignedDelegation memory d) external {
        vm.attachDelegation(d);
    }

    function test_S13_Eip7702SelfSponsoredNonceAndReplay() public {
        uint256 eoaPk = 0x770213;
        address eoa = vm.addr(eoaPk);
        uint64 n = uint64(vm.getNonce(eoa));

        // Self-sponsored EIP-7702 tx increments sender nonce n -> n + 1 BEFORE processing authorization tuple:
        // authorization signed at stale nonce n fails when checked against incremented nonce n + 1,
        // whereas authorization signed at nonce n + 1 succeeds and installs 0xef0100 || delegate7702.
        vm.setNonce(eoa, n + 1);
        Vm.SignedDelegation memory sameNonceAuth = vm.signDelegation(dep.delegate7702, eoaPk, n);
        assertEq(sameNonceAuth.nonce, n);
        assertEq(vm.getNonce(eoa), n + 1);
        try this._attachDelegationExt(sameNonceAuth) {
            fail("stale nonce n delegation should not attach");
        } catch {}
        assertEq(eoa.code.length, 0);

        Vm.SignedDelegation memory nextNonceAuth = vm.signDelegation(dep.delegate7702, eoaPk, n + 1);
        vm.attachDelegation(nextNonceAuth);
        assertEq(eoa.code, bytes.concat(hex"ef0100", abi.encodePacked(dep.delegate7702)));

        // Replaying consumed authorization at stale nonce after nonce advances cannot re-delegate
        Vm.SignedDelegation memory replayedClear = vm.signDelegation(address(0xDEAD), eoaPk, n + 1);
        try this._attachDelegationExt(replayedClear) {
            fail("replayed nonce n + 1 delegation should not attach");
        } catch {}
        assertEq(eoa.code, bytes.concat(hex"ef0100", abi.encodePacked(dep.delegate7702)));
    }

    function test_S14_ModeB7702InitializationAndStorageIsolation() public {
        uint256 eoaPk = 0x7702;
        address eoa = vm.addr(eoaPk);
        // Prefill slots 0..15 with junk before delegating -> ERC-7201 namespaces remain isolated!
        for (uint256 i = 0; i < 16; ++i) {
            vm.store(eoa, bytes32(i), bytes32(uint256(0xDEADBEEF)));
        }
        vm.etch(eoa, bytes.concat(hex"ef0100", abi.encodePacked(dep.delegate7702)));

        bytes[] memory g = new bytes[](1);
        g[0] = abi.encodePacked(g1);
        InitConfig memory cfg = _defaultInitConfig(abi.encodePacked(eoa), g, 1);
        cfg.mode = 2;

        // Attacker init fails BadInitSignature
        bytes32 cfgHash = keccak256(abi.encode(cfg));
        bytes32 domSep = AegisAccount(payable(eoa)).domainSeparator();
        bytes32 structHash = keccak256(
            abi.encode(keccak256("AegisInit(address implementation,bytes32 configHash,uint256 initNonce)"), dep.delegate7702, cfgHash, uint256(0))
        );
        bytes memory badSig = _signTyped(0xBAD, _eip712Hash(domSep, structHash));
        vm.expectRevert(Errors.BadInitSignature.selector);
        AegisAccount(payable(eoa)).initialize(cfg, badSig);

        // Sponsor submits EOA's valid signature
        bytes memory goodSig = _signTyped(eoaPk, _eip712Hash(domSep, structHash));
        AegisAccount(payable(eoa)).initialize(cfg, goodSig);
        (bytes memory o,,,,,,, bool inited) = AegisAccount(payable(eoa)).getCoreState();
        assertTrue(inited);
        assertEq(keccak256(o), keccak256(abi.encodePacked(eoa)));

        // Re-init reverts AlreadyInitialized
        vm.expectRevert(Errors.AlreadyInitialized.selector);
        AegisAccount(payable(eoa)).initialize(cfg, goodSig);

        // Slots 0..15 remained junk, untouched!
        assertEq(vm.load(eoa, bytes32(uint256(0))), bytes32(uint256(0xDEADBEEF)));
    }

    function test_S15_LyingOrDrainingTokenRevertsPostCondition() public {
        Rule memory r = Rule({
            target: address(tokenD),
            selector: tokenD.transferFrom.selector,
            maxValue: 0,
            flags: PolicyLib.FLAG_ASSET_OUTFLOW,
            words: 3,
            outflowKind: PolicyLib.OUTFLOW_ERC20_TRANSFERFROM_SELF,
            amountArg: 2,
            args: new ArgConstraint[](0)
        });
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        TokenBudget[] memory tb = new TokenBudget[](1);
        tb[0] = TokenBudget(address(tokenD), 1000e6, 5000e6);
        address[] memory watched = new address[](1);
        watched[0] = address(tokenD);
        uint184 sid = _createSessionFull(sessionAddr, mRoot, pRoot, 1, 0, 1 days, 10, 3, 0, 0, tb, watched, 0);

        vm.prank(address(account));
        tokenD.approve(address(account), type(uint256).max);
        tokenD.setSpoof(address(account), 0, true); // drains extra!

        Call[] memory calls = new Call[](1);
        calls[0] = Call({
            target: address(tokenD),
            value: 0,
            data: abi.encodeCall(tokenD.transferFrom, (address(account), address(sink), 100e6))
        });
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});

        uint256 balBefore = tokenD.balanceOf(address(account));
        _execSession(sid, calls, auths, sessionPk); // EntryPoint catches inner revert and keeps going with postop; balance unchanged & 0 strikes!
        assertEq(tokenD.balanceOf(address(account)), balBefore);
        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        assertEq(hot.strikes, 0);
    }

    function test_S16_GuardianGasBomb() public {
        guardian1271.setMode(1); // infinite loop gas bomb
        bytes32 domSep = account.domainSeparator();
        (, bytes32 gsh, uint64 rn,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        address newOwner = vm.addr(0x1616);
        uint48 dl = uint48(block.timestamp + 1 days);
        bytes32 d = _eip712Hash(
            domSep,
            keccak256(
                abi.encode(
                    keccak256("RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"),
                    keccak256(abi.encodePacked(newOwner)),
                    rn,
                    gsh,
                    dl
                )
            )
        );
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _signGuardian(0, g1Pk, d);
        sigs[1] = _signGuardian(1, g2Pk, d);
        sigs[2] = _signGuardian(2, g3Pk, d);

        uint256 gStart = gasleft();
        AegisGovernance(payable(address(account))).initiateRecovery(
            RecoveryRequest(abi.encodePacked(newOwner), rn, gsh, dl), sigs
        );
        uint256 gUsed = gStart - gasleft();
        assertLt(gUsed, 400_000);
    }

    function test_S17_LockCooldownAndDutyCycle() public {
        uint256 t0 = block.timestamp;
        vm.prank(g1);
        AegisGovernance(payable(address(account))).lock();

        vm.warp(t0 + 49 hours);
        vm.prank(g1);
        vm.expectRevert(Errors.AlreadyLocked.selector);
        AegisGovernance(payable(address(account))).lock();

        // After lock expires (7d + 1s), G1 still in 14d cooldown, G2 can lock!
        vm.warp(t0 + 7 days + 1);
        vm.prank(g1);
        vm.expectRevert(Errors.Cooldown.selector);
        AegisGovernance(payable(address(account))).lock();

        vm.prank(g2);
        AegisGovernance(payable(address(account))).lock();

        // After cooldown + G2 lock expiry (14d + 1s), G1 can lock again
        vm.warp(t0 + 14 days + 2);
        vm.prank(g1);
        AegisGovernance(payable(address(account))).lock();
    }

    function test_S18_FieldTamperMatrix() public {
        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(sink), value: 0.1 ether, data: ""});
        uint256 nonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_OWNER, 0));
        PackedUserOperation memory baseOp = _signOwnerOp(
            _makeOp(address(account), nonce, abi.encodeCall(IAegisAccount.execute, (ERC7821_BATCH_MODE, abi.encode(calls)))),
            ownerPk
        );
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);

        // Mutate each field one by one (preVerificationGas, gasFees, accountGasLimits, callData, signature)
        ops[0] = baseOp;
        ops[0].preVerificationGas ^= 1;
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));

        ops[0] = baseOp;
        ops[0].gasFees ^= bytes32(uint256(1));
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));

        ops[0] = baseOp;
        ops[0].accountGasLimits ^= bytes32(uint256(1));
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));

        ops[0] = baseOp;
        ops[0].callData[10] ^= 0x01;
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));

        ops[0] = baseOp;
        ops[0].signature[10] ^= 0x01;
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));

        // M-13: valid owner signature (sigType 0x00) submitted on LANE_SESSION must fail validation
        uint256 sessLaneNonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, 1));
        ops[0] = _signOwnerOp(
            _makeOp(address(account), sessLaneNonce, abi.encodeCall(IAegisAccount.execute, (ERC7821_BATCH_MODE, abi.encode(calls)))),
            ownerPk
        );
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));
    }

    function test_S19_ERC7739TypedDataReplayAndSignScope() public {
        bytes32 appSep = keccak256("Permit2AppDomain");
        bytes32 contentsHash = keccak256("Order(uint256 amt)");
        string memory descr = "Order(uint256 amt)Order";
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", appSep, contentsHash));

        // Sign with owner using ERC-7739 TypedDataSign against account A
        bytes32 typedDataSignHash = _erc7739Hash(address(account), appSep, contentsHash);
        bytes memory ownerTypedSig = abi.encodePacked(
            _signTyped(ownerPk, typedDataSignHash),
            appSep,
            contentsHash,
            descr,
            uint16(bytes(descr).length)
        );
        assertEq(account.isValidSignature(digest, ownerTypedSig), IERC1271.isValidSignature.selector);

        // Create account B with SAME owner key -> replay fails!
        bytes[] memory g = new bytes[](1);
        g[0] = abi.encodePacked(g1);
        AegisAccount accountB = AegisAccount(payable(factory.createAccount(_defaultInitConfig(abi.encodePacked(ownerAddr), g, 1), bytes32(uint256(99)))));
        assertEq(accountB.isValidSignature(digest, ownerTypedSig), bytes4(0xffffffff));

        // Session with SIGN_SCOPE accepts only matching appSep
        Rule memory r = Rule(address(sink), bytes4(0), 1 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot,) = _singleRuleTree(r);
        uint184 sid = _createSessionFull(
            sessionAddr, mRoot, pRoot, 1, SessionLib.FLAG_SIGN_SCOPE, 1 days, 10, 3, 1 ether, 2 ether,
            new TokenBudget[](0), new address[](0), appSep
        );
        bytes32 sessTypedHash = _erc7739Hash(address(account), appSep, contentsHash);
        bytes memory sessTypedSig = abi.encodePacked(
            uint8(0x01),
            bytes23(sid),
            _signTyped(sessionPk, sessTypedHash),
            appSep,
            contentsHash,
            descr,
            uint16(bytes(descr).length)
        );
        assertEq(account.isValidSignature(digest, sessTypedSig), IERC1271.isValidSignature.selector);
    }

    function _erc7739Hash(address acct, bytes32 appSep, bytes32 contentsHash)
        internal
        view
        returns (bytes32)
    {
        bytes memory domBytes = abi.encode(keccak256("AegisAccount"), keccak256("1"), block.chainid, acct, bytes32(0));
        bytes32 th = keccak256(
            abi.encodePacked(
                "TypedDataSign(Order contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)Order(uint256 amt)"
            )
        );
        bytes32 structHash = keccak256(abi.encodePacked(th, contentsHash, domBytes));
        return appSep.toTypedDataHash(structHash);
    }

    function test_S20_SelfCallAndDepositDrain() public {
        // Attempt HardFloor targets: account, EntryPoint, address(0) -> all blocked!
        Rule memory rAcct = Rule(address(account), IAegisAccount.createSession.selector, 0, PolicyLib.FLAG_WILDCARD_SELECTOR, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(rAcct);
        uint184 sid = _createSimpleSession(sessionAddr, mRoot, pRoot, 1, SessionLib.FLAG_SIG_ONLY, 1 days);

        Call[] memory calls = new Call[](1);
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth(rAcct, proof, new bytes32[][](0));
        calls[0] = Call(address(account), 0, abi.encodeCall(IAegisAccount.revokeAllSessions, ()));
        _execSession(sid, calls, auths, sessionPk);

        Rule memory rEp = Rule(address(ep), bytes4(0), 0, PolicyLib.FLAG_WILDCARD_SELECTOR, 1, 0, 0, new ArgConstraint[](0));
        (mRoot, pRoot, proof) = _singleRuleTree(rEp);
        uint184 sid2 = _createSimpleSession(sessionAddr, mRoot, pRoot, 1, SessionLib.FLAG_SIG_ONLY, 1 days);
        auths[0] = CallAuth(rEp, proof, new bytes32[][](0));
        calls[0] = Call(address(ep), 0, abi.encodeCall(ep.withdrawTo, (payable(address(0xBAD)), 1 ether)));
        _execSession(sid2, calls, auths, sessionPk);

        // Exact-selector rule on EntryPoint withdrawTo (no wildcard flag) must emit HardFloorViolation (kills M-09)
        Rule memory rEpExact = Rule(address(ep), ep.withdrawTo.selector, 0, 0, 2, 0, 0, new ArgConstraint[](0));
        (bytes32 mRootE, bytes32 pRootE, bytes32[] memory proofE) = _singleRuleTree(rEpExact);
        uint184 sid3 = _createSimpleSession(sessionAddr, mRootE, pRootE, 1, SessionLib.FLAG_SIG_ONLY, 1 days);
        auths[0] = CallAuth(rEpExact, proofE, new bytes32[][](0));
        calls[0] = Call(address(ep), 0, abi.encodeCall(ep.withdrawTo, (payable(address(0xBAD)), 1 ether)));
        _execSession(sid3, calls, auths, sessionPk);

        assertEq(address(0xBAD).balance, 0);
        assertGt(ep.balanceOf(address(account)), 4.8 ether); // only normal EP gas fees deducted, zero withdrawTo drain
    }

    function test_S21_StrikeSuspension() public {
        Rule memory r = Rule(address(sink), bytes4(0), 0.5 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSessionFull(
            sessionAddr, mRoot, pRoot, 1, 0, 1 days, 20, 3, 0.1 ether, 1 ether, new TokenBudget[](0), new address[](0), 0
        );
        Call[] memory calls = new Call[](1);
        calls[0] = Call(address(sink), 0.2 ether, "");
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth(r, proof, new bytes32[][](0));

        _execSession(sid, calls, auths, sessionPk);
        _execSession(sid, calls, auths, sessionPk);
        _execSession(sid, calls, auths, sessionPk);

        (AegisStorage.SessionHot memory hot,) = account.getSession(sid);
        assertEq(hot.strikes, 3);
        assertEq(hot.status, AegisStorage.STATUS_SUSPENDED);

        // 4th attempt (even small value) fails validation
        calls[0].value = 0.01 ether;
        uint256 nonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sid));
        PackedUserOperation memory op = _signSessionOp(
            _makeOp(address(account), nonce, abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sid, calls, auths)))),
            sid,
            sessionPk
        );
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));
        assertEq(sink.count(), 0);
    }

    function test_S22_TimeBoundaryInclusive() public {
        Rule memory r = Rule(address(sink), bytes4(0), 0.5 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint48 start = uint48(block.timestamp + 100);
        uint48 end = start + 1000;
        SessionConfig memory sc = SessionConfig({
            signer: abi.encodePacked(sessionAddr),
            policyRoot: pRoot,
            merkleRoot: mRoot,
            ruleCount: 1,
            policyVersion: 1,
            validAfter: start,
            validUntil: end,
            callLimit: 10,
            maxStrikes: 3,
            flags: 0,
            windowSeconds: 1 hours,
            nativePerWindow: 1 ether,
            nativeLifetime: 2 ether,
            maxOpCost: 0.5 ether,
            tokenBudgets: new TokenBudget[](0),
            watchedAssets: new address[](0),
            signScopeDomain: 0,
            salt: keccak256("TIME_BOUND"),
            policyBlob: ""
        });
        vm.prank(address(account));
        uint184 sid = account.createSession(sc);
        Call[] memory calls = new Call[](1);
        calls[0] = Call(address(sink), 0.1 ether, "");
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth(r, proof, new bytes32[][](0));

        // At start - 1 -> rejected (AA22)
        vm.warp(start - 1);
        {
            uint256 n0 = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sid));
            PackedUserOperation[] memory earlyOps = new PackedUserOperation[](1);
            earlyOps[0] = _signSessionOp(
                _makeOp(address(account), n0, abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sid, calls, auths)))),
                sid,
                sessionPk
            );
            vm.prank(beneficiary, beneficiary);
            vm.expectRevert();
            ep.handleOps(earlyOps, payable(beneficiary));
        }
        vm.warp(start);
        _execSession(sid, calls, auths, sessionPk);
        vm.warp(end);
        _execSession(sid, calls, auths, sessionPk);
        assertEq(sink.count(), 2);

        // At end + 1 -> rejected
        vm.warp(end + 1);
        uint256 nonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sid));
        PackedUserOperation memory op = _signSessionOp(
            _makeOp(address(account), nonce, abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sid, calls, auths)))),
            sid,
            sessionPk
        );
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(beneficiary, beneficiary);
        vm.expectRevert();
        ep.handleOps(ops, payable(beneficiary));
    }

    function test_DirectEntryPoint_LockedAndRevokedEpoch() public {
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
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSimpleSession(sessionAddr, mRoot, pRoot, 1, 0, 1 days);
        Call[] memory calls = new Call[](1);
        calls[0] = Call(address(sink), 0.1 ether, "");
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth(r, proof, new bytes32[][](0));
        SessionExec memory sx = SessionExec(sid, calls, auths);

        // Direct EntryPoint call while locked -> CODE_LOCKED (closes M-01 single-layer gap)
        vm.prank(g1);
        AegisGovernance(payable(address(account))).lock();
        vm.prank(address(ep));
        vm.expectRevert(abi.encodeWithSelector(Errors.AegisDeny.selector, Errors.CODE_LOCKED));
        account.executeSession(sx);

        // Advance past lock and bump sessionEpoch via revokeAllSessions -> soft-fail with strike, sink untouched (closes M-03 single-layer gap)
        vm.warp(vm.getBlockTimestamp() + 8 days);
        vm.prank(address(account));
        account.revokeAllSessions();
        uint256 beforeCount = sink.count();
        vm.prank(address(ep));
        account.executeSession(sx);
        assertEq(sink.count(), beforeCount);
    }
}
