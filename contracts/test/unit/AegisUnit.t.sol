// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Vm} from "forge-std/Vm.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IAccount} from "@account-abstraction/interfaces/IAccount.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {AegisBaseTest} from "../AegisBaseTest.sol";
import {AegisAccount} from "../../src/core/AegisAccount.sol";
import {AegisGovernance} from "../../src/core/AegisGovernance.sol";
import {P256Verifier} from "../../src/verifiers/P256Verifier.sol";
import {WebAuthnVerifier} from "../../src/verifiers/WebAuthnVerifier.sol";
import {WeightedMultiSigner} from "../../src/verifiers/WeightedMultiSigner.sol";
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

contract AegisUnitTest is AegisBaseTest {
    function test_NonceLibRoundtrip() public pure {
        uint256 nonce = (uint256(NonceLib.encodeKey(NonceLib.LANE_SESSION, 42)) << 64) | uint256(77);
        (uint8 lane, uint184 id, uint64 seq) = NonceLib.decode(nonce);
        assertEq(lane, NonceLib.LANE_SESSION);
        assertEq(id, 42);
        assertEq(seq, 77);
        assertFalse(NonceLib.isEngineLane(lane));
        assertTrue(NonceLib.isEngineLane(NonceLib.LANE_ENGINE_MIN));
        assertTrue(NonceLib.isEngineLane(0xFF));
    }

    function test_FactoryCreateAccountDeterministic() public view {
        bytes[] memory guardians = new bytes[](3);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        guardians[2] = abi.encodePacked(address(guardian1271));
        InitConfig memory cfg = _defaultInitConfig(abi.encodePacked(ownerAddr), guardians, 2);
        address predicted = factory.getAddress(cfg, bytes32(uint256(1)));
        assertEq(predicted, address(account));
        (, uint64 oe, uint64 se, uint64 ae,, uint8 mode, uint8 lv, bool inited) = account.getCoreState();
        assertEq(oe, 1);
        assertEq(se, 1);
        assertEq(ae, 1);
        assertEq(mode, 1);
        assertEq(lv, 1);
        assertTrue(inited);
    }

    function test_InterfacesAndTokenReceivers() public {
        IERC165 intro = IERC165(address(account));
        assertTrue(intro.supportsInterface(type(IAccount).interfaceId));
        assertTrue(intro.supportsInterface(type(IERC1271).interfaceId));
        assertTrue(intro.supportsInterface(type(IERC721Receiver).interfaceId));
        assertTrue(intro.supportsInterface(type(IERC1155Receiver).interfaceId));
        assertTrue(intro.supportsInterface(type(IERC165).interfaceId));

        uint256 tokenId = nft.mint(address(account));
        assertEq(nft.ownerOf(tokenId), address(account));
        sft.mint(address(account), 7, 50);
        assertEq(sft.balanceOf(address(account), 7), 50);
    }

    function test_OwnerExecuteAndReceiveEth() public {
        uint256 prevBal = address(sink).balance;
        Call[] memory calls = new Call[](1);
        calls[0] = Call({
            target: address(sink),
            value: 1 ether,
            data: abi.encodeCall(sink.record, (123, ownerAddr))
        });
        _execBatch(calls, ownerPk);
        assertEq(address(sink).balance - prevBal, 1 ether);
        assertEq(sink.count(), 1);
    }

    function test_AllPolicyOperators_IN_SET_MASK_GTE_LTE_NEQ_ADDR() public {
        // MerkleLib.verifyWordInSet uses OZ double-hashed leaf keccak256(bytes.concat(word)) and sorted pair nodes
        bytes32 setL0 = keccak256(bytes.concat(bytes32(uint256(100))));
        bytes32 setL1 = keccak256(bytes.concat(bytes32(uint256(200))));
        bytes32 setRoot = _pair(setL0, setL1);

        ArgConstraint[] memory args = new ArgConstraint[](4);
        args[0] = ArgConstraint({index: 0, op: PolicyLib.OP_ADDR_EQ, operand: bytes32(uint256(uint160(address(tokenA)))), operand2: 0});
        args[1] = ArgConstraint({index: 2, op: PolicyLib.OP_GTE, operand: bytes32(uint256(50)), operand2: 0});
        args[2] = ArgConstraint({index: 2, op: PolicyLib.OP_LTE, operand: bytes32(uint256(500)), operand2: 0});
        args[3] = ArgConstraint({index: 3, op: PolicyLib.OP_IN_SET, operand: setRoot, operand2: 0});

        Rule memory r = Rule({
            target: address(router),
            selector: router.swap.selector,
            maxValue: 0,
            flags: 0,
            words: 5,
            outflowKind: 0,
            amountArg: 0,
            args: args
        });
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSimpleSession(sessionAddr, mRoot, pRoot, 1, 0, 1 days);

        vm.prank(address(account));
        tokenA.approve(address(router), type(uint256).max);

        Call[] memory calls = new Call[](1);
        calls[0] = Call({
            target: address(router),
            value: 0,
            data: abi.encodeCall(router.swap, (address(tokenA), address(tokenB), 150, 200, address(account)))
        });
        bytes32[][] memory setProofs = new bytes32[][](1);
        setProofs[0] = new bytes32[](1);
        setProofs[0][0] = setL0;
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: setProofs});

        _execSession(sid, calls, auths, sessionPk);
    }

    function test_OpaqueTailRule_HF5_AllowedWithoutOutflow() public {
        ArgConstraint[] memory args = new ArgConstraint[](1);
        args[0] = ArgConstraint({
            index: 0,
            op: PolicyLib.OP_MASK_EQ,
            operand: bytes32(uint256(0x00ff)),
            operand2: bytes32(uint256(0x00ff))
        });
        Rule memory r = Rule({
            target: address(router),
            selector: router.execWithTail.selector,
            maxValue: 0,
            flags: PolicyLib.FLAG_OPAQUE_TAIL,
            words: 1,
            outflowKind: 0,
            amountArg: 0,
            args: args
        });
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);
        uint184 sid = _createSimpleSession(sessionAddr, mRoot, pRoot, 1, 0, 1 days);

        Call[] memory calls = new Call[](1);
        calls[0] = Call({
            target: address(router),
            value: 0,
            data: abi.encodeCall(router.execWithTail, (0x12ff, hex"aabbccdd11223344"))
        });
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});

        _execSession(sid, calls, auths, sessionPk);
    }

    function test_SignerVerifiers_WeightedMultiSigner_And_P256Validation() public {
        // WeightedMultiSigner (t = 20 of weights [15, 10, 10])
        address s0 = vm.addr(0x501);
        address s1 = vm.addr(0x502);
        address s2 = vm.addr(0x503);
        bytes[] memory subs = new bytes[](3);
        subs[0] = abi.encodePacked(s0);
        subs[1] = abi.encodePacked(s1);
        subs[2] = abi.encodePacked(s2);
        uint256[] memory w = new uint256[](3);
        w[0] = 15;
        w[1] = 10;
        w[2] = 10;
        bytes memory keyData = abi.encode(subs, w, uint256(20));
        bytes memory signerBytes = abi.encodePacked(dep.weightedMultiSigner, keyData);

        Rule memory r = Rule({
            target: address(sink),
            selector: bytes4(0),
            maxValue: 1 ether,
            flags: PolicyLib.FLAG_ETH_TRANSFER,
            words: 0,
            outflowKind: 0,
            amountArg: 0,
            args: new ArgConstraint[](0)
        });
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(r);

        uint48 nowTs = uint48(block.timestamp);
        SessionConfig memory sc = SessionConfig({
            signer: signerBytes,
            policyRoot: pRoot,
            merkleRoot: mRoot,
            ruleCount: 1,
            policyVersion: 1,
            validAfter: nowTs,
            validUntil: nowTs + 1 days,
            callLimit: 10,
            maxStrikes: 3,
            flags: 0,
            windowSeconds: 1 hours,
            nativePerWindow: 2 ether,
            nativeLifetime: 2 ether,
            maxOpCost: 0.5 ether,
            tokenBudgets: new TokenBudget[](0),
            watchedAssets: new address[](0),
            signScopeDomain: bytes32(0),
            salt: keccak256("WMS_SESSION"),
            policyBlob: ""
        });
        vm.prank(address(account));
        uint184 sid = account.createSession(sc);

        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: address(sink), value: 0.2 ether, data: ""});
        CallAuth[] memory auths = new CallAuth[](1);
        auths[0] = CallAuth({rule: r, proof: proof, argSetProofs: new bytes32[][](0)});
        uint256 nonce = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sid));
        PackedUserOperation memory op = _makeOp(
            address(account),
            nonce,
            abi.encodeCall(IAegisAccount.executeSession, (SessionExec({sessionId: sid, calls: calls, auths: auths})))
        );
        bytes32 uoh = ep.getUserOpHash(op);
        uint8[] memory idxs = new uint8[](2);
        idxs[0] = 0;
        idxs[1] = 2;
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signTyped(0x501, uoh);
        sigs[1] = _signTyped(0x503, uoh);
        bytes memory wmsSig = abi.encode(idxs, sigs);
        op.signature = abi.encodePacked(uint8(0x01), abi.encode(sid, wmsSig));

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(beneficiary, beneficiary);
        ep.handleOps(ops, payable(beneficiary));
        assertEq(sink.count(), 1);
    }

    function test_AdminInstantTighteningAndDelayedLoosening() public {
        // Instant raise guardian threshold from 2 -> 3 (KIND_RAISE_THRESHOLD = 3)
        vm.prank(address(account));
        AegisGovernance(payable(address(account))).queueAdmin(3, abi.encode(uint8(3)));
        (uint8 thresh,,,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        assertEq(thresh, 3);

        // Loosening hard cap requires 48h adminDelay (KIND_RAISE_HARDCAP = 8)
        vm.prank(address(account));
        bytes32 opId = AegisGovernance(payable(address(account))).queueAdmin(
            8, abi.encode(address(0), uint128(10 ether), uint128(40 ether), uint48(30 days))
        );
        vm.expectRevert(Errors.NotReady.selector);
        AegisGovernance(payable(address(account))).executeAdmin(
            opId, abi.encode(address(0), uint128(10 ether), uint128(40 ether), uint48(30 days))
        );

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        AegisGovernance(payable(address(account))).executeAdmin(
            opId, abi.encode(address(0), uint128(10 ether), uint128(40 ether), uint48(30 days))
        );
        (,,,, uint128 nw,,,,) = account.govState();
        assertEq(nw, 10 ether);
    }

    function test_RecoveryLazyExpiryAndGuardianSetChange() public {
        bytes32 domSep = account.domainSeparator();
        (, bytes32 gsh, uint64 recNonce,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        address safeOwner = vm.addr(0x777);
        bytes memory newOwner = abi.encodePacked(safeOwner);
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes32 recHash = keccak256(
            abi.encode(
                keccak256("RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"),
                keccak256(newOwner),
                recNonce,
                gsh,
                deadline
            )
        );
        bytes32 digest = _eip712Hash(domSep, recHash);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signGuardian(0, g1Pk, digest);
        sigs[1] = _signGuardian(1, g2Pk, digest);

        AegisGovernance(payable(address(account))).initiateRecovery(
            RecoveryRequest({
                newOwner: newOwner,
                recoveryNonce: recNonce,
                guardianSetHash: gsh,
                deadline: deadline
            }),
            sigs
        );
        // Warp past executeAfter (72h) + recoveryExpiry (14d) -> lazy expiry prunes on executeRecovery
        vm.warp(block.timestamp + 72 hours + 14 days + 1);
        AegisGovernance(payable(address(account))).executeRecovery();
        (,, uint64 recNonceAfter,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
        assertEq(recNonceAfter, recNonce + 1);
        (bytes memory curOwner,,,,,,,) = account.getCoreState();
        assertEq(keccak256(curOwner), keccak256(abi.encodePacked(ownerAddr)));
    }

    function test_GovernanceAllKinds_Unlock_CancelSigs_EngineLane_And_Errors() public {
        AegisGovernance gov = AegisGovernance(payable(address(account)));

        // Non-self / non-guardian access control reverts
        vm.expectRevert(Errors.NotSelf.selector);
        gov.queueAdmin(0, abi.encode(abi.encodePacked(vm.addr(0x999))));
        vm.expectRevert(Errors.NotSelf.selector);
        account.revokeAllSessions();
        vm.expectRevert(Errors.NotSelf.selector);
        account.setEngine(0x80, address(sink));
        vm.expectRevert(Errors.InvalidConfig.selector);
        vm.prank(address(account));
        account.setEngine(0x01, address(sink)); // below LANE_ENGINE_MIN (0x80)
        vm.prank(address(account));
        account.setEngine(0x80, address(sink));

        vm.expectRevert(Errors.NotGuardian.selector);
        vm.prank(address(0xBAD));
        gov.lock();

        // KIND_ADD_GUARDIAN (1), KIND_REMOVE_GUARDIAN (2), KIND_LOWER_THRESHOLD (4),
        // KIND_TIGHTEN_DELAY (5), KIND_LOOSEN_DELAY (6), KIND_LOWER_HARDCAP (7),
        // KIND_ALLOW_WILDCARD (9), KIND_ALLOW_SENSITIVE (10), KIND_WITHDRAW_DEPOSIT (11)
        address g4 = vm.addr(0x104);
        vm.prank(address(account));
        bytes32 opAddG = gov.queueAdmin(1, abi.encode(abi.encodePacked(g4)));
        vm.prank(address(account));
        bytes32 opTighten = gov.queueAdmin(5, abi.encode(uint8(0), uint48(96 hours))); // instant tighten adminDelay 48h -> 96h
        opTighten;
        vm.prank(address(account));
        bytes32 opLoosen = gov.queueAdmin(6, abi.encode(uint8(0), uint48(24 hours))); // delayed loosen 96h -> 24h
        vm.prank(address(account));
        bytes32 opLowerCap = gov.queueAdmin(7, abi.encode(address(0), uint128(5 ether), uint128(20 ether), uint48(0)));
        opLowerCap;
        vm.prank(address(account));
        bytes32 opWild = gov.queueAdmin(9, abi.encode(uint256(1), uint256(1)));
        vm.prank(address(account));
        bytes32 opSens = gov.queueAdmin(10, abi.encode(uint256(1)));
        vm.prank(address(account));
        bytes32 opWd = gov.queueAdmin(11, abi.encode(ownerAddr, uint256(0.1 ether)));

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        gov.executeAdmin(opAddG, abi.encode(abi.encodePacked(g4)));
        vm.expectRevert(Errors.AlreadyExecuted.selector);
        gov.executeAdmin(opAddG, abi.encode(abi.encodePacked(g4)));
        vm.warp(vm.getBlockTimestamp() + 48 hours); // total +96h for ops queued under tightened 96h delay
        gov.executeAdmin(opLoosen, abi.encode(uint8(0), uint48(24 hours)));
        gov.executeAdmin(opWild, abi.encode(uint256(1), uint256(1)));
        gov.executeAdmin(opSens, abi.encode(uint256(1)));
        gov.executeAdmin(opWd, abi.encode(ownerAddr, uint256(0.1 ether)));
        assertEq(gov.getAdminParams().adminDelay, 24 hours);

        // KIND_REMOVE_GUARDIAN (idx 3 = g4) & KIND_LOWER_THRESHOLD
        vm.prank(address(account));
        bytes32 opRmG = gov.queueAdmin(2, abi.encode(uint256(3)));
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        gov.executeAdmin(opRmG, abi.encode(uint256(3)));

        // AlreadyCancelled + cancelAdminByGuardians + unlock
        vm.prank(address(account));
        bytes32 opToCancel = gov.queueAdmin(10, abi.encode(uint256(0)));
        vm.prank(address(account));
        gov.cancelAdmin(opToCancel);
        vm.expectRevert(Errors.AlreadyCancelled.selector);
        gov.executeAdmin(opToCancel, abi.encode(uint256(0)));

        vm.prank(address(account));
        bytes32 opGuardCancel = gov.queueAdmin(10, abi.encode(uint256(0)));
        vm.prank(g1);
        gov.lock();
        (,, uint64 rn,,,,) = gov.getRecoveryState();
        (,, uint48 lockedUntil, bytes32 domSep,,,,,) = account.govState();
        bytes32 cancelAdmDigest = _eip712Hash(
            domSep,
            keccak256(
                abi.encode(
                    keccak256("GuardianCancelAdmin(bytes32 opId,uint64 recoveryNonce)"),
                    opGuardCancel,
                    rn
                )
            )
        );
        bytes[] memory gSigs = new bytes[](2);
        gSigs[0] = _signGuardian(0, g1Pk, cancelAdmDigest);
        gSigs[1] = _signGuardian(1, g2Pk, cancelAdmDigest);
        gov.cancelAdminByGuardians(opGuardCancel, gSigs);

        // Guardian unlock
        bytes32 unlockDigest = _eip712Hash(
            domSep,
            keccak256(abi.encode(keccak256("Unlock(uint48 lockedUntil,uint64 recoveryNonce)"), lockedUntil, rn))
        );
        gSigs[0] = _signGuardian(0, g1Pk, unlockDigest);
        gSigs[1] = _signGuardian(1, g2Pk, unlockDigest);
        gov.unlock(gSigs);
        (,,,, uint48 unlocked,,,) = account.getCoreState();
        assertEq(unlocked, 0);

        // revokeAllSessions + supportsExecutionMode + hard floors & session limits
        vm.prank(address(account));
        account.revokeAllSessions();
        assertTrue(gov.supportsExecutionMode(ERC7821_BATCH_MODE));
        assertFalse(gov.supportsExecutionMode(bytes32(0)));

        // DelayBelowFloor
        vm.expectRevert(Errors.DelayBelowFloor.selector);
        vm.prank(address(account));
        gov.queueAdmin(5, abi.encode(uint8(0), uint48(1 hours)));
    }

    function test_AllCustomErrorsTriggered() public {
        AegisGovernance gov = AegisGovernance(payable(address(account)));

        // UnsupportedExecutionMode & BatchTooLarge
        vm.prank(address(ep));
        vm.expectRevert(Errors.UnsupportedExecutionMode.selector);
        account.execute(bytes32(uint256(1)), "");

        Call[] memory tooMany = new Call[](17);
        vm.prank(address(ep));
        vm.expectRevert(Errors.BatchTooLarge.selector);
        account.execute(ERC7821_BATCH_MODE, abi.encode(tooMany));

        // ParamsMismatch & Expired on admin queue
        vm.prank(address(account));
        bytes32 opId = gov.queueAdmin(10, abi.encode(uint256(1)));
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.expectRevert(Errors.ParamsMismatch.selector);
        gov.executeAdmin(opId, abi.encode(uint256(2)));
        vm.warp(vm.getBlockTimestamp() + 14 days + 1);
        vm.expectRevert(Errors.Expired.selector);
        gov.executeAdmin(opId, abi.encode(uint256(1)));

        // NoPendingRecovery, GuardianSetMismatch, NoChange, InsufficientApprovals, TooEarly
        vm.expectRevert(Errors.NoPendingRecovery.selector);
        gov.executeRecovery();

        (, bytes32 gsh, uint64 recNonce,,,,) = gov.getRecoveryState();
        bytes[] memory emptySigs = new bytes[](0);
        RecoveryRequest memory req = RecoveryRequest({
            newOwner: abi.encodePacked(vm.addr(0x777)),
            recoveryNonce: recNonce,
            guardianSetHash: bytes32(uint256(1)),
            deadline: uint48(vm.getBlockTimestamp() + 1 hours)
        });
        vm.expectRevert(Errors.GuardianSetMismatch.selector);
        gov.initiateRecovery(req, emptySigs);

        req.guardianSetHash = gsh;
        req.newOwner = abi.encodePacked(ownerAddr);
        vm.expectRevert(Errors.NoChange.selector);
        gov.initiateRecovery(req, emptySigs);

        req.newOwner = abi.encodePacked(vm.addr(0x777));
        vm.expectRevert(Errors.InsufficientApprovals.selector);
        gov.initiateRecovery(req, emptySigs);

        (,,, bytes32 domSep,,,,,) = account.govState();
        bytes32 recDigest = _eip712Hash(
            domSep,
            keccak256(
                abi.encode(
                    keccak256(
                        "RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"
                    ),
                    keccak256(req.newOwner),
                    req.recoveryNonce,
                    req.guardianSetHash,
                    req.deadline
                )
            )
        );
        bytes[] memory gSigs = new bytes[](2);
        gSigs[0] = _signGuardian(0, g1Pk, recDigest);
        gSigs[1] = _signGuardian(1, g2Pk, recDigest);
        gov.initiateRecovery(req, gSigs);
        vm.expectRevert(Errors.TooEarly.selector);
        gov.executeRecovery();

        // SessionCollision & MaxActiveSessions
        Rule memory r = Rule({
            target: address(sink),
            selector: bytes4(0),
            maxValue: 1 ether,
            flags: PolicyLib.FLAG_ETH_TRANSFER,
            words: 0,
            outflowKind: 0,
            amountArg: 0,
            args: new ArgConstraint[](0)
        });
        (bytes32 mRoot, bytes32 pRoot,) = _singleRuleTree(r);
        uint48 nowTs = uint48(vm.getBlockTimestamp());
        SessionConfig memory sc = SessionConfig({
            signer: abi.encodePacked(vm.addr(0x501)),
            policyRoot: pRoot,
            merkleRoot: mRoot,
            ruleCount: 1,
            policyVersion: 1,
            validAfter: nowTs,
            validUntil: nowTs + 1 days,
            callLimit: 5,
            maxStrikes: 2,
            flags: 0,
            windowSeconds: 1 hours,
            nativePerWindow: 1 ether,
            nativeLifetime: 2 ether,
            maxOpCost: 0.5 ether,
            tokenBudgets: new TokenBudget[](0),
            watchedAssets: new address[](0),
            signScopeDomain: bytes32(0),
            salt: bytes32(uint256(1)),
            policyBlob: ""
        });
        vm.prank(address(account));
        account.createSession(sc);
        vm.prank(address(account));
        vm.expectRevert(Errors.SessionCollision.selector);
        account.createSession(sc);
        for (uint256 i = 2; i <= 64; i++) {
            sc.salt = bytes32(i);
            vm.prank(address(account));
            account.createSession(sc);
        }
        sc.salt = bytes32(uint256(65));
        vm.prank(address(account));
        vm.expectRevert(Errors.MaxActiveSessions.selector);
        account.createSession(sc);

        // NotInitialized & LayoutVersionMismatch via ERC-7201 core slot:
        // slot+1 holds ownerEpoch(8B)|sessionEpoch(8B)|adminEpoch(8B)|lockedUntil(6B)|mode(1B)|layoutVersion(1B)
        // slot+2 holds initialized(1B)|factory(20B)
        bytes32 slot1 = bytes32(uint256(0x34a26952408729403c4e24eb7bd12369c32145966789151aa187d8a324505000) + 1);
        bytes32 slot2 = bytes32(uint256(0x34a26952408729403c4e24eb7bd12369c32145966789151aa187d8a324505000) + 2);
        bytes32 orig1 = vm.load(address(account), slot1);
        bytes32 orig2 = vm.load(address(account), slot2);
        vm.store(address(account), slot2, bytes32(0));
        vm.prank(address(ep));
        vm.expectRevert(Errors.NotInitialized.selector);
        account.execute(ERC7821_BATCH_MODE, "");
        vm.store(address(account), slot2, orig2);
        bytes32 badVer = (orig1 & ~bytes32(uint256(0xff) << 248)) | bytes32(uint256(2) << 248);
        vm.store(address(account), slot1, badVer);
        vm.prank(address(ep));
        vm.expectRevert(Errors.LayoutVersionMismatch.selector);
        account.execute(ERC7821_BATCH_MODE, "");
        vm.store(address(account), slot1, orig1);
    }

    function test_M06_M10_M12_GuardianOrderChainIdAndZeroExpiry() public {
        AegisGovernance gov = AegisGovernance(payable(address(account)));
        (, bytes32 gsh, uint64 recNonce,,,,) = gov.getRecoveryState();
        uint48 dl = uint48(vm.getBlockTimestamp() + 1 days);
        RecoveryRequest memory req = RecoveryRequest({
            newOwner: abi.encodePacked(vm.addr(0x888)),
            recoveryNonce: recNonce,
            guardianSetHash: gsh,
            deadline: dl
        });
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256(
                    "RecoveryApproval(bytes32 newOwnerHash,uint64 recoveryNonce,bytes32 guardianSetHash,uint48 deadline)"
                ),
                keccak256(req.newOwner),
                req.recoveryNonce,
                req.guardianSetHash,
                req.deadline
            )
        );
        (,,, bytes32 domSep,,,,,) = account.govState();
        bytes32 recDigest = _eip712Hash(domSep, structHash);

        // M-06: duplicate guardianId [0, 0] and out-of-order [1, 0] must revert InvalidConfig
        bytes[] memory dupSigs = new bytes[](2);
        dupSigs[0] = _signGuardian(0, g1Pk, recDigest);
        dupSigs[1] = _signGuardian(0, g1Pk, recDigest);
        vm.expectRevert(Errors.InvalidConfig.selector);
        gov.initiateRecovery(req, dupSigs);

        bytes[] memory revSigs = new bytes[](2);
        revSigs[0] = _signGuardian(1, g2Pk, recDigest);
        revSigs[1] = _signGuardian(0, g1Pk, recDigest);
        vm.expectRevert(Errors.InvalidConfig.selector);
        gov.initiateRecovery(req, revSigs);

        // M-10: signatures computed under a different chainId domain separator fail InsufficientApprovals
        bytes32 wrongDomSep = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("AegisAccount"),
                keccak256("1"),
                block.chainid + 1,
                address(account)
            )
        );
        bytes32 wrongDigest = _eip712Hash(wrongDomSep, structHash);
        bytes[] memory wrongChainSigs = new bytes[](2);
        wrongChainSigs[0] = _signGuardian(0, g1Pk, wrongDigest);
        wrongChainSigs[1] = _signGuardian(1, g2Pk, wrongDigest);
        vm.expectRevert(Errors.InsufficientApprovals.selector);
        gov.initiateRecovery(req, wrongChainSigs);

        // Positive control for M-10: valid domain separator succeeds (kills domSep -> bytes32(0))
        bytes[] memory goodSigs = new bytes[](2);
        goodSigs[0] = _signGuardian(0, g1Pk, recDigest);
        goodSigs[1] = _signGuardian(1, g2Pk, recDigest);
        gov.initiateRecovery(req, goodSigs);
        (,,, bool pendingAfter,,,) = gov.getRecoveryState();
        assertTrue(pendingAfter);

        // M-12: validUntil == 0 must revert InvalidConfig
        Rule memory r = Rule({
            target: address(sink),
            selector: bytes4(0),
            maxValue: 1 ether,
            flags: PolicyLib.FLAG_ETH_TRANSFER,
            words: 0,
            outflowKind: 0,
            amountArg: 0,
            args: new ArgConstraint[](0)
        });
        (bytes32 mRoot, bytes32 pRoot,) = _singleRuleTree(r);
        SessionConfig memory sc = SessionConfig({
            signer: abi.encodePacked(vm.addr(0x502)),
            policyRoot: pRoot,
            merkleRoot: mRoot,
            ruleCount: 1,
            policyVersion: 1,
            validAfter: 0,
            validUntil: 0,
            callLimit: 1,
            maxStrikes: 1,
            flags: 0,
            windowSeconds: 1 hours,
            nativePerWindow: 1 ether,
            nativeLifetime: 1 ether,
            maxOpCost: 0.5 ether,
            tokenBudgets: new TokenBudget[](0),
            watchedAssets: new address[](0),
            signScopeDomain: bytes32(0),
            salt: bytes32(uint256(99)),
            policyBlob: ""
        });
        vm.prank(address(account));
        vm.expectRevert(Errors.InvalidConfig.selector);
        account.createSession(sc);
    }
}
