// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {Deploy, DeployBase} from "../script/Deploy.s.sol";
import {AegisAccount} from "../src/core/AegisAccount.sol";
import {AegisFactory} from "../src/core/AegisFactory.sol";
import {AegisDelegate7702} from "../src/core/AegisDelegate7702.sol";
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
} from "../src/interfaces/IAegisAccount.sol";
import {MerkleLib} from "../src/libs/MerkleLib.sol";
import {PolicyLib} from "../src/libs/PolicyLib.sol";
import {NonceLib} from "../src/libs/NonceLib.sol";
import {
    GasBombGuardian1271,
    MockERC1155,
    MockERC721,
    MockEntryPointNoGuard,
    RecordingSink,
    Reenterer,
    RouterMock,
    TokenA,
    TokenB,
    TokenC,
    TokenD,
    GriefTarget
} from "./mocks/Mocks.sol";

abstract contract AegisBaseTest is Test {
    bytes32 internal constant ERC7821_BATCH_MODE =
        0x0100000000000000000000000000000000000000000000000000000000000000;

    EntryPoint internal ep;
    Deploy.Deployment internal dep;
    AegisFactory internal factory;
    AegisAccount internal account;

    TokenA internal tokenA;
    TokenB internal tokenB;
    TokenC internal tokenC;
    TokenD internal tokenD;
    MockERC721 internal nft;
    MockERC1155 internal sft;
    RouterMock internal router;
    Reenterer internal reenterer;
    GriefTarget internal griefTarget;
    RecordingSink internal sink;
    GasBombGuardian1271 internal guardian1271;

    uint256 internal ownerPk = 0xA11CE;
    address internal ownerAddr;
    uint256 internal sessionPk = 0xB0B;
    address internal sessionAddr;
    uint256 internal g1Pk = 0x101;
    address internal g1;
    uint256 internal g2Pk = 0x102;
    address internal g2;
    uint256 internal g3Pk = 0x103;
    address internal g3;
    address internal beneficiary = address(0xBEEF);

    function setUp() public virtual {
        ownerAddr = vm.addr(ownerPk);
        sessionAddr = vm.addr(sessionPk);
        g1 = vm.addr(g1Pk);
        g2 = vm.addr(g2Pk);
        g3 = vm.addr(g3Pk);

        ep = new EntryPoint();
        Deploy dScript = new Deploy();
        dep = dScript.deployWithEntryPoint(address(ep));
        factory = AegisFactory(dep.factory);

        tokenA = new TokenA();
        tokenB = new TokenB();
        tokenC = new TokenC();
        tokenD = new TokenD();
        nft = new MockERC721();
        sft = new MockERC1155();
        router = new RouterMock();
        reenterer = new Reenterer();
        griefTarget = new GriefTarget();
        sink = new RecordingSink();
        guardian1271 = new GasBombGuardian1271(g3);

        bytes[] memory guardians = new bytes[](3);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        guardians[2] = abi.encodePacked(address(guardian1271));

        InitConfig memory cfg = _defaultInitConfig(abi.encodePacked(ownerAddr), guardians, 2);
        address acctAddr = factory.createAccount(cfg, bytes32(uint256(1)));
        account = AegisAccount(payable(acctAddr));

        vm.deal(address(this), 100 ether);
        vm.deal(acctAddr, 20 ether);
        ep.depositTo{value: 5 ether}(acctAddr);
        tokenA.mint(acctAddr, 100_000e6);
        tokenB.mint(acctAddr, 10_000e6);
        tokenC.mint(acctAddr, 10_000e6);
        tokenD.mint(acctAddr, 10_000e6);
    }

    function _defaultInitConfig(bytes memory ownerSigner, bytes[] memory guardians, uint8 thresh)
        internal
        pure
        returns (InitConfig memory)
    {
        return InitConfig({
            ownerSigner: ownerSigner,
            guardians: guardians,
            guardianThreshold: thresh,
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
    }

    function _ruleHash(Rule memory r) internal pure returns (bytes32) {
        bytes32[] memory ah = new bytes32[](r.args.length);
        for (uint256 i = 0; i < r.args.length; ++i) {
            ah[i] = keccak256(
                abi.encode(PolicyLib.ARG_TYPEHASH, r.args[i].index, r.args[i].op, r.args[i].operand, r.args[i].operand2)
            );
        }
        return keccak256(
            abi.encode(
                PolicyLib.RULE_TYPEHASH,
                r.target,
                r.selector,
                r.maxValue,
                r.flags,
                r.words,
                r.outflowKind,
                r.amountArg,
                keccak256(abi.encode(ah))
            )
        );
    }

    function _leaf(Rule memory r) internal pure returns (bytes32) {
        return keccak256(bytes.concat(_ruleHash(r)));
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return uint256(a) <= uint256(b)
            ? keccak256(abi.encodePacked(a, b))
            : keccak256(abi.encodePacked(b, a));
    }

    function _policyRoot(bytes32 mRoot, uint16 count) internal pure returns (bytes32) {
        return keccak256(abi.encode(MerkleLib.POLICY_DOMAIN, mRoot, uint256(count), uint8(1)));
    }

    function _singleRuleTree(Rule memory r) internal pure returns (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) {
        mRoot = _leaf(r);
        pRoot = _policyRoot(mRoot, 1);
        proof = new bytes32[](0);
    }

    function _twoRuleTree(Rule memory r0, Rule memory r1)
        internal
        pure
        returns (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof0, bytes32[] memory proof1)
    {
        bytes32 l0 = _leaf(r0);
        bytes32 l1 = _leaf(r1);
        mRoot = _pair(l0, l1);
        pRoot = _policyRoot(mRoot, 2);
        proof0 = new bytes32[](1);
        proof0[0] = l1;
        proof1 = new bytes32[](1);
        proof1[0] = l0;
    }

    function _createSimpleSession(
        address signer,
        bytes32 mRoot,
        bytes32 pRoot,
        uint16 ruleCount,
        uint8 flags,
        uint48 lifetime
    ) internal returns (uint184 id) {
        TokenBudget[] memory tb = new TokenBudget[](1);
        tb[0] = TokenBudget({token: address(tokenA), perWindow: 10_000e6, lifetime: 50_000e6});
        address[] memory watched = new address[](1);
        watched[0] = address(tokenA);
        return _createSessionFull(signer, mRoot, pRoot, ruleCount, flags, lifetime, 50, 3, 2 ether, 5 ether, tb, watched, bytes32(0));
    }

    function _createSessionFull(
        address signer,
        bytes32 mRoot,
        bytes32 pRoot,
        uint16 ruleCount,
        uint8 flags,
        uint48 lifetime,
        uint32 callLimit,
        uint8 maxStrikes,
        uint128 nativeWin,
        uint128 nativeLife,
        TokenBudget[] memory tb,
        address[] memory watched,
        bytes32 signScopeDomain
    ) internal returns (uint184 id) {
        uint48 nowTs = uint48(block.timestamp);
        SessionConfig memory sc = SessionConfig({
            signer: abi.encodePacked(signer),
            policyRoot: pRoot,
            merkleRoot: mRoot,
            ruleCount: ruleCount,
            policyVersion: 1,
            validAfter: nowTs,
            validUntil: nowTs + lifetime,
            callLimit: callLimit,
            maxStrikes: maxStrikes,
            flags: flags,
            windowSeconds: 1 hours,
            nativePerWindow: nativeWin,
            nativeLifetime: nativeLife,
            maxOpCost: 0.5 ether,
            tokenBudgets: tb,
            watchedAssets: watched,
            signScopeDomain: signScopeDomain,
            salt: keccak256(abi.encode(signer, block.timestamp, mRoot, callLimit, flags)),
            policyBlob: ""
        });
        vm.prank(address(account));
        id = account.createSession(sc);
    }

    function _packGas(uint128 hi, uint128 lo) internal pure returns (bytes32) {
        return bytes32((uint256(hi) << 128) | uint256(lo));
    }

    function _makeOp(address sender, uint256 nonce, bytes memory callData)
        internal
        pure
        returns (PackedUserOperation memory)
    {
        return PackedUserOperation({
            sender: sender,
            nonce: nonce,
            initCode: "",
            callData: callData,
            accountGasLimits: _packGas(1_000_000, 1_500_000),
            preVerificationGas: 50_000,
            gasFees: _packGas(1 gwei, 2 gwei),
            paymasterAndData: "",
            signature: ""
        });
    }

    function _signOwnerOp(PackedUserOperation memory op, uint256 pk) internal view returns (PackedUserOperation memory) {
        bytes32 h = ep.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, h);
        op.signature = abi.encodePacked(uint8(0x00), r, s, v);
        return op;
    }

    function _signSessionOp(PackedUserOperation memory op, uint184 sessionId, uint256 pk)
        internal
        view
        returns (PackedUserOperation memory)
    {
        bytes32 h = ep.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, h);
        bytes memory rawSig = abi.encodePacked(r, s, v);
        op.signature = abi.encodePacked(uint8(0x01), abi.encode(sessionId, rawSig));
        return op;
    }

    function _execBatch(Call[] memory calls, uint256 pk) internal {
        uint192 key = NonceLib.encodeKey(NonceLib.LANE_OWNER, 0);
        uint256 nonce = ep.getNonce(address(account), key);
        bytes memory cd = abi.encodeCall(IAegisAccount.execute, (ERC7821_BATCH_MODE, abi.encode(calls)));
        PackedUserOperation memory op = _signOwnerOp(_makeOp(address(account), nonce, cd), pk);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(beneficiary, beneficiary);
        ep.handleOps(ops, payable(beneficiary));
    }

    function _execSession(uint184 sid, Call[] memory calls, CallAuth[] memory auths, uint256 pk) internal {
        uint192 key = NonceLib.encodeKey(NonceLib.LANE_SESSION, sid);
        uint256 nonce = ep.getNonce(address(account), key);
        SessionExec memory sx = SessionExec({sessionId: sid, calls: calls, auths: auths});
        bytes memory cd = abi.encodeCall(IAegisAccount.executeSession, (sx));
        PackedUserOperation memory op = _signSessionOp(_makeOp(address(account), nonce, cd), sid, pk);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(beneficiary, beneficiary);
        ep.handleOps(ops, payable(beneficiary));
    }

    function _signTyped(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _eip712Hash(bytes32 domSep, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domSep, structHash));
    }

    function _signGuardian(uint8 gid, uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        return abi.encodePacked(gid, _signTyped(pk, digest));
    }
}
