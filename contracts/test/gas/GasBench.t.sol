// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";
import {SimpleAccount} from "@account-abstraction/accounts/SimpleAccount.sol";
import {SimpleAccountFactory} from "@account-abstraction/accounts/SimpleAccountFactory.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {AegisBaseTest} from "../AegisBaseTest.sol";
import {AegisAccount} from "../../src/core/AegisAccount.sol";
import {AegisGovernance} from "../../src/core/AegisGovernance.sol";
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
import {MerkleLib} from "../../src/libs/MerkleLib.sol";
import {NonceLib} from "../../src/libs/NonceLib.sol";
import {PolicyLib} from "../../src/libs/PolicyLib.sol";
import {SessionLib} from "../../src/libs/SessionLib.sol";
import {SignerLib} from "../../src/libs/SignerLib.sol";

/// @notice Gas benchmark suite measuring B-01..B-15 & B-20 against SimpleAccount baseline (PRD 13.2-13.3).
contract GasBenchTest is AegisBaseTest {
    using MessageHashUtils for bytes32;

    SimpleAccountFactory internal simpleFactory;
    SimpleAccount internal simpleAccount;

    function setUp() public override {
        super.setUp();
        simpleFactory = new SimpleAccountFactory(IEntryPoint(address(ep)));
        vm.prank(address(ep.senderCreator()));
        simpleAccount = simpleFactory.createAccount(ownerAddr, 1);
        vm.deal(address(simpleAccount), 10 ether);
        ep.depositTo{value: 5 ether}(address(simpleAccount));
    }

    function _measureHandleOps(PackedUserOperation memory op) internal returns (uint256 gasUsed) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(beneficiary, beneficiary);
        uint256 g0 = gasleft();
        ep.handleOps(ops, payable(beneficiary));
        gasUsed = g0 - gasleft();
    }

    function _benchMerkleCalldata(bytes32 root, bytes32 leaf, bytes32[] calldata proof) external view returns (uint256 g) {
        uint256 g0 = gasleft();
        MerkleLib.verifyMerkle(root, leaf, proof);
        return g0 - gasleft();
    }

    function test_GasSuite_EmitLatestJson() public {
        // Warm account storage slots first so cold-deployment artifacts are cleanly isolated
        uint256 b01Simple;
        {
            uint256 n = ep.getNonce(address(simpleAccount), 0);
            PackedUserOperation memory op = _makeOp(
                address(simpleAccount),
                n,
                abi.encodeWithSignature("execute(address,uint256,bytes)", address(sink), 1 ether, "")
            );
            bytes32 h = ep.getUserOpHash(op);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerPk, h);
            op.signature = abi.encodePacked(r, s, v);
            b01Simple = _measureHandleOps(op);
        }

        uint256 b01Aegis;
        {
            Call[] memory c = new Call[](1);
            c[0] = Call(address(sink), 1 ether, "");
            uint256 n = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_OWNER, 0));
            PackedUserOperation memory op = _signOwnerOp(
                _makeOp(address(account), n, abi.encodeCall(IAegisAccount.execute, (ERC7821_BATCH_MODE, abi.encode(c)))),
                ownerPk
            );
            b01Aegis = _measureHandleOps(op);
        }

        Rule memory ethRule = Rule(address(sink), bytes4(0), 1 ether, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        (bytes32 mRoot, bytes32 pRoot, bytes32[] memory proof) = _singleRuleTree(ethRule);
        uint184 sidStatic = _createSessionFull(
            sessionAddr, mRoot, pRoot, 1, 0, 1 days, 50, 3, 2 ether, 5 ether, new TokenBudget[](0), new address[](0), bytes32(0)
        );
        uint184 sidSigOnly = _createSessionFull(
            sessionAddr, mRoot, pRoot, 1, SessionLib.FLAG_SIG_ONLY, 1 days, 50, 3, 2 ether, 5 ether, new TokenBudget[](0), new address[](0), bytes32(0)
        );

        Call[] memory sCalls = new Call[](1);
        sCalls[0] = Call(address(sink), 0.1 ether, "");
        CallAuth[] memory sAuths = new CallAuth[](1);
        sAuths[0] = CallAuth(ethRule, proof, new bytes32[][](0));

        // Warm first call then measure steady-state B-04 & B-05
        _measureHandleOps(
            _signSessionOp(
                _makeOp(
                    address(account),
                    ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidStatic)),
                    abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidStatic, sCalls, sAuths)))
                ),
                sidStatic,
                sessionPk
            )
        );
        uint256 b04Static = _measureHandleOps(
            _signSessionOp(
                _makeOp(
                    address(account),
                    ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidStatic)),
                    abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidStatic, sCalls, sAuths)))
                ),
                sidStatic,
                sessionPk
            )
        );

        _measureHandleOps(
            _signSessionOp(
                _makeOp(
                    address(account),
                    ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidSigOnly)),
                    abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidSigOnly, sCalls, sAuths)))
                ),
                sidSigOnly,
                sessionPk
            )
        );
        uint256 b05SigOnly = _measureHandleOps(
            _signSessionOp(
                _makeOp(
                    address(account),
                    ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidSigOnly)),
                    abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidSigOnly, sCalls, sAuths)))
                ),
                sidSigOnly,
                sessionPk
            )
        );

        // B-15 Bundle of 1, 4, 16 session ops & B-20 component breakdown (run before B-11 rotation!)
        uint256 b15Avg1 = b05SigOnly;
        uint256 b15Avg4;
        uint256 b15Avg16;
        uint256 b20StaticCheck;
        uint256 b20MerkleProof;
        {
            PackedUserOperation[] memory ops4 = new PackedUserOperation[](4);
            for (uint256 k = 0; k < 4; ++k) {
                uint256 n = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidSigOnly)) + k;
                ops4[k] = _signSessionOp(
                    _makeOp(address(account), n, abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidSigOnly, sCalls, sAuths)))),
                    sidSigOnly,
                    sessionPk
                );
            }
            vm.prank(beneficiary, beneficiary);
            uint256 gB4 = gasleft();
            ep.handleOps(ops4, payable(beneficiary));
            b15Avg4 = (gB4 - gasleft()) / 4;

            PackedUserOperation[] memory ops16 = new PackedUserOperation[](16);
            for (uint256 k = 0; k < 16; ++k) {
                uint256 n = ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidSigOnly)) + k;
                ops16[k] = _signSessionOp(
                    _makeOp(address(account), n, abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidSigOnly, sCalls, sAuths)))),
                    sidSigOnly,
                    sessionPk
                );
            }
            vm.prank(beneficiary, beneficiary);
            uint256 gB16 = gasleft();
            ep.handleOps(ops16, payable(beneficiary));
            b15Avg16 = (gB16 - gasleft()) / 16;

            bytes32 leaf = keccak256(bytes.concat(_ruleHash(ethRule)));
            b20MerkleProof = this._benchMerkleCalldata(mRoot, leaf, proof);

            SessionExec memory sxBench = SessionExec(sidStatic, sCalls, sAuths);
            address helperAddr = address(dep.helper);
            uint256 gS = gasleft();
            (bool okCheck,) = helperAddr.staticcall(
                abi.encodeWithSignature(
                    "checkBatchExec(bytes32,(uint184,(address,uint256,bytes)[],((address,bytes4,uint128,uint16,uint8,uint8,uint8,(uint8,uint8,bytes32,bytes32)[]),bytes32[],bytes32[][])[]),address,address,uint8)",
                    mRoot,
                    sxBench,
                    address(account),
                    address(ep),
                    uint8(0)
                )
            );
            b20StaticCheck = gS - gasleft();
            require(okCheck);
        }

        // B-07 batch of 8 calls
        uint256 b07Batch8;
        {
            Call[] memory c8 = new Call[](8);
            CallAuth[] memory a8 = new CallAuth[](8);
            for (uint256 i = 0; i < 8; ++i) {
                c8[i] = Call(address(sink), 0.01 ether, "");
                a8[i] = sAuths[0];
            }
            b07Batch8 = _measureHandleOps(
                _signSessionOp(
                    _makeOp(
                        address(account),
                        ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidStatic)),
                        abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidStatic, c8, a8)))
                    ),
                    sidStatic,
                    sessionPk
                )
            );
        }

        // B-10 queueAdmin / executeAdmin / cancelAdmin
        uint256 b10Queue;
        uint256 b10Exec;
        uint256 b10Cancel;
        {
            bytes memory p = abi.encode(uint8(0), uint48(24 hours));
            vm.prank(address(account));
            uint256 g0 = gasleft();
            bytes32 opId = AegisGovernance(payable(address(account))).queueAdmin(6, p);
            b10Queue = g0 - gasleft();

            vm.prank(address(account));
            uint256 g1b = gasleft();
            bytes32 opIdCancel = AegisGovernance(payable(address(account))).queueAdmin(6, p);
            opIdCancel;
            g1b;
            vm.prank(address(account));
            uint256 gC0 = gasleft();
            AegisGovernance(payable(address(account))).cancelAdmin(opIdCancel);
            b10Cancel = gC0 - gasleft();

            vm.warp(vm.getBlockTimestamp() + 48 hours);
            uint256 gE0 = gasleft();
            AegisGovernance(payable(address(account))).executeAdmin(opId, p);
            b10Exec = gE0 - gasleft();
        }

        // B-11 lock / initiateRecovery / executeRecovery
        uint256 b11Lock;
        uint256 b11InitRec;
        uint256 b11ExecRec;
        {
            uint256 gL = gasleft();
            vm.prank(g1);
            AegisGovernance(payable(address(account))).lock();
            b11Lock = gL - gasleft();

            (, bytes32 gsh, uint64 rn,,,,) = AegisGovernance(payable(address(account))).getRecoveryState();
            address newOwner = vm.addr(0xBEE1);
            uint48 dl = uint48(block.timestamp + 1 days);
            bytes32 d = _eip712Hash(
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
            );
            bytes[] memory sigs = new bytes[](2);
            sigs[0] = _signGuardian(0, g1Pk, d);
            sigs[1] = _signGuardian(1, g2Pk, d);
            uint256 gI = gasleft();
            AegisGovernance(payable(address(account))).initiateRecovery(
                RecoveryRequest(abi.encodePacked(newOwner), rn, gsh, dl), sigs
            );
            b11InitRec = gI - gasleft();

            vm.warp(vm.getBlockTimestamp() + 72 hours);
            uint256 gER = gasleft();
            AegisGovernance(payable(address(account))).executeRecovery();
            b11ExecRec = gER - gasleft();
        }

        // B-13 factory createAccount
        uint256 b13Create;
        {
            bytes[] memory gs = new bytes[](3);
            gs[0] = abi.encodePacked(g1);
            gs[1] = abi.encodePacked(g2);
            gs[2] = abi.encodePacked(address(guardian1271));
            InitConfig memory ic = _defaultInitConfig(abi.encodePacked(ownerAddr), gs, 2);
            uint256 gF = gasleft();
            factory.createAccount(ic, keccak256("BENCH_CREATE"));
            b13Create = gF - gasleft();
        }

        // B-14 isValidSignature
        uint256 b14Sig;
        {
            bytes32 msgH = keccak256("HELLO_AEGIS");
            bytes32 structH = keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), msgH));
            bytes32 d = _eip712Hash(account.domainSeparator(), structH);
            // Note owner rotated to 0xBEE1 in B-11 above!
            bytes memory sig = _signTyped(0xBEE1, d);
            uint256 gS = gasleft();
            account.isValidSignature(msgH, sig);
            b14Sig = gS - gasleft();
        }

        // B-02 P-256 session & B-03 WebAuthn session validation benchmarks
        uint256 b02P256;
        uint256 b03WebAuthn;
        {
            uint256 p256Pk = 0x5150;
            (uint256 qx, uint256 qy) = vm.publicKeyP256(p256Pk);
            bytes memory p256Signer = abi.encodePacked(dep.p256Verifier, bytes32(qx), bytes32(qy));
            uint48 nowTs = uint48(block.timestamp);
            vm.prank(address(account));
            uint184 sidP256 = account.createSession(
                SessionConfig({
                    signer: p256Signer,
                    policyRoot: pRoot,
                    merkleRoot: mRoot,
                    ruleCount: 1,
                    policyVersion: 1,
                    validAfter: nowTs,
                    validUntil: nowTs + 1 days,
                    callLimit: 10,
                    maxStrikes: 3,
                    flags: SessionLib.FLAG_SIG_ONLY,
                    windowSeconds: 1 hours,
                    nativePerWindow: 2 ether,
                    nativeLifetime: 2 ether,
                    maxOpCost: 0.5 ether,
                    tokenBudgets: new TokenBudget[](0),
                    watchedAssets: new address[](0),
                    signScopeDomain: bytes32(0),
                    salt: keccak256("B02_P256"),
                    policyBlob: ""
                })
            );
            PackedUserOperation memory pOp = _makeOp(
                address(account),
                ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidP256)),
                abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidP256, sCalls, sAuths)))
            );
            (bytes32 pr, bytes32 ps) = vm.signP256(p256Pk, ep.getUserOpHash(pOp));
            pOp.signature = abi.encodePacked(uint8(0x01), abi.encode(sidP256, abi.encodePacked(pr, ps)));
            b02P256 = _measureHandleOps(pOp);

            bytes32 rpIdHash = sha256("aegis.local");
            bytes memory waSigner = abi.encodePacked(dep.webAuthnVerifier, bytes32(qx), bytes32(qy), rpIdHash);
            vm.prank(address(account));
            uint184 sidWa = account.createSession(
                SessionConfig({
                    signer: waSigner,
                    policyRoot: pRoot,
                    merkleRoot: mRoot,
                    ruleCount: 1,
                    policyVersion: 1,
                    validAfter: nowTs,
                    validUntil: nowTs + 1 days,
                    callLimit: 10,
                    maxStrikes: 3,
                    flags: SessionLib.FLAG_SIG_ONLY,
                    windowSeconds: 1 hours,
                    nativePerWindow: 2 ether,
                    nativeLifetime: 2 ether,
                    maxOpCost: 0.5 ether,
                    tokenBudgets: new TokenBudget[](0),
                    watchedAssets: new address[](0),
                    signScopeDomain: bytes32(0),
                    salt: keccak256("B03_WEBAUTHN"),
                    policyBlob: ""
                })
            );
            PackedUserOperation memory wOp = _makeOp(
                address(account),
                ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidWa)),
                abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidWa, sCalls, sAuths)))
            );
            bytes32 uoh = ep.getUserOpHash(wOp);
            string memory clientData = string.concat('{"type":"webauthn.get","challenge":"', Base64.encodeURL(abi.encodePacked(uoh)), '"}');
            bytes memory authData = abi.encodePacked(rpIdHash, bytes1(0x05), uint32(1));
            bytes32 waDigest = sha256(abi.encodePacked(authData, sha256(bytes(clientData))));
            (bytes32 wr, bytes32 ws) = vm.signP256(p256Pk, waDigest);
            bytes memory waSig = abi.encode(
                WebAuthn.WebAuthnAuth({
                    r: wr,
                    s: ws,
                    challengeIndex: 23,
                    typeIndex: 1,
                    authenticatorData: authData,
                    clientDataJSON: clientData
                })
            );
            wOp.signature = abi.encodePacked(uint8(0x01), abi.encode(sidWa, waSig));
            b03WebAuthn = _measureHandleOps(wOp);
        }

        // B-06 proof depth 10 (1,024 rules), B-08 ERC-20 budget, B-09 2 watched tokens, B-12 EIP-7702 Mode B
        uint256 b06Depth10;
        uint256 b08Erc20;
        uint256 b09Watched2;
        uint256 b12ModeB;
        {
            bytes32[] memory proof10 = new bytes32[](10);
            bytes32 cur = keccak256(bytes.concat(_ruleHash(ethRule)));
            for (uint256 dIdx = 0; dIdx < 10; ++dIdx) {
                proof10[dIdx] = keccak256(abi.encodePacked("SIB", dIdx));
                cur = _pair(cur, proof10[dIdx]);
            }
            uint184 sidD10 = _createSessionFull(
                sessionAddr, cur, _policyRoot(cur, 1024), 1024, 0, 1 days, 50, 3, 2 ether, 5 ether, new TokenBudget[](0), new address[](0), bytes32(0)
            );
            CallAuth[] memory a10 = new CallAuth[](1);
            a10[0] = CallAuth(ethRule, proof10, new bytes32[][](0));
            b06Depth10 = _measureHandleOps(
                _signSessionOp(
                    _makeOp(
                        address(account),
                        ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidD10)),
                        abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidD10, sCalls, a10)))
                    ),
                    sidD10,
                    sessionPk
                )
            );

            Rule memory tokRule = Rule(
                address(tokenA),
                tokenA.transfer.selector,
                0,
                PolicyLib.FLAG_ASSET_OUTFLOW,
                2,
                PolicyLib.OUTFLOW_ERC20_TRANSFER,
                1,
                new ArgConstraint[](0)
            );
            (bytes32 tmRoot, bytes32 tpRoot, bytes32[] memory tProof) = _singleRuleTree(tokRule);
            TokenBudget[] memory tbs = new TokenBudget[](1);
            tbs[0] = TokenBudget(address(tokenA), 10_000e6, 50_000e6);
            address[] memory w1 = new address[](1);
            w1[0] = address(tokenA);
            uint184 sidTok = _createSessionFull(sessionAddr, tmRoot, tpRoot, 1, 0, 1 days, 50, 3, 1 ether, 2 ether, tbs, w1, bytes32(0));
            address[] memory w2 = new address[](2);
            w2[0] = address(tokenA);
            w2[1] = address(tokenB);
            uint184 sidW2 = _createSessionFull(sessionAddr, tmRoot, tpRoot, 1, 0, 1 days, 51, 3, 1 ether, 2 ether, tbs, w2, bytes32(0));

            Call[] memory tCalls = new Call[](1);
            tCalls[0] = Call(address(tokenA), 0, abi.encodeCall(tokenA.transfer, (address(sink), 100e6)));
            CallAuth[] memory tAuths = new CallAuth[](1);
            tAuths[0] = CallAuth(tokRule, tProof, new bytes32[][](0));
            b08Erc20 = _measureHandleOps(
                _signSessionOp(
                    _makeOp(
                        address(account),
                        ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidTok)),
                        abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidTok, tCalls, tAuths)))
                    ),
                    sidTok,
                    sessionPk
                )
            );
            b09Watched2 = _measureHandleOps(
                _signSessionOp(
                    _makeOp(
                        address(account),
                        ep.getNonce(address(account), NonceLib.encodeKey(NonceLib.LANE_SESSION, sidW2)),
                        abi.encodeCall(IAegisAccount.executeSession, (SessionExec(sidW2, tCalls, tAuths)))
                    ),
                    sidW2,
                    sessionPk
                )
            );

            uint256 eoaPk = 0x7702B;
            address eoa = vm.addr(eoaPk);
            vm.etch(eoa, bytes.concat(hex"ef0100", abi.encodePacked(dep.delegate7702)));
            bytes[] memory gs7702 = new bytes[](1);
            gs7702[0] = abi.encodePacked(g1);
            InitConfig memory cfg7702 = _defaultInitConfig(abi.encodePacked(eoa), gs7702, 1);
            cfg7702.mode = 2;
            bytes32 sh = keccak256(
                abi.encode(
                    keccak256("AegisInit(address implementation,bytes32 configHash,uint256 initNonce)"),
                    dep.delegate7702,
                    keccak256(abi.encode(cfg7702)),
                    uint256(0)
                )
            );
            bytes memory initSig = _signTyped(eoaPk, _eip712Hash(AegisAccount(payable(eoa)).domainSeparator(), sh));
            AegisAccount(payable(eoa)).initialize(cfg7702, initSig);
            vm.deal(eoa, 5 ether);
            ep.depositTo{value: 2 ether}(eoa);
            Call[] memory c7702 = new Call[](1);
            c7702[0] = Call(address(sink), 0.1 ether, "");
            b12ModeB = _measureHandleOps(
                _signOwnerOp(
                    _makeOp(
                        eoa,
                        ep.getNonce(eoa, NonceLib.encodeKey(NonceLib.LANE_OWNER, 0)),
                        abi.encodeCall(IAegisAccount.execute, (ERC7821_BATCH_MODE, abi.encode(c7702)))
                    ),
                    eoaPk
                )
            );
        }

        string memory json = string.concat(
            "{\n",
            '  "B-01_simple_account_eth_transfer": ', vm.toString(b01Simple), ",\n",
            '  "B-01_aegis_owner_eth_transfer": ', vm.toString(b01Aegis), ",\n",
            '  "B-02_p256_session_op": ', vm.toString(b02P256), ",\n",
            '  "B-03_webauthn_session_op": ', vm.toString(b03WebAuthn), ",\n",
            '  "B-04_session_full_static": ', vm.toString(b04Static), ",\n",
            '  "B-05_session_sig_only": ', vm.toString(b05SigOnly), ",\n",
            '  "B-06_session_depth10_1024rules": ', vm.toString(b06Depth10), ",\n",
            '  "B-07_session_batch_8": ', vm.toString(b07Batch8), ",\n",
            '  "B-08_session_erc20_budget": ', vm.toString(b08Erc20), ",\n",
            '  "B-09_session_watched_2tokens": ', vm.toString(b09Watched2), ",\n",
            '  "B-10_queue_admin": ', vm.toString(b10Queue), ",\n",
            '  "B-10_execute_admin": ', vm.toString(b10Exec), ",\n",
            '  "B-10_cancel_admin": ', vm.toString(b10Cancel), ",\n",
            '  "B-11_lock": ', vm.toString(b11Lock), ",\n",
            '  "B-11_initiate_recovery": ', vm.toString(b11InitRec), ",\n",
            '  "B-11_execute_recovery": ', vm.toString(b11ExecRec), ",\n",
            '  "B-12_eip7702_owner_transfer": ', vm.toString(b12ModeB), ",\n",
            '  "B-13_factory_create_account": ', vm.toString(b13Create), ",\n",
            '  "B-14_is_valid_signature": ', vm.toString(b14Sig), ",\n",
            '  "B-15_bundle_1_op": ', vm.toString(b15Avg1), ",\n",
            '  "B-15_bundle_4_per_op": ', vm.toString(b15Avg4), ",\n",
            '  "B-15_bundle_16_per_op": ', vm.toString(b15Avg16), ",\n",
            '  "B-20_merkle_proof_verify": ', vm.toString(b20MerkleProof), ",\n",
            '  "B-20_helper_check_batch_exec": ', vm.toString(b20StaticCheck), ",\n",
            '  "B-20_full_static_minus_sig_only": ', vm.toString(b04Static > b05SigOnly ? b04Static - b05SigOnly : 0), "\n",
            "}\n"
        );
        vm.writeFile("../bench/results/latest.json", json);
    }
}
