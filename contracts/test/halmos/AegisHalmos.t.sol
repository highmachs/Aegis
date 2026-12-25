// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ArgConstraint, Call, CallAuth, Rule} from "../../src/interfaces/IAegisAccount.sol";
import {Errors} from "../../src/libs/Errors.sol";
import {MerkleLib} from "../../src/libs/MerkleLib.sol";
import {NonceLib} from "../../src/libs/NonceLib.sol";
import {PolicyLib} from "../../src/libs/PolicyLib.sol";
import {SpendLib} from "../../src/libs/SpendLib.sol";

/// @notice Symbolic Halmos & bounded property proof suite (PRD 11.4).
contract AegisHalmosTest is Test {
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    /// @dev Helper wrapper exposing calldata PolicyLib.checkCall for symbolic tests.
    function _callCheck(
        bytes32 root,
        Call calldata c,
        CallAuth calldata auth,
        address ep,
        uint8 hcFlags
    ) external view returns (uint8, address, uint256) {
        return PolicyLib.checkCall(root, c, auth, address(this), ep, hcFlags);
    }

    function _hashRuleExt(Rule calldata r) external pure returns (bytes32) {
        return PolicyLib.hashRule(r);
    }

    function _verifyMerkleExt(bytes32 root, bytes32 leaf, bytes32[] calldata proof) external pure returns (bool) {
        return MerkleLib.verifyMerkle(root, leaf, proof);
    }

    function check_matches_sound(address target, bytes4 sel, uint256 w0, uint256 w1, uint256 val) public view {
        ArgConstraint[] memory args = new ArgConstraint[](2);
        args[0] = ArgConstraint({index: 0, op: PolicyLib.OP_LTE, operand: bytes32(uint256(1000)), operand2: 0});
        args[1] = ArgConstraint({index: 1, op: PolicyLib.OP_ADDR_NEQ, operand: bytes32(uint256(uint160(address(0xDEAD)))), operand2: 0});
        Rule memory r = Rule({
            target: target,
            selector: sel,
            maxValue: 1 ether,
            flags: 0,
            words: 2,
            outflowKind: 0,
            amountArg: 0,
            args: args
        });
        bytes32 rHash = this._hashRuleExt(r);
        bytes32 mRoot = keccak256(bytes.concat(rHash));
        Call memory c = Call({target: target, value: val, data: abi.encodePacked(sel, w0, w1)});
        CallAuth memory a = CallAuth({rule: r, proof: new bytes32[](0), argSetProofs: new bytes32[][](0)});
        (uint8 rc,,) = this._callCheck(mRoot, c, a, address(0x4337), 0);
        if (rc == 0) {
            assert(val <= 1 ether);
            assert(w0 <= 1000);
            assert((w1 >> 160) == 0 && address(uint160(w1)) != address(0xDEAD));
        }
    }

    function check_matches_complete_floor(address target, bytes4 sel, uint8 hcFlags) public view {
        vm.assume(target == address(this) || target == address(0x4337) || target == address(0));
        Rule memory r = Rule(target, sel, 0, 0, 0, 0, 0, new ArgConstraint[](0));
        bytes32 mRoot = keccak256(bytes.concat(this._hashRuleExt(r)));
        Call memory c = Call(target, 0, abi.encodePacked(sel));
        CallAuth memory a = CallAuth(r, new bytes32[](0), new bytes32[][](0));
        (uint8 rc,,) = this._callCheck(mRoot, c, a, address(0x4337), hcFlags);
        assert(rc == Errors.CODE_HARD_FLOOR_VIOLATION);
    }

    function check_rule_encoding_unambiguous(address t1, address t2, bytes4 s1, bytes4 s2, uint128 v1, uint128 v2)
        public
        view
    {
        vm.assume(t1 != t2 || s1 != s2 || v1 != v2);
        Rule memory r1 = Rule(t1, s1, v1, 0, 0, 0, 0, new ArgConstraint[](0));
        Rule memory r2 = Rule(t2, s2, v2, 0, 0, 0, 0, new ArgConstraint[](0));
        assert(this._hashRuleExt(r1) != this._hashRuleExt(r2));
    }

    function check_merkle_verify_rejects_wrong_leaf(bytes32 ruleHash, bytes32 forgedHash) public view {
        vm.assume(ruleHash != forgedHash);
        bytes32 leaf = MerkleLib.hashLeaf(ruleHash);
        bytes32 forgedLeaf = MerkleLib.hashLeaf(forgedHash);
        bytes32[] memory emptyProof = new bytes32[](0);
        assert(this._verifyMerkleExt(leaf, leaf, emptyProof));
        assert(!this._verifyMerkleExt(leaf, forgedLeaf, emptyProof));
    }

    function check_window_reset(uint48 anchor, uint32 winSec, uint48 t1, uint48 t2) public pure {
        vm.assume(winSec > 0 && t1 >= anchor && t2 >= t1);
        uint64 w1 = SpendLib.computeWindowIndex(anchor, winSec, t1);
        uint64 w2 = SpendLib.computeWindowIndex(anchor, winSec, t2);
        assert(w2 >= w1);
        if (t2 - t1 >= winSec) assert(w2 > w1);
    }

    function check_nonce_lane_roundtrip(uint8 lane, uint184 id, uint64 seq) public pure {
        uint256 nonce = (uint256(NonceLib.encodeKey(lane, id)) << 64) | uint256(seq);
        (uint8 dlane, uint184 did, uint64 dseq) = NonceLib.decode(nonce);
        assert(dlane == lane && did == id && dseq == seq);
        assert(NonceLib.isEngineLane(lane) == (lane >= NonceLib.LANE_ENGINE_MIN));
    }

    function check_eth_transfer_rejects_calldata(address target, bytes4 sel, uint256 val) public view {
        vm.assume(target != address(this) && target != address(0x4337) && target != address(0));
        Rule memory r = Rule(target, bytes4(0), type(uint128).max, PolicyLib.FLAG_ETH_TRANSFER, 0, 0, 0, new ArgConstraint[](0));
        bytes32 mRoot = keccak256(bytes.concat(this._hashRuleExt(r)));
        Call memory c = Call(target, val, abi.encodePacked(sel));
        CallAuth memory a = CallAuth(r, new bytes32[](0), new bytes32[][](0));
        (uint8 rc,,) = this._callCheck(mRoot, c, a, address(0x4337), 0);
        assert(rc == Errors.CODE_SELECTOR_MISMATCH);
    }

    function check_sensitive_selectors_blocked_without_flag(address target, bytes4 sel) public view {
        vm.assume(PolicyLib.isSensitiveSelector(sel));
        vm.assume(target != address(this) && target != address(0x4337) && target != address(0));
        Rule memory r = Rule(target, sel, 0, 0, 0, 0, 0, new ArgConstraint[](0));
        bytes32 mRoot = keccak256(bytes.concat(this._hashRuleExt(r)));
        Call memory c = Call(target, 0, abi.encodePacked(sel));
        CallAuth memory a = CallAuth(r, new bytes32[](0), new bytes32[][](0));
        (uint8 rc,,) = this._callCheck(mRoot, c, a, address(0x4337), 0);
        assert(rc == Errors.CODE_SENSITIVE_SELECTOR);
    }

    function check_ecdsa_malleability(bytes32 digest, uint8 v, bytes32 r, bytes32 s) public pure {
        vm.assume(v == 27 || v == 28);
        vm.assume(uint256(r) > 0 && uint256(r) < SECP256K1_N);
        vm.assume(uint256(s) > 0 && uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0);
        bytes32 sHigh = bytes32(SECP256K1_N - uint256(s));
        uint8 vFlip = v == 27 ? 28 : 27;
        (, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, vFlip, r, sHigh);
        assert(err != ECDSA.RecoverError.NoError);
    }
}
