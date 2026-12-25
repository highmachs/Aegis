// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {ArgConstraint, Call, CallAuth, Rule} from "../interfaces/IAegisAccount.sol";
import {Errors} from "./Errors.sol";
import {MerkleLib} from "./MerkleLib.sol";

/// @notice Policy rule hashing and matching engine (PRD 3.2-3.3, 7.3-7.4, 10.5).
library PolicyLib {
    uint256 internal constant MAX_ARGS_PER_RULE = 4;

    uint16 internal constant FLAG_ETH_TRANSFER = 1 << 0;
    uint16 internal constant FLAG_WILDCARD_TARGET = 1 << 1;
    uint16 internal constant FLAG_WILDCARD_SELECTOR = 1 << 2;
    uint16 internal constant FLAG_ASSET_OUTFLOW = 1 << 3;
    uint16 internal constant FLAG_ALLOW_SENSITIVE = 1 << 4;
    uint16 internal constant FLAG_OPAQUE_TAIL = 1 << 5;
    uint16 internal constant ALL_FLAGS_MASK = 0x003f;

    uint8 internal constant OP_EQ = 0;
    uint8 internal constant OP_NEQ = 1;
    uint8 internal constant OP_LTE = 2;
    uint8 internal constant OP_GTE = 3;
    uint8 internal constant OP_IN_SET = 4;
    uint8 internal constant OP_MASK_EQ = 5;
    uint8 internal constant OP_ADDR_NEQ = 6;
    uint8 internal constant OP_ADDR_EQ = 7;

    uint8 internal constant OUTFLOW_NONE = 0;
    uint8 internal constant OUTFLOW_ERC20_TRANSFER = 1;
    uint8 internal constant OUTFLOW_ERC20_APPROVE = 2;
    uint8 internal constant OUTFLOW_ERC20_TRANSFERFROM_SELF = 3;
    uint8 internal constant OUTFLOW_ERC721_TRANSFER_SELF = 4;
    uint8 internal constant OUTFLOW_ERC1155_TRANSFER_SELF = 5;

    bytes32 internal constant ARG_TYPEHASH =
        keccak256("ArgConstraint(uint8 index,uint8 op,bytes32 operand,bytes32 operand2)");
    bytes32 internal constant RULE_TYPEHASH = keccak256(
        "Rule(address target,bytes4 selector,uint128 maxValue,uint16 flags,uint8 words,uint8 outflowKind,uint8 amountArg,bytes32 argsHash)"
    );

    function hashRule(Rule calldata r) internal pure returns (bytes32 res) {
        ArgConstraint[] calldata args = r.args;
        uint256 n = args.length;
        bytes32 argTypeHash = ARG_TYPEHASH;
        bytes32 ruleTypeHash = RULE_TYPEHASH;
        address tgt = r.target;
        bytes4 sel = r.selector;
        uint128 maxVal = r.maxValue;
        uint16 flg = r.flags;
        uint8 wrd = r.words;
        uint8 okind = r.outflowKind;
        uint8 aarg = r.amountArg;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 32), n)
            let scratch := add(ptr, add(64, mul(n, 32)))
            mstore(scratch, argTypeHash)
            let curArgOff := args.offset
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let argBase := add(curArgOff, mul(i, 128))
                mstore(add(scratch, 32), and(calldataload(argBase), 0xff))
                mstore(add(scratch, 64), and(calldataload(add(argBase, 32)), 0xff))
                mstore(add(scratch, 96), calldataload(add(argBase, 64)))
                mstore(add(scratch, 128), calldataload(add(argBase, 96)))
                mstore(add(ptr, add(64, mul(i, 32))), keccak256(scratch, 160))
            }
            let argsHash := keccak256(ptr, add(64, mul(n, 32)))
            mstore(ptr, ruleTypeHash)
            mstore(add(ptr, 32), tgt)
            mstore(add(ptr, 64), sel)
            mstore(add(ptr, 96), maxVal)
            mstore(add(ptr, 128), flg)
            mstore(add(ptr, 160), wrd)
            mstore(add(ptr, 192), okind)
            mstore(add(ptr, 224), aarg)
            mstore(add(ptr, 256), argsHash)
            res := keccak256(ptr, 288)
        }
    }

    function isSensitiveSelector(bytes4 sel) internal pure returns (bool) {
        return sel == 0xa22cb465 || sel == 0xd505accf || sel == 0x8fcbaf0c || sel == 0x2b67b570
            || sel == 0x2a2d80d1 || sel == 0x87517c45 || sel == 0xcc53287f || sel == 0x39509351
            || sel == 0xf2fde38b || sel == 0x3659cfe6 || sel == 0x4f1ef286;
    }

    function validateRuleStructure(Rule calldata r) internal pure returns (bool) {
        if ((r.flags & ~ALL_FLAGS_MASK) != 0 || r.args.length > MAX_ARGS_PER_RULE || r.outflowKind > 5) return false;
        bool opaqueTail = (r.flags & FLAG_OPAQUE_TAIL) != 0;
        bool outflow = (r.flags & FLAG_ASSET_OUTFLOW) != 0;
        bool ethTransfer = (r.flags & FLAG_ETH_TRANSFER) != 0;
        if ((opaqueTail && outflow) || (ethTransfer && (outflow || r.words != 0 || r.selector != 0 || r.args.length != 0))) {
            return false;
        }
        if (outflow ? (r.outflowKind == 0 || r.amountArg >= r.words) : r.outflowKind != 0) return false;
        for (uint256 i = 0; i < r.args.length; ++i) {
            ArgConstraint calldata a = r.args[i];
            if (a.op > OP_ADDR_EQ || (a.op != OP_MASK_EQ && a.operand2 != 0) || a.index >= r.words) return false;
        }
        return true;
    }

    function checkCall(
        bytes32 merkleRoot,
        Call calldata c,
        CallAuth calldata auth,
        address acct,
        address entryPoint,
        uint8 hcFlags
    ) internal pure returns (uint8 reasonCode, address outflowAsset, uint256 outflowAmount) {
        Rule calldata r = auth.rule;
        if (!MerkleLib.verifyMerkle(merkleRoot, MerkleLib.hashLeaf(hashRule(r)), auth.proof)) {
            return (Errors.CODE_BAD_PROOF, address(0), 0);
        }
        if (!validateRuleStructure(r)) return (Errors.CODE_UNKNOWN_FLAG_OR_OP, address(0), 0);
        if (c.target == acct || c.target == entryPoint || c.target == address(0)) {
            return (Errors.CODE_HARD_FLOOR_VIOLATION, address(0), 0);
        }
        if ((r.flags & FLAG_WILDCARD_TARGET) != 0) {
            if ((hcFlags & 1) == 0) return (Errors.CODE_TARGET_MISMATCH, address(0), 0);
        } else if (c.target != r.target) {
            return (Errors.CODE_TARGET_MISMATCH, address(0), 0);
        }

        if ((r.flags & FLAG_ETH_TRANSFER) != 0) {
            if (c.data.length != 0) return (Errors.CODE_SELECTOR_MISMATCH, address(0), 0);
        } else {
            if (c.data.length < 4) return (Errors.CODE_CALLDATA_LENGTH_MISMATCH, address(0), 0);
            bytes4 sel;
            bytes calldata cd = c.data;
            assembly ("memory-safe") {
                sel := calldataload(cd.offset)
            }
            if ((r.flags & FLAG_WILDCARD_SELECTOR) != 0) {
                if ((hcFlags & 2) == 0) return (Errors.CODE_SELECTOR_MISMATCH, address(0), 0);
            } else if (sel != r.selector) {
                return (Errors.CODE_SELECTOR_MISMATCH, address(0), 0);
            }
            if (isSensitiveSelector(sel) && ((r.flags & FLAG_ALLOW_SENSITIVE) == 0 || (hcFlags & 4) == 0)) {
                return (Errors.CODE_SENSITIVE_SELECTOR, address(0), 0);
            }
            uint256 expectedLen = 4 + 32 * uint256(r.words);
            if ((r.flags & FLAG_OPAQUE_TAIL) != 0 ? c.data.length < expectedLen : c.data.length != expectedLen) {
                return (Errors.CODE_CALLDATA_LENGTH_MISMATCH, address(0), 0);
            }
        }

        if (c.value > r.maxValue) return (Errors.CODE_VALUE_EXCEEDS_RULE, address(0), 0);
        if (!_checkArgs(r.args, c.data, auth.argSetProofs)) return (Errors.CODE_ARG_CONSTRAINT_FAILED, address(0), 0);

        if ((r.flags & FLAG_ASSET_OUTFLOW) != 0) {
            outflowAsset = c.target;
            if (r.outflowKind == OUTFLOW_ERC721_TRANSFER_SELF) {
                outflowAmount = 1;
            } else {
                uint8 amtIdx = r.amountArg;
                bytes calldata cdata = c.data;
                assembly ("memory-safe") {
                    outflowAmount := calldataload(add(cdata.offset, add(4, mul(amtIdx, 32))))
                }
            }
        }
    }

    function _checkArgs(ArgConstraint[] calldata args, bytes calldata data, bytes32[][] calldata argSetProofs)
        private
        pure
        returns (bool)
    {
        uint256 inSetIdx = 0;
        for (uint256 i = 0; i < args.length;) {
            ArgConstraint calldata a = args[i];
            bytes32 word;
            uint8 idx = a.index;
            assembly ("memory-safe") {
                word := calldataload(add(data.offset, add(4, mul(idx, 32))))
            }
            bool ok;
            if (a.op == OP_EQ) ok = (word == a.operand);
            else if (a.op == OP_NEQ) ok = (word != a.operand);
            else if (a.op == OP_LTE) ok = (uint256(word) <= uint256(a.operand));
            else if (a.op == OP_GTE) ok = (uint256(word) >= uint256(a.operand));
            else if (a.op == OP_IN_SET) {
                if (inSetIdx >= argSetProofs.length) return false;
                ok = MerkleLib.verifyWordInSet(a.operand, word, argSetProofs[inSetIdx++]);
            } else if (a.op == OP_MASK_EQ) ok = ((word & a.operand2) == a.operand);
            else if (a.op == OP_ADDR_NEQ) {
                ok = ((uint256(word) >> 160) == 0) && (uint160(uint256(word)) != uint160(uint256(a.operand)));
            } else if (a.op == OP_ADDR_EQ) {
                ok = ((uint256(word) >> 160) == 0) && (uint160(uint256(word)) == uint160(uint256(a.operand)));
            }
            if (!ok) return false;
            unchecked { ++i; }
        }
        return true;
    }
}
