// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC1155} from "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Call, IAegisAccount} from "../../src/interfaces/IAegisAccount.sol";

contract TokenA is ERC20 {
    constructor() ERC20("Token A", "TKA") {}

    function mint(address to, uint256 amt) external {
        _mint(to, amt);
    }
}

/// @dev Fee-on-transfer ERC20 taking 10% burn fee on transfers (triggers post-condition check).
contract TokenB is ERC20 {
    constructor() ERC20("Fee Token", "TKB") {}

    function mint(address to, uint256 amt) external {
        _mint(to, amt);
    }

    function _update(address from, address to, uint256 value) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = value / 10;
            super._update(from, address(0), fee);
            super._update(from, to, value - fee);
        } else {
            super._update(from, to, value);
        }
    }
}

interface ITransferHookReceiver {
    function onTokenReceive(address from, uint256 amount) external;
}

/// @dev ERC-777-style callback token attempting reentrancy on recipient or sender.
contract TokenC is ERC20 {
    address public callbackTarget;
    bytes public callbackPayload;

    constructor() ERC20("Hook Token", "TKC") {}

    function mint(address to, uint256 amt) external {
        _mint(to, amt);
    }

    function setHook(address target, bytes calldata payload) external {
        callbackTarget = target;
        callbackPayload = payload;
    }

    function transfer(address to, uint256 value) public override returns (bool) {
        bool ok = super.transfer(to, value);
        if (callbackTarget != address(0)) {
            (bool reOk,) = callbackTarget.call(callbackPayload);
            reOk;
        }
        return ok;
    }
}

/// @dev Lying token claiming arbitrary balance or draining extra from allowance without transfer.
contract TokenD is ERC20 {
    mapping(address => uint256) public spoofDelta;
    bool public extraDrain;

    constructor() ERC20("Lying Token", "TKD") {}

    function mint(address to, uint256 amt) external {
        _mint(to, amt);
    }

    function setSpoof(address who, uint256 delta, bool drain) external {
        spoofDelta[who] = delta;
        extraDrain = drain;
    }

    function transferFrom(address from, address to, uint256 value) public override returns (bool) {
        bool ok = super.transferFrom(from, to, value);
        if (extraDrain) {
            uint256 bal = balanceOf(from);
            uint256 steal = bal >= value ? value : bal;
            if (steal > 0) _transfer(from, to, steal);
        }
        return ok;
    }
}

contract MockERC721 is ERC721 {
    uint256 public nextId = 1;

    constructor() ERC721("MockNFT", "MNFT") {}

    function mint(address to) external returns (uint256 id) {
        id = nextId++;
        _mint(to, id);
    }
}

contract MockERC1155 is ERC1155 {
    constructor() ERC1155("https://aegis.local/{id}.json") {}

    function mint(address to, uint256 id, uint256 amt) external {
        _mint(to, id, amt, "");
    }
}

contract RouterMock {
    event Swapped(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOutMin, address recipient);
    mapping(address => bool) public allowFail;

    function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOutMin, address recipient)
        external
        payable
        returns (uint256)
    {
        if (allowFail[tokenIn]) revert("ROUTER_FAIL");
        if (tokenIn != address(0)) {
            bool ok = ERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
            require(ok, "TRANSFER_FROM_FAIL");
        }
        emit Swapped(tokenIn, tokenOut, amountIn, amountOutMin, recipient);
        return amountOutMin;
    }

    function deposit() external payable {}
    function multicall(bytes[] calldata) external payable {}
    function execWithTail(uint256 x, bytes calldata tail) external returns (uint256, uint256) {
        return (x, tail.length);
    }
}

contract Reenterer {
    address public target;
    bytes public payload;
    bool public lastSuccess;

    function arm(address t, bytes calldata p) external {
        target = t;
        payload = p;
    }

    function ping() external payable {
        (lastSuccess,) = target.call(payload);
    }

    receive() external payable {
        if (target != address(0) && payload.length > 0) {
            (lastSuccess,) = target.call(payload);
        }
    }
}

contract GriefTarget {
    bool public burnAllGas;
    bool public returnBomb;

    function setMode(bool gasBomb, bool retBomb) external {
        burnAllGas = gasBomb;
        returnBomb = retBomb;
    }

    function act(uint256) external payable {
        if (burnAllGas) {
            assembly {
                invalid()
            }
        }
        if (returnBomb) {
            assembly {
                revert(0, 65536)
            }
        }
        revert("EXPLICIT_REVERT");
    }

    receive() external payable {}
}

contract RecordingSink {
    uint256 public count;
    uint256 public totalEth;
    bytes32 public lastHash;

    function record(uint256 x, address y) external payable returns (uint256) {
        count++;
        totalEth += msg.value;
        lastHash = keccak256(abi.encode(x, y, msg.value));
        return x;
    }

    receive() external payable {
        count++;
        totalEth += msg.value;
    }
}

contract GasBombGuardian1271 is IERC1271 {
    uint256 public mode; // 0 = valid, 1 = infinite loop, 2 = invalid magic
    address public owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function setMode(uint256 m) external {
        mode = m;
    }

    function isValidSignature(bytes32 hash, bytes memory sig) external view returns (bytes4) {
        if (mode == 1) {
            uint256 x = 1;
            while (x > 0) {
                x++;
            }
        }
        if (mode == 2) return 0xdeadbeef;
        if (sig.length != 65) return 0xffffffff;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, sig);
        if (err == ECDSA.RecoverError.NoError && recovered == owner) {
            return IERC1271.isValidSignature.selector;
        }
        return 0xffffffff;
    }
}

/// @dev Mock EntryPoint lacking ReentrancyGuard to test S-08 account-level guard in isolation.
contract MockEntryPointNoGuard {
    bytes32 public currentUserOpHash;

    function callExecuteSession(IAegisAccount acct, bytes calldata data, bytes32 opHash) external {
        currentUserOpHash = opHash;
        (bool ok, bytes memory ret) = address(acct).call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function getCurrentUserOpHash() external view returns (bytes32) {
        return currentUserOpHash;
    }

    function withdrawTo(address payable to, uint256 amount) external {
        (bool ok,) = to.call{value: amount}("");
        require(ok);
    }

    receive() external payable {}
}
