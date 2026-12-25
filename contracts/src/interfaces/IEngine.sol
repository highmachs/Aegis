// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";

/// @notice Narrow hook interface for future execution/validation engines (AD-06, lane types 0x80..0xff).
interface IEngine {
    function validateEngineOp(
        uint8 laneType,
        uint184 laneId,
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) external returns (uint256 validationData);

    function executeEngineOp(bytes calldata data) external;
}
