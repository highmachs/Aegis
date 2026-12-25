// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

/// @notice 2D EntryPoint nonce lane discipline (PRD 2.3).
library NonceLib {
    uint8 internal constant LANE_OWNER = 0x00;
    uint8 internal constant LANE_SESSION = 0x01;
    uint8 internal constant LANE_ENGINE_MIN = 0x80;

    function decode(uint256 nonce) internal pure returns (uint8 laneType, uint184 laneId, uint64 seq) {
        uint192 key = uint192(nonce >> 64);
        laneType = uint8(key >> 184);
        laneId = uint184(key);
        seq = uint64(nonce);
    }

    function encodeKey(uint8 laneType, uint184 laneId) internal pure returns (uint192) {
        return (uint192(laneType) << 184) | uint192(laneId);
    }

    function isEngineLane(uint8 laneType) internal pure returns (bool) {
        return laneType >= LANE_ENGINE_MIN;
    }
}
