// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

/// @notice ERC-7913 style external signer verifier interface.
interface ISignerVerifier {
    /// @dev MUST return ISignerVerifier.verify.selector on success, any other value on failure.
    ///      MUST NOT revert on bad signatures.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
