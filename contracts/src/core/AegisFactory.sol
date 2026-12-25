// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {IAegisAccount, InitConfig} from "../interfaces/IAegisAccount.sol";
import {Errors} from "../libs/Errors.sol";

/// @title AegisFactory — Counterfactual ERC-1167 CREATE2 factory (PRD 1.5, 8.4).
contract AegisFactory {
    address public immutable IMPLEMENTATION;
    address public immutable ENTRY_POINT;

    event AccountDeployed(address indexed account, bytes32 indexed configHash, bytes32 userSalt);

    constructor(address implementation_, address entryPoint_) {
        if (implementation_ == address(0) || entryPoint_ == address(0)) revert Errors.InvalidConfig();
        IMPLEMENTATION = implementation_;
        ENTRY_POINT = entryPoint_;
    }

    function getAddress(InitConfig calldata cfg, bytes32 userSalt) public view returns (address) {
        bytes32 salt = keccak256(abi.encode(keccak256(abi.encode(cfg)), userSalt));
        return Clones.predictDeterministicAddress(IMPLEMENTATION, salt, address(this));
    }

    function createAccount(InitConfig calldata cfg, bytes32 userSalt) external returns (address account) {
        if (cfg.mode != 1) revert Errors.InvalidConfig();
        bytes32 configHash = keccak256(abi.encode(cfg));
        bytes32 salt = keccak256(abi.encode(configHash, userSalt));
        account = Clones.predictDeterministicAddress(IMPLEMENTATION, salt, address(this));
        if (account.code.length > 0) return account;
        account = Clones.cloneDeterministic(IMPLEMENTATION, salt);
        IAegisAccount(account).initialize(cfg, "");
        emit AccountDeployed(account, configHash, userSalt);
    }
}
