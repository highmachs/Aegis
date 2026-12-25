// SPDX-License-Identifier: MIT
pragma solidity ^0.8.31;

import {AegisAccount} from "./AegisAccount.sol";

/// @title AegisDelegate7702 — Mode B EIP-7702 delegation target (PRD 1.5, 8.1, 9.4).
contract AegisDelegate7702 is AegisAccount {
    constructor(address entryPoint_, address governance_, address helper_)
        AegisAccount(entryPoint_, governance_, helper_)
    {}
}
