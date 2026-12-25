# My Learnings

Building AEGIS taught me way more about smart-account internals, low-level EVM rules, and honest verification than any tutorial ever did. Here are the things that actually stuck with me.

## Splitting contracts to stay under the bytecode limit

At first, putting everything inside one `AegisAccount` contract pushed runtime bytecode right up against EIP-170 (24,576 B). Splitting admin queues, timelocks, and guardian recovery into `AegisGovernance` (called with plain `CALL` and `_origCaller()` appended) and stateless checks into `AegisHelper` (called with `STATICCALL`) brought `AegisAccount` down to 22,081 B. The bonus was getting rid of `DELEGATECALL` completely inside the core account, which makes reasoning about storage safety much easier.

## EIP-7702 nonces and ERC-7201 storage namespaces

Mode B lets a normal EOA attach smart-account code without migrating its address. Two subtle things tripped me up until I actually ran them against Anvil:

- When an EOA submits a self-sponsored type-0x04 transaction, the authorization nonce has to be `current_nonce + 1`, not `current_nonce`.
- Because an EOA could delegate to different contracts over time, putting state at slot 0 is asking for collisions. Namespacing every domain (`aegis.core`, `aegis.budget`, `aegis.sessions`, `aegis.admin`, `aegis.recovery`) with ERC-7201 formulas keeps everything separated cleanly.

## Mutation testing is brutal, and it catches lazy assertions

I thought my adversarial tests were already solid until I actually mutated `contracts/src/` one line at a time in parallel worker copies and watched four mutants survive:

- `M-09` (removing the hard-floor check on `EntryPoint` / `address(this)`) survived because my test had `FLAG_WILDCARD_SELECTOR` set with wildcards disabled, so a completely different check blocked the call first.
- `M-10` (zeroing `domainSeparator` in recovery) survived because the test only checked that a wrong `chainId` reverted, never checking that the valid `domainSeparator` succeeded.
- `M-13` (dropping the lane check on owner signatures) survived because the tamper test never tried submitting an owner signature on a session nonce lane.
- `M-15` (dropping the upper-96-bit check in `OP_ADDR_NEQ`) survived because the test sent a dirty-bit *forbidden* address instead of a dirty-bit *allowed* address.

Once I fixed those four tests, all 11 mutants (`M-05` to `M-15`) died cleanly. Seeing `M-14` (`<=` vs `==`) survive also reminded me to think about equivalent mutants under monotonic `block.timestamp`.

## Real integrations always catch bugs that unit logic misses

Running the live daemon against Anvil caught two real Rust bugs right away:

- `serde_json` refuses to serialize a `BTreeMap` whose key is an enum variant with data (`Asset::Token(Address)`). It failed quietly inside `aegis_evaluateCalls` only when a call returned `Allow`, while `SoftFail` and `Deny` serialized fine. Converting the map keys to plain strings fixed it.
- In `policy-sim`, `revm` defaulted `TxEnv.chain_id` to `1` even though `CfgEnv.chain_id` was `31337`, and left the simulation caller balance at zero, causing `InvalidChainId` and `LackOfFundForMaxFee` before any bytecode even ran.

Running live Pimlico Alto against canonical `EntryPoint v0.9.0` also taught me how picky ERC-7562 actually is. Even a single `SSTORE` during `validateUserOp` breaks bundlers. Checking the trace and confirming `writes: {}` felt great, and finding an upstream ABI decoding quirk in Alto's `viem@2.44.4` build under `--safe-mode true` reminded me to verify third-party tooling instead of assuming my own contract is the only thing that can fail.

## Keeping formal tools honest

I learned not to force every tool into a box it cannot solve. Early draft symbolic tests had weak placeholders just to avoid solver timeouts. Replacing them with real proofs that actually terminate (`9/9` in Halmos on `PolicyLib`, `MerkleLib`, `SpendLib`, `NonceLib`, and `ECDSA`, plus `4/4` `BTreeMap`-free harnesses in Kani) and pairing them with Quint, Medusa, Echidna, Slither, and differential fuzzing between Rust and C++23 gave much stronger real assurance. I also ran into Kani issue `#4770` with `ruint` calling `llvm.x86.subborrow.64`, which was a good reminder to document real tool limits openly rather than hiding them.

## Bytecode reproducibility matters

Pinning `solc 0.8.33`, `evm_version = "osaka"`, `bytecode_hash = "none"`, and `cbor_metadata = false` gave identical keccak256 hashes across Windows and WSL2 for all 8 deployed contracts. Knowing the exact bits you audited are the exact bits compiled on another machine removes a whole class of silent build drift.
