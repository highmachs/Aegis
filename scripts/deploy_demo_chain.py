"""Deploy live AEGIS contracts & Mode A account onto local Anvil Osaka (chain 31337)."""

import json
import subprocess
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "contracts" / "out"
RPC = "http://127.0.0.1:8545"
# Standard Anvil dev accounts (local-only, never used on any live network)
DEPLOYER_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
OWNER_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
OWNER_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
G1 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
G2 = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
G3 = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"
ENTRYPOINT_V09 = "0x433709009B8330FDa32311DF1C2AFA402eD8D009"


def rpc(method: str, params: list):
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode()
    req = urllib.request.Request(RPC, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data["result"]


def load_artifact(rel: str) -> dict:
    return json.loads((OUT / rel).read_text(encoding="utf-8"))


def cast_cmd(args: list[str]) -> str:
    res = subprocess.run(["cast", *args], capture_output=True, text=True, check=True)
    return res.stdout.strip()


DEPLOYER_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"


def wait_receipt(tx_hash: str) -> dict:
    import time
    for _ in range(50):
        rcpt = rpc("eth_getTransactionReceipt", [tx_hash])
        if rcpt:
            if rcpt.get("status") != "0x1":
                raise RuntimeError(f"tx reverted: {tx_hash}")
            return rcpt
        time.sleep(0.1)
    raise RuntimeError(f"receipt timeout: {tx_hash}")


def deploy_contract(rel: str, ctor_args: list[str] | None = None) -> tuple[str, str]:
    art = load_artifact(rel)
    bytecode = art["bytecode"]["object"]
    if not bytecode.startswith("0x"):
        bytecode = "0x" + bytecode
    if ctor_args:
        abi_inputs = []
        for item in art.get("abi", []):
            if item.get("type") == "constructor":
                abi_inputs = [i["type"] for i in item.get("inputs", [])]
                break
        sig = f"constructor({','.join(abi_inputs)})"
        encoded = cast_cmd(["abi-encode", sig, *ctor_args])
        bytecode = bytecode + encoded.removeprefix("0x")
    tx_hash = rpc("eth_sendTransaction", [{"from": DEPLOYER_ADDR, "data": bytecode, "gas": hex(8_000_000)}])
    rcpt = wait_receipt(tx_hash)
    return rcpt["contractAddress"], rcpt["transactionHash"]


def main() -> None:
    chain_id = int(rpc("eth_chainId", []), 16)
    if chain_id != 31337:
        raise RuntimeError(f"Expected chain 31337, got {chain_id}")

    # 1. Deploy initialized EntryPoint v0.9 and etch its runtime at canonical address
    ep_tmp, ep_tx = deploy_contract("EntryPoint.sol/EntryPoint.json")
    ep_runtime = rpc("eth_getCode", [ep_tmp, "latest"])
    rpc("anvil_setCode", [ENTRYPOINT_V09, ep_runtime])

    # 2. Deploy AEGIS core & verifiers
    gov, gov_tx = deploy_contract("AegisGovernance.sol/AegisGovernance.json")
    helper, helper_tx = deploy_contract("AegisHelper.sol/AegisHelper.json")
    impl, impl_tx = deploy_contract("AegisAccount.sol/AegisAccount.json", [ENTRYPOINT_V09, gov, helper])
    factory, factory_tx = deploy_contract("AegisFactory.sol/AegisFactory.json", [impl, ENTRYPOINT_V09])
    del7702, del7702_tx = deploy_contract("AegisDelegate7702.sol/AegisDelegate7702.json", [ENTRYPOINT_V09, gov, helper])
    p256, p256_tx = deploy_contract("P256Verifier.sol/P256Verifier.json")
    webauthn, webauthn_tx = deploy_contract("WebAuthnVerifier.sol/WebAuthnVerifier.json")
    multisig, multisig_tx = deploy_contract("WeightedMultiSigner.sol/WeightedMultiSigner.json")
    token_a, token_a_tx = deploy_contract("Mocks.sol/TokenA.json")
    sink, sink_tx = deploy_contract("Mocks.sol/RecordingSink.json")

    # 3. Create live Mode A AegisAccount via AegisFactory.createAccount
    init_sig = (
        "(bytes,bytes[],uint8,uint48,uint48,uint48,uint48,uint48,uint48,uint32,"
        "uint128,uint128,uint128,uint128,bool,bool,bool,uint8)"
    )
    cfg_tuple = (
        f"({OWNER_ADDR},"
        f"[{G1},{G2},{G3}],"
        "2,"            # guardianThreshold
        "172800,"       # adminDelay (48h)
        "259200,"       # recoveryDelay (72h)
        "1209600,"      # recoveryExpiry (14d)
        "604800,"       # lockDuration (7d)
        "1209600,"      # lockCooldown (14d)
        "2592000,"      # maxSessionLifetime (30d)
        "86400,"        # accountWindowSeconds (1d)
        "5000000000000000000,"   # nativePerWindowCap (5 ETH)
        "20000000000000000000,"  # nativeLifetimeCap (20 ETH)
        "50000000000,"           # defaultTokenPerWindowCap (50,000e6)
        "200000000000,"          # defaultTokenLifetimeCap (200,000e6)
        "false,false,false,1)"   # allowWT, allowWS, allowSens, mode=1 (Mode A)
    )
    salt = "0x" + "00" * 31 + "01"
    acct_addr = cast_cmd(
        ["call", "--rpc-url", RPC, factory, f"getAddress({init_sig},bytes32)(address)", cfg_tuple, salt]
    ).strip()
    create_rcpt = json.loads(
        cast_cmd(
            [
                "send", "--rpc-url", RPC, "--private-key", DEPLOYER_PK, "--json",
                factory, f"createAccount({init_sig},bytes32)", cfg_tuple, salt,
            ]
        )
    )
    # 4. Fund account (2 ETH), EntryPoint deposit (1 ETH), TokenA mint (10,000e6)
    fund_tx = json.loads(
        cast_cmd(
            ["send", "--rpc-url", RPC, "--private-key", DEPLOYER_PK, "--json", acct_addr, "--value", "2ether"]
        )
    )["transactionHash"]
    dep_tx = json.loads(
        cast_cmd(
            [
                "send", "--rpc-url", RPC, "--private-key", DEPLOYER_PK, "--json",
                ENTRYPOINT_V09, "depositTo(address)", acct_addr, "--value", "1ether",
            ]
        )
    )["transactionHash"]
    mint_tx = json.loads(
        cast_cmd(
            [
                "send", "--rpc-url", RPC, "--private-key", DEPLOYER_PK, "--json",
                token_a, "mint(address,uint256)", acct_addr, "10000000000",
            ]
        )
    )["transactionHash"]

    def code_size(addr: str) -> int:
        c = rpc("eth_getCode", [addr, "latest"])
        return (len(c) - 2) // 2 if c and c != "0x" else 0

    state = {
        "chain_id": chain_id,
        "rpc_url": RPC,
        "contracts": {
            "EntryPoint": {"address": ENTRYPOINT_V09, "tx": ep_tx, "bytes": code_size(ENTRYPOINT_V09)},
            "AegisGovernance": {"address": gov, "tx": gov_tx, "bytes": code_size(gov)},
            "AegisHelper": {"address": helper, "tx": helper_tx, "bytes": code_size(helper)},
            "AegisAccountImpl": {"address": impl, "tx": impl_tx, "bytes": code_size(impl)},
            "AegisFactory": {"address": factory, "tx": factory_tx, "bytes": code_size(factory)},
            "AegisDelegate7702": {"address": del7702, "tx": del7702_tx, "bytes": code_size(del7702)},
            "P256Verifier": {"address": p256, "tx": p256_tx, "bytes": code_size(p256)},
            "WebAuthnVerifier": {"address": webauthn, "tx": webauthn_tx, "bytes": code_size(webauthn)},
            "WeightedMultiSigner": {"address": multisig, "tx": multisig_tx, "bytes": code_size(multisig)},
            "TokenA": {"address": token_a, "tx": token_a_tx, "bytes": code_size(token_a)},
            "RecordingSink": {"address": sink, "tx": sink_tx, "bytes": code_size(sink)},
        },
        "mode_a_account": {
            "address": acct_addr,
            "owner": OWNER_ADDR,
            "guardians": [G1, G2, G3],
            "threshold": 2,
            "create_tx": create_rcpt["transactionHash"],
            "fund_tx": fund_tx,
            "deposit_tx": dep_tx,
            "mint_tx": mint_tx,
            "proxy_bytes": code_size(acct_addr),
        },
    }
    (ROOT / "demo_state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(f"DEPLOYED_OK account={acct_addr} impl_bytes={code_size(impl)} proxy_bytes={code_size(acct_addr)}")


if __name__ == "__main__":
    main()
