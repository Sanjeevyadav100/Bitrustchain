import time
import math
from scipy.stats import beta
from solcx import install_solc
from web3 import Web3
from solidity_utils import compile_bitrust_contracts

# 1. Compile Solidity Contracts
print("Installing/loading solc 0.8.20...")
install_solc("0.8.20")
compiled = compile_bitrust_contracts()
bdc_interface = compiled["BDC_Contract"]
rec_interface = compiled["REC_Contract"]

# 2. Connect to Dual Chains (BDC on 8545, REC on 8546)
w3_bdc = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
w3_rec = Web3(Web3.HTTPProvider("http://127.0.0.1:8546"))
assert w3_bdc.is_connected() and w3_rec.is_connected(), "Start both Anvil nodes first!"

bdc_acct = w3_bdc.eth.accounts[0]
rec_acct = w3_rec.eth.accounts[0]

def deploy(w3, acct, interface):
    Contract = w3.eth.contract(abi=interface["abi"], bytecode=interface["bin"])
    tx_hash = Contract.constructor().transact({"from": acct})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    return w3.eth.contract(address=receipt.contractAddress, abi=interface["abi"])

bdc = deploy(w3_bdc, bdc_acct, bdc_interface)
rec = deploy(w3_rec, rec_acct, rec_interface)
print(f"BDC deployed at: {bdc.address}")
print(f"REC deployed at: {rec.address}\n")

# 3. Lightweight MFBR Calculator
records = []
def compute_mfbr(v_i, v_j, t_0):
    T, u, lam, eps = 150.0, 0.03, 0.5, 0.15
    H = [r for r in records if r[0] == v_i and r[1] == v_j and (t_0 - T) <= r[2] <= t_0]
    S, F = 0.0, 0.0
    for _, _, tk, ok in H:
        decay = math.exp(-lam * (t_0 - tk))
        if ok: S += decay
        else: F += decay
    R_D = ((S + 1.0) / (S + F + 2.0)) * math.exp(-u * F)
    a, b = max(S, 1e-3), max(F, 1e-3)
    gamma = float(beta.cdf(min(1.0, R_D + eps), a, b) - beta.cdf(max(0.0, R_D - eps), a, b))
    return R_D, gamma

# 4. Simulate Vehicle Interactions -> BDC -> Event Trigger -> REC Sync
test_events = [
    ("Car_1", "Car_2", 10, True),
    ("Car_1", "Car_2", 20, True),
    ("Car_1", "Car_2", 30, False),  # Malicious packet drop
    ("Car_1", "Car_2", 40, False),  # Second malicious drop
]

t_start = time.time()
for vi, vj, ts, ok in test_events:
    # Step A: Vehicle/RSU submits interaction to BDC
    tx = bdc.functions.addBlock(vi, vj, ts, ok).transact({"from": bdc_acct})
    receipt = w3_bdc.eth.wait_for_transaction_receipt(tx)
    event = bdc.events.BlockAdded().process_receipt(receipt)[0]["args"]

    # Step B: Cross-chain Event Listener catches BlockAdded & fetches Merkle Root
    block_id = event["blockID"]
    bdc_root = bdc.functions.getMerkleRoot(block_id).call()
    records.append((vi, vj, ts, ok))
    score, conf = compute_mfbr(vi, vj, ts)

    # Step C: Commit the authenticated BDC root then its proof-bearing leaf.
    rec.functions.commitBDCRoot(block_id, bdc_root, 1).transact({"from": rec_acct})
    tx_rec = rec.functions.syncInteraction(
        block_id, 0, vi, vj, int(score * 10000), int(conf * 10000), ts, ok, []
    ).transact({"from": rec_acct})
    w3_rec.eth.wait_for_transaction_receipt(tx_rec)

    rep_scaled, conf_scaled, last_t = rec.functions.queryRep(vi, vj).call()
    print(f"[Block #{block_id} | t={ts}] Outcome={ok} -> REC Score={rep_scaled/10000:.4f}, Confidence={conf_scaled/10000:.4f}")

elapsed = time.time() - t_start
print(f"\nDual-Chain Sync Complete! End-to-End TPS: {len(test_events)/elapsed:.2f}")
