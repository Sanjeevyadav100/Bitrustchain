import json
from pathlib import Path
from web3 import Web3
from mfbr_model import FullMFBRModel
from solidity_utils import compile_bitrust_contracts

compiled = compile_bitrust_contracts()
w3_bdc = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
w3_rec = Web3(Web3.HTTPProvider("http://127.0.0.1:8546"))
assert w3_bdc.is_connected() and w3_rec.is_connected(), "Ensure both Anvil chains are running!"

bdc_acct = w3_bdc.eth.accounts[0]
rec_acct = w3_rec.eth.accounts[0]

def deploy(w3, acct, iface):
    C = w3.eth.contract(abi=iface["abi"], bytecode=iface["bin"])
    tx = C.constructor().transact({"from": acct})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    return w3.eth.contract(address=rcpt.contractAddress, abi=iface["abi"])

bdc = deploy(w3_bdc, bdc_acct, compiled["BDC_Contract"])
rec = deploy(w3_rec, rec_acct, compiled["REC_Contract"])

mfbr = FullMFBRModel()
CHECKPOINT_INTERVAL = 3  # Save checkpoint every N=3 blocks (Section V-C)
latest_checkpoint = {"bdc_block_height": 0, "reputations": {}}
CHECKPOINT_PATH = Path("results/fault_recovery_checkpoint.json")

def sync_event_to_rec(ev):
    block_id = ev["blockID"]
    vi, vj, ts, ok = ev["v_i"], ev["v_j"], ev["timestamp"], ev["success"]
    bdc_root = bdc.functions.getMerkleRoot(block_id).call()

    mfbr.add_interaction(vi, vj, float(ts), ok)
    score, conf = mfbr.evaluate_trust(vi, vj, float(ts), use_indirect=True)

    rec.functions.commitBDCRoot(block_id, bdc_root, 1).transact({"from": rec_acct})
    tx = rec.functions.syncInteraction(
        block_id, 0, vi, vj, int(score * 10000), int(conf * 10000), ts, ok, []
    ).transact({"from": rec_acct})
    w3_rec.eth.wait_for_transaction_receipt(tx)
    return score

# Phase 1: Normal Operation (Blocks 1..3) -> Checkpoint Created at Block #3
print("=== Phase 1: Normal Cross-Chain Sync (Blocks 1 to 3) ===")
normal_txs = [
    ("Car_A", "Car_B", 100, True),
    ("Car_A", "Car_B", 110, True),
    ("Car_A", "Car_B", 120, True),
]
for vi, vj, ts, ok in normal_txs:
    tx = bdc.functions.addBlock(vi, vj, ts, ok).transact({"from": bdc_acct})
    rcpt = w3_bdc.eth.wait_for_transaction_receipt(tx)
    ev = bdc.events.BlockAdded().process_receipt(rcpt)[0]["args"]
    score = sync_event_to_rec(ev)
    print(f"Synced BDC Block #{ev['blockID']} -> REC Score: {score:.4f}")

    if ev["blockID"] % CHECKPOINT_INTERVAL == 0:
        latest_checkpoint = {
            "bdc_block_height": ev["blockID"],
            "reputations": {f"{k[0]}->{k[1]}": v[0] for k, v in mfbr.rec_state.items()}
        }
        encoded = json.dumps(latest_checkpoint, sort_keys=True)
        CHECKPOINT_PATH.write_text(encoded, encoding="utf-8")
        rec.functions.commitCheckpoint(ev["blockID"], Web3.keccak(text=encoded)).transact({"from": rec_acct})
        print(f"--> [CHECKPOINT SAVED] at BDC Height #{ev['blockID']}: {json.dumps(latest_checkpoint)}")

# Phase 2: Simulated Outage (Blocks 4..6 written to BDC while REC relayer is offline)
print("\n=== Phase 2: Relayer Outage (Blocks 4 to 6 logged on BDC only) ===")
outage_txs = [
    ("Car_A", "Car_B", 130, False),  # Malicious drop during outage
    ("Car_A", "Car_B", 140, False),  # Malicious drop during outage
    ("Car_A", "Car_B", 150, False),  # Malicious drop during outage
]
for vi, vj, ts, ok in outage_txs:
    tx = bdc.functions.addBlock(vi, vj, ts, ok).transact({"from": bdc_acct})
    w3_bdc.eth.wait_for_transaction_receipt(tx)
    print(f"BDC recorded offline interaction at t={ts} (Outcome={ok}) — REC still at old score!")

score_before, _, _ = rec.functions.queryRep("Car_A", "Car_B").call()
print(f"REC Score before recovery: {score_before/10000:.4f} (Stale!)")

# Phase 3: Fault Recovery & Event Replay from Checkpoint Height
print("\n=== Phase 3: Reconnection & Event Replay from Checkpoint ===")
resume_height = latest_checkpoint["bdc_block_height"]
missed_logs = bdc.events.BlockAdded().get_logs(from_block=0)
missed_events = [log["args"] for log in missed_logs if log["args"]["blockID"] > resume_height]

# Sort strictly by timestamp (Rule 1) and replay
missed_events.sort(key=lambda e: e["timestamp"])
for ev in missed_events:
    score = sync_event_to_rec(ev)
    print(f"Replayed BDC Block #{ev['blockID']} (t={ev['timestamp']}) -> Updated REC Score: {score:.4f}")

score_after, _, _ = rec.functions.queryRep("Car_A", "Car_B").call()
print(f"\nRecovery Complete! Final REC Score after replay: {score_after/10000:.4f}")
