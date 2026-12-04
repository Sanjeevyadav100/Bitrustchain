import math
import random
import time
import xml.etree.ElementTree as ET
from web3 import Web3
from mfbr_model import FullMFBRModel
from solidity_utils import compile_bitrust_contracts

# 1. Compile & Deploy Contracts to BDC (8545) and REC (8546)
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
print(f"Deployed BDC: {bdc.address} | REC: {rec.address}")

# 2. Parse SUMO FCD Mobility Traces to Generate V2V Interactions
def extract_sumo_interactions(fcd_path, comm_range=250.0, max_events=60):
    tree = ET.parse(fcd_path)
    root = tree.getroot()
    rng = random.Random(42)

    all_vehicles = set()
    timesteps = []
    for ts_elem in root.findall("timestep"):
        t = int(float(ts_elem.get("time")))
        vehicles = []
        for v in ts_elem.findall("vehicle"):
            vid = v.get("id")
            all_vehicles.add(vid)
            vehicles.append((vid, float(v.get("x")), float(v.get("y"))))
        timesteps.append((t, vehicles))

    # Assign 30% of vehicles as malicious attackers (Table III: 20%-80%)
    sorted_v = sorted(all_vehicles)
    malicious_set = set(sorted_v[:max(1, int(len(sorted_v) * 0.30))])
    print(f"Total SUMO Vehicles: {len(sorted_v)} | Malicious Vehicles (30%): {len(malicious_set)}")

    events = []
    for t, vehicles in timesteps:
        if t == 0 or len(vehicles) < 2:
            continue
        for i in range(len(vehicles)):
            for j in range(i + 1, len(vehicles)):
                v1, x1, y1 = vehicles[i]
                v2, x2, y2 = vehicles[j]
                dist = math.hypot(x1 - x2, y1 - y2)
                if dist <= comm_range and rng.random() < 0.15:
                    success = (rng.random() > 0.85) if (v2 in malicious_set) else (rng.random() < 0.95)
                    events.append((v1, v2, t, success))
                    if len(events) >= max_events:
                        return events, sorted_v, malicious_set
    return events, sorted_v, malicious_set

events, all_v, malicious_set = extract_sumo_interactions("sim/fcd_output.xml", max_events=60)
print(f"Extracted {len(events)} V2V interactions from SUMO mobility trace.\n")

# 3. Run End-to-End Dual-Chain + Full MFBR Pipeline
mfbr = FullMFBRModel()
latencies_ms = []
t_sim_start = time.time()

for idx, (vi, vj, ts, ok) in enumerate(events, start=1):
    t_submit = time.time()

    # Step 1: Record interaction on BDC
    tx_bdc = bdc.functions.addBlock(vi, vj, ts, ok).transact({"from": bdc_acct})
    rcpt_bdc = w3_bdc.eth.wait_for_transaction_receipt(tx_bdc)
    ev = bdc.events.BlockAdded().process_receipt(rcpt_bdc)[0]["args"]

    # Step 2: Compute Full MFBR (Direct + Whitelist Indirect Fusion)
    block_id = ev["blockID"]
    bdc_root = bdc.functions.getMerkleRoot(block_id).call()
    mfbr.add_interaction(vi, vj, float(ts), ok)
    score, conf = mfbr.evaluate_trust(vi, vj, float(ts), use_indirect=True)

    # Step 3: Commit the BDC root then its original signed-timestamp leaf.
    rec.functions.commitBDCRoot(block_id, bdc_root, 1).transact({"from": rec_acct})
    tx_rec = rec.functions.syncInteraction(
        block_id, 0, vi, vj, int(score * 10000), int(conf * 10000), ts, ok, []
    ).transact({"from": rec_acct})
    w3_rec.eth.wait_for_transaction_receipt(tx_rec)

    lat_ms = (time.time() - t_submit) * 1000.0
    latencies_ms.append(lat_ms)

    if idx % 10 == 0 or idx == len(events):
        tag = "MALICIOUS" if vj in malicious_set else "HONEST"
        print(f"[{idx}/{len(events)}] {vi} -> {vj} ({tag}) | Score={score:.4f} | Latency={lat_ms:.1f}ms")

total_time = time.time() - t_sim_start
print("\n=== BiTrustChain Evaluation Metrics (Section VI-C) ===")
print(f"Confirmed Cross-Chain Transactions: {len(events)}")
print(f"Average End-to-End Latency:        {sum(latencies_ms)/len(latencies_ms):.2f} ms")
print(f"System Throughput (TPS):           {len(events)/total_time:.2f} TPS")
