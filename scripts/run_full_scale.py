import json
import math
import random
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
import numpy as np
import matplotlib.pyplot as plt
from web3 import Web3
from mfbr_model import FullMFBRModel
from solidity_utils import compile_bitrust_contracts

# 1. Connect to Dual Chains (BDC on 8545, REC on 8546)
compiled = compile_bitrust_contracts()
w3_bdc = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
w3_rec = Web3(Web3.HTTPProvider("http://127.0.0.1:8546"))
assert w3_bdc.is_connected() and w3_rec.is_connected(), "Ensure both Anvil terminals (8545 & 8546) are running!"

def deploy(w3, acct, iface):
    C = w3.eth.contract(abi=iface["abi"], bytecode=iface["bin"])
    tx = C.constructor().transact({"from": acct})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    return w3.eth.contract(address=rcpt.contractAddress, abi=iface["abi"])

bdc = deploy(w3_bdc, w3_bdc.eth.accounts[0], compiled["BDC_Contract"])
rec = deploy(w3_rec, w3_rec.eth.accounts[0], compiled["REC_Contract"])
print(f"[Setup] BDC Contract: {bdc.address} | REC Contract: {rec.address}")

# 2. Parse Full-Scale 500-Vehicle SUMO Mobility Trace
print("[Setup] Parsing sim/fcd_500.xml (500 vehicles)...")
tree = ET.parse("sim/fcd_500.xml")
root = tree.getroot()

all_vehicles = set()
raw_encounters = []
rng = random.Random(42)

for ts_elem in root.findall("timestep"):
    t = int(float(ts_elem.get("time")))
    if t == 0:
        continue
    vehicles = []
    for v in ts_elem.findall("vehicle"):
        vid = v.get("id")
        all_vehicles.add(vid)
        vehicles.append((vid, float(v.get("x")), float(v.get("y"))))

    # Spatial proximity check (250m V2V radio range)
    n_v = len(vehicles)
    for i in range(n_v):
        v1, x1, y1 = vehicles[i]
        for j in range(i + 1, n_v):
            v2, x2, y2 = vehicles[j]
            if abs(x1 - x2) <= 250.0 and abs(y1 - y2) <= 250.0:
                if math.hypot(x1 - x2, y1 - y2) <= 250.0 and rng.random() < 0.05:
                    raw_encounters.append((v1, v2, t))
                    if len(raw_encounters) >= 5000:
                        break
        if len(raw_encounters) >= 5000:
            break
    if len(raw_encounters) >= 5000:
        break

sorted_vehicles = sorted(all_vehicles)
print(f"[Setup] Loaded {len(sorted_vehicles)} unique SUMO vehicles and {len(raw_encounters)} V2V encounters.\n")

# ==============================================================================
# EXPERIMENT A: Full-Scale 1,000-Tx On-Chain Dual-Chain Execution (30% Malicious)
# ==============================================================================
print("=== Experiment A: 1,000-Tx End-to-End Dual-Chain Execution ===")
mal_30 = set(sorted_vehicles[:int(len(sorted_vehicles) * 0.30)])
onchain_events = raw_encounters[:1000]

mfbr_onchain = FullMFBRModel()
latencies = []
bdc_acct = w3_bdc.eth.accounts[0]
rec_acct = w3_rec.eth.accounts[0]

t0_exp_a = time.time()
for idx, (vi, vj, ts) in enumerate(onchain_events, start=1):
    t_sub = time.time()
    # Attack model: Malicious nodes drop/forge 85%, honest nodes succeed 95%
    ok = (rng.random() > 0.85) if (vj in mal_30) else (rng.random() < 0.95)

    tx1 = bdc.functions.addBlock(vi, vj, ts, ok).transact({"from": bdc_acct})
    rcpt1 = w3_bdc.eth.wait_for_transaction_receipt(tx1)
    ev = bdc.events.BlockAdded().process_receipt(rcpt1)[0]["args"]

    block_id = ev["blockID"]
    bdc_root = bdc.functions.getMerkleRoot(block_id).call()
    mfbr_onchain.add_interaction(vi, vj, float(ts), ok)
    score, conf = mfbr_onchain.evaluate_trust(vi, vj, float(ts), use_indirect=True)

    rec.functions.commitBDCRoot(block_id, bdc_root, 1).transact({"from": rec_acct})
    tx2 = rec.functions.syncInteraction(
        block_id, 0, vi, vj, int(round(score * 10000)), int(conf * 10000), ts, ok, []
    ).transact({"from": rec_acct})
    w3_rec.eth.wait_for_transaction_receipt(tx2)

    latencies.append((time.time() - t_sub) * 1000.0)
    if idx % 250 == 0:
        print(f"  Processed {idx}/1000 cross-chain transactions...")

total_exp_a = time.time() - t0_exp_a
exp_a_tps = len(onchain_events) / total_exp_a
exp_a_lat = float(np.mean(latencies))
print(f"-> 1,000-Tx Dual-Chain Throughput: {exp_a_tps:.2f} TPS | Avg Latency: {exp_a_lat:.2f} ms\n")

# ==============================================================================
# EXPERIMENT B: Malicious Ratio Sweep (20% to 80%) on 500 Vehicles (Fig. 11)
# ==============================================================================
print("=== Experiment B: Malicious Detection Accuracy Sweep (20% - 80%) ===")
ratios = [0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8]
prec_direct, prec_full, acc_full = [], [], []

for r in ratios:
    num_mal = int(len(sorted_vehicles) * r)
    mal_set = set(sorted_vehicles[:num_mal])
    m_dir = FullMFBRModel()
    m_ful = FullMFBRModel()

    eval_encounters = raw_encounters[:3500]
    max_t = float(eval_encounters[-1][2])

    for vi, vj, ts in eval_encounters:
        ok = (rng.random() > 0.85) if (vj in mal_set) else (rng.random() < 0.95)
        m_dir.add_interaction(vi, vj, float(ts), ok)
        m_ful.add_interaction(vi, vj, float(ts), ok)
        m_dir.evaluate_trust(vi, vj, float(ts), use_indirect=False)
        m_ful.evaluate_trust(vi, vj, float(ts), use_indirect=True)

    # Evaluate every active target vehicle
    targets = sorted({vj for _, vj, _ in eval_encounters})
    tp_d = fp_d = tp_f = fp_f = tn_f = fn_f = 0

    for vj in targets:
        # Gather scores from observers that interacted with or have neighbors for vj
        obs_d = [val[0] for (oi, oj), val in m_dir.rec_state.items() if oj == vj]
        obs_f = [val[0] for (oi, oj), val in m_ful.rec_state.items() if oj == vj]

        score_d = float(np.mean(obs_d)) if obs_d else 0.5
        score_f = float(np.mean(obs_f)) if obs_f else 0.5
        is_mal = vj in mal_set

        if score_d < 0.45:
            if is_mal: tp_d += 1
            else: fp_d += 1

        if score_f < 0.45:
            if is_mal: tp_f += 1
            else: fp_f += 1
        else:
            if not is_mal: tn_f += 1
            else: fn_f += 1

    pd = tp_d / (tp_d + fp_d) if (tp_d + fp_d) > 0 else 0.0
    pf = tp_f / (tp_f + fp_f) if (tp_f + fp_f) > 0 else 0.0
    af = (tp_f + tn_f) / len(targets) if targets else 0.0

    prec_direct.append(pd)
    prec_full.append(pf)
    acc_full.append(af)
    print(f"  Malicious Ratio={int(r*100)}% | Direct Precision={pd:.4f} | Full MFBR Precision={pf:.4f} | Accuracy={af:.4f}")

# ==============================================================================
# EXPERIMENT C: Single-Chain vs. Dual-Chain Scalability (500, 1000, 2000 Tx)
# ==============================================================================
print("\n=== Experiment C: Single-Chain vs. Dual-Chain Concurrency Benchmark ===")
s_bdc = deploy(w3_bdc, w3_bdc.eth.accounts[3], compiled["BDC_Contract"])
s_rec = deploy(w3_bdc, w3_bdc.eth.accounts[3], compiled["REC_Contract"])
d_bdc = deploy(w3_bdc, w3_bdc.eth.accounts[4], compiled["BDC_Contract"])
d_rec = deploy(w3_rec, w3_rec.eth.accounts[1], compiled["REC_Contract"])
for submitter in w3_bdc.eth.accounts[4:8]:
    d_bdc.functions.setSubmitter(submitter, True).transact({"from": w3_bdc.eth.accounts[4]})
for relayer in w3_rec.eth.accounts[1:5]:
    d_rec.functions.setRelayer(relayer, True).transact({"from": w3_rec.eth.accounts[1]})

tx_volumes = [500, 1000, 2000]
s_tps_res, d_tps_res, s_lat_res, d_lat_res = [], [], [], []
epoch_offset = 100000

for n_tx in tx_volumes:
    # Single-Chain Serial
    lats = []
    t0 = time.time()
    for i in range(1, n_tx + 1):
        ts_s = time.time()
        ts = int(epoch_offset + i)
        vi, vj = f"S_{i%50}", f"S_{(i+1)%50}"
        tx1 = s_bdc.functions.addBlock(vi, vj, ts, True).transact({"from": w3_bdc.eth.accounts[3]})
        rcpt1 = w3_bdc.eth.wait_for_transaction_receipt(tx1)
        ev = s_bdc.events.BlockAdded().process_receipt(rcpt1)[0]["args"]
        root = s_bdc.functions.getMerkleRoot(ev["blockID"]).call()
        s_rec.functions.commitBDCRoot(ev["blockID"], root, 1).transact({"from": w3_bdc.eth.accounts[3]})
        tx2 = s_rec.functions.syncInteraction(
            ev["blockID"], 0, vi, vj, 7000, 8000, ts, True, []
        ).transact({"from": w3_bdc.eth.accounts[3]})
        w3_bdc.eth.wait_for_transaction_receipt(tx2)
        lats.append((time.time() - ts_s) * 1000.0)
    s_tps = n_tx / (time.time() - t0)
    s_lat = float(np.mean(lats))

    # Dual-Chain Parallel (4 Sector Workers across BDC + REC)
    def worker(indices, a_bdc, a_rec, prefix):
        w_lats = []
        for i in indices:
            ts_s = time.time()
            ts = int(epoch_offset + i)
            vi, vj = f"{prefix}_{i%50}", f"{prefix}_{(i+1)%50}"
            tx1 = d_bdc.functions.addBlock(vi, vj, ts, True).transact({"from": a_bdc})
            rcpt1 = w3_bdc.eth.wait_for_transaction_receipt(tx1)
            ev = d_bdc.events.BlockAdded().process_receipt(rcpt1)[0]["args"]
            root = d_bdc.functions.getMerkleRoot(ev["blockID"]).call()
            d_rec.functions.commitBDCRoot(ev["blockID"], root, 1).transact({"from": a_rec})
            tx2 = d_rec.functions.syncInteraction(
                ev["blockID"], 0, vi, vj, 7000, 8000, ts, True, []
            ).transact({"from": a_rec})
            w3_rec.eth.wait_for_transaction_receipt(tx2)
            w_lats.append((time.time() - ts_s) * 1000.0)
        return w_lats

    chunks = np.array_split(range(1, n_tx + 1), 4)
    d_lats = []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(worker, chunks[w_idx], w3_bdc.eth.accounts[4 + w_idx], w3_rec.eth.accounts[1 + w_idx], f"RSU{w_idx}")
            for w_idx in range(4)
        ]
        for f in futs:
            d_lats.extend(f.result())
    d_tps = n_tx / (time.time() - t0)
    d_lat = float(np.mean(d_lats))

    epoch_offset += n_tx + 100
    s_tps_res.append(s_tps); d_tps_res.append(d_tps)
    s_lat_res.append(s_lat); d_lat_res.append(d_lat)
    print(f"  Tx={n_tx:4d} | Single-Chain: {s_tps:6.1f} TPS ({s_lat:5.2f} ms) | Dual-Chain: {d_tps:6.1f} TPS ({d_lat:5.2f} ms)")

# Save Combined Publication Plots & JSON Report
fig, axes = plt.subplots(1, 3, figsize=(15, 4.5))

# Plot 1: Detection Precision (Fig. 11)
axes[0].plot(ratios, prec_direct, marker="s", label="MFBR (Direct Only)")
axes[0].plot(ratios, prec_full, marker="o", color="crimson", label="MFBR (Direct + Indirect)")
axes[0].set_title("Malicious Detection Precision (500 Vehicles)")
axes[0].set_xlabel("Proportion of Malicious Nodes")
axes[0].set_ylabel("Precision")
axes[0].grid(True, linestyle="--", alpha=0.5)
axes[0].legend()

# Plot 2: Throughput Comparison (Fig. 7a)
x = np.arange(len(tx_volumes))
w = 0.35
axes[1].bar(x - w/2, d_tps_res, width=w, label="Double Chain (BiTrustChain)", color="#2b5c8f")
axes[1].bar(x + w/2, s_tps_res, width=w, label="Single Chain Baseline", color="#d95f02")
axes[1].set_xticks(x); axes[1].set_xticklabels(tx_volumes)
axes[1].set_title("Throughput Scalability (TPS)")
axes[1].set_xlabel("Number of Transactions")
axes[1].set_ylabel("Throughput (TPS)")
axes[1].grid(axis="y", linestyle="--", alpha=0.5)
axes[1].legend()

# Plot 3: Latency Comparison (Fig. 7b)
axes[2].bar(x - w/2, d_lat_res, width=w, label="Double Chain (BiTrustChain)", color="#2b5c8f")
axes[2].bar(x + w/2, s_lat_res, width=w, label="Single Chain Baseline", color="#d95f02")
axes[2].set_xticks(x); axes[2].set_xticklabels(tx_volumes)
axes[2].set_title("Confirmation Latency (ms)")
axes[2].set_xlabel("Number of Transactions")
axes[2].set_ylabel("Average Latency (ms)")
axes[2].grid(axis="y", linestyle="--", alpha=0.5)
axes[2].legend()

plt.tight_layout()
plt.savefig("results/full_scale_results.png", dpi=250)

summary = {
    "num_vehicles": len(sorted_vehicles),
    "exp_a_1000tx_dual_chain": {"tps": round(exp_a_tps, 2), "avg_latency_ms": round(exp_a_lat, 2)},
    "exp_b_malicious_sweep": {
        str(int(r*100)) + "%": {"direct_precision": round(pd, 4), "full_precision": round(pf, 4), "accuracy": round(af, 4)}
        for r, pd, pf, af in zip(ratios, prec_direct, prec_full, acc_full)
    },
    "exp_c_scalability": {
        str(n): {"single_tps": round(st, 2), "dual_tps": round(dt, 2), "single_lat_ms": round(sl, 2), "dual_lat_ms": round(dl, 2)}
        for n, st, dt, sl, dl in zip(tx_volumes, s_tps_res, d_tps_res, s_lat_res, d_lat_res)
    }
}
with open("results/summary_metrics.json", "w") as f:
    json.dump(summary, f, indent=2)

print("\nAll full-scale results saved to:")
print("  - ~/bitrustchain/results/full_scale_results.png")
print("  - ~/bitrustchain/results/summary_metrics.json")
