import time
from concurrent.futures import ThreadPoolExecutor
import matplotlib.pyplot as plt
from web3 import Web3
from solidity_utils import compile_bitrust_contracts

compiled = compile_bitrust_contracts()
w3_chain1 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
w3_chain2 = Web3(Web3.HTTPProvider("http://127.0.0.1:8546"))
assert w3_chain1.is_connected() and w3_chain2.is_connected(), "Start both Anvil nodes!"

def deploy(w3, acct, iface):
    C = w3.eth.contract(abi=iface["abi"], bytecode=iface["bin"])
    tx = C.constructor().transact({"from": acct})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    return w3.eth.contract(address=rcpt.contractAddress, abi=iface["abi"])

# Deploy Single-Chain Baseline (both contracts on Chain 1)
acct1 = w3_chain1.eth.accounts[0]
single_bdc = deploy(w3_chain1, acct1, compiled["BDC_Contract"])
single_rec = deploy(w3_chain1, acct1, compiled["REC_Contract"])

# Deploy Dual-Chain BiTrustChain (BDC on Chain 1, REC on Chain 2)
dual_bdc = deploy(w3_chain1, w3_chain1.eth.accounts[1], compiled["BDC_Contract"])
dual_rec = deploy(w3_chain2, w3_chain2.eth.accounts[0], compiled["REC_Contract"])
dual_bdc.functions.setSubmitter(w3_chain1.eth.accounts[2], True).transact({"from": w3_chain1.eth.accounts[1]})
dual_rec.functions.setRelayer(w3_chain2.eth.accounts[1], True).transact({"from": w3_chain2.eth.accounts[0]})

global_ts_offset = 0

def run_single_chain(num_tx, ts_offset):
    latencies = []
    t0 = time.time()
    for i in range(1, num_tx + 1):
        ts_start = time.time()
        ts = ts_offset + (i * 10)
        vi, vj = f"V_{i%20}", f"V_{(i+1)%20}"
        tx1 = single_bdc.functions.addBlock(vi, vj, ts, True).transact({"from": acct1})
        rcpt1 = w3_chain1.eth.wait_for_transaction_receipt(tx1)
        ev = single_bdc.events.BlockAdded().process_receipt(rcpt1)[0]["args"]
        root = single_bdc.functions.getMerkleRoot(ev["blockID"]).call()

        single_rec.functions.commitBDCRoot(ev["blockID"], root, 1).transact({"from": acct1})
        tx2 = single_rec.functions.syncInteraction(
            ev["blockID"], 0, vi, vj, 6800, 7500, ts, True, []
        ).transact({"from": acct1})
        w3_chain1.eth.wait_for_transaction_receipt(tx2)
        latencies.append((time.time() - ts_start) * 1000.0)

    total_t = time.time() - t0
    return (num_tx / total_t), (sum(latencies) / len(latencies))

def run_dual_chain(num_tx, ts_offset):
    latencies = []
    t0 = time.time()

    def process_batch(batch_indices, bdc_sender, rec_sender, sector_prefix):
        local_lats = []
        for i in batch_indices:
            ts_start = time.time()
            ts = ts_offset + (i * 10)
            # Each parallel RSU handles its own sector of vehicles (no cross-sector timestamp race)
            vi, vj = f"{sector_prefix}_V_{i%20}", f"{sector_prefix}_V_{(i+1)%20}"
            tx1 = dual_bdc.functions.addBlock(vi, vj, ts, True).transact({"from": bdc_sender})
            rcpt1 = w3_chain1.eth.wait_for_transaction_receipt(tx1)
            ev = dual_bdc.events.BlockAdded().process_receipt(rcpt1)[0]["args"]
            root = dual_bdc.functions.getMerkleRoot(ev["blockID"]).call()

            dual_rec.functions.commitBDCRoot(ev["blockID"], root, 1).transact({"from": rec_sender})
            tx2 = dual_rec.functions.syncInteraction(
                ev["blockID"], 0, vi, vj, 6800, 7500, ts, True, []
            ).transact({"from": rec_sender})
            w3_chain2.eth.wait_for_transaction_receipt(tx2)
            local_lats.append((time.time() - ts_start) * 1000.0)
        return local_lats

    mid = num_tx // 2
    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(process_batch, range(1, mid + 1), w3_chain1.eth.accounts[1], w3_chain2.eth.accounts[0], "RSU1")
        f2 = pool.submit(process_batch, range(mid + 1, num_tx + 1), w3_chain1.eth.accounts[2], w3_chain2.eth.accounts[1], "RSU2")
        latencies.extend(f1.result())
        latencies.extend(f2.result())

    total_t = time.time() - t0
    return (num_tx / total_t), (sum(latencies) / len(latencies))

volumes = [100, 250, 500]
s_tps_list, d_tps_list = [], []
s_lat_list, d_lat_list = [], []

for n in volumes:
    s_tps, s_lat = run_single_chain(n, global_ts_offset)
    d_tps, d_lat = run_dual_chain(n, global_ts_offset)
    global_ts_offset += (n + 10) * 10  # Advance epoch so timestamps always increase

    s_tps_list.append(s_tps)
    d_tps_list.append(d_tps)
    s_lat_list.append(s_lat)
    d_lat_list.append(d_lat)
    print(f"Tx={n:3d} | Single-Chain: {s_tps:6.1f} TPS ({s_lat:5.2f} ms) | Dual-Chain: {d_tps:6.1f} TPS ({d_lat:5.2f} ms)")

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
x = range(len(volumes))
w = 0.35

ax1.bar([i - w/2 for i in x], d_tps_list, width=w, label="Double Chain (BiTrustChain)", color="#2b5c8f")
ax1.bar([i + w/2 for i in x], s_tps_list, width=w, label="Single Chain Baseline", color="#d95f02")
ax1.set_xticks(x)
ax1.set_xticklabels(volumes)
ax1.set_xlabel("Number of Transactions")
ax1.set_ylabel("Throughput (TPS)")
ax1.set_title("(a) Throughput Comparison")
ax1.legend()
ax1.grid(axis="y", linestyle="--", alpha=0.5)

ax2.bar([i - w/2 for i in x], d_lat_list, width=w, label="Double Chain (BiTrustChain)", color="#2b5c8f")
ax2.bar([i + w/2 for i in x], s_lat_list, width=w, label="Single Chain Baseline", color="#d95f02")
ax2.set_xticks(x)
ax2.set_xticklabels(volumes)
ax2.set_xlabel("Number of Transactions")
ax2.set_ylabel("Average Latency (ms)")
ax2.set_title("(b) Latency Comparison")
ax2.legend()
ax2.grid(axis="y", linestyle="--", alpha=0.5)

plt.tight_layout()
plt.savefig("benchmark_fig7.png", dpi=200)
print("\nSaved benchmark plot to ~/bitrustchain/benchmark_fig7.png")
