"""Controlled 2x2 blockchain benchmark (architecture x client concurrency).

Runs the same payload, transaction count, worker count, and timing stages in
each condition. It reports confirmation latency percentiles rather than only a
mean that hides queueing.
"""
import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor

import numpy as np
from web3 import Web3

from mfbr_model import FullMFBRModel
from solidity_utils import compile_bitrust_contracts


def deploy(w3, account, interface):
    contract = w3.eth.contract(abi=interface["abi"], bytecode=interface["bin"])
    receipt = w3.eth.wait_for_transaction_receipt(contract.constructor().transact({"from": account}))
    return w3.eth.contract(address=receipt.contractAddress, abi=interface["abi"])


def percentile(values):
    return {"p50_ms": round(float(np.percentile(values, 50)), 3),
            "p95_ms": round(float(np.percentile(values, 95)), 3),
            "p99_ms": round(float(np.percentile(values, 99)), 3),
            "mean_ms": round(float(np.mean(values)), 3)}


def run_condition(name, bdc_w3, rec_w3, interfaces, workers, transactions):
    bdc_owner, rec_owner = bdc_w3.eth.accounts[0], rec_w3.eth.accounts[0]
    bdc, rec = deploy(bdc_w3, bdc_owner, interfaces["bdc"]), deploy(rec_w3, rec_owner, interfaces["rec"])
    for index in range(workers):
        bdc.functions.setSubmitter(bdc_w3.eth.accounts[index], True).transact({"from": bdc_owner})
        rec.functions.setRelayer(rec_w3.eth.accounts[index], True).transact({"from": rec_owner})

    def worker(indices, index):
        model = FullMFBRModel()
        local = {"bdc": [], "mfbr": [], "rec": [], "end_to_end": []}
        for sequence in indices:
            started = time.perf_counter(); timestamp = sequence + 1
            vi, vj = f"RSU{index}_V{sequence % 50}", f"RSU{index}_V{(sequence + 1) % 50}"
            before = time.perf_counter()
            receipt = bdc_w3.eth.wait_for_transaction_receipt(
                bdc.functions.addBlock(vi, vj, timestamp, True).transact({"from": bdc_w3.eth.accounts[index]}))
            event = bdc.events.BlockAdded().process_receipt(receipt)[0]["args"]
            local["bdc"].append((time.perf_counter() - before) * 1000)
            before = time.perf_counter(); model.add_interaction(vi, vj, timestamp, True); score, confidence = model.evaluate_trust(vi, vj, timestamp)
            local["mfbr"].append((time.perf_counter() - before) * 1000)
            before = time.perf_counter(); root = bdc.functions.getMerkleRoot(event["blockID"]).call()
            # REC must confirm the cross-chain root commitment before it can
            # verify a leaf against that root.  Under a busy node, submitting
            # both transactions back-to-back races gas estimation/state reads.
            root_commit_tx = rec.functions.commitBDCRoot(
                event["blockID"], root, 1
            ).transact({"from": rec_w3.eth.accounts[index]})
            rec_w3.eth.wait_for_transaction_receipt(root_commit_tx)
            rec_w3.eth.wait_for_transaction_receipt(rec.functions.syncInteraction(
                event["blockID"], 0, vi, vj, round(score * 10000), round(confidence * 10000), timestamp, True, []
            ).transact({"from": rec_w3.eth.accounts[index]}))
            local["rec"].append((time.perf_counter() - before) * 1000)
            local["end_to_end"].append((time.perf_counter() - started) * 1000)
        return local

    batches = [list(range(i, transactions, workers)) for i in range(workers)]
    started = time.perf_counter(); aggregated = {"bdc": [], "mfbr": [], "rec": [], "end_to_end": []}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for result in [f.result() for f in [pool.submit(worker, batch, i) for i, batch in enumerate(batches)]]:
            for stage in aggregated: aggregated[stage].extend(result[stage])
    elapsed = time.perf_counter() - started
    return {"condition": name, "workers": workers, "transactions": transactions,
            "throughput_tps": round(transactions / elapsed, 3),
            "latency": {stage: percentile(samples) for stage, samples in aggregated.items()}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument("--transactions", type=int, default=200)
    parser.add_argument("--output", default="results/controlled_benchmark.json"); args = parser.parse_args()
    compiled = compile_bitrust_contracts()
    interfaces = {"bdc": compiled["BDC_Contract"], "rec": compiled["REC_Contract"]}
    first, second = Web3(Web3.HTTPProvider("http://127.0.0.1:8545")), Web3(Web3.HTTPProvider("http://127.0.0.1:8546"))
    assert first.is_connected() and second.is_connected(), "Start Anvil on ports 8545 and 8546."
    results = [
        run_condition("single_serial", first, first, interfaces, 1, args.transactions),
        run_condition("single_parallel", first, first, interfaces, 4, args.transactions),
        run_condition("dual_serial", first, second, interfaces, 1, args.transactions),
        run_condition("dual_parallel", first, second, interfaces, 4, args.transactions),
    ]
    with open(args.output, "w", encoding="utf-8") as handle: json.dump(results, handle, indent=2)
    print(json.dumps(results, indent=2))


if __name__ == "__main__": main()
