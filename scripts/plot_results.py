import json
import numpy as np
import matplotlib.pyplot as plt

# 1. Load MFBR Evaluation JSON
with open("results/mfbr_evaluation.json") as f:
    eval_data = json.load(f)

attacks = ["camouflage", "random", "on_off"]
ratios = [20, 40, 60, 80]
methods = ["rfsn_style", "btms_style", "mfbr_direct", "mfbr_full"]
labels_map = {
    "rfsn_style": "RFSN-Style (Static Beta)",
    "btms_style": "BTMS-Style (Linear Aging)",
    "mfbr_direct": "MFBR Direct-Only",
    "mfbr_full": "Full MFBR (Direct + Indirect)",
}

# Figure 1: F1-Score & ROC-AUC across Attacks
fig, axes = plt.subplots(2, 2, figsize=(11, 8))

for idx, atk in enumerate(["camouflage", "random"]):
    ax = axes[0, idx]
    for m in methods:
        ys = [eval_data[f"{atk}:{r}%"][m]["f1"]["mean"] for r in ratios]
        errs = [eval_data[f"{atk}:{r}%"][m]["f1"]["std"] for r in ratios]
        ax.errorbar(ratios, ys, yerr=errs, marker="o", capsize=4, linewidth=1.8, label=labels_map[m])
    ax.set_title(f"{atk.title()} Attack — F1-Score (20 Seeds)")
    ax.set_xlabel("Malicious Vehicles (%)")
    ax.set_ylabel("F1-Score (Mean ± SD)")
    ax.set_xticks(ratios)
    ax.grid(True, linestyle="--", alpha=0.5)
    ax.legend(fontsize=8)

# Bottom-left: ROC-AUC on On-Off Attack (exposing static threshold vs ranking gap)
ax_roc = axes[1, 0]
for m in methods:
    ys = [eval_data[f"on_off:{r}%"][m]["roc_auc"]["mean"] for r in ratios]
    ax_roc.plot(ratios, ys, marker="s", linewidth=1.8, label=labels_map[m])
ax_roc.set_title("On-Off Attack — Threshold-Free ROC-AUC")
ax_roc.set_xlabel("Malicious Vehicles (%)")
ax_roc.set_ylabel("ROC-AUC")
ax_roc.set_ylim(0.995, 1.0005)
ax_roc.set_xticks(ratios)
ax_roc.grid(True, linestyle="--", alpha=0.5)
ax_roc.legend(fontsize=8)

# Bottom-right: Indirect Trust Activation Telemetry (Full MFBR)
ax_tel = axes[1, 1]
for atk in attacks:
    ys = [eval_data[f"{atk}:{r}%"]["mfbr_full"]["telemetry"]["indirect_use_rate"]["mean"] * 100 for r in ratios]
    ax_tel.plot(ratios, ys, marker="^", linewidth=1.8, label=f"{atk.replace('_', ' ').title()}")
ax_tel.set_title("Full MFBR — Indirect Recommendation Activation (%)")
ax_tel.set_xlabel("Malicious Vehicles (%)")
ax_tel.set_ylabel("Indirect Fusion Rate (%)")
ax_tel.set_xticks(ratios)
ax_tel.grid(True, linestyle="--", alpha=0.5)
ax_tel.legend(fontsize=8)

plt.tight_layout()
plt.savefig("results/mfbr_evaluation_charts.png", dpi=250)
print("Saved results/mfbr_evaluation_charts.png")

# Figure 2: Controlled 2x2 Benchmark (Throughput & Stage Latency Breakdown)
with open("results/controlled_benchmark.json") as f:
    bench_data = json.load(f)

cond_names = [b["condition"] for b in bench_data]
tps_vals = [b["throughput_tps"] for b in bench_data]
bdc_p50 = [b["latency"]["bdc"]["p50_ms"] for b in bench_data]
mfbr_p50 = [b["latency"]["mfbr"]["p50_ms"] for b in bench_data]
rec_p50 = [b["latency"]["rec"]["p50_ms"] for b in bench_data]
e2e_p95 = [b["latency"]["end_to_end"]["p95_ms"] for b in bench_data]
e2e_p99 = [b["latency"]["end_to_end"]["p99_ms"] for b in bench_data]

fig2, (bx1, bx2) = plt.subplots(1, 2, figsize=(11.5, 4.5))
x = np.arange(len(cond_names))

bx1.bar(x, tps_vals, width=0.5, color=["#2b5c8f", "#5b8cc4", "#1b9e77", "#66c2a5"])
bx1.set_xticks(x); bx1.set_xticklabels(cond_names, rotation=15, ha="right")
bx1.set_title("2×2 Controlled Throughput (1,000 Txs)")
bx1.set_ylabel("Throughput (TPS)")
bx1.grid(axis="y", linestyle="--", alpha=0.5)

bx2.bar(x, bdc_p50, width=0.5, label="BDC Confirm (p50)", color="#377eb8")
bx2.bar(x, mfbr_p50, width=0.5, bottom=bdc_p50, label="MFBR Calc (p50)", color="#4daf4a")
bottom_rec = np.array(bdc_p50) + np.array(mfbr_p50)
bx2.bar(x, rec_p50, width=0.5, bottom=bottom_rec, label="REC Merkle+Update (p50)", color="#ff7f00")
bx2.plot(x, e2e_p95, "ko--", label="E2E p95 Tail (ms)")
bx2.set_xticks(x); bx2.set_xticklabels(cond_names, rotation=15, ha="right")
bx2.set_title("Stage-by-Stage Latency Breakdown (ms)")
bx2.set_ylabel("Latency (ms)")
bx2.grid(axis="y", linestyle="--", alpha=0.5)
bx2.legend(fontsize=8)

plt.tight_layout()
plt.savefig("results/benchmark_2x2_charts.png", dpi=250)
print("Saved results/benchmark_2x2_charts.png")
