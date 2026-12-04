"""Reproducible MFBR evaluation with Section VI-B attacks and VI-E baselines.

Example: python scripts/evaluate_mfbr.py --trace sim/fcd_500.xml --seeds 20
The command intentionally fails when the trace does not contain all requested
vehicles: silently stopping encounter extraction was the source of an earlier
262-vehicle result.
"""
import argparse
import json
import math
import random
import statistics
import xml.etree.ElementTree as ET
from collections import defaultdict

from evaluation_models import AttackScheduler, BTMSStyleModel, RFSNStyleModel
from mfbr_model import FullMFBRModel


def load_bidirectional_encounters(path, expected_vehicles, max_events, seed):
    root = ET.parse(path).getroot()
    all_vehicles, encounters = set(), []
    rng = random.Random(seed)
    for step in root.findall("timestep"):
        t = float(step.get("time"))
        vehicles = [(v.get("id"), float(v.get("x")), float(v.get("y"))) for v in step.findall("vehicle")]
        all_vehicles.update(v[0] for v in vehicles)
        for i, (vi, xi, yi) in enumerate(vehicles):
            for vj, xj, yj in vehicles[i + 1:]:
                if math.hypot(xi - xj, yi - yj) <= 250.0 and rng.random() < 0.05:
                    # A V2V contact is observable by both endpoints. This is
                    # essential for Algorithm 3's common-neighbor graph.
                    encounters.extend(((vi, vj, t), (vj, vi, t)))
                    if len(encounters) >= max_events:
                        break
            if len(encounters) >= max_events:
                break
    if len(all_vehicles) < expected_vehicles:
        raise RuntimeError(f"Trace contains {len(all_vehicles)} vehicles; expected {expected_vehicles}. "
                           "Regenerate SUMO through the complete horizon before evaluation.")
    return sorted(all_vehicles), encounters[:max_events]


def auc(labels, scores):
    positives = sum(labels); negatives = len(labels) - positives
    if not positives or not negatives: return float("nan")
    wins = sum((sp > sn) + 0.5 * (sp == sn)
               for lp, sp in zip(labels, scores) if lp
               for ln, sn in zip(labels, scores) if not ln)
    return wins / (positives * negatives)


def average_precision(labels, scores):
    positives = sum(labels)
    if not positives: return float("nan")
    ranked = sorted(zip(scores, labels), reverse=True)
    hits = total = 0; ap = 0.0
    for _, label in ranked:
        total += 1
        if label:
            hits += 1; ap += hits / total
    return ap / positives


def classification_metrics(y_true, reputation_scores, threshold=0.45):
    # y_true uses 1 for malicious; lower reputation means stronger prediction.
    predicted = [score < threshold for score in reputation_scores]
    tp = sum(y and p for y, p in zip(y_true, predicted)); fp = sum((not y) and p for y, p in zip(y_true, predicted))
    tn = sum((not y) and (not p) for y, p in zip(y_true, predicted)); fn = sum(y and (not p) for y, p in zip(y_true, predicted))
    precision = tp / (tp + fp) if tp + fp else 0.0; recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0; fnr = fn / (fn + tp) if fn + tp else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {"precision": precision, "recall": recall, "f1": f1, "accuracy": (tp + tn) / len(y_true),
            "fpr": fpr, "fnr": fnr, "mcc": ((tp * tn - fp * fn) / denom) if denom else 0.0,
            "roc_auc": auc(y_true, [-s for s in reputation_scores]),
            "pr_auc": average_precision(y_true, [-s for s in reputation_scores]),
            "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn}}


def evaluate_once(vehicles, encounters, malicious_ratio, attack, seed):
    malicious = set(vehicles[:int(len(vehicles) * malicious_ratio)])
    models = {"rfsn_style": RFSNStyleModel(), "btms_style": BTMSStyleModel(),
              "mfbr_direct": FullMFBRModel(), "mfbr_full": FullMFBRModel()}
    scheduler = AttackScheduler(attack, seed)
    detection_start = {name: {} for name in models}
    detection_delay = defaultdict(list)
    for vi, vj, timestamp in encounters:
        success = scheduler.outcome(vj, vj in malicious)
        if vj in malicious and not success:
            for starts in detection_start.values(): starts.setdefault(vj, timestamp)
        for name, model in models.items():
            model.add_interaction(vi, vj, timestamp, success)
            score, _ = model.evaluate_trust(vi, vj, timestamp, use_indirect=name == "mfbr_full")
            if vj in detection_start[name] and score < 0.45:
                detection_delay[name].append(timestamp - detection_start[name].pop(vj))
    active = sorted({v for _, v, _ in encounters})
    output = {}
    for name, model in models.items():
        scores = [statistics.mean([state[0] for (observer, target), state in model.rec_state.items() if target == v] or [0.5]) for v in active]
        output[name] = classification_metrics([v in malicious for v in active], scores)
        output[name]["detection_delay"] = statistics.mean(detection_delay[name]) if detection_delay[name] else None
        if name == "mfbr_full": output[name]["telemetry"] = model.telemetry()
    return output


def mean_std(rows):
    numeric = [x for x in rows if x is not None]
    return {"mean": statistics.mean(numeric), "std": statistics.stdev(numeric) if len(numeric) > 1 else 0.0} if numeric else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--trace", default="sim/fcd_500.xml"); parser.add_argument("--seeds", type=int, default=10)
    parser.add_argument("--expected-vehicles", type=int, default=500); parser.add_argument("--max-events", type=int, default=10000)
    parser.add_argument("--output", default="results/mfbr_evaluation.json")
    args = parser.parse_args()
    vehicles, encounters = load_bidirectional_encounters(args.trace, args.expected_vehicles, args.max_events, 42)
    raw = defaultdict(lambda: defaultdict(list))
    for attack in ("on_off", "camouflage", "random"):
        for ratio in (0.2, 0.4, 0.6, 0.8):
            for seed in range(args.seeds):
                for method, metrics in evaluate_once(vehicles, encounters, ratio, attack, seed).items():
                    raw[f"{attack}:{ratio:.0%}"][method].append(metrics)
    metric_names = ("precision", "recall", "f1", "accuracy", "fpr", "fnr", "mcc", "roc_auc", "pr_auc", "detection_delay")
    summary = {}
    for scenario, methods in raw.items():
        summary[scenario] = {}
        for method, rows in methods.items():
            result = {metric: mean_std([row[metric] for row in rows]) for metric in metric_names}
            if method == "mfbr_full":
                telemetry_keys = ("indirect_invocations", "indirect_used", "indirect_use_rate",
                                  "avg_whitelist_size", "avg_recommenders", "avg_fusion_weight")
                result["telemetry"] = {key: mean_std([row["telemetry"][key] for row in rows]) for key in telemetry_keys}
            summary[scenario][method] = result
    with open(args.output, "w", encoding="utf-8") as handle: json.dump(summary, handle, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__": main()
