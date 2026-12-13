"""
evaluate.py
Aligns detector.py's per-second decisions against run_scenario.py's ground
truth labels and computes:
  - Detection rate (recall): fraction of attack-labeled seconds correctly flagged
  - False positive rate: fraction of benign-labeled seconds incorrectly flagged
  - Detection latency: seconds between attack start and first flagged second
Also saves a simple timeline plot to results/.
"""
import csv
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DETECTIONS_PATH = os.path.join(HERE, "logs", "detections.csv")
GROUND_TRUTH_PATH = os.path.join(HERE, "logs", "ground_truth.csv")
RESULTS_DIR = os.path.join(HERE, "results")


def load_detections():
    flagged_seconds = set()
    with open(DETECTIONS_PATH) as f:
        for row in csv.DictReader(f):
            if row["flagged"] == "True":
                flagged_seconds.add(int(row["second"]))
    if not flagged_seconds:
        return flagged_seconds, None
    base = min(flagged_seconds)
    return flagged_seconds, base


def load_ground_truth():
    labels = {}
    with open(GROUND_TRUTH_PATH) as f:
        for row in csv.DictReader(f):
            labels[int(row["second_offset"])] = row["label"]
    return labels


def main():
    gt = load_ground_truth()
    with open(DETECTIONS_PATH) as f:
        det_rows = list(csv.DictReader(f))
    if not det_rows:
        print("No detection rows found. Did the scenario run long enough?")
        return
    det_base = min(int(r["second"]) for r in det_rows)
    flagged_by_offset = {}
    for r in det_rows:
        offset = int(r["second"]) - det_base
        flagged_by_offset[offset] = (r["flagged"] == "True")

    attack_seconds = [s for s, l in gt.items() if l == "attack"]
    benign_seconds = [s for s, l in gt.items() if l == "benign"]

    tp = sum(1 for s in attack_seconds if flagged_by_offset.get(s, False))
    fn = len(attack_seconds) - tp
    fp = sum(1 for s in benign_seconds if flagged_by_offset.get(s, False))
    tn = len(benign_seconds) - fp

    detection_rate = tp / len(attack_seconds) if attack_seconds else float("nan")
    false_positive_rate = fp / len(benign_seconds) if benign_seconds else float("nan")

    latency = None
    if attack_seconds:
        attack_start = min(attack_seconds)
        first_flag_after_start = min(
            (s for s in flagged_by_offset if flagged_by_offset[s] and s >= attack_start),
            default=None,
        )
        if first_flag_after_start is not None:
            latency = first_flag_after_start - attack_start

    print("===== Detection Performance =====")
    print(f"Attack seconds (ground truth): {len(attack_seconds)}")
    print(f"Benign seconds (ground truth): {len(benign_seconds)}")
    print(f"True positives:  {tp}")
    print(f"False negatives: {fn}")
    print(f"False positives: {fp}")
    print(f"True negatives:  {tn}")
    print(f"Detection rate (recall): {detection_rate*100:.1f}%")
    print(f"False positive rate:     {false_positive_rate*100:.1f}%")
    if latency is not None:
        print(f"Detection latency: {latency}s after attack onset")
    print("==================================")
    print(f"Resume line -> \"Designed an entropy-based DDoS detector achieving "
          f"{detection_rate*100:.0f}% detection rate with "
          f"{false_positive_rate*100:.1f}% false positives.\"")

    os.makedirs(RESULTS_DIR, exist_ok=True)
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        max_offset = max(gt.keys())
        offsets = list(range(max_offset + 1))
        gt_series = [1 if gt.get(o) == "attack" else 0 for o in offsets]
        det_series = [1 if flagged_by_offset.get(o, False) else 0 for o in offsets]

        plt.figure(figsize=(10, 3))
        plt.step(offsets, gt_series, where="post", label="Ground truth (attack=1)", linewidth=2)
        plt.step(offsets, det_series, where="post", label="Detector flagged", linewidth=1, linestyle="--")
        plt.xlabel("Seconds into scenario")
        plt.yticks([0, 1], ["benign", "attack"])
        plt.legend(loc="upper right")
        plt.title("Detector output vs ground truth")
        plt.tight_layout()
        out_path = os.path.join(RESULTS_DIR, "timeline.png")
        plt.savefig(out_path, dpi=120)
        print(f"Saved timeline plot to {out_path}")
    except ImportError:
        print("(matplotlib not installed - skipping plot)")


if __name__ == "__main__":
    main()
