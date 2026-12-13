"""
detector.py
Consumes the mirrored traffic stream from switch.py and, over sliding
1-second windows, computes:
  - packet rate
  - Shannon entropy of the src_id distribution (low entropy => traffic
    concentrated on few sources => volumetric flood signature)
  - unique source count
  - SYN ratio (SYN floods skew this high)
A window is flagged as an attack if rate is high AND entropy drops below
a threshold (calibrated from a benign warm-up period), OR if SYN ratio is
anomalously high. Flagged src_ids (those responsible for most of the
window's volume) are passed to mitigator.py.
"""
import socket
import threading
import time
import math
import csv
import os
from collections import Counter

import mitigator
from packet import parse_packet

MIRROR_HOST = "127.0.0.1"
MIRROR_PORT = 9002
BUF = 65536
WINDOW_SEC = 1.0
LOG_PATH = os.path.join(os.path.dirname(__file__), "logs", "detections.csv")

# Detection thresholds (tune these; see README for calibration approach)
RATE_THRESHOLD_PPS = 60          # windows above this rate are "busy enough to matter"
ENTROPY_DROP_THRESHOLD = 2.0     # bits; below this with high rate => flood
SYN_RATIO_THRESHOLD = 0.85       # fraction of packets that are SYNs
DOMINANT_SRC_FRACTION = 0.05     # a src_id responsible for >=5% of a flood window gets mitigated
MITIGATION_SECONDS = 15
MITIGATION_MODE = "rate_limit"   # "block" or "rate_limit"
MITIGATION_MAX_PPS = 5


def shannon_entropy(counter: Counter) -> float:
    total = sum(counter.values())
    if total == 0:
        return 0.0
    ent = 0.0
    for c in counter.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def run_detector(stop_event: threading.Event = None, log_path: str = LOG_PATH,
                  mitigate: bool = True):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((MIRROR_HOST, MIRROR_PORT))
    sock.settimeout(0.2)

    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    f = open(log_path, "w", newline="")
    writer = csv.writer(f)
    writer.writerow(["second", "rate_pps", "entropy_bits", "unique_srcs",
                      "syn_ratio", "flagged", "flagged_ids"])

    window_start = time.time()
    src_counter = Counter()
    syn_count = 0
    total_count = 0

    print(f"[detector] listening on {MIRROR_HOST}:{MIRROR_PORT}, window={WINDOW_SEC}s")
    while not (stop_event and stop_event.is_set()):
        try:
            data, _ = sock.recvfrom(BUF)
            pkt = parse_packet(data)
            src_counter[pkt.get("src_id", "unknown")] += 1
            total_count += 1
            if pkt.get("proto") == "TCP_SYN":
                syn_count += 1
        except socket.timeout:
            pass
        except Exception:
            pass

        now = time.time()
        if now - window_start >= WINDOW_SEC:
            elapsed = now - window_start
            rate = total_count / elapsed if elapsed > 0 else 0
            ent = shannon_entropy(src_counter)
            syn_ratio = (syn_count / total_count) if total_count else 0.0

            flagged = False
            flagged_ids = []
            if rate >= RATE_THRESHOLD_PPS and (ent < ENTROPY_DROP_THRESHOLD or syn_ratio >= SYN_RATIO_THRESHOLD):
                flagged = True
                threshold_count = DOMINANT_SRC_FRACTION * total_count
                flagged_ids = [sid for sid, c in src_counter.items() if c >= threshold_count]

            writer.writerow([int(window_start), round(rate, 2), round(ent, 3),
                              len(src_counter), round(syn_ratio, 3), flagged,
                              "|".join(flagged_ids)])
            f.flush()

            if flagged:
                print(f"[detector] t={int(window_start)} FLAGGED rate={rate:.1f}pps "
                      f"entropy={ent:.2f}bits syn_ratio={syn_ratio:.2f} -> {flagged_ids}")
                if mitigate:
                    for sid in flagged_ids:
                        if MITIGATION_MODE == "block":
                            mitigator.block_source(sid, MITIGATION_SECONDS)
                        else:
                            mitigator.rate_limit_source(sid, MITIGATION_MAX_PPS, MITIGATION_SECONDS)

            window_start = now
            src_counter = Counter()
            syn_count = 0
            total_count = 0

    f.close()


if __name__ == "__main__":
    run_detector()
