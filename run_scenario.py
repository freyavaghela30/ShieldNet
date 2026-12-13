"""
run_scenario.py
Spins up switch, victim, and detector as subprocesses, then runs a traffic
timeline (legit clients always-on; attackers active only in given windows).
Logs ground truth (which seconds were "attack" vs "benign") so evaluate.py
can score the detector objectively.

Usage:
    python run_scenario.py volumetric
    python run_scenario.py low_rate
    python run_scenario.py benign_only
"""
import subprocess
import threading
import time
import sys
import os
import csv

import traffic_gen

HERE = os.path.dirname(os.path.abspath(__file__))
GROUND_TRUTH_PATH = os.path.join(HERE, "logs", "ground_truth.csv")

NUM_LEGIT_CLIENTS = 15
TOTAL_DURATION = 60  # seconds


def start_infra():
    procs = [
        subprocess.Popen([sys.executable, os.path.join(HERE, "switch.py")]),
        subprocess.Popen([sys.executable, os.path.join(HERE, "victim.py")]),
        subprocess.Popen([sys.executable, os.path.join(HERE, "detector.py")]),
    ]
    time.sleep(1.0)  # let sockets bind
    return procs


def stop_infra(procs):
    for p in procs:
        p.terminate()
    for p in procs:
        p.wait(timeout=5)


def run_legit_background(duration, stop_event):
    threads = []
    for i in range(NUM_LEGIT_CLIENTS):
        t = threading.Thread(target=traffic_gen.legit_client,
                              args=(f"legit_{i}", duration, 2.0, stop_event))
        t.start()
        threads.append(t)
    return threads


def log_ground_truth(intervals):
    """intervals: list of (start_sec_offset, end_sec_offset, label) relative
    to scenario start, label in {'benign','attack'}."""
    os.makedirs(os.path.dirname(GROUND_TRUTH_PATH), exist_ok=True)
    with open(GROUND_TRUTH_PATH, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["second_offset", "label"])
        for start, end, label in intervals:
            for s in range(int(start), int(end)):
                writer.writerow([s, label])


def scenario_benign_only(stop_event):
    run_legit_background(TOTAL_DURATION, stop_event)
    time.sleep(TOTAL_DURATION)
    log_ground_truth([(0, TOTAL_DURATION, "benign")])


def scenario_volumetric(stop_event):
    run_legit_background(TOTAL_DURATION, stop_event)
    intervals = [(0, 15, "benign"), (15, 40, "attack"), (40, TOTAL_DURATION, "benign")]
    time.sleep(15)
    print(">>> launching volumetric flood")
    atk_threads = [threading.Thread(
        target=traffic_gen.volumetric_attacker,
        args=(f"botnet", 20, 25, 600.0, stop_event)) for _ in range(5)]
    for t in atk_threads:
        t.start()
    time.sleep(25)
    print(">>> attack stopped")
    time.sleep(TOTAL_DURATION - 40)
    log_ground_truth(intervals)


def scenario_low_rate(stop_event):
    run_legit_background(TOTAL_DURATION, stop_event)
    intervals = [(0, 15, "benign"), (15, 45, "attack"), (45, TOTAL_DURATION, "benign")]
    time.sleep(15)
    print(">>> launching low-rate (shrew) attack")
    t = threading.Thread(target=traffic_gen.low_rate_attacker,
                          args=("shrew_atk", 30, 900.0, 0.3, 1.0, stop_event))
    t.start()
    time.sleep(30)
    print(">>> attack stopped")
    time.sleep(TOTAL_DURATION - 45)
    log_ground_truth(intervals)


SCENARIOS = {
    "benign_only": scenario_benign_only,
    "volumetric": scenario_volumetric,
    "low_rate": scenario_low_rate,
}


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "volumetric"
    if name not in SCENARIOS:
        print(f"Unknown scenario '{name}'. Choices: {list(SCENARIOS)}")
        sys.exit(1)

    procs = start_infra()
    stop_event = threading.Event()
    try:
        print(f"=== running scenario '{name}' for {TOTAL_DURATION}s ===")
        SCENARIOS[name](stop_event)
    finally:
        stop_event.set()
        time.sleep(1.0)
        stop_infra(procs)
    print("=== scenario complete. See logs/ for raw data. ===")
    print("Run `python evaluate.py` to score detector performance.")
