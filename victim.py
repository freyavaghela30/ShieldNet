"""
victim.py
The "server" being attacked. Just receives whatever the switch forwards it
(i.e., whatever survived mitigation) and logs load. If incoming rate
exceeds CAPACITY_PPS, we count dropped/overloaded packets as a proxy for
real service degradation.
"""
import socket
import threading
import time
import csv
import os

VICTIM_HOST = "127.0.0.1"
VICTIM_PORT = 9001
CAPACITY_PPS = 200   # simulated max packets/sec the victim can actually serve
BUF = 65536
LOG_PATH = os.path.join(os.path.dirname(__file__), "logs", "victim_log.csv")


def run_victim(stop_event: threading.Event = None, log_path: str = LOG_PATH):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((VICTIM_HOST, VICTIM_PORT))
    sock.settimeout(0.5)

    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    f = open(log_path, "w", newline="")
    writer = csv.writer(f)
    writer.writerow(["second", "received", "served", "overloaded"])

    window_start = time.time()
    received_in_window = 0

    print(f"[victim] listening on {VICTIM_HOST}:{VICTIM_PORT}, capacity={CAPACITY_PPS}pps")
    while not (stop_event and stop_event.is_set()):
        try:
            data, addr = sock.recvfrom(BUF)
            received_in_window += 1
        except socket.timeout:
            pass

        now = time.time()
        if now - window_start >= 1.0:
            served = min(received_in_window, CAPACITY_PPS)
            overloaded = max(0, received_in_window - CAPACITY_PPS)
            writer.writerow([int(window_start), received_in_window, served, overloaded])
            f.flush()
            if overloaded > 0:
                print(f"[victim] t={int(window_start)} OVERLOADED: {received_in_window} in, {overloaded} dropped")
            received_in_window = 0
            window_start = now

    f.close()


if __name__ == "__main__":
    run_victim()
