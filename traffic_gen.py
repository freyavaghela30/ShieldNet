"""
traffic_gen.py
Generates simulated traffic sent to switch.py's data-plane port.
Three generator types:
  - legit_client: Poisson-ish arrivals, many distinct src_ids (high entropy)
  - volumetric_attacker: very high packet rate from a small/spoofed set of
    src_ids concentrated on one dst (victim) -> entropy of src_id distribution
    collapses, and/or entropy of dst collapses.
  - low_rate_attacker: "shrew"-style on/off bursts timed to just evade naive
    average-rate thresholds while still degrading service.
"""
import socket
import time
import random
import threading

from packet import make_packet, PROTO_TCP_SYN, PROTO_TCP_ACK, PROTO_UDP, PROTO_HTTP

SWITCH_ADDR = ("127.0.0.1", 9000)
VICTIM_ID = "victim"


def _sock():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def legit_client(client_id: str, duration: float, avg_rate_hz: float = 2.0,
                  stop_event: threading.Event = None):
    """One legitimate user making occasional HTTP-like requests."""
    s = _sock()
    end = time.time() + duration
    while time.time() < end and not (stop_event and stop_event.is_set()):
        pkt = make_packet(client_id, VICTIM_ID, PROTO_HTTP, size=random.randint(200, 1200))
        s.sendto(pkt, SWITCH_ADDR)
        time.sleep(random.expovariate(avg_rate_hz))
    s.close()


def volumetric_attacker(base_id: str, num_spoofed_ids: int, duration: float,
                         rate_hz: float = 500.0, stop_event: threading.Event = None):
    """
    High-rate flood. num_spoofed_ids simulates source-IP spoofing: the
    attacker rotates through a pool of fake src_ids so naive per-IP rate
    limiting is less effective, but the *distribution* is still skewed
    (unlike legit traffic from thousands of real users), which is what the
    entropy detector should catch.
    """
    s = _sock()
    end = time.time() + duration
    pool = [f"{base_id}_{i}" for i in range(num_spoofed_ids)]
    interval = 1.0 / rate_hz
    while time.time() < end and not (stop_event and stop_event.is_set()):
        src_id = random.choice(pool)
        pkt = make_packet(src_id, VICTIM_ID, PROTO_TCP_SYN, size=random.randint(40, 100))
        s.sendto(pkt, SWITCH_ADDR)
        time.sleep(interval)
    s.close()


def low_rate_attacker(attacker_id: str, duration: float,
                       burst_rate_hz: float = 800.0, burst_on: float = 0.3,
                       burst_off: float = 1.0, stop_event: threading.Event = None):
    """
    Shrew-style low-rate attack: short, high-rate bursts separated by quiet
    periods timed around typical TCP RTO (~1s), so the *average* rate looks
    low but legitimate flows still get knocked out repeatedly.
    """
    s = _sock()
    end = time.time() + duration
    interval = 1.0 / burst_rate_hz
    while time.time() < end and not (stop_event and stop_event.is_set()):
        burst_end = time.time() + burst_on
        while time.time() < burst_end and not (stop_event and stop_event.is_set()):
            pkt = make_packet(attacker_id, VICTIM_ID, PROTO_TCP_SYN, size=random.randint(40, 100))
            s.sendto(pkt, SWITCH_ADDR)
            time.sleep(interval)
        time.sleep(burst_off)
    s.close()
