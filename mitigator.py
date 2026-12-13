"""
mitigator.py
The mitigation module. Kept separate from detector.py on purpose: the
detector only decides *what* looks malicious; this module decides *how* to
act on that (and is where you'd swap in real enforcement -- OpenFlow rules,
iptables, tc -- without touching detection logic at all).
Here, enforcement = sending a small JSON command to switch.py's control
port, which maintains the live flow table.
"""
import socket
import json

CONTROL_ADDR = ("127.0.0.1", 9003)


def _send(cmd: dict):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(json.dumps(cmd).encode("utf-8"), CONTROL_ADDR)
    s.close()


def block_source(src_id: str, seconds: float = 30):
    """Hard drop all traffic from src_id for `seconds`."""
    _send({"action": "block", "src_id": src_id, "seconds": seconds})


def rate_limit_source(src_id: str, max_pps: int = 5, seconds: float = 30):
    """Cap src_id's traffic to max_pps for `seconds` instead of a hard block
    (useful when you're not fully confident it's malicious, or to preserve
    some service for a spoofed-but-partially-legit-looking source)."""
    _send({"action": "rate_limit", "src_id": src_id, "max_pps": max_pps, "seconds": seconds})
