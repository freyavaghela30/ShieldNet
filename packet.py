"""
packet.py
Defines the simulated packet format used across all nodes (legit clients,
attackers, switch, victim). Packets are real UDP datagrams on localhost,
but carry a JSON payload describing a *logical* network packet so we can
compute entropy / rate features exactly like a real DDoS detector would.
"""
import json
import time
import random
import struct

PROTO_TCP_SYN = "TCP_SYN"
PROTO_TCP_ACK = "TCP_ACK"
PROTO_UDP = "UDP"
PROTO_HTTP = "HTTP"


def make_packet(src_id: str, dst_id: str, proto: str, size: int = None, extra=None) -> bytes:
    """Build a simulated packet as bytes ready to send over a UDP socket."""
    pkt = {
        "src_id": src_id,
        "dst_id": dst_id,
        "proto": proto,
        "size": size if size is not None else random.randint(64, 1500),
        "ts": time.time(),
    }
    if extra:
        pkt.update(extra)
    data = json.dumps(pkt).encode("utf-8")
    # 4-byte length prefix so we can frame packets cleanly over UDP (not strictly
    # necessary for UDP since each recv gets one datagram, but keeps this
    # swappable for a TCP transport later without changing call sites).
    return data


def parse_packet(data: bytes) -> dict:
    return json.loads(data.decode("utf-8"))
