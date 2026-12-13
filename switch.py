"""
switch.py
Stands in for the OVS switch + SDN controller's data plane in a Mininet
setup. Every simulated host sends its packets here. The switch:
  1. Mirrors a copy of every incoming packet to the detector (like a SPAN
     port / sFlow export).
  2. Checks a live block/rate-limit table (populated by mitigator.py) and
     either forwards the packet to the victim or drops it.
This is intentionally the only place "mitigation" takes effect, mirroring
how an SDN controller would push flow rules to a real switch.
"""
import socket
import threading
import time

SWITCH_HOST = "127.0.0.1"
SWITCH_PORT = 9000      # data plane: all hosts send here
VICTIM_ADDR = ("127.0.0.1", 9001)
MIRROR_ADDR = ("127.0.0.1", 9002)
CONTROL_PORT = 9003     # mitigator sends block/unblock/rate-limit commands here

BUF = 65536


class FlowTable:
    """Thread-safe table of mitigation rules, keyed by src_id."""
    def __init__(self):
        self._lock = threading.Lock()
        self._blocked_until = {}     # src_id -> unix timestamp
        self._rate_limit = {}        # src_id -> (max_pkts_per_sec, [timestamps])

    def block(self, src_id: str, seconds: float):
        with self._lock:
            self._blocked_until[src_id] = time.time() + seconds

    def rate_limit(self, src_id: str, max_pps: int, seconds: float):
        with self._lock:
            self._rate_limit[src_id] = {
                "max_pps": max_pps,
                "expires": time.time() + seconds,
                "window": [],
            }

    def is_allowed(self, src_id: str) -> bool:
        now = time.time()
        with self._lock:
            until = self._blocked_until.get(src_id)
            if until and now < until:
                return False
            elif until and now >= until:
                del self._blocked_until[src_id]

            rl = self._rate_limit.get(src_id)
            if rl:
                if now > rl["expires"]:
                    del self._rate_limit[src_id]
                    return True
                rl["window"] = [t for t in rl["window"] if now - t < 1.0]
                if len(rl["window"]) >= rl["max_pps"]:
                    return False
                rl["window"].append(now)
            return True


def run_switch(stop_event: threading.Event = None):
    flow_table = FlowTable()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((SWITCH_HOST, SWITCH_PORT))
    sock.settimeout(0.5)

    ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ctrl_sock.bind((SWITCH_HOST, CONTROL_PORT))
    ctrl_sock.settimeout(0.5)

    mirror_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def control_loop():
        import json
        while not (stop_event and stop_event.is_set()):
            try:
                data, _ = ctrl_sock.recvfrom(BUF)
            except socket.timeout:
                continue
            try:
                cmd = json.loads(data.decode("utf-8"))
                if cmd["action"] == "block":
                    flow_table.block(cmd["src_id"], cmd.get("seconds", 30))
                    print(f"[switch] BLOCK {cmd['src_id']} for {cmd.get('seconds', 30)}s")
                elif cmd["action"] == "rate_limit":
                    flow_table.rate_limit(cmd["src_id"], cmd.get("max_pps", 10), cmd.get("seconds", 30))
                    print(f"[switch] RATE-LIMIT {cmd['src_id']} to {cmd.get('max_pps', 10)}pps")
            except Exception as e:
                print(f"[switch] bad control msg: {e}")

    ctrl_thread = threading.Thread(target=control_loop, daemon=True)
    ctrl_thread.start()

    print(f"[switch] listening on {SWITCH_HOST}:{SWITCH_PORT}, control on {CONTROL_PORT}")
    while not (stop_event and stop_event.is_set()):
        try:
            data, addr = sock.recvfrom(BUF)
        except socket.timeout:
            continue
        # Mirror unconditionally (detector needs to see attack traffic too)
        try:
            mirror_sock.sendto(data, MIRROR_ADDR)
        except OSError:
            pass
        # Enforce mitigation rules before forwarding to victim
        try:
            import json
            pkt = json.loads(data.decode("utf-8"))
            src_id = pkt.get("src_id", "unknown")
        except Exception:
            src_id = "unknown"
        if flow_table.is_allowed(src_id):
            try:
                sock.sendto(data, VICTIM_ADDR)
            except OSError:
                pass


if __name__ == "__main__":
    run_switch()
