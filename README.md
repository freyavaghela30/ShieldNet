# DDoS Detection & Mitigation Simulator 

Simulates volumetric and low-rate ("shrew") DDoS attacks against a victim
server, detects them with an entropy + statistical detector operating over
sliding time windows, and automatically mitigates flagged sources by
pushing live rate-limit/block rules to a software "switch" — mirroring how
an SDN controller (what you'd use with real Mininet) would respond.

No Mininet, no VM, no admin/root privileges, no Npcap. Everything runs as
plain Python processes talking over real UDP sockets on localhost.

## Acknowledgment

This project was developed with the assistance of an AI assistant (Claude,
by Anthropic), which was used to help design the refine code. All design decisions,
testing, and final implementation choices were  directed by
the author.

## Why not Mininet?
Mininet needs Linux network namespaces, so on Windows it normally requires
a VM or WSL. This project instead simulates the network at the packet/flow
level: each "host" is a Python process/thread with a logical ID, sending
real UDP packets (with real timing and concurrency) to a central relay
(`switch.py`) that plays the role of an OpenFlow switch + controller. You
get the same detection/mitigation engineering challenge without the
infrastructure overhead.

## Requirements
```
pip install matplotlib
```
(Standard library only otherwise — `socket`, `threading`, `json`.)

## Project layout
| File | Role |
|---|---|
| `packet.py` | Shared packet schema |
| `switch.py` | Relay + live flow table (block/rate-limit rules) — the "SDN switch" |
| `victim.py` | Target server; logs received load per second |
| `traffic_gen.py` | Legit client, volumetric attacker, low-rate (shrew) attacker |
| `detector.py` | Entropy + statistical detector over 1s sliding windows |
| `mitigator.py` | Sends block/rate-limit commands to the switch's control port |
| `run_scenario.py` | Orchestrates a full run + logs ground truth |
| `evaluate.py` | Scores detector vs ground truth -> detection rate, FPR, latency, plot |

## Running a scenario
```bash
python run_scenario.py benign_only   # no attack, to check false-positive rate
python run_scenario.py volumetric    # SYN-flood-style flood, spoofed sources
python run_scenario.py low_rate      # shrew-style on/off burst attack
python evaluate.py                   # scores the most recent run
```
Each run takes ~60s (the scenario duration). Logs land in `logs/`, the
scored timeline plot in `results/timeline.png`.

## How detection works
Every second, over all mirrored traffic:
- **Packet rate** (pps)
- **Shannon entropy** of the source-ID distribution — legitimate traffic
  from many distinct users is high-entropy; a flood concentrated on a
  handful of (possibly spoofed-rotating) sources collapses entropy.
- **SYN ratio** — SYN floods skew this near 1.0.

A window is flagged if `rate >= RATE_THRESHOLD_PPS` **and** either entropy
drops below `ENTROPY_DROP_THRESHOLD` or SYN ratio exceeds
`SYN_RATIO_THRESHOLD` (see top of `detector.py`). Flagged sources
responsible for a large share of that window's volume get rate-limited
(or blocked) via `mitigator.py`.

## Tuning thresholds
The defaults were tuned against the three bundled scenarios. To calibrate
properly:
1. Run `benign_only` a few times, look at `logs/detections.csv`, and set
   `RATE_THRESHOLD_PPS` / `ENTROPY_DROP_THRESHOLD` safely above the normal
   range you observe (this gives you your false-positive baseline).
2. Run `volumetric` / `low_rate` and confirm those windows cross the
   thresholds.

## Known limitation (good interview talking point)
The low-rate attack is deliberately evasive: it bursts for ~0.3s then goes
quiet for ~1s. A 1-second sliding window sometimes lands mostly on a quiet
gap, so the detector's recall is lower here (~85-90%) than on volumetric
floods (~100%). This is the expected behavior of naive window-based
entropy detectors against shrew attacks — see `results/timeline.png` for
exactly where it misses. Extensions that would fix this:
- Overlapping/shorter sliding windows
- An ML model (`scikit-learn`) trained on multi-window features (rate,
  entropy, variance of rate across sub-windows) to catch the "bursty but
  periodic" signature rather than relying on single-window averages

## Extending to ML-based detection
`detector.py` already extracts per-window features (rate, entropy,
unique-src count, SYN ratio). To add an ML tier:
1. Log these features + the ground-truth label for many runs into a CSV.
2. Train a `RandomForestClassifier` or `SVC` from scikit-learn on
   (features -> attack/benign).
3. Swap the threshold `if` in `run_detector()` for `model.predict(...)`.
This keeps the same mitigation pipeline — only the decision rule changes,
which is a clean "detector v1 -> v2" story for a project writeup.

## Metrics this produces (for your resume line)
`evaluate.py` prints detection rate (recall) and false positive rate
directly from real runs, e.g.:
> "Designed an entropy-based DDoS detector achieving 100% detection rate
> with 2.9% false positives" (volumetric scenario)
Re-run a few times and report the average, or run longer scenarios for
more stable numbers.
