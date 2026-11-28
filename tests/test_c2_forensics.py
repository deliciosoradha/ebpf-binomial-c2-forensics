from __future__ import annotations

import csv
import math
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from meruprastara_matcher import ATOMIC_ACTIONS, MeruprastaraEngine


def test_discrete_alphabet_has_17_symbols():
    assert len(ATOMIC_ACTIONS) == 17
    assert set(ATOMIC_ACTIONS.keys()) == set(range(1, 18))
    assert ATOMIC_ACTIONS[12] == "connect_c2_like"
    assert ATOMIC_ACTIONS[13] == "dns_tunnel_or_doh"
    assert ATOMIC_ACTIONS[14] == "kill_security_agent"
    assert ATOMIC_ACTIONS[17] == "stealth_heartbeat"


def test_role_partition_matches_formal_definition():
    engine = MeruprastaraEngine()
    assert engine.classify_ip_role([1, 12, 13, 17])[0] == "console"
    assert engine.classify_ip_role([12, 17])[0] == "worker"
    assert engine.classify_ip_role([14])[0] == "scanner_drop"
    assert engine.classify_ip_role([1, 2, 17])[0] == "unclassified"


def test_binomial_subsequence_scoring():
    engine = MeruprastaraEngine()
    # Pattern [12, 13] appears at prefix lengths j=3 and j=4 in [1, 12, 13, 17] (m=4)
    # Score = C(4, 3) + C(4, 4) = 4 + 1 = 5
    assert engine.score_subsequence([1, 12, 13, 17], [12, 13]) == math.comb(4, 3) + math.comb(4, 4)
    # Compact earlier match [12, 13, 1, 17] matches at j=2, 3, 4 -> C(4,2)+C(4,3)+C(4,4) = 11
    compact_score = engine.score_subsequence([12, 13, 1, 17], [12, 13])
    late_score = engine.score_subsequence([1, 12, 13, 17], [12, 13])
    assert compact_score == 11
    assert compact_score > late_score
    assert engine.score_subsequence([1, 12, 17], [12, 13]) == 0


def test_temporal_cadence_beacon_detection():
    engine = MeruprastaraEngine(window_seconds=67.08, tolerance_jitter=0.03)
    # Synthetic periodic beacon with ~1.9% jitter around 67.08 s
    deltas = [67.08 + ((-1) ** i) * 1.28 for i in range(100)]
    timestamps = [0.0]
    for d in deltas:
        timestamps.append(timestamps[-1] + d)

    beacon = engine.match_temporal_cadence(timestamps)
    assert abs(beacon["mean_interval_s"] - 67.08) < 0.05
    assert beacon["jitter"] < 0.03
    assert beacon["is_deterministic_beacon"] == 1.0

    # High-jitter irregular traffic must not be flagged as deterministic beacon
    irregular_ts = [0.0, 5.0, 42.0, 43.0, 190.0, 215.0, 600.0]
    noisy = engine.match_temporal_cadence(irregular_ts)
    assert noisy["jitter"] > 0.5
    assert noisy["is_deterministic_beacon"] == 0.0


def test_anonymized_sample_csv_entropy_and_role_invariants():
    csv_path = REPO_ROOT / "data" / "sample_c2_anonymized.csv"
    assert csv_path.exists()
    engine = MeruprastaraEngine()

    with csv_path.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    assert len(rows) == 13
    consoles = [r for r in rows if r["role"] == "console"]
    workers = [r for r in rows if r["role"] == "worker"]
    assert len(consoles) == 1
    assert consoles[0]["ip"] == "141.98.83.48"
    assert len(workers) == 12

    entropies = []
    for row in rows:
        wm = row["watermark"]
        assert wm.startswith("wm-") and len(wm) == 19
        hex_part = wm[3:]
        h = engine.calculate_entropy(hex_part)
        assert 3.0 <= h <= 4.0
        entropies.append(h)
        assert int(row["events"]) == 9022
        assert math.isclose(float(row["interval_s"]), 67.08, abs_tol=1e-2)

    mean_h = sum(entropies) / len(entropies)
    assert 3.2 <= mean_h <= 4.0
