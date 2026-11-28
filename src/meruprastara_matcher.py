#!/usr/bin/env python3
"""
Meruprastara Combinatorial Subsequence Detector for eBPF/XDP C2 Telemetry.

Accompanies:
  A. D. Padilla Arriaga, "Combinatorial Deconstruction of Distributed C2
  Infrastructure via eBPF/XDP Telemetry and Binomial Subsequence Matching",
  Zenodo DOI: 10.5281/zenodo.24031871 (2026).

License: Apache-2.0
"""

from __future__ import annotations

import math
from typing import Dict, List, Sequence, Tuple

# Alphabet of 17 atomic transport actions extracted at the eBPF/XDP hook
ATOMIC_ACTIONS: Dict[int, str] = {
    1: "probe_syn",
    2: "syn_ack_probe",
    3: "rst_ack_drop",
    4: "ack_push",
    5: "fin_close",
    6: "window_shrink",
    7: "zero_window_probe",
    8: "ja3_variance",
    9: "ja4_ttl_anom",
    10: "payload_entropy_high",
    11: "burst_cadence",
    12: "connect_c2_like",        # Repetitive SSH SYN / credential probing
    13: "dns_tunnel_or_doh",      # Secondary control / volumetric sync channel
    14: "kill_security_agent",    # Kernel XDP policy drop
    15: "tor_exit_correlation",
    16: "vpn_hop_detected",
    17: "stealth_heartbeat",      # Periodic low-variance timer beacon
}


class MeruprastaraEngine:
    """
    Combinatorial subsequence matcher applying binomial stratification
    (Meru Prastara / Pascal triangle) over ordered eBPF/XDP action streams.
    """

    def __init__(self, window_seconds: float = 67.08, tolerance_jitter: float = 0.03):
        self.window_seconds = window_seconds
        self.tolerance_jitter = tolerance_jitter

    @staticmethod
    def calculate_entropy(hex_token: str) -> float:
        """Compute character-level Shannon entropy H(T) in bits per character."""
        if not hex_token:
            return 0.0
        n = float(len(hex_token))
        probs = [hex_token.count(c) / n for c in set(hex_token)]
        return -sum(p * math.log2(p) for p in probs)

    @staticmethod
    def binomial_weight(n: int, k: int) -> int:
        """Compute binomial coefficient C(n, k)."""
        if k < 0 or k > n:
            return 0
        return math.comb(n, k)

    @staticmethod
    def is_ordered_subsequence(sequence: Sequence[int], pattern: Sequence[int]) -> bool:
        """Return True iff `pattern` appears as an ordered subsequence of `sequence`."""
        if not pattern:
            return True
        idx = 0
        for sym in sequence:
            if sym == pattern[idx]:
                idx += 1
                if idx == len(pattern):
                    return True
        return False

    @classmethod
    def score_subsequence(cls, sequence: Sequence[int], pattern: Sequence[int]) -> int:
        """
        Evaluate binomial-weighted ordered-subsequence alignment score (Eq. 1):
          Omega(s, p) = sum_{j=k}^{m} C(m, j) * 1_{p <= s_{1:j}}
        """
        m = len(sequence)
        k = len(pattern)
        if k == 0 or k > m:
            return 0
        score = 0
        for j in range(k, m + 1):
            if cls.is_ordered_subsequence(sequence[:j], pattern):
                score += cls.binomial_weight(m, j)
        return score

    def classify_ip_role(self, actions: List[int]) -> Tuple[str, float]:
        """
        Partition host role from per-window action set S(ip) subset of Sigma_17:
          - console:      {a_12, a_13} subset S(ip)
          - worker:       a_12 in S(ip) and a_13 not in S(ip)
          - scanner_drop: a_14 in S(ip) and a_12 not in S(ip)
          - unclassified: otherwise
        """
        action_set = set(actions)
        has_c2_connect = 12 in action_set
        has_exfil_tunnel = 13 in action_set
        has_policy_drop = 14 in action_set

        if has_c2_connect and has_exfil_tunnel:
            return "console", 0.99
        if has_c2_connect and not has_exfil_tunnel:
            return "worker", 0.98
        if has_policy_drop and not has_c2_connect:
            return "scanner_drop", 0.85
        return "unclassified", 0.50

    def match_temporal_cadence(self, timestamps: List[float]) -> Dict[str, float]:
        """
        Evaluate inter-arrival intervals and jitter J = sigma / mean(dt) to
        identify deterministic timer-driven beacons (J <= tolerance_jitter).
        """
        if len(timestamps) < 2:
            return {
                "mean_interval_s": 0.0,
                "std_dev_s": 0.0,
                "jitter": 0.0,
                "is_deterministic_beacon": 0.0,
            }

        diffs = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
        mean_diff = sum(diffs) / len(diffs)
        variance = sum((d - mean_diff) ** 2 for d in diffs) / len(diffs)
        std_dev = math.sqrt(variance)
        jitter = std_dev / mean_diff if mean_diff > 0 else 1.0

        is_beacon = 1.0 if jitter <= self.tolerance_jitter else 0.0
        return {
            "mean_interval_s": round(mean_diff, 2),
            "std_dev_s": round(std_dev, 4),
            "jitter": round(jitter, 4),
            "is_deterministic_beacon": is_beacon,
        }


if __name__ == "__main__":
    engine = MeruprastaraEngine()
    sample_entropy = engine.calculate_entropy("86dbd4e076f4205d")
    assert 3.0 <= sample_entropy <= 3.8, "Entropy check failed"
    role, conf = engine.classify_ip_role([12, 13])
    assert role == "console" and conf >= 0.99
    print(f"Watermark entropy: {sample_entropy:.2f} bits/char | Role [12, 13]: {role} ({conf})")
