# Combinatorial Deconstruction of Distributed C2 Telemetry via eBPF/XDP & Binomial Subsequence Matching

[![Zenodo DOI](https://img.shields.io/badge/Zenodo-10.5281%2Fzenodo.24031871-blue)](https://doi.org/10.5281/zenodo.24031871)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)

Public reproducibility repository for:

> **Axel Domingo Padilla Arriaga**, *"Combinatorial Deconstruction of Distributed C2 Infrastructure via eBPF/XDP Telemetry and Binomial Subsequence Matching"* (Zenodo DOI: `10.5281/zenodo.24031871`).

## Methodology Overview

1. **17-Symbol Discrete Action Alphabet ($\Sigma_{17}$):** Maps stateless Linux eBPF/XDP (`XDP_DRV`) transport events onto 17 canonical indicators (`probe_syn`, `connect_c2_like`, `dns_tunnel_or_doh`, `kill_security_agent`, `stealth_heartbeat`, etc.).
2. **Binomial Subsequence Scoring:**
   $$\Omega(\mathbf{s}, \mathbf{p}) = \sum_{j=k}^{m} \binom{m}{j} \cdot \mathbf{1}_{\{\mathbf{p} \sqsubseteq \mathbf{s}_{1:j}\}}$$
   rewards compact ordered threat-pattern matches without deep-packet inspection.
3. **Deterministic Role Partitioning & Beacon Cadence Detection:** Separates dual-channel coordination endpoints ($\{a_{12}, a_{13}\}$) from monochromatic workers ($a_{12} \land \neg a_{13}$), paired with inter-arrival jitter gating ($J = \sigma_{\Delta t}/\overline{\Delta t} \le 0.03$) and Shannon entropy profiling of 64-bit hex watermarks.

## Empirical Dataset Summary (7.07 Days, 20 Edge Sensors)

| Metric | Value |
|---|---|
| Monitoring Window | `605,094 s` (`7.07 days`, 2026-09-06 to 2026-09-13 UTC) |
| Total Events / Rate | `4,971,122` events (`8.215 events/s` aggregate) |
| Unique IPv4 Sources | `551` hosts (`550` single-channel workers + `1` dual-channel endpoint) |
| Inter-Arrival Cadence | `67.08 s` ($\sigma = 1.28\text{ s}$, jitter `1.91%`) |
| Mean Watermark Entropy | `3.22 bits/char` (`550/551` unique 4-hex prefixes) |

## Repository Structure

```text
├── src/meruprastara_matcher.py          # 17-symbol classifier, binomial scorer, cadence & entropy engine
├── data/sample_c2_anonymized.csv        # Anonymized IOC/watermark sample (13 endpoints)
├── reports/CTI_THREAT_REPORT_ANONYMIZED.md
├── paper/paper_c2_meruprastara_telemetry.tex
└── tests/test_c2_forensics.py           # Offline pytest verification suite
```

## Offline Verification

```bash
pytest -v tests/test_c2_forensics.py
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
