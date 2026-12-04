# Post-Quantum Cryptography Overhead in TLS 1.3 & SSH (`quantum-safe-tls-ssh-eval`)

Real-measurement experiment harnesses (OpenSSL 3.5+ LTS, OpenSSH 9.9+, `tshark`, `tc netem`, Linux `initcwnd` tuning) and live FIPS 203/204 cryptographic benchmarks accompanying the ACM CoNEXT '20 paper:

> **Assessing the Overhead of Post-Quantum Cryptography in TLS 1.3 and SSH**  
> Dimitrios Sikeridis, Panos Kampanakis, and Michael Devetsikiotis  
> *ACM CoNEXT '20*, Dec 1–4, 2020, Barcelona, Spain · DOI: [10.1145/3386367.3431305](https://doi.org/10.1145/3386367.3431305)

---

## PQ TLS 1.3 vs. PQ SSHv2 Handshakes (Figures 1 & 2)

Concurrent integration of PQ Key Encapsulation (KEM) and PQ Signatures impacts TLS 1.3 and SSHv2 differently: TLS 1.3 transfers an X.509 certificate chain in a single 1-RTT server flight (sensitive to TCP `initcwnd`), while SSHv2 uses bare host/client keys across an ~8-RTT handshake (performing **two** PQ sign/verify operations under key-based client auth):

```mermaid
flowchart LR
    subgraph TLS["PQ TLS 1.3 (1-RTT, 1-ICA Chain)"]
        T1["ClientHello<br/>(+ PQ KEM Public Key)"] --> T2["ServerHello + {Certificate}<br/>+ {CertVerify} + {Finished}"]
        T2 --> T3["PQ Decaps + Chain Verify<br/>-> {ClientFinished}"]
    end

    subgraph SSH["PQ SSHv2 (~8-RTT, Key-Based Auth)"]
        S1["KEXINIT + KEXPQ_INIT<br/>(Ephemeral PQ KEM PK)"] --> S2["KEXPQ_REPLY<br/>(KEM CT + Server PQ Sig)<br/>+ NEWKEYS"]
        S2 --> S3["USERAUTH_REQUEST<br/>(Client PQ PK + PQ Sig)"]
        S3 --> S4["USERAUTH_SUCCESS<br/>+ CHANNEL_OPEN"]
    end
```

---

## Paper Findings & 2026 Algorithm Status

- **Real-World Overhead**: Across Close (`37 ms`), Intermediate (`67 ms`), and Long (`163 ms`) GCP links, PQ-only handshakes added **1–300%** latency in TLS 1.3 (`dil3` +0.6–2%; `sph128/192` +150–300%) and **0.5–50%** in SSH (`kyb512-dil3` matched/beat control; `sph128/192` +30–50%).
- **Hybrid Key Exchange (Tables 3 & 4)**: Combining classical ECDH + PQ KEM added only **~1 ms** in TLS 1.3 and **<2%** in SSH—now deployed by default in **OpenSSH 9.9+** (`mlkem768x25519-sha256`) and **OpenSSL 3.5+ LTS** (`X25519MLKEM768`).
- **TCP `initcwnd` Tuning (Figure 7)**: Increasing `initcwnd` from 10 MSS reduced PQ TLS slowdown by **19–60%** and PQ SSH handshake times by **70–80 ms**.
- **Algorithm Evolution**: `Kyber-512/768` → **FIPS 203 ML-KEM-512/768**; `Dilithium III/IV` → **FIPS 204 ML-DSA-44/65/87**; `SPHINCS+ 128f/192f` → **FIPS 205 SLH-DSA-128f/192f**; `NewHope-512` & `NTRU-HRSS-701` were eliminated and archived.

---

## Repository Structure

```text
quantum-safe-tls-ssh-eval/
├── pyproject.toml                   # Package metadata, CLI & pytest config
├── src/pq_tls_ssh_eval/
│   ├── primitives.py                # Tables 1 & 2 catalog + live FIPS 203/204 & Hybrid X25519+ML-KEM-768 benchmarks
│   ├── pcap_parser.py               # Bug-fixed Python 3 tshark TLS 1.3 & SSHv2 PCAP parser + CSV/percentile stats
│   └── cli.py                       # Unified CLI (`pq-tls-ssh-eval`)
├── scripts/
│   ├── run_live_tls_experiment.sh   # Live OpenSSL 3.5+ PQ/Hybrid TLS 1.3 + tshark + tc netem harness
│   ├── run_live_ssh_experiment.sh   # Live OpenSSH 9.9+ PQ/Hybrid SSHv2 + tshark + tc netem harness
│   └── tune_initcwnd.sh             # Linux `ip route` TCP initcwnd tuner (Section 5 / Fig. 7)
├── docker/Dockerfile                # Ubuntu 24.04 + OpenSSL 3.5 LTS + OpenSSH + iproute2 + tshark
├── legacy/                          # Archived 2020 OQS-OpenSSL 1.1.1 / OQS-OpenSSH 7.9 scripts
└── tests/                           # Automated pytest suite
```

---

## Running Real Experiments

### 1. Live Wire-Level TLS 1.3 & SSHv2 Experiments (Linux / Docker / Cloud VMs)

```bash
docker build -t pq-tls-ssh-eval -f docker/Dockerfile .
docker run --rm -it --cap-add=NET_ADMIN pq-tls-ssh-eval bash

# Live Hybrid PQ TLS 1.3 (X25519MLKEM768 + ML-DSA-65, 100 handshakes, 67 ms emulated RTT)
./scripts/run_live_tls_experiment.sh X25519MLKEM768 mldsa65 100 12121 67
python3 -m pq_tls_ssh_eval.cli parse-tls-pcap --pcap results/live_tls_X25519MLKEM768_mldsa65/capture.pcap --port 12121

# Live Hybrid PQ SSHv2 (mlkem768x25519-sha256, 100 handshakes) + automatic PCAP parsing
./scripts/run_live_ssh_experiment.sh mlkem768x25519-sha256 127.0.0.1 2221 100 67

# Adjust TCP initcwnd (e.g., 20 MSS) before re-running (Section 5 / Fig. 7)
./scripts/tune_initcwnd.sh 20 eth0
```

### 2. Local Live Crypto Benchmarks & PCAP Analysis (Python 3.11+)

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1           # Linux/macOS: source .venv/bin/activate
pip install numpy cryptography pytest

python -m pq_tls_ssh_eval.cli tables
python -m pq_tls_ssh_eval.cli benchmark-live --iterations 50
pytest -v
```

---

## Citation

```bibtex
@inproceedings{sikeridis2020pq_tls_ssh,
  author    = {Sikeridis, Dimitrios and Kampanakis, Panos and Devetsikiotis, Michael},
  title     = {Assessing the Overhead of Post-Quantum Cryptography in TLS 1.3 and SSH},
  booktitle = {Proceedings of the 16th International Conference on emerging Networking EXperiments and Technologies (CoNEXT '20)},
  year      = {2020},
  pages     = {149--156},
  publisher = {ACM},
  doi       = {10.1145/3386367.3431305}
}
```
