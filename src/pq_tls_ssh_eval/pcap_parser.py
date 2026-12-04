"""
Modernized Python 3 ``tshark`` PCAP Analyzer for Real PQ TLS 1.3 & SSHv2 Captures.

Replaces ``legacy/ssh/handshake_time_ssh`` (fixing the uninitialized ``server_count``
and incorrect ``ssl`` decode filter) and adds TLS 1.3 parsing + CSV export and
50th/95th percentile summary statistics matching CoNEXT '20 Tables 3–4 and Figs. 3–7.
"""

from __future__ import annotations

import csv
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np


_PROTO_LEN_RE = re.compile(r"\b(?:TLSv1\.3|TLSv1\.2|SSL|TLS|TCP)\s+(\d+)\b")


@dataclass(frozen=True)
class HandshakeTraceRecord:
    """Extracted timing record for one real TLS 1.3 or SSHv2 handshake."""

    protocol: str
    handshake_index: int
    start_time_s: float
    finish_time_s: float
    handshake_duration_ms: float
    tcp_rtt_ms: float
    tcp_retransmissions: int
    cert_transfer_bytes: float = 0.0


def parse_ssh_tshark_output(tshark_stdout: str) -> list[HandshakeTraceRecord]:
    """Parse ``tshark -r <file.pcap> -d tcp.port==<port>,ssh -2R "ssh or tcp"`` output."""
    records: list[HandshakeTraceRecord] = []
    loop_count = 0
    rtt_start = 0.0
    rtt = 0.0
    start_time = 0.0
    retrans = 0
    in_session = False
    seen_new_keys = False
    seen_banner = False
    encrypted_server_pkts = 0

    for raw in tshark_stdout.splitlines():
        line = re.sub(r"\s+", " ", raw.strip())
        if not line:
            continue
        tokens = line.split(" ")
        if len(tokens) < 3:
            continue
        try:
            ts = float(tokens[1])
        except ValueError:
            continue

        if "TCP Retransmission" in line:
            retrans += 1
            continue
        if "[SYN]" in line and "[SYN, ACK]" not in line:
            loop_count += 1
            rtt_start = ts
            start_time = ts
            retrans = 0
            in_session = True
            seen_new_keys = False
            seen_banner = False
            encrypted_server_pkts = 0
            continue
        if "[SYN, ACK]" in line:
            rtt = max(0.0, ts - rtt_start)
            continue
        if "[RST, ACK]" in line and in_session:
            in_session = False
            continue
        if "Protocol (" in line and in_session:
            if not seen_banner:
                start_time = ts
                seen_banner = True
            continue
        if "New Keys" in line and in_session:
            seen_new_keys = True
            continue
        if seen_new_keys and "Server: Encrypted packet" in line and in_session:
            encrypted_server_pkts += 1
            if encrypted_server_pkts >= 2:
                records.append(
                    HandshakeTraceRecord(
                        protocol="SSHv2",
                        handshake_index=loop_count,
                        start_time_s=round(start_time, 6),
                        finish_time_s=round(ts, 6),
                        handshake_duration_ms=round(max(0.0, ts - start_time) * 1000.0, 3),
                        tcp_rtt_ms=round(rtt * 1000.0, 3),
                        tcp_retransmissions=retrans,
                    )
                )
                in_session = False

    return records


def parse_tls_tshark_output(tshark_stdout: str) -> list[HandshakeTraceRecord]:
    """Parse ``tshark -r <file.pcap> -d tcp.port==<port>,tls -2R "tls or tcp"`` output."""
    records: list[HandshakeTraceRecord] = []
    loop_count = 0
    rtt_start = 0.0
    rtt = 0.0
    start_time = 0.0
    retrans = 0
    cert_flag = False
    end_flag = False
    cert_bytes = 0.0

    for raw in tshark_stdout.splitlines():
        line = re.sub(r"\s+", " ", raw.strip())
        if not line:
            continue
        tokens = line.split(" ")
        if len(tokens) < 7:
            continue
        try:
            ts = float(tokens[1])
            m = _PROTO_LEN_RE.search(line)
            pkt_len = float(m.group(1)) if m else (
                float(tokens[5]) if tokens[5].isdigit() else float(tokens[6])
            )
        except (ValueError, IndexError):
            continue

        if "TCP Retransmission" in line:
            retrans += 1
            continue
        if "[SYN]" in line and "[SYN, ACK]" not in line:
            rtt_start = ts
            retrans = 0
            end_flag = False
            continue
        if "[SYN, ACK]" in line:
            rtt = max(0.0, ts - rtt_start)
            continue
        if "Client Hello" in line:
            loop_count += 1
            start_time = ts
            cert_flag = False
            end_flag = False
            continue

        # TLS 1.3 records may be coalesced in one segment
        # (e.g. "Server Hello, Change Cipher Spec, Application Data").
        has_sh = "Server Hello" in line
        has_ccs = "Change Cipher Spec" in line
        has_app = "Application Data" in line

        if has_sh:
            cert_bytes = pkt_len
            cert_flag = True
        elif has_app and cert_flag:
            cert_bytes += pkt_len
        if has_ccs:
            cert_flag = False
            end_flag = True
        if has_app and not has_sh:
            if end_flag and loop_count > 0:
                records.append(
                    HandshakeTraceRecord(
                        protocol="TLS 1.3",
                        handshake_index=loop_count,
                        start_time_s=round(start_time, 6),
                        finish_time_s=round(ts, 6),
                        handshake_duration_ms=round(max(0.0, ts - start_time) * 1000.0, 3),
                        tcp_rtt_ms=round(rtt * 1000.0, 3),
                        tcp_retransmissions=retrans,
                        cert_transfer_bytes=round(cert_bytes, 1),
                    )
                )
                end_flag = False

    return records


def summarize_traces(records: list[HandshakeTraceRecord]) -> dict[str, Any]:
    """Compute Mean, 50th, and 95th percentile handshake latency (ms) and mean RTT."""
    if not records:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "mean_rtt_ms": 0.0}
    durs = np.array([r.handshake_duration_ms for r in records], dtype=np.float64)
    rtts = np.array([r.tcp_rtt_ms for r in records], dtype=np.float64)
    return {
        "count": len(records),
        "mean_ms": round(float(np.mean(durs)), 2),
        "p50_ms": round(float(np.percentile(durs, 50)), 2),
        "p95_ms": round(float(np.percentile(durs, 95)), 2),
        "mean_rtt_ms": round(float(np.mean(rtts)), 2),
        "total_retransmissions": sum(r.tcp_retransmissions for r in records),
    }


def analyze_pcap(pcap_path: Path, protocol: str, port: int) -> list[HandshakeTraceRecord]:
    """Run ``tshark`` on a real TLS 1.3 or SSH capture file."""
    proto = protocol.lower()
    if proto == "ssh":
        cmd = ["tshark", "-r", str(pcap_path), "-d", f"tcp.port=={port},ssh", "-2R", "ssh or tcp"]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return parse_ssh_tshark_output(proc.stdout)
    if proto == "tls":
        cmd = ["tshark", "-r", str(pcap_path), "-d", f"tcp.port=={port},tls", "-2R", "tls or tcp"]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return parse_tls_tshark_output(proc.stdout)
    raise ValueError(f"Unsupported protocol {protocol!r}; expected 'tls' or 'ssh'.")


def write_records_csv(records: list[HandshakeTraceRecord], output_csv: Path) -> Path:
    """Export parsed handshake timing records to CSV."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fields = list(asdict(records[0]).keys()) if records else [
        "protocol", "handshake_index", "start_time_s", "finish_time_s",
        "handshake_duration_ms", "tcp_rtt_ms", "tcp_retransmissions", "cert_transfer_bytes",
    ]
    with output_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for r in records:
            writer.writerow(asdict(r))
    return output_csv
