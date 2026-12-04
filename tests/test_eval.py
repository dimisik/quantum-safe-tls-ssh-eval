"""Tests for CoNEXT '20 Live Crypto Benchmarks and Real TLS 1.3 / SSHv2 PCAP Parsers."""

from __future__ import annotations

from pathlib import Path

from pq_tls_ssh_eval.pcap_parser import (
    parse_ssh_tshark_output,
    parse_tls_tshark_output,
    summarize_traces,
    write_records_csv,
)
from pq_tls_ssh_eval.primitives import CONEXT20_KEMS, CONEXT20_SIGS, benchmark_live_hybrid_and_pq


def test_tables_1_and_2_and_live_benchmarks() -> None:
    assert CONEXT20_KEMS["kyb768"].public_key_bytes == 1184
    assert CONEXT20_SIGS["dil3"].signature_bytes == 2701
    assert CONEXT20_SIGS["sph192"].signature_bytes == 35664
    rows = benchmark_live_hybrid_and_pq(iterations=3)
    by_name = {r["primitive"]: r for r in rows}
    assert by_name["Hybrid X25519+ML-KEM-768"]["pk_bytes"] == 1216
    assert by_name["ML-DSA-65 (Sign+Verify)"]["ct_or_sig_bytes"] == 3309


def test_ssh_tshark_pcap_parser_and_summary(tmp_path: Path) -> None:
    sample = """
    1 0.000000 10.0.0.1 -> 10.0.0.2 TCP 74 [SYN] Seq=0
    2 0.067000 10.0.0.2 -> 10.0.0.1 TCP 74 [SYN, ACK] Seq=0
    3 0.067500 10.0.0.1 -> 10.0.0.2 SSHv2 90 Client: Protocol (SSH-2.0-OpenSSH)
    4 0.280000 10.0.0.1 -> 10.0.0.2 SSHv2 82 Client: New Keys
    5 0.420000 10.0.0.2 -> 10.0.0.1 SSHv2 128 Server: Encrypted packet
    6 0.640000 10.0.0.2 -> 10.0.0.1 SSHv2 128 Server: Encrypted packet
    """
    recs = parse_ssh_tshark_output(sample)
    assert len(recs) == 1
    assert abs(recs[0].tcp_rtt_ms - 67.0) < 0.01
    assert abs(recs[0].handshake_duration_ms - 572.5) < 0.01
    summary = summarize_traces(recs)
    assert summary["count"] == 1
    csv_path = write_records_csv(recs, tmp_path / "ssh.csv")
    assert csv_path.exists()


def test_tls_tshark_pcap_parser() -> None:
    sample = """
    1 0.000000 10.0.0.1 -> 10.0.0.2 TCP 74 54321 -> 12121 [SYN] Seq=0
    2 0.037000 10.0.0.2 -> 10.0.0.1 TCP 74 12121 -> 54321 [SYN, ACK] Seq=0
    3 0.037200 10.0.0.1 -> 10.0.0.2 TLSv1.3 517 Client Hello
    4 0.075000 10.0.0.2 -> 10.0.0.1 TLSv1.3 1514 Server Hello
    5 0.076500 10.0.0.2 -> 10.0.0.1 TLSv1.3 4096 Application Data
    6 0.077000 10.0.0.1 -> 10.0.0.2 TLSv1.3 60 Change Cipher Spec
    7 0.078000 10.0.0.2 -> 10.0.0.1 TLSv1.3 128 Application Data
    """
    recs = parse_tls_tshark_output(sample)
    assert len(recs) == 1
    assert abs(recs[0].tcp_rtt_ms - 37.0) < 0.01
    assert recs[0].cert_transfer_bytes == 5610.0
