"""
Command-Line Interface for ``pq-tls-ssh-eval`` (ACM CoNEXT '20).

Provides real-measurement tooling only (no synthetic simulations):
- ``tables``: Reference Tables 1 & 2 (CoNEXT '20 KEMs/Signatures + 2026 FIPS status)
- ``benchmark-live``: Live Rust/OpenSSL FIPS 203 (ML-KEM), Hybrid X25519+ML-KEM-768, & FIPS 204 (ML-DSA) benchmarks
- ``parse-tls-pcap`` / ``parse-ssh-pcap``: Real ``tshark`` PCAP parser with Mean/50th/95th percentile reporting & CSV export
"""

from __future__ import annotations

import argparse
from pathlib import Path

from pq_tls_ssh_eval.pcap_parser import analyze_pcap, summarize_traces, write_records_csv
from pq_tls_ssh_eval.primitives import CONEXT20_KEMS, CONEXT20_SIGS, benchmark_live_hybrid_and_pq


def cmd_tables(_args: argparse.Namespace) -> None:
    print("\n=== Table 1: CoNEXT '20 KEMs & 2026 Standardization Status ===\n")
    print("| Notation | Algorithm | PK (B) | CT (B) | KeyGen/Enc/Dec (ms) | 2026 Status |")
    print("| :--- | :--- | :---: | :---: | :---: | :--- |")
    for k in CONEXT20_KEMS.values():
        print(
            f"| {k.notation} | {k.name} | {k.public_key_bytes} | {k.ciphertext_bytes} | "
            f"{k.keygen_ms}/{k.encaps_ms}/{k.decaps_ms} | {k.status_2026} |"
        )

    print("\n=== Table 2: CoNEXT '20 Signatures & 2026 Standardization Status ===\n")
    print("| Notation | Algorithm | PK (B) | Sig (B) | Sign/Verify (ms) | 2026 Status |")
    print("| :--- | :--- | :---: | :---: | :---: | :--- |")
    for s in CONEXT20_SIGS.values():
        print(
            f"| {s.notation} | {s.name} | {s.public_key_bytes} | {s.signature_bytes} | "
            f"{s.sign_ms}/{s.verify_ms} | {s.status_2026} |"
        )


def cmd_benchmark_live(args: argparse.Namespace) -> None:
    print(f"\n=== Live Rust/OpenSSL Benchmarks: FIPS 203 ML-KEM, Hybrid X25519+ML-KEM-768, FIPS 204 ML-DSA ({args.iterations} iters) ===\n")
    rows = benchmark_live_hybrid_and_pq(iterations=args.iterations)
    print("| Primitive | PK (B) | CT / Sig (B) | Round-Trip Compute (ms) |")
    print("| :--- | :---: | :---: | :---: |")
    for r in rows:
        print(f"| {r['primitive']} | {r['pk_bytes']} | {r['ct_or_sig_bytes']} | {r['roundtrip_compute_ms']:.3f} |")


def _run_pcap_cmd(args: argparse.Namespace, protocol: str) -> None:
    recs = analyze_pcap(Path(args.pcap), protocol=protocol, port=args.port)
    summary = summarize_traces(recs)
    print(
        f"[{protocol.upper()}] Parsed {summary['count']} handshakes from {args.pcap} | "
        f"Mean={summary['mean_ms']} ms, 50th={summary['p50_ms']} ms, 95th={summary['p95_ms']} ms, "
        f"Mean RTT={summary['mean_rtt_ms']} ms, Retrans={summary.get('total_retransmissions', 0)}"
    )
    if args.output_csv:
        write_records_csv(recs, Path(args.output_csv))
        print(f"Wrote per-handshake CSV to {args.output_csv}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pq-tls-ssh-eval",
        description="Real-Measurement Evaluation Tooling for PQ TLS 1.3 & SSH (ACM CoNEXT '20).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("tables", help="Show CoNEXT '20 Tables 1 & 2 and 2026 FIPS status.").set_defaults(func=cmd_tables)

    p_b = sub.add_parser("benchmark-live", help="Run live FIPS 203/204 & Hybrid X25519+ML-KEM-768 benchmarks.")
    p_b.add_argument("--iterations", type=int, default=40)
    p_b.set_defaults(func=cmd_benchmark_live)

    p_tls = sub.add_parser("parse-tls-pcap", help="Parse a real TLS 1.3 tshark pcap capture.")
    p_tls.add_argument("--pcap", required=True)
    p_tls.add_argument("--port", type=int, default=12121)
    p_tls.add_argument("--output-csv", default="")
    p_tls.set_defaults(func=lambda a: _run_pcap_cmd(a, "tls"))

    p_ssh = sub.add_parser("parse-ssh-pcap", help="Parse a real SSHv2 tshark pcap capture.")
    p_ssh.add_argument("--pcap", required=True)
    p_ssh.add_argument("--port", type=int, default=2221)
    p_ssh.add_argument("--output-csv", default="")
    p_ssh.set_defaults(func=lambda a: _run_pcap_cmd(a, "ssh"))

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
