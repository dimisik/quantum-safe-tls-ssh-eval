#!/usr/bin/env bash
# Live Hybrid PQ & Classical SSHv2 Handshake Experiment Harness (OpenSSH 9.9+ + tshark + optional tc netem)
# Facilitates real wire-level SSH experiments from CoNEXT '20 Section 4 & 5 on Linux / Docker / Cloud VMs.
#
# Usage:
#   ./scripts/run_live_ssh_experiment.sh <kex_alg> <host_ip> [port] [iterations] [emulated_rtt_ms]
# Examples:
#   ./scripts/run_live_ssh_experiment.sh mlkem768x25519-sha256 127.0.0.1 2221 100 0
#   ./scripts/run_live_ssh_experiment.sh curve25519-sha256 127.0.0.1 2221 100 67

set -euo pipefail

KEX_ALG="${1:-mlkem768x25519-sha256}"
HOST="${2:-127.0.0.1}"
PORT="${3:-2221}"
ITERS="${4:-100}"
EMULATED_RTT_MS="${5:-0}"

OUT_DIR="results/live_ssh_${KEX_ALG}"
mkdir -p "${OUT_DIR}"

cleanup() {
  [[ -n "${TSHARK_PID:-}" ]] && kill "${TSHARK_PID}" 2>/dev/null || true
  if [[ "${EMULATED_RTT_MS}" != "0" ]]; then
    tc qdisc del dev lo root 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [[ "${EMULATED_RTT_MS}" != "0" && "${HOST}" == "127.0.0.1" ]]; then
  ONE_WAY_MS=$(awk "BEGIN {printf \"%.1f\", ${EMULATED_RTT_MS}/2.0}")
  echo "[netem] Emulating ${EMULATED_RTT_MS} ms RTT on lo..."
  tc qdisc replace dev lo root netem delay "${ONE_WAY_MS}ms"
fi

echo "[1/3] Capturing SSH traffic on port ${PORT} -> ${OUT_DIR}/capture.pcap..."
tshark -i any -f "tcp port ${PORT}" -w "${OUT_DIR}/capture.pcap" >/dev/null 2>&1 &
TSHARK_PID=$!
sleep 1

echo "[2/3] Running ${ITERS} live SSHv2 handshakes (KexAlgorithms=${KEX_ALG})..."
for ((i=1; i<=ITERS; i++)); do
  ssh -p "${PORT}" -o "KexAlgorithms=${KEX_ALG}" -o StrictHostKeyChecking=no -o BatchMode=yes "${HOST}" "exit" >/dev/null 2>&1 || true
done

sleep 1
kill "${TSHARK_PID}" 2>/dev/null || true
unset TSHARK_PID

echo "[3/3] Parsing captured SSH handshakes with pq-tls-ssh-eval..."
python3 -m pq_tls_ssh_eval.cli parse-ssh-pcap --pcap "${OUT_DIR}/capture.pcap" --port "${PORT}"
