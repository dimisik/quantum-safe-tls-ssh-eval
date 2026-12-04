#!/usr/bin/env bash
# Live PQ-only & Hybrid TLS 1.3 Handshake Experiment Harness (OpenSSL 3.5+ + tshark + optional tc netem)
# Facilitates real wire-level experiments from CoNEXT '20 Section 4 & 5 on Linux / Docker / Cloud VMs.
#
# Usage:
#   ./scripts/run_live_tls_experiment.sh <groups> <sig_alg> [iterations] [port] [emulated_rtt_ms]
# Examples:
#   ./scripts/run_live_tls_experiment.sh X25519MLKEM768 mldsa65 100 12121 0
#   ./scripts/run_live_tls_experiment.sh MLKEM768 SLH-DSA-SHA2-128f 50 12121 67

set -euo pipefail

GROUPS="${1:-X25519MLKEM768}"
SIG_ALG="${2:-mldsa65}"
ITERS="${3:-100}"
PORT="${4:-12121}"
EMULATED_RTT_MS="${5:-0}"

OUT_DIR="results/live_tls_${GROUPS}_${SIG_ALG}"
mkdir -p "${OUT_DIR}"

cleanup() {
  [[ -n "${SERVER_PID:-}" ]] && kill "${SERVER_PID}" 2>/dev/null || true
  [[ -n "${TSHARK_PID:-}" ]] && kill "${TSHARK_PID}" 2>/dev/null || true
  if [[ "${EMULATED_RTT_MS}" != "0" ]]; then
    tc qdisc del dev lo root 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [[ "${EMULATED_RTT_MS}" != "0" ]]; then
  ONE_WAY_MS=$(awk "BEGIN {printf \"%.1f\", ${EMULATED_RTT_MS}/2.0}")
  echo "[netem] Emulating ${EMULATED_RTT_MS} ms RTT (${ONE_WAY_MS} ms each way) on lo..."
  tc qdisc replace dev lo root netem delay "${ONE_WAY_MS}ms"
fi

echo "[1/4] Generating 1-ICA X.509 chain (${SIG_ALG}) with OpenSSL 3.5+..."
openssl req -x509 -new -newkey "${SIG_ALG}" -nodes -keyout "${OUT_DIR}/RootCA.key" -out "${OUT_DIR}/RootCA.crt" -subj "/CN=PQ-Root" -days 365
openssl req -new -newkey "${SIG_ALG}" -nodes -keyout "${OUT_DIR}/ICA.key" -out "${OUT_DIR}/ICA.csr" -subj "/CN=PQ-ICA"
openssl x509 -req -in "${OUT_DIR}/ICA.csr" -CA "${OUT_DIR}/RootCA.crt" -CAkey "${OUT_DIR}/RootCA.key" -CAcreateserial -out "${OUT_DIR}/ICA.crt" -days 365 \
  -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n")
openssl req -new -newkey "${SIG_ALG}" -nodes -keyout "${OUT_DIR}/Server.key" -out "${OUT_DIR}/Server.csr" -subj "/CN=localhost"
openssl x509 -req -in "${OUT_DIR}/Server.csr" -CA "${OUT_DIR}/ICA.crt" -CAkey "${OUT_DIR}/ICA.key" -CAcreateserial -out "${OUT_DIR}/Server.crt" -days 365 \
  -extfile <(printf "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n")
cat "${OUT_DIR}/Server.crt" "${OUT_DIR}/ICA.crt" > "${OUT_DIR}/chain.pem"

echo "[2/4] Starting tshark capture and OpenSSL s_server (groups=${GROUPS})..."
tshark -i lo -f "tcp port ${PORT}" -w "${OUT_DIR}/capture.pcap" >/dev/null 2>&1 &
TSHARK_PID=$!
openssl s_server -cert "${OUT_DIR}/chain.pem" -key "${OUT_DIR}/Server.key" -groups "${GROUPS}" -tls1_3 -accept "${PORT}" -www > "${OUT_DIR}/server.log" 2>&1 &
SERVER_PID=$!
sleep 1

echo "[3/4] Running ${ITERS} live TLS 1.3 handshakes..."
T0=$(date +%s%N)
for ((i=1; i<=ITERS; i++)); do
  printf "Q\n" | openssl s_client -CAfile "${OUT_DIR}/RootCA.crt" -groups "${GROUPS}" -connect "127.0.0.1:${PORT}" -tls1_3 >/dev/null 2>&1
done
T1=$(date +%s%N)
AVG_MS=$(awk "BEGIN {printf \"%.2f\", (${T1}-${T0})/1000000/${ITERS}}")
echo "[4/4] Done: ${ITERS} handshakes, avg wall time=${AVG_MS} ms | PCAP: ${OUT_DIR}/capture.pcap"
