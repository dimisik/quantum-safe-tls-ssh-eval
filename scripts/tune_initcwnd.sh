#!/usr/bin/env bash
# Adjust Linux TCP initial congestion window (initcwnd) for Section 5 / Figure 7 experiments.
# Requires root / CAP_NET_ADMIN on Linux (or Docker --cap-add=NET_ADMIN).
#
# Usage:
#   sudo ./scripts/tune_initcwnd.sh <segments_mss> [interface]
# Example:
#   sudo ./scripts/tune_initcwnd.sh 20 eth0
#   sudo ./scripts/tune_initcwnd.sh 10 eth0   # reset to RFC 6928 Linux default

set -euo pipefail

INITCWND="${1:?Usage: $0 <initcwnd_mss> [interface]}"
IFACE="${2:-$(ip route show default | awk '/default/ {print $5; exit}')}"

DEFAULT_ROUTE=$(ip route show default dev "${IFACE}" | head -n1 | sed -E 's/ initcwnd [0-9]+//g')
echo "Updating default route on ${IFACE} to initcwnd=${INITCWND} MSS..."
ip route change ${DEFAULT_ROUTE} initcwnd "${INITCWND}"
ip route show default dev "${IFACE}"
