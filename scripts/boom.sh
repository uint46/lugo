#!/usr/bin/env bash
set -euo pipefail

for ns in client lb backend1 backend2; do
    sudo ip netns del "$ns" 2>/dev/null || true
done

sudo ip link del br-lugo 2>/dev/null || true

echo "Lugo test interfaces removed"

