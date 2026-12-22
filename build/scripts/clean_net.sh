#!/usr/bin/env bash
# Idempotently clean up any leftover stepvm-* network namespaces, veth pairs, and nftables tables.
set -euo pipefail

PREFIX="stepvm-"

if [[ "${EUID}" -ne 0 ]]; then
    if sudo -n true >/dev/null 2>&1; then
        echo "clean_net.sh: re-executing with sudo for network cleanup..."
        exec sudo -n "$0" "$@"
    fi
    LEFT_NS="$(ip netns list 2>/dev/null | awk '{print $1}' | grep "^${PREFIX}" || true)"
    LEFT_LINK="$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep "^${PREFIX}" || true)"
    if [[ -z "${LEFT_NS}" && -z "${LEFT_LINK}" ]]; then
        echo "clean_net.sh: verified zero stepvm-* network namespaces or host links present."
        exit 0
    fi
    echo "clean_net.sh: residual resources detected (${LEFT_NS} ${LEFT_LINK}); re-run with sudo to delete." >&2
    exit 1
fi

for ns in $(ip netns list | awk '{print $1}' | grep "^${PREFIX}" || true); do
    echo "Removing netns: ${ns}"
    ip netns del "${ns}" || true
done

for link in $(ip -o link show | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep "^${PREFIX}" || true); do
    echo "Removing host link: ${link}"
    ip link del "${link}" || true
done

if nft list table inet stepvm_nat >/dev/null 2>&1; then
    echo "Removing nftables table: inet stepvm_nat"
    nft delete table inet stepvm_nat || true
fi

echo "stepvm network resources cleaned."
