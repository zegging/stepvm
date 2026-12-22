#!/usr/bin/env bash
# Unprivileged OCI/Docker image -> 4 KiB-block ext4 MicroVM rootfs builder (injects stepvm-init & envd).
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <oci_image_ref> <output_ext4_path> [size_mib]" >&2
    exit 1
fi

OCI_REF="$1"
OUT_EXT4="$2"
SIZE_MIB="${3:-1024}"

# Align size_mib up to 2 MiB boundary (required by virtio-pmem Pmem::ALIGNMENT = 2 MiB).
if (( SIZE_MIB % 2 != 0 )); then
    SIZE_MIB=$(( SIZE_MIB + 1 ))
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
mkdir -p "${DIST_DIR}" "$(dirname "${OUT_EXT4}")"

if [[ ! -x "${DIST_DIR}/stepvm-init" || "${ROOT_DIR}/build/scripts/guest_init.c" -nt "${DIST_DIR}/stepvm-init" ]]; then
    gcc -static -O2 -Wall -Wextra "${ROOT_DIR}/build/scripts/guest_init.c" -o "${DIST_DIR}/stepvm-init"
fi

if [[ ! -x "${DIST_DIR}/envd" ]]; then
    echo "ERROR: ${DIST_DIR}/envd not found; run ./build/scripts/build_envd.sh first." >&2
    exit 1
fi

STAGING="$(mktemp -d "${ROOT_DIR}/.build/rootfs-staging.XXXXXX")"
CID=""
cleanup() {
    if [[ -n "${CID}" ]]; then
        docker rm -f "${CID}" >/dev/null 2>&1 || true
    fi
    chmod -R u+rwX "${STAGING}" >/dev/null 2>&1 || true
    rm -rf "${STAGING}"
}
trap cleanup EXIT

if ! docker image inspect "${OCI_REF}" >/dev/null 2>&1; then
    echo "[rootfs] Pulling OCI image ${OCI_REF}..."
    docker pull "${OCI_REF}"
fi

CID="$(docker create "${OCI_REF}" /bin/sh)"
docker export "${CID}" | tar -C "${STAGING}" --no-same-owner --exclude='dev/*' -xf -
docker rm -f "${CID}" >/dev/null
CID=""

chmod -R u+rwX "${STAGING}" 2>/dev/null || true
mkdir -p "${STAGING}/sbin" "${STAGING}/usr/local/bin" "${STAGING}/dev" \
         "${STAGING}/proc" "${STAGING}/sys" "${STAGING}/run" "${STAGING}/tmp" "${STAGING}/workspace"

install -m 0755 "${DIST_DIR}/stepvm-init" "${STAGING}/sbin/stepvm-init"
install -m 0755 "${DIST_DIR}/envd" "${STAGING}/usr/local/bin/envd"

rm -f "${OUT_EXT4}"
truncate -s "${SIZE_MIB}M" "${OUT_EXT4}"
# 4096-byte block size is mandatory for ext4 DAX (-o dax=always) on x86_64!
mkfs.ext4 -q -F -b 4096 -m 0 -O ^has_journal -E lazy_itable_init=0,lazy_journal_init=0 \
    -d "${STAGING}" "${OUT_EXT4}" >/dev/null
# Re-enable ext4 journal cleanly so FIFREEZE + jbd2_journal_flush is exercised identically to standard ext4
tune2fs -O has_journal "${OUT_EXT4}" >/dev/null

echo "[rootfs] Built ${OUT_EXT4} (${SIZE_MIB} MiB, 4 KiB blocks, ext4+journal) from ${OCI_REF}"
