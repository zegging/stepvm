#!/usr/bin/env bash
# Fetch pinned upstream sources (Firecracker, E2B envd, Linux kernel) into .build/
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${ROOT_DIR}/.build"
mkdir -p "${BUILD_DIR}"

FC_COMMIT="$(tr -d '[:space:]' < "${ROOT_DIR}/patches/firecracker/COMMIT")"
ENVD_COMMIT="$(tr -d '[:space:]' < "${ROOT_DIR}/patches/envd/COMMIT")"
KERNEL_VER="$(tr -d '[:space:]' < "${ROOT_DIR}/kernel/VERSION")"
KERNEL_MAJOR="${KERNEL_VER%%.*}"

echo "[1/3] Preparing upstream Firecracker @ ${FC_COMMIT}..."
if [[ ! -d "${BUILD_DIR}/firecracker/.git" ]]; then
    if [[ -n "${LOCAL_FIRECRACKER_REF:-}" && -d "${LOCAL_FIRECRACKER_REF}/.git" ]]; then
        git clone --no-checkout --reference-if-able "${LOCAL_FIRECRACKER_REF}" \
            "${LOCAL_FIRECRACKER_REF}" "${BUILD_DIR}/firecracker"
        git -C "${BUILD_DIR}/firecracker" remote set-url origin https://github.com/firecracker-microvm/firecracker.git
    else
        git clone --filter=blob:none --no-checkout \
            https://github.com/firecracker-microvm/firecracker.git \
            "${BUILD_DIR}/firecracker"
    fi
fi
git -C "${BUILD_DIR}/firecracker" fetch --depth 1 origin "${FC_COMMIT}" 2>/dev/null || true
git -C "${BUILD_DIR}/firecracker" checkout -f "${FC_COMMIT}"

echo "[2/3] Preparing upstream E2B envd @ ${ENVD_COMMIT}..."
if [[ ! -d "${BUILD_DIR}/e2b-runtime/.git" ]]; then
    if [[ -n "${LOCAL_E2B_REF:-}" && -d "${LOCAL_E2B_REF}/.git" ]]; then
        git clone --no-checkout --reference-if-able "${LOCAL_E2B_REF}" \
            "${LOCAL_E2B_REF}" "${BUILD_DIR}/e2b-runtime"
        git -C "${BUILD_DIR}/e2b-runtime" remote set-url origin https://github.com/e2b-dev/runtime.git
    else
        git clone --filter=blob:none --no-checkout \
            https://github.com/e2b-dev/runtime.git \
            "${BUILD_DIR}/e2b-runtime"
    fi
    git -C "${BUILD_DIR}/e2b-runtime" sparse-checkout init --cone
    git -C "${BUILD_DIR}/e2b-runtime" sparse-checkout set packages/envd packages/shared
fi
git -C "${BUILD_DIR}/e2b-runtime" fetch --depth 1 origin "${ENVD_COMMIT}" 2>/dev/null || true
git -C "${BUILD_DIR}/e2b-runtime" checkout -f "${ENVD_COMMIT}"

if [[ "${SKIP_KERNEL_FETCH:-0}" != "1" ]]; then
    echo "[3/3] Preparing upstream Linux ${KERNEL_VER}..."
    TARBALL="${BUILD_DIR}/linux-${KERNEL_VER}.tar.xz"
    if [[ ! -d "${BUILD_DIR}/linux-${KERNEL_VER}" ]]; then
        if [[ ! -f "${TARBALL}" ]]; then
            curl -fL --retry 3 \
                "https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_MAJOR}.x/linux-${KERNEL_VER}.tar.xz" \
                -o "${TARBALL}.part"
            mv "${TARBALL}.part" "${TARBALL}"
        fi
        tar -xf "${TARBALL}" -C "${BUILD_DIR}"
    fi
else
    echo "[3/3] Skipping Linux ${KERNEL_VER} tarball fetch (SKIP_KERNEL_FETCH=1)."
fi

echo "All pinned upstreams ready in ${BUILD_DIR}"
