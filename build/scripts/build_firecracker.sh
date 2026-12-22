#!/usr/bin/env bash
# Idempotently reset .build/firecracker to pinned COMMIT, apply patches/firecracker/*.patch,
# and compile release dist/firecracker-stepvm.
set -euo pipefail

export PATH="${HOME}/.cargo/bin:${PATH}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${ROOT_DIR}/.build"
DIST_DIR="${ROOT_DIR}/dist"
PATCH_DIR="${ROOT_DIR}/patches/firecracker"
FC_COMMIT="$(tr -d '[:space:]' < "${PATCH_DIR}/COMMIT")"
FC_SRC="${BUILD_DIR}/firecracker"

if [[ ! -d "${FC_SRC}/.git" ]]; then
    "${ROOT_DIR}/build/scripts/fetch_upstreams.sh"
fi

echo "[stepvm/firecracker] Resetting ${FC_SRC} to pinned commit ${FC_COMMIT}..."
git -C "${FC_SRC}" checkout -f "${FC_COMMIT}"
git -C "${FC_SRC}" reset --hard "${FC_COMMIT}"
# Clean untracked files added by patches while preserving incremental build/cargo_target cache.
git -C "${FC_SRC}" clean -fd -e build -e target

shopt -s nullglob
PATCHES=("${PATCH_DIR}"/*.patch)
shopt -u nullglob

if [[ "${#PATCHES[@]}" -eq 0 ]]; then
    echo "ERROR: No patches found in ${PATCH_DIR}!" >&2
    exit 1
fi

for patch_file in "${PATCHES[@]}"; do
    echo "[stepvm/firecracker] Checking & applying $(basename "${patch_file}")..."
    git -C "${FC_SRC}" apply --check "${patch_file}"
    git -C "${FC_SRC}" apply "${patch_file}"
done
# Register newly added files as intent-to-add so any subsequent `git diff` captures them completely.
git -C "${FC_SRC}" add -N src

echo "[stepvm/firecracker] Building release firecracker-stepvm..."
SECONDS=0
(
    cd "${FC_SRC}"
    cargo build --release --target-dir "${FC_SRC}/build/cargo_target" -p firecracker
)
ELAPSED="${SECONDS}"

FC_BIN="${FC_SRC}/build/cargo_target/release/firecracker"
if [[ ! -f "${FC_BIN}" ]]; then
    echo "ERROR: Expected compiled binary at ${FC_BIN} not found!" >&2
    exit 1
fi

mkdir -p "${DIST_DIR}"
TMP_OUT="${DIST_DIR}/.firecracker-stepvm.tmp.$$"
cp -f "${FC_BIN}" "${TMP_OUT}"
chmod 0755 "${TMP_OUT}"
mv -f "${TMP_OUT}" "${DIST_DIR}/firecracker-stepvm"

SIZE_BYTES="$(stat -c '%s' "${DIST_DIR}/firecracker-stepvm")"
echo "[stepvm/firecracker] Built ${DIST_DIR}/firecracker-stepvm (${SIZE_BYTES} bytes) in ${ELAPSED}s"
