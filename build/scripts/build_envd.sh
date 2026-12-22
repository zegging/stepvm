#!/usr/bin/env bash
# Idempotently patch upstream E2B envd and build static dist/envd binary.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${ROOT_DIR}/.build"
DIST_DIR="${ROOT_DIR}/dist"
ENVD_COMMIT="$(tr -d '[:space:]' < "${ROOT_DIR}/patches/envd/COMMIT")"
ENVD_REPO="${BUILD_DIR}/e2b-runtime"
ENVD_PKG="${ENVD_REPO}/packages/envd"

if [[ ! -d "${ENVD_REPO}/.git" ]]; then
    "${ROOT_DIR}/build/scripts/fetch_upstreams.sh"
fi

echo "[stepvm/envd] Resetting ${ENVD_REPO} to pinned commit ${ENVD_COMMIT}..."
git -C "${ENVD_REPO}" checkout -f "${ENVD_COMMIT}"
git -C "${ENVD_REPO}" reset --hard "${ENVD_COMMIT}"
git -C "${ENVD_REPO}" clean -fd

shopt -s nullglob
PATCHES=("${ROOT_DIR}/patches/envd/"*.patch)
shopt -u nullglob

for patch in "${PATCHES[@]}"; do
    echo "[stepvm/envd] Applying $(basename "${patch}")..."
    git -C "${ENVD_REPO}" apply --check "${patch}"
    git -C "${ENVD_REPO}" apply "${patch}"
done

mkdir -p "${DIST_DIR}"
echo "[stepvm/envd] Building static linux/amd64 envd..."
SECONDS=0
TMP_ENVD="${DIST_DIR}/envd.tmp.$$"
(
    cd "${ENVD_PKG}"
    GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=auto \
        go build -o "${TMP_ENVD}" .
)
ELAPSED="${SECONDS}"
chmod 0755 "${TMP_ENVD}"
mv -f "${TMP_ENVD}" "${DIST_DIR}/envd"

SIZE_BYTES="$(stat -c '%s' "${DIST_DIR}/envd")"
echo "[stepvm/envd] Built ${DIST_DIR}/envd (${SIZE_BYTES} bytes) in ${ELAPSED}s"
