#!/usr/bin/env bash
# Build minimal uncompressed ELF vmlinux (Linux 7.0 + built-in step_pv) for stepvm.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${ROOT_DIR}/.build"
DIST_DIR="${ROOT_DIR}/dist"
KERNEL_VER="$(tr -d '[:space:]' < "${ROOT_DIR}/kernel/VERSION")"
LINUX_SRC="${BUILD_DIR}/linux-${KERNEL_VER}"

if [[ ! -d "${LINUX_SRC}" ]]; then
    "${ROOT_DIR}/build/scripts/fetch_upstreams.sh"
fi

echo "[stepvm/kernel] Injecting kernel/step_pv into ${LINUX_SRC}/drivers/virt/step_pv..."
mkdir -p "${LINUX_SRC}/drivers/virt/step_pv"
cp -f "${ROOT_DIR}/kernel/step_pv/step_pv.c" \
      "${ROOT_DIR}/kernel/step_pv/step_pv.h" \
      "${ROOT_DIR}/kernel/step_pv/Kconfig" \
      "${ROOT_DIR}/kernel/step_pv/Makefile" \
      "${LINUX_SRC}/drivers/virt/step_pv/"

VIRT_KCONFIG="${LINUX_SRC}/drivers/virt/Kconfig"
if ! grep -q 'drivers/virt/step_pv/Kconfig' "${VIRT_KCONFIG}"; then
    python3 - "${VIRT_KCONFIG}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
text = p.read_text()
target = "\nendif\n"
insertion = '\nsource "drivers/virt/step_pv/Kconfig"\n\nendif\n'
if target not in text:
    raise SystemExit("Failed to locate endif in drivers/virt/Kconfig")
p.write_text(text.replace(target, insertion, 1))
PY
fi

VIRT_MAKEFILE="${LINUX_SRC}/drivers/virt/Makefile"
if ! grep -q 'CONFIG_STEP_PV' "${VIRT_MAKEFILE}"; then
    printf '\nobj-$(CONFIG_STEP_PV)\t\t+= step_pv/\n' >> "${VIRT_MAKEFILE}"
fi

echo "[stepvm/kernel] Applying kernel/microvm-x86_64.config and running olddefconfig..."
cp -f "${ROOT_DIR}/kernel/microvm-x86_64.config" "${LINUX_SRC}/.config"
make -C "${LINUX_SRC}" ARCH=x86_64 olddefconfig

REQUIRED_SYMS=(
    CONFIG_64BIT
    CONFIG_SMP
    CONFIG_KVM_GUEST
    CONFIG_PARAVIRT
    CONFIG_SERIAL_8250
    CONFIG_SERIAL_8250_CONSOLE
    CONFIG_VIRTIO
    CONFIG_VIRTIO_MMIO
    CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES
    CONFIG_VIRTIO_PCI
    CONFIG_PCI
    CONFIG_VIRTIO_BLK
    CONFIG_VIRTIO_NET
    CONFIG_VSOCKETS
    CONFIG_VIRTIO_VSOCKETS
    CONFIG_HW_RANDOM_VIRTIO
    CONFIG_LIBNVDIMM
    CONFIG_VIRTIO_PMEM
    CONFIG_ND_PFN
    CONFIG_NVDIMM_PFN
    CONFIG_NVDIMM_DAX
    CONFIG_FS_DAX
    CONFIG_DAX
    CONFIG_EXT4_FS
    CONFIG_OVERLAY_FS
    CONFIG_TMPFS
    CONFIG_DEVTMPFS
    CONFIG_DEVTMPFS_MOUNT
    CONFIG_BLK_DEV_INITRD
    CONFIG_BINFMT_ELF
    CONFIG_BINFMT_SCRIPT
    CONFIG_INOTIFY_USER
    CONFIG_EPOLL
    CONFIG_TIMERFD
    CONFIG_EVENTFD
    CONFIG_SIGNALFD
    CONFIG_CGROUPS
    CONFIG_NAMESPACES
    CONFIG_NET
    CONFIG_INET
    CONFIG_UNIX
    CONFIG_PACKET
    CONFIG_VIRT_DRIVERS
    CONFIG_VMGENID
    CONFIG_STEP_PV
)

for sym in "${REQUIRED_SYMS[@]}"; do
    if ! grep -q "^${sym}=y$" "${LINUX_SRC}/.config"; then
        echo "ERROR: Required kernel symbol ${sym}=y missing in resolved .config!" >&2
        grep "${sym}" "${LINUX_SRC}/.config" >&2 || true
        exit 1
    fi
done

if grep -q "^CONFIG_PAGE_POISONING=y$" "${LINUX_SRC}/.config"; then
    echo "ERROR: CONFIG_PAGE_POISONING must be disabled!" >&2
    exit 1
fi

JOBS="${JOBS:-$(nproc)}"
echo "[stepvm/kernel] Building uncompressed ELF vmlinux with -j${JOBS}..."
SECONDS=0
make -C "${LINUX_SRC}" ARCH=x86_64 -j"${JOBS}" vmlinux
ELAPSED="${SECONDS}"

mkdir -p "${DIST_DIR}"
cp -f "${LINUX_SRC}/vmlinux" "${DIST_DIR}/vmlinux"
chmod 0755 "${DIST_DIR}/vmlinux"

SIZE_BYTES="$(stat -c '%s' "${DIST_DIR}/vmlinux")"
echo "[stepvm/kernel] Built ${DIST_DIR}/vmlinux (${SIZE_BYTES} bytes) in ${ELAPSED}s"
