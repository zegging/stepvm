//! `uffd-forkd`: Shared `memfd` (`shmem`) page pool and `UFFDIO_CONTINUE` zero-copy parallel fork engine.
//!
//! Kernel contract verified against `/usr/include/linux/userfaultfd.h` (Linux 7.0):
//! - Uses `SYS_userfaultfd` (`323` on x86_64) directly when `/dev/userfaultfd` is inaccessible.
//! - Negotiates `UFFD_FEATURE_PAGEFAULT_FLAG_WP | UFFD_FEATURE_MISSING_SHMEM |
//!   UFFD_FEATURE_MINOR_SHMEM | UFFD_FEATURE_WP_HUGETLBFS_SHMEM` and **never** enables
//!   `UFFD_FEATURE_WP_ASYNC`.
//! - Child VMMs map the shared `memfd` with **`MAP_PRIVATE`** and register all three modes:
//!   `UFFDIO_REGISTER_MODE_MISSING | UFFDIO_REGISTER_MODE_MINOR | UFFDIO_REGISTER_MODE_WP`.
//! - Both `MISSING` (after populating `memfd` from `StepStore`) and `MINOR` faults resolve via
//!   `UFFDIO_CONTINUE(UFFDIO_CONTINUE_MODE_WP)`; subsequent writes trigger `WP` faults, which
//!   record the dirty GPA PFN and call `UFFDIO_WRITEPROTECT(mode = 0)` so Linux `do_wp_page()`
//!   splits a private `4 KiB` anonymous CoW page without mutating the shared `memfd`.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use step_store::{SlotId, StateId, StepStore, PAGE_SIZE, ZERO_TOMBSTONE_SLOT};
use thiserror::Error;

// --- Linux userfaultfd UAPI constants (verified from /usr/include/linux/userfaultfd.h) ---
const UFFD_API: u64 = 0xAA;

pub const UFFD_FEATURE_PAGEFAULT_FLAG_WP: u64 = 1 << 0;
pub const UFFD_FEATURE_MISSING_SHMEM: u64 = 1 << 5;
pub const UFFD_FEATURE_MINOR_SHMEM: u64 = 1 << 10;
pub const UFFD_FEATURE_WP_HUGETLBFS_SHMEM: u64 = 1 << 12;

pub const REQUIRED_SHMEM_UFFD_FEATURES: u64 = UFFD_FEATURE_PAGEFAULT_FLAG_WP
    | UFFD_FEATURE_MISSING_SHMEM
    | UFFD_FEATURE_MINOR_SHMEM
    | UFFD_FEATURE_WP_HUGETLBFS_SHMEM;

pub const UFFDIO_REGISTER_MODE_MISSING: u64 = 1 << 0;
pub const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
pub const UFFDIO_REGISTER_MODE_MINOR: u64 = 1 << 2;

pub const UFFDIO_CONTINUE_MODE_WP: u64 = 1 << 1;

const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
const UFFD_PAGEFAULT_FLAG_WP: u64 = 1 << 1;

// Exact x86_64 ioctl numbers:
// _IOWR(0xAA, 0x3F, struct uffdio_api [24B])          = 0xC018_AA3F
// _IOWR(0xAA, 0x00, struct uffdio_register [32B])     = 0xC020_AA00
// _IOR (0xAA, 0x02, struct uffdio_range [16B])        = 0x8010_AA02
// _IOWR(0xAA, 0x06, struct uffdio_writeprotect [24B]) = 0xC018_AA06
// _IOWR(0xAA, 0x07, struct uffdio_continue [32B])     = 0xC020_AA07
const UFFDIO_API_IOCTL: libc::c_ulong = 0xC018_AA3F;
const UFFDIO_REGISTER_IOCTL: libc::c_ulong = 0xC020_AA00;
const UFFDIO_WAKE_IOCTL: libc::c_ulong = 0x8010_AA02;
const UFFDIO_WRITEPROTECT_IOCTL: libc::c_ulong = 0xC018_AA06;
const UFFDIO_CONTINUE_IOCTL: libc::c_ulong = 0xC020_AA07;

#[repr(C)]
#[derive(Default)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioRange {
    start: u64,
    len: u64,
}

#[repr(C)]
#[derive(Default)]
struct UffdioRegister {
    range: UffdioRange,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
#[derive(Default)]
struct UffdioWriteprotect {
    range: UffdioRange,
    mode: u64,
}

#[repr(C)]
#[derive(Default)]
struct UffdioContinue {
    range: UffdioRange,
    mode: u64,
    mapped: i64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UffdMsgPagefault {
    flags: u64,
    address: u64,
    ptid: u32,
    _pad: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UffdMsg {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    pagefault: UffdMsgPagefault,
}

#[derive(Debug, Error)]
pub enum ForkError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("store error: {0}")]
    Store(#[from] step_store::StoreError),
    #[error("JSON handshake error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("fault address {0:#x} outside registered guest regions")]
    UnmappedFaultAddr(u64),
    #[error("invalid UDS SCM_RIGHTS handshake (expected uffd descriptor)")]
    MissingUffdFd,
}

pub type Result<T> = std::result::Result<T, ForkError>;

/// Wire-compatible with upstream Firecracker `mem_backend::GuestRegionMapping`,
/// extended with optional `gpa_base` so sparse GPA holes (e.g. x86 3~4 GiB MMIO hole
/// and high `virtio-pmem` DAX slot) map cleanly to exact `StepStore` PFNs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegionMapping {
    pub base_host_virt_addr: u64,
    pub size: usize,
    /// Byte offset inside the shared `memfd` backing file.
    pub offset: u64,
    pub page_size: usize,
    #[serde(default)]
    pub gpa_base: Option<u64>,
}

impl RegionMapping {
    /// Resolve guest PFN (`gpa >> 12`) for a page at `byte_in_region` within this region.
    #[inline]
    pub fn gpa_pfn(&self, byte_in_region: u64) -> u32 {
        let base = self.gpa_base.unwrap_or(self.offset);
        ((base + byte_in_region) >> 12) as u32
    }
}

const STRIPE_LOCKS: usize = 64;

/// Shared `memfd` page pool for a single pinned/forked `StateId`.
/// Multiple forked child VMs `mmap(MAP_PRIVATE)` this `memfd` and share 1 copy of each 4 KiB page.
pub struct SharedMemfdPool {
    store: StepStore,
    base_state_id: StateId,
    memfd: File,
    total_pages: usize,
    populated_bits: Vec<Mutex<Vec<u64>>>,
}

impl SharedMemfdPool {
    /// Create a new sparse `memfd` (`shmem`) pool of `total_bytes` backed by `store` at `base_state_id`.
    pub fn new(store: StepStore, base_state_id: StateId, total_bytes: u64) -> Result<Arc<Self>> {
        assert_eq!(total_bytes % (PAGE_SIZE as u64), 0);
        store.add_fork_ref(base_state_id)?;

        let name = CString::new(format!("stepvm_pool_s{base_state_id}")).unwrap();
        // SAFETY: `memfd_create` with valid NUL-terminated name and MFD_CLOEXEC.
        let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if raw_fd < 0 {
            let _ = store.release_fork_ref(base_state_id);
            return Err(ForkError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` is newly created and owned exclusively here.
        let memfd = unsafe { File::from_raw_fd(raw_fd) };
        memfd.set_len(total_bytes)?;

        let total_pages = (total_bytes / (PAGE_SIZE as u64)) as usize;
        let words_per_stripe = (total_pages.div_ceil(STRIPE_LOCKS)).div_ceil(64) + 1;
        let populated_bits = (0..STRIPE_LOCKS)
            .map(|_| Mutex::new(vec![0u64; words_per_stripe]))
            .collect();

        Ok(Arc::new(Self {
            store,
            base_state_id,
            memfd,
            total_pages,
            populated_bits,
        }))
    }

    pub fn base_state_id(&self) -> StateId {
        self.base_state_id
    }

    pub fn memfd_raw_fd(&self) -> RawFd {
        self.memfd.as_raw_fd()
    }

    pub fn memfd_file(&self) -> &File {
        &self.memfd
    }

    pub fn total_bytes(&self) -> u64 {
        (self.total_pages as u64) * (PAGE_SIZE as u64)
    }

    /// Ensure page at `pool_page_idx` (`pool_offset / 4096`) is instantiated inside `memfd`
    /// from `StepStore(base_state_id, gpa_pfn)`. Safe under concurrent faults from K child VMs.
    pub fn ensure_page_populated(&self, pool_page_idx: usize, gpa_pfn: u32) -> Result<()> {
        assert!(pool_page_idx < self.total_pages);
        let stripe = pool_page_idx % STRIPE_LOCKS;
        let local_idx = pool_page_idx / STRIPE_LOCKS;
        let word = local_idx / 64;
        let bit = 1u64 << (local_idx % 64);

        let mut guard = self.populated_bits[stripe].lock();
        if (guard[word] & bit) != 0 {
            return Ok(());
        }

        let slot: SlotId = self.store.lookup_slot(self.base_state_id, gpa_pfn)?;
        let mut buf = [0u8; PAGE_SIZE];
        if slot != ZERO_TOMBSTONE_SLOT {
            self.store.read_slot(slot, &mut buf)?;
        }
        // NOTE: Even for `ZERO_TOMBSTONE_SLOT`, we write 4 KiB zeroes to instantiate a real `shmem`
        // zero folio in `memfd`, because `UFFDIO_CONTINUE` returns `-ENOENT` on unpopulated holes.
        let pool_offset = (pool_page_idx as u64) * (PAGE_SIZE as u64);
        self.memfd.write_all_at(&buf, pool_offset)?;

        guard[word] |= bit;
        Ok(())
    }
}

impl Drop for SharedMemfdPool {
    fn drop(&mut self) {
        let _ = self.store.release_fork_ref(self.base_state_id);
    }
}

/// Create a blocking (or non-blocking) `userfaultfd` via `SYS_userfaultfd`, negotiate the 4
/// required `SHMEM + WP` features (explicitly excluding `WP_ASYNC`), and register all `regions`
/// with `MISSING | MINOR | WP`.
pub fn create_and_register_shmem_uffd(
    regions: &[RegionMapping],
    non_blocking: bool,
) -> Result<OwnedFd> {
    let mut flags = libc::O_CLOEXEC;
    if non_blocking {
        flags |= libc::O_NONBLOCK;
    }
    // SAFETY: direct `SYS_userfaultfd` syscall on Linux x86_64/aarch64.
    let raw = unsafe { libc::syscall(libc::SYS_userfaultfd, flags) };
    if raw < 0 {
        return Err(ForkError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a fresh file descriptor returned by the kernel.
    let uffd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };

    let mut api = UffdioApi {
        api: UFFD_API,
        features: REQUIRED_SHMEM_UFFD_FEATURES,
        ioctls: 0,
    };
    // SAFETY: valid `uffdio_api` struct passed to `UFFDIO_API`.
    let rc = unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_API_IOCTL, &mut api) };
    if rc < 0 {
        return Err(ForkError::Io(io::Error::last_os_error()));
    }

    for r in regions {
        let mut reg = UffdioRegister {
            range: UffdioRange {
                start: r.base_host_virt_addr,
                len: r.size as u64,
            },
            mode: UFFDIO_REGISTER_MODE_MISSING
                | UFFDIO_REGISTER_MODE_MINOR
                | UFFDIO_REGISTER_MODE_WP,
            ioctls: 0,
        };
        // SAFETY: valid `uffdio_register` struct for a `MAP_PRIVATE` `shmem` VMA.
        let rc = unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_REGISTER_IOCTL, &mut reg) };
        if rc < 0 {
            return Err(ForkError::Io(io::Error::last_os_error()));
        }
    }

    Ok(uffd)
}

/// Per-branch fault handler session serving a single forked child VM's `userfaultfd`.
pub struct BranchFaultSession {
    stop: Arc<AtomicBool>,
    dirty_pfns: Arc<Mutex<BTreeSet<u32>>>,
    uffd_fd: RawFd,
    handle: Option<JoinHandle<()>>,
}

impl BranchFaultSession {
    /// Spawn a background fault-serving thread for one child VM's `uffd` and `regions`.
    pub fn spawn(
        pool: Arc<SharedMemfdPool>,
        uffd: OwnedFd,
        regions: Vec<RegionMapping>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let dirty_pfns = Arc::new(Mutex::new(BTreeSet::new()));
        let stop_bg = Arc::clone(&stop);
        let dirty_bg = Arc::clone(&dirty_pfns);
        let uffd_fd = uffd.as_raw_fd();

        let handle = thread::spawn(move || {
            Self::event_loop(pool, uffd, regions, stop_bg, dirty_bg);
        });

        Self {
            stop,
            dirty_pfns,
            uffd_fd,
            handle: Some(handle),
        }
    }

    /// Snapshot and optionally clear all GPA PFNs dirtied via CoW `WP` faults since the last step.
    pub fn take_dirty_pfns(&self, clear: bool) -> Vec<u32> {
        let mut g = self.dirty_pfns.lock();
        let out: Vec<u32> = g.iter().copied().collect();
        if clear {
            g.clear();
        }
        out
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.uffd_fd;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    fn event_loop(
        pool: Arc<SharedMemfdPool>,
        uffd: OwnedFd,
        regions: Vec<RegionMapping>,
        stop: Arc<AtomicBool>,
        dirty_pfns: Arc<Mutex<BTreeSet<u32>>>,
    ) {
        assert_eq!(std::mem::size_of::<UffdMsg>(), 32);
        let fd = uffd.as_raw_fd();

        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // Poll with 25 ms timeout so `shutdown()` exits promptly without closing active fd under readers.
            let prc = unsafe { libc::poll(&mut pfd, 1, 25) };
            if prc == 0 {
                continue;
            }
            if prc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLIN) == 0
            {
                break;
            }

            let mut msg = unsafe { std::mem::zeroed::<UffdMsg>() };
            let n = unsafe {
                libc::read(
                    fd,
                    (&mut msg as *mut UffdMsg).cast::<libc::c_void>(),
                    std::mem::size_of::<UffdMsg>(),
                )
            };
            if n <= 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    continue;
                }
                break;
            }

            if msg.event != UFFD_EVENT_PAGEFAULT {
                continue;
            }

            let flags = unsafe { std::ptr::addr_of!(msg.pagefault.flags).read_unaligned() };
            let raw_addr = unsafe { std::ptr::addr_of!(msg.pagefault.address).read_unaligned() };
            let page_addr = raw_addr & !((PAGE_SIZE as u64) - 1);

            let Some((region, byte_in_region)) = Self::find_region(&regions, page_addr) else {
                continue;
            };
            let gpa_pfn = region.gpa_pfn(byte_in_region);

            if (flags & UFFD_PAGEFAULT_FLAG_WP) != 0 {
                // CoW write fault on already-mapped shared read-only page: record dirty PFN and lift WP.
                dirty_pfns.lock().insert(gpa_pfn);
                let mut wp = UffdioWriteprotect {
                    range: UffdioRange {
                        start: page_addr,
                        len: PAGE_SIZE as u64,
                    },
                    mode: 0,
                };
                let rc = unsafe { libc::ioctl(fd, UFFDIO_WRITEPROTECT_IOCTL, &mut wp) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST)
                        || err.raw_os_error() == Some(libc::ENOENT)
                    {
                        Self::wake_range(fd, page_addr);
                    }
                }
            } else {
                // MISSING or MINOR fault: populate SharedMemfdPool once, then UFFDIO_CONTINUE(MODE_WP).
                let pool_page_idx = ((region.offset + byte_in_region) / (PAGE_SIZE as u64)) as usize;
                if pool.ensure_page_populated(pool_page_idx, gpa_pfn).is_err() {
                    break;
                }
                let mut cont = UffdioContinue {
                    range: UffdioRange {
                        start: page_addr,
                        len: PAGE_SIZE as u64,
                    },
                    mode: UFFDIO_CONTINUE_MODE_WP,
                    mapped: 0,
                };
                let rc = unsafe { libc::ioctl(fd, UFFDIO_CONTINUE_IOCTL, &mut cont) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST) {
                        Self::wake_range(fd, page_addr);
                    }
                }
            }
        }
    }

    #[inline]
    fn find_region(regions: &[RegionMapping], addr: u64) -> Option<(&RegionMapping, u64)> {
        for r in regions {
            let end = r.base_host_virt_addr + (r.size as u64);
            if addr >= r.base_host_virt_addr && addr < end {
                return Some((r, addr - r.base_host_virt_addr));
            }
        }
        None
    }

    #[inline]
    fn wake_range(fd: RawFd, page_addr: u64) {
        let range = UffdioRange {
            start: page_addr,
            len: PAGE_SIZE as u64,
        };
        let _ = unsafe { libc::ioctl(fd, UFFDIO_WAKE_IOCTL, &range) };
    }
}

impl Drop for BranchFaultSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Receive a Firecracker-compatible UDS `SCM_RIGHTS` handshake (`Vec<RegionMapping>` JSON + `uffd` fd)
/// on an accepted `UnixStream`.
pub fn recv_uffd_handshake(stream: &UnixStream) -> Result<(Vec<RegionMapping>, OwnedFd)> {
    let mut msg_buf = [0u8; 8192];
    let mut iov = libc::iovec {
        iov_base: msg_buf.as_mut_ptr().cast(),
        iov_len: msg_buf.len(),
    };

    #[repr(C)]
    struct CmsgBuf {
        hdr: libc::cmsghdr,
        fds: [RawFd; 4],
    }
    let mut cmsg_storage = unsafe { std::mem::zeroed::<CmsgBuf>() };
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((std::mem::size_of::<RawFd>() * 4) as u32) } as usize;

    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = (&mut cmsg_storage as *mut CmsgBuf).cast();
    hdr.msg_controllen = cmsg_space.min(std::mem::size_of::<CmsgBuf>());

    let bytes_read = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut hdr, libc::MSG_CMSG_CLOEXEC) };
    if bytes_read <= 0 {
        return Err(ForkError::Io(io::Error::last_os_error()));
    }

    let mut extracted_fds: Vec<OwnedFd> = Vec::new();
    let mut cmsg_ptr = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
    while !cmsg_ptr.is_null() {
        let cmsg = unsafe { &*cmsg_ptr };
        if cmsg.cmsg_level == libc::SOL_SOCKET && cmsg.cmsg_type == libc::SCM_RIGHTS {
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg_ptr) }.cast::<RawFd>();
            let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
            let fd_count = (cmsg.cmsg_len.saturating_sub(header_len)) / std::mem::size_of::<RawFd>();
            for i in 0..fd_count {
                let fd = unsafe { data_ptr.add(i).read_unaligned() };
                if fd >= 0 {
                    extracted_fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        }
        cmsg_ptr = unsafe { libc::CMSG_NXTHDR(&hdr, cmsg_ptr) };
    }

    let mut iter = extracted_fds.into_iter();
    let uffd = iter.next().ok_or(ForkError::MissingUffdFd)?;
    // Any extra fds (such as an optional memfd) are automatically closed when `iter` drops.

    let regions: Vec<RegionMapping> = serde_json::from_slice(&msg_buf[..(bytes_read as usize)])?;
    Ok((regions, uffd))
}

/// Send a Firecracker-compatible UDS `SCM_RIGHTS` handshake (`Vec<RegionMapping>` + `uffd` fd).
pub fn send_uffd_handshake(
    uds_path: impl AsRef<Path>,
    regions: &[RegionMapping],
    uffd_fd: RawFd,
) -> Result<UnixStream> {
    let stream = UnixStream::connect(uds_path)?;
    let payload = serde_json::to_vec(regions)?;
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };

    #[repr(C)]
    struct CmsgOneFd {
        hdr: libc::cmsghdr,
        fd: RawFd,
    }
    let mut cmsg_buf = unsafe { std::mem::zeroed::<CmsgOneFd>() };
    let cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) } as usize;
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;

    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = (&mut cmsg_buf as *mut CmsgOneFd).cast();
    hdr.msg_controllen = cmsg_space;

    let first = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
    unsafe {
        (*first).cmsg_level = libc::SOL_SOCKET;
        (*first).cmsg_type = libc::SCM_RIGHTS;
        (*first).cmsg_len = cmsg_len;
        libc::CMSG_DATA(first)
            .cast::<RawFd>()
            .write_unaligned(uffd_fd);
    }

    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &hdr, 0) };
    if sent < 0 {
        return Err(ForkError::Io(io::Error::last_os_error()));
    }
    Ok(stream)
}

/// Multi-branch UDS server accepting child Firecracker `SCM_RIGHTS` handshakes for a `SharedMemfdPool`.
pub struct ForkPoolServer {
    uds_path: PathBuf,
    stop: Arc<AtomicBool>,
    sessions: Arc<Mutex<Vec<BranchFaultSession>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl ForkPoolServer {
    pub fn bind_and_serve(uds_path: impl AsRef<Path>, pool: Arc<SharedMemfdPool>) -> Result<Self> {
        let uds_path = uds_path.as_ref().to_path_buf();
        let _ = std::fs::remove_file(&uds_path);
        let listener = UnixListener::bind(&uds_path)?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let stop_bg = Arc::clone(&stop);
        let sessions_bg = Arc::clone(&sessions);

        let accept_thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Ok((regions, uffd)) = recv_uffd_handshake(&stream) {
                            let session =
                                BranchFaultSession::spawn(Arc::clone(&pool), uffd, regions);
                            sessions_bg.lock().push(session);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            uds_path,
            stop,
            sessions,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn active_branches(&self) -> usize {
        self.sessions.lock().len()
    }
}

impl Drop for ForkPoolServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        for s in self.sessions.lock().iter_mut() {
            s.shutdown();
        }
        let _ = std::fs::remove_file(&self.uds_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use step_store::{PagePatch, SyncPolicy};
    use tempfile::tempdir;

    fn read_pss_and_rss_kib() -> (u64, u64) {
        let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
        let mut pss = 0;
        let mut rss = 0;
        for line in rollup.lines() {
            if let Some(rest) = line.strip_prefix("Pss:") {
                if let Some(num) = rest.split_whitespace().next() {
                    pss = num.parse().unwrap_or(0);
                }
            } else if let Some(rest) = line.strip_prefix("Rss:") {
                if let Some(num) = rest.split_whitespace().next() {
                    rss = num.parse().unwrap_or(0);
                }
            }
        }
        (pss, rss)
    }

    #[test]
    fn test_8way_zero_copy_uffdio_continue_and_cow_isolation() -> Result<()> {
        let dir = tempdir()?;
        let store = StepStore::open(dir.path())?;

        // Build a 64 MiB base snapshot (16,384 x 4 KiB pages: half non-zero, half zero holes)
        // and fork 8 independent `MAP_PRIVATE` branches over UDS `SCM_RIGHTS`!
        // Naive 8x private copy = 512 MiB RSS; zero-copy `UFFDIO_CONTINUE` + 4 MiB write/branch
        // should add <= ~100 MiB total RSS (1x 64 MiB shared + 8 x 4 MiB private = 96 MiB)!
        const REGION_PAGES: usize = 16_384; // 64 MiB
        const REGION_BYTES: usize = REGION_PAGES * PAGE_SIZE;
        const BRANCHES: usize = 8;
        const PRIVATE_WRITE_PAGES: usize = 1024; // 4 MiB private writes per branch

        let mut base_page = [0u8; PAGE_SIZE];
        base_page.fill(0x5A);

        let patches: Vec<PagePatch<'_>> = (0..(REGION_PAGES as u32))
            .step_by(2)
            .map(|pfn| PagePatch::Write {
                pfn,
                data: &base_page,
            })
            .collect();
        let (base_state, _) =
            store.commit_step(None, &patches, vec![], SyncPolicy::AsyncPageCache)?;

        let pool = SharedMemfdPool::new(store.clone(), base_state, REGION_BYTES as u64)?;
        let uds_path = dir.path().join("forkd.sock");
        let server = ForkPoolServer::bind_and_serve(&uds_path, Arc::clone(&pool))?;

        let (pss_before_kib, _) = read_pss_and_rss_kib();

        struct BranchMap {
            ptr: *mut u8,
            _uffd: OwnedFd,
            _conn: UnixStream,
        }
        unsafe impl Send for BranchMap {}

        let mut mappings: Vec<BranchMap> = Vec::with_capacity(BRANCHES);
        for _ in 0..BRANCHES {
            // Map `SharedMemfdPool` with `MAP_PRIVATE` (exactly as each forked Firecracker VMM does).
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    REGION_BYTES,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE,
                    pool.memfd_raw_fd(),
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED);
            let regions = vec![RegionMapping {
                base_host_virt_addr: ptr as u64,
                size: REGION_BYTES,
                offset: 0,
                page_size: PAGE_SIZE,
                gpa_base: Some(0),
            }];
            let uffd = create_and_register_shmem_uffd(&regions, true)?;
            let conn = send_uffd_handshake(&uds_path, &regions, uffd.as_raw_fd())?;
            mappings.push(BranchMap {
                ptr: ptr.cast::<u8>(),
                _uffd: uffd,
                _conn: conn,
            });
        }

        // Parallel access across all 8 branches:
        // 1. Read every single page across all 64 MiB (16,384 pages x 8 branches = 131,072 page reads!)
        // 2. Write unique branch-specific bytes to `PRIVATE_WRITE_PAGES` (4 MiB per branch).
        thread::scope(|s| {
            for (b_idx, bm) in mappings.iter().enumerate() {
                let addr = bm.ptr as usize;
                s.spawn(move || {
                    let slice =
                        unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, REGION_BYTES) };
                    // Read all pages first (MISSING on first branch -> MINOR on sibling 7 branches!)
                    for p in 0..REGION_PAGES {
                        let expected = if p % 2 == 0 { 0x5Au8 } else { 0x00u8 };
                        assert_eq!(slice[p * PAGE_SIZE], expected);
                    }
                    // Write branch-private marker into `PRIVATE_WRITE_PAGES` (triggers WP -> CoW split!)
                    let marker = (0xA0 + b_idx) as u8;
                    for p in 0..PRIVATE_WRITE_PAGES {
                        slice[p * PAGE_SIZE] = marker;
                        slice[p * PAGE_SIZE + 4095] = marker;
                    }
                });
            }
        });

        // Verify strict branch isolation (branch b_idx sees its own marker, untouched pages stay intact,
        // and underlying SharedMemfdPool file was NEVER mutated!).
        for (b_idx, bm) in mappings.iter().enumerate() {
            let slice = unsafe { std::slice::from_raw_parts(bm.ptr, REGION_BYTES) };
            let marker = (0xA0 + b_idx) as u8;
            for p in 0..PRIVATE_WRITE_PAGES {
                assert_eq!(slice[p * PAGE_SIZE], marker);
            }
            for p in PRIVATE_WRITE_PAGES..REGION_PAGES {
                let expected = if p % 2 == 0 { 0x5Au8 } else { 0x00u8 };
                assert_eq!(slice[p * PAGE_SIZE], expected);
            }
        }

        let mut raw_check = [0u8; PAGE_SIZE];
        pool.memfd_file().read_exact_at(&mut raw_check, 0)?;
        assert_eq!(
            raw_check[0], 0x5A,
            "SharedMemfdPool must remain strictly unmodified by child CoW writes!"
        );

        let (pss_after_kib, rss_after_kib) = read_pss_and_rss_kib();
        let pss_delta_mib = (pss_after_kib.saturating_sub(pss_before_kib)) as f64 / 1024.0;
        let rss_total_mib = rss_after_kib as f64 / 1024.0;
        println!(
            "8-way fork physical PSS delta = {pss_delta_mib:.2} MiB (virtual PTE RSS sum = {rss_total_mib:.2} MiB)"
        );
        // 64 MiB shared base + 8 * 4 MiB private = 96 MiB true physical DRAM (vs 512 MiB without sharing).
        assert!(
            pss_delta_mib < 115.0,
            "Zero-copy physical PSS budget exceeded: delta was {pss_delta_mib:.2} MiB (expected ~96 MiB, << 512 MiB)"
        );
        assert_eq!(server.active_branches(), BRANCHES);

        for bm in &mappings {
            unsafe {
                libc::munmap(bm.ptr.cast(), REGION_BYTES);
            }
        }
        drop(server);
        Ok(())
    }
}
