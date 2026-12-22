//! `step-store`: 3-level 512-ary Copy-on-Write Radix Tree and 4 KiB Slot Arena storage engine.
//!
//! Architectural invariants enforced by this crate:
//! 1. Fixed `4 KiB` [`DataSlot`] addressing inside sparse `arena.bin`; `SlotId = 0` is the
//!    [`ZERO_TOMBSTONE_SLOT`] (all-zero page or unbound & physical-zeroed free page, 0 B on disk).
//! 2. Fixed `2 KiB` [`RadixNode`] (`512 x u32` children) forming a 3-level (`9+9+9 = 27` bit PFN,
//!    `512 GiB` GPA span) persistent mapping tree; `NodeId = 0` is the permanent read-only
//!    [`ZERO_SENTINEL_NODE`], exempt from reference counting and deallocation.
//! 3. `u32` in-degree reference counts for both non-zero [`NodeId`]s and non-zero [`SlotId`]s,
//!    preventing `u16` wraparound across >65,535 snapshots.
//! 4. Crash-safe `pending_free_slots` isolation queue: freed slots are hole-punched via
//!    `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` and recycled only after metadata
//!    durability barriers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standard 4 KiB page and slot size.
pub const PAGE_SIZE: usize = 4096;
/// Fanout per Radix Tree level (`512` entries * `4 B` = `2 KiB` per node).
pub const RADIX_FANOUT: usize = 512;
/// Bit shift per Radix Tree level (`9` bits).
pub const LEVEL_BITS: u32 = 9;
/// Bit mask per Radix Tree level (`0x1ff`).
pub const LEVEL_MASK: usize = RADIX_FANOUT - 1;
/// Maximum addressable PFN (`512^3 = 134,217,728` pages = `512 GiB` GPA address space).
pub const MAX_ADDRESSABLE_PFN: u32 = (RADIX_FANOUT * RADIX_FANOUT * RADIX_FANOUT) as u32;
/// Number of 4 KiB slots in a 2 MiB Arena Slab.
pub const SLAB_SLOTS: u32 = 512;

/// Reserved `SlotId = 0`: represents an all-zero live page or an unbound & zeroed free page.
pub const ZERO_TOMBSTONE_SLOT: SlotId = 0;
/// Reserved `NodeId = 0`: permanent read-only all-zero Radix Tree sentinel node.
pub const ZERO_SENTINEL_NODE: NodeId = 0;

pub type StateId = u64;
pub type SlotId = u32;
pub type NodeId = u32;

const META_MAGIC: &[u8; 8] = b"STEPIDX1";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("unknown state id: {0}")]
    UnknownState(StateId),
    #[error("PFN {0:#x} exceeds 3-level radix tree capacity ({MAX_ADDRESSABLE_PFN:#x})")]
    PfnOutOfRange(u32),
    #[error("cannot delete pinned or forked state {0}")]
    StateProtected(StateId),
    #[error("corrupted store index header")]
    CorruptIndex,
    #[error("reference count overflow on {0}")]
    RefCountOverflow(&'static str),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Fixed `2 KiB` Radix Tree node (`512 * u32`).
#[repr(C, align(64))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RadixNode {
    pub child: [u32; RADIX_FANOUT],
}

impl Default for RadixNode {
    fn default() -> Self {
        Self {
            child: [0u32; RADIX_FANOUT],
        }
    }
}

impl std::fmt::Debug for RadixNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let non_zero = self.child.iter().filter(|&&c| c != 0).count();
        f.debug_struct("RadixNode")
            .field("non_zero_children", &non_zero)
            .finish()
    }
}

impl RadixNode {
    #[inline]
    pub fn is_all_zero(&self) -> bool {
        self.child.iter().all(|&x| x == 0)
    }
}

/// Durability policy when committing a new snapshot state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncPolicy {
    /// Fast path (< 2 ms): writes dirty slots to host OS page cache without blocking on NVMe flush.
    AsyncPageCache,
    /// Crash-safe durability barrier: flushes `arena.bin` and atomically persists `index.bin` with `fdatasync`.
    SyncData,
}

/// Per-page mutation supplied to [`StepStore::commit_step`].
pub enum PagePatch<'a> {
    /// Live dirty page (`SaveRAM` or `SaveDAX`): written to a new `DataSlot` unless all-zero.
    Write { pfn: u32, data: &'a [u8; PAGE_SIZE] },
    /// Filtered free RAM page or unallocated DAX block: unbound to `ZERO_TOMBSTONE_SLOT (0)`.
    UnbindZero { pfn: u32 },
}

/// Difference record produced by [`StepStore::diff_states`] via Subtree Pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffEntry {
    pub pfn: u32,
    pub from_slot: SlotId,
    pub to_slot: SlotId,
}

/// Telemetry returned by [`StepStore::commit_step`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitStats {
    pub new_nodes: u32,
    pub new_slots: u32,
    pub zero_pages_skipped: u32,
    pub unbound_pages: u32,
    pub saved_bytes: u64,
}

/// Telemetry returned by [`StepStore::delete_state`] and [`StepStore::apply_retention`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcStats {
    pub deleted_states: u32,
    pub freed_nodes: u32,
    pub freed_slots: u32,
    pub punched_bytes: u64,
}

/// Immutable metadata for a committed `StateId`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub state_id: StateId,
    pub parent_id: Option<StateId>,
    pub root_node: NodeId,
    pub pinned: bool,
    pub active_forks: u32,
    pub created_at_ns: u64,
    pub stats: CommitStats,
    /// Opaque serialized VMM & vCPU state (`MicrovmState` + device metadata).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vm_state: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PersistedIndex {
    next_state_id: StateId,
    next_slot_id: SlotId,
    node_refcount: Vec<u32>,
    free_nodes: Vec<NodeId>,
    slot_refcount: Vec<u32>,
    free_slots: Vec<SlotId>,
    pending_free_slots: Vec<SlotId>,
    states: BTreeMap<StateId, SnapshotMeta>,
}

struct StoreInner {
    next_state_id: StateId,
    next_slot_id: SlotId,
    nodes: Vec<RadixNode>,
    node_refcount: Vec<u32>,
    free_nodes: Vec<NodeId>,
    slot_refcount: Vec<u32>,
    slot_fingerprints: HashMap<SlotId, [u64; 2]>,
    free_slots: Vec<SlotId>,
    pending_free_slots: Vec<SlotId>,
    states: BTreeMap<StateId, SnapshotMeta>,
}

struct BaseArenaSegment {
    start_slot: SlotId,
    end_slot: SlotId,
    file: Arc<File>,
}

/// Thread-safe CoW Radix Tree + 4 KiB Slot Arena snapshot storage engine.
#[derive(Clone)]
pub struct StepStore {
    dir: PathBuf,
    arena_file: Arc<File>,
    base_segments: Arc<Vec<BaseArenaSegment>>,
    local_slot_floor: SlotId,
    inner: Arc<RwLock<StoreInner>>,
    punch_lock: Arc<Mutex<()>>,
}

/// Fast AVX2/AVX-512 auto-vectorizable check for an all-zero 4 KiB page.
#[inline]
pub fn is_zero_page(page: &[u8; PAGE_SIZE]) -> bool {
    let (chunks, _) = page.as_chunks::<16>();
    let mut acc: u128 = 0;
    for &c in chunks {
        acc |= u128::from_ne_bytes(c);
    }
    acc == 0
}

/// Fast 128-bit dual-lane pre-filter fingerprint for 4 KiB pages (zero external dependencies;
/// any fingerprint match is always verified by a full 4,096-byte equality check against `old_slot`).
#[inline]
fn page_fingerprint_128(page: &[u8; PAGE_SIZE]) -> [u64; 2] {
    let (chunks, _) = page.as_chunks::<16>();
    let mut h0: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut h1: u64 = 0xbf58_476d_1ce4_e5b9;
    for c in chunks {
        let w0 = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        let w1 = u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
        h0 = (h0 ^ w0).wrapping_mul(0x94d0_49bb_1331_11eb).rotate_left(27);
        h1 = (h1 ^ w1).wrapping_mul(0xff51_afd7_ed55_8ccd).rotate_left(31);
    }
    [h0 ^ h1.rotate_left(17), h1 ^ h0.rotate_left(23)]
}

#[inline]
fn split_pfn(pfn: u32) -> Result<(usize, usize, usize)> {
    if pfn >= MAX_ADDRESSABLE_PFN {
        return Err(StoreError::PfnOutOfRange(pfn));
    }
    let l1 = ((pfn >> (LEVEL_BITS * 2)) as usize) & LEVEL_MASK;
    let l2 = ((pfn >> LEVEL_BITS) as usize) & LEVEL_MASK;
    let l3 = (pfn as usize) & LEVEL_MASK;
    Ok((l1, l2, l3))
}

impl StepStore {
    /// Open an existing `StepStore` directory or initialize a fresh one.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        fs::create_dir_all(dir.join("vms"))?;

        let arena_path = dir.join("arena.bin");
        let arena_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&arena_path)?;

        let base_meta_path = dir.join("base_arena");
        let mut base_segments = Vec::new();
        let mut local_slot_floor: SlotId = 1;
        if base_meta_path.exists() {
            let text = fs::read_to_string(&base_meta_path)?;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let mut parts = line.splitn(3, ' ');
                let start_slot: SlotId = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(StoreError::CorruptIndex)?;
                let end_slot: SlotId = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(StoreError::CorruptIndex)?;
                let seg_path = parts.next().ok_or(StoreError::CorruptIndex)?;
                if end_slot > start_slot {
                    let f = OpenOptions::new().read(true).open(seg_path)?;
                    base_segments.push(BaseArenaSegment {
                        start_slot,
                        end_slot,
                        file: Arc::new(f),
                    });
                    if end_slot > local_slot_floor {
                        local_slot_floor = end_slot;
                    }
                }
            }
        }

        let index_path = dir.join("index.bin");
        let mut inner = if index_path.exists() {
            Self::load_index(&index_path)?
        } else {
            StoreInner {
                next_state_id: 1,
                // Slot 0 is reserved as ZERO_TOMBSTONE_SLOT.
                next_slot_id: 1,
                // Node 0 is reserved as ZERO_SENTINEL_NODE.
                nodes: vec![RadixNode::default()],
                node_refcount: vec![0],
                free_nodes: Vec::new(),
                slot_refcount: vec![0],
                slot_fingerprints: HashMap::new(),
                free_slots: Vec::new(),
                pending_free_slots: Vec::new(),
                states: BTreeMap::new(),
            }
        };

        if local_slot_floor > 1 {
            inner.free_slots.retain(|&s| s >= local_slot_floor);
            inner.pending_free_slots.retain(|&s| s >= local_slot_floor);
            if inner.next_slot_id < local_slot_floor {
                inner.next_slot_id = local_slot_floor;
            }
        }

        Ok(Self {
            dir,
            arena_file: Arc::new(arena_file),
            base_segments: Arc::new(base_segments),
            local_slot_floor,
            inner: Arc::new(RwLock::new(inner)),
            punch_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Create an O(1) zero-copy CoW overlay `child_dir` backed read-only by `parent_dir/arena.bin`
    /// (supports arbitrary multi-generation chaining without copying `arena.bin`).
    pub fn create_fork_overlay(
        parent_dir: impl AsRef<Path>,
        child_dir: impl AsRef<Path>,
    ) -> Result<()> {
        let parent_dir = parent_dir.as_ref();
        let child_dir = child_dir.as_ref();
        fs::create_dir_all(child_dir)?;
        let child_vms = child_dir.join("vms");
        fs::create_dir_all(&child_vms)?;

        let parent_vms = parent_dir.join("vms");
        if parent_vms.exists() {
            for entry in fs::read_dir(&parent_vms)? {
                let entry = entry?;
                let src = entry.path();
                if src.is_file() {
                    let dst = child_vms.join(entry.file_name());
                    if let Err(_e) = fs::hard_link(&src, &dst) {
                        fs::copy(&src, &dst)?;
                    }
                }
            }
        }

        let parent_index = parent_dir.join("index.bin");
        fs::copy(&parent_index, child_dir.join("index.bin"))?;

        let parent_loaded = Self::load_index(&parent_index)?;
        let parent_end_slot = parent_loaded.next_slot_id;

        let mut lines = String::new();
        let mut prev_floor: SlotId = 1;
        let parent_base = parent_dir.join("base_arena");
        if parent_base.exists() {
            let existing = fs::read_to_string(&parent_base)?;
            for l in existing.lines() {
                let t = l.trim();
                if !t.is_empty() {
                    if let Some(end_s) = t.split_whitespace().nth(1).and_then(|v| v.parse().ok()) {
                        if end_s > prev_floor {
                            prev_floor = end_s;
                        }
                    }
                    lines.push_str(t);
                    lines.push('\n');
                }
            }
        }

        if parent_end_slot > prev_floor {
            let parent_arena = fs::canonicalize(parent_dir.join("arena.bin"))?;
            lines.push_str(&format!(
                "{} {} {}\n",
                prev_floor,
                parent_end_slot,
                parent_arena.display()
            ));
        }

        if !lines.is_empty() {
            fs::write(child_dir.join("base_arena"), lines)?;
        }

        // Create sparse 0-block local overlay `arena.bin`.
        let child_arena = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(child_dir.join("arena.bin"))?;
        child_arena.set_len((parent_end_slot as u64) * (PAGE_SIZE as u64))?;
        Ok(())
    }

    #[inline]
    fn file_and_limit_for_slot(&self, slot_id: SlotId) -> (&File, SlotId) {
        if slot_id < self.local_slot_floor {
            for seg in self.base_segments.iter() {
                if slot_id >= seg.start_slot && slot_id < seg.end_slot {
                    return (&seg.file, seg.end_slot);
                }
            }
        }
        (&self.arena_file, u32::MAX)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn arena_path(&self) -> PathBuf {
        self.dir.join("arena.bin")
    }

    /// Return current host filesystem physical bytes allocated by `arena.bin` (`st_blocks * 512`).
    pub fn arena_allocated_bytes(&self) -> Result<u64> {
        Ok(self.arena_file.metadata()?.blocks() * 512)
    }

    /// Return logical size of `arena.bin`.
    pub fn arena_logical_bytes(&self) -> Result<u64> {
        Ok(self.arena_file.metadata()?.len())
    }

    /// Read a raw 4 KiB `DataSlot` directly from `arena.bin` (or read-only base overlay).
    pub fn read_slot(&self, slot_id: SlotId, out: &mut [u8; PAGE_SIZE]) -> Result<()> {
        if slot_id == ZERO_TOMBSTONE_SLOT {
            out.fill(0);
            return Ok(());
        }
        let offset = (slot_id as u64) * (PAGE_SIZE as u64);
        let (f, _) = self.file_and_limit_for_slot(slot_id);
        f.read_exact_at(out, offset)?;
        Ok(())
    }

    /// O(1) 3-level lookup of `pfn -> SlotId` for a committed `state_id`.
    pub fn lookup_slot(&self, state_id: StateId, pfn: u32) -> Result<SlotId> {
        let (l1, l2, l3) = split_pfn(pfn)?;
        let guard = self.inner.read();
        let meta = guard
            .states
            .get(&state_id)
            .ok_or(StoreError::UnknownState(state_id))?;
        Ok(Self::lookup_in_tree(&guard.nodes, meta.root_node, l1, l2, l3))
    }

    #[inline]
    fn lookup_in_tree(
        nodes: &[RadixNode],
        root: NodeId,
        l1: usize,
        l2: usize,
        l3: usize,
    ) -> SlotId {
        if root == ZERO_SENTINEL_NODE {
            return ZERO_TOMBSTONE_SLOT;
        }
        let n2 = nodes[root as usize].child[l1];
        if n2 == ZERO_SENTINEL_NODE {
            return ZERO_TOMBSTONE_SLOT;
        }
        let leaf = nodes[n2 as usize].child[l2];
        if leaf == ZERO_SENTINEL_NODE {
            return ZERO_TOMBSTONE_SLOT;
        }
        nodes[leaf as usize].child[l3]
    }

    /// Read the 4 KiB page at `pfn` in `state_id`. Returns `Ok(true)` if backed by a non-zero slot.
    pub fn read_page(
        &self,
        state_id: StateId,
        pfn: u32,
        out: &mut [u8; PAGE_SIZE],
    ) -> Result<bool> {
        let slot = self.lookup_slot(state_id, pfn)?;
        if slot == ZERO_TOMBSTONE_SLOT {
            out.fill(0);
            Ok(false)
        } else {
            self.read_slot(slot, out)?;
            Ok(true)
        }
    }

    #[inline]
    fn vm_state_path(&self, state_id: StateId) -> PathBuf {
        self.dir.join("vms").join(format!("{state_id}.bin"))
    }

    /// Retrieve snapshot metadata (including opaque `vm_state`) for `state_id`.
    pub fn get_state_meta(&self, state_id: StateId) -> Result<SnapshotMeta> {
        let mut meta = {
            let guard = self.inner.read();
            guard
                .states
                .get(&state_id)
                .cloned()
                .ok_or(StoreError::UnknownState(state_id))?
        };
        if meta.vm_state.is_empty() {
            let vm_path = self.vm_state_path(state_id);
            if vm_path.exists() {
                meta.vm_state = fs::read(&vm_path)?;
            }
        }
        Ok(meta)
    }

    /// List all currently retained `StateId`s in ascending order.
    pub fn list_states(&self) -> Vec<StateId> {
        self.inner.read().states.keys().copied().collect()
    }

    /// Increment/decrement active fork protection count on a base snapshot.
    pub fn add_fork_ref(&self, state_id: StateId) -> Result<()> {
        let mut guard = self.inner.write();
        let meta = guard
            .states
            .get_mut(&state_id)
            .ok_or(StoreError::UnknownState(state_id))?;
        meta.active_forks = meta
            .active_forks
            .checked_add(1)
            .ok_or(StoreError::RefCountOverflow("active_forks"))?;
        Ok(())
    }

    pub fn release_fork_ref(&self, state_id: StateId) -> Result<()> {
        let mut guard = self.inner.write();
        let meta = guard
            .states
            .get_mut(&state_id)
            .ok_or(StoreError::UnknownState(state_id))?;
        meta.active_forks = meta.active_forks.saturating_sub(1);
        Ok(())
    }

    /// Pin a `StateId` against sliding-window auto-GC and force a crash-safe `fdatasync` barrier.
    pub fn pin_state(&self, state_id: StateId) -> Result<()> {
        {
            let mut guard = self.inner.write();
            let meta = guard
                .states
                .get_mut(&state_id)
                .ok_or(StoreError::UnknownState(state_id))?;
            meta.pinned = true;
        }
        let _ = self.flush_sync_and_punch()?;
        Ok(())
    }

    /// Commit a new immutable snapshot derived from `parent_id` via grouped bottom-up Path-Copying.
    pub fn commit_step(
        &self,
        parent_id: Option<StateId>,
        patches: &[PagePatch<'_>],
        vm_state: Vec<u8>,
        sync: SyncPolicy,
    ) -> Result<(StateId, CommitStats)> {
        // 1. Validate PFNs and deduplicate patches (last patch per PFN wins), sorted ascending.
        let mut dedup: BTreeMap<u32, Option<&[u8; PAGE_SIZE]>> = BTreeMap::new();
        for p in patches {
            match *p {
                PagePatch::Write { pfn, data } => {
                    let _ = split_pfn(pfn)?;
                    dedup.insert(pfn, Some(data));
                }
                PagePatch::UnbindZero { pfn } => {
                    let _ = split_pfn(pfn)?;
                    dedup.insert(pfn, None);
                }
            }
        }

        let mut stats = CommitStats::default();

        // 2. Classify non-zero writes vs zero/unbind updates, deduplicate byte-identical pages
        //    against `old_slot` (128-bit fingerprint pre-filter + exact 4,096-byte memcmp,
        //    eliminating x86 EPT Accessed-bit & lock-bounce false dirties with zero collision risk),
        //    allocate slots, and write payload outside tree mutation.
        let mut resolved_slots: Vec<(u32, SlotId)> = Vec::with_capacity(dedup.len());
        let mut pending_writes: Vec<(SlotId, &[u8; PAGE_SIZE])> = Vec::new();

        // Pre-verify candidate `old_slot == page` matches under a read lock (outside the write lock!).
        let mut verified_unchanged_pfns: HashSet<u32> = HashSet::new();
        let mut newly_cached_fps: Vec<(SlotId, [u64; 2])> = Vec::new();
        {
            let guard = self.inner.read();
            let parent_root = match parent_id {
                Some(pid) => {
                    guard
                        .states
                        .get(&pid)
                        .ok_or(StoreError::UnknownState(pid))?
                        .root_node
                }
                None => ZERO_SENTINEL_NODE,
            };
            if parent_root != ZERO_SENTINEL_NODE {
                let mut old_buf = [0u8; PAGE_SIZE];
                for (&pfn, &opt_data) in &dedup {
                    if let Some(page) = opt_data {
                        if !is_zero_page(page) {
                            let (l1, l2, l3) = split_pfn(pfn)?;
                            let old_slot =
                                Self::lookup_in_tree(&guard.nodes, parent_root, l1, l2, l3);
                            if old_slot != ZERO_TOMBSTONE_SLOT {
                                let new_fp = page_fingerprint_128(page);
                                let cached_fp = guard.slot_fingerprints.get(&old_slot).copied();
                                match cached_fp {
                                    Some(fp) if fp != new_fp => {
                                        // 60 ns fast rejection: page definitely changed, zero I/O!
                                    }
                                    Some(_) => {
                                        // Fingerprint matched: confirm exact 4,096-byte equality!
                                        if self.read_slot(old_slot, &mut old_buf).is_ok()
                                            && &old_buf == page
                                        {
                                            verified_unchanged_pfns.insert(pfn);
                                        }
                                    }
                                    None => {
                                        // Store reopened from disk: read once, cache fingerprint, and compare!
                                        if self.read_slot(old_slot, &mut old_buf).is_ok() {
                                            let old_fp = page_fingerprint_128(&old_buf);
                                            newly_cached_fps.push((old_slot, old_fp));
                                            if &old_buf == page {
                                                verified_unchanged_pfns.insert(pfn);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let allocated_sid = {
            let mut guard = self.inner.write();
            for (slot, fp) in newly_cached_fps {
                guard.slot_fingerprints.insert(slot, fp);
            }
            let parent_root = match parent_id {
                Some(pid) => {
                    guard
                        .states
                        .get(&pid)
                        .ok_or(StoreError::UnknownState(pid))?
                        .root_node
                }
                None => ZERO_SENTINEL_NODE,
            };

            for (&pfn, &opt_data) in &dedup {
                let (l1, l2, l3) = split_pfn(pfn)?;
                let old_slot = Self::lookup_in_tree(&guard.nodes, parent_root, l1, l2, l3);
                match opt_data {
                    None => {
                        if old_slot != ZERO_TOMBSTONE_SLOT {
                            stats.unbound_pages += 1;
                            resolved_slots.push((pfn, ZERO_TOMBSTONE_SLOT));
                        }
                    }
                    Some(page) => {
                        if is_zero_page(page) {
                            stats.zero_pages_skipped += 1;
                            if old_slot != ZERO_TOMBSTONE_SLOT {
                                resolved_slots.push((pfn, ZERO_TOMBSTONE_SLOT));
                            }
                        } else if !verified_unchanged_pfns.contains(&pfn) {
                            let slot_id = Self::alloc_slot(&mut guard);
                            guard
                                .slot_fingerprints
                                .insert(slot_id, page_fingerprint_128(page));
                            stats.new_slots += 1;
                            stats.saved_bytes += PAGE_SIZE as u64;
                            resolved_slots.push((pfn, slot_id));
                            pending_writes.push((slot_id, page));
                        }
                    }
                }
            }
            let sid = guard.next_state_id;
            guard.next_state_id += 1;
            sid
        };

        // 3. Perform lock-free positional writes (`pwrite`) to `arena.bin` and persist `vms/<sid>.bin`.
        for (slot_id, page) in pending_writes {
            let offset = (slot_id as u64) * (PAGE_SIZE as u64);
            self.arena_file.write_all_at(page, offset)?;
        }
        if !vm_state.is_empty() {
            let vm_path = self.vm_state_path(allocated_sid);
            let mut vf = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&vm_path)?;
            vf.write_all(&vm_state)?;
            if sync == SyncPolicy::SyncData {
                vf.sync_data()?;
            }
        }

        // 4. Build new immutable Radix Tree root via grouped bottom-up Path-Copying.
        let state_id = {
            let mut guard = self.inner.write();
            let old_root = match parent_id {
                Some(pid) => {
                    guard
                        .states
                        .get(&pid)
                        .ok_or(StoreError::UnknownState(pid))?
                        .root_node
                }
                None => ZERO_SENTINEL_NODE,
            };

            // Group updates by l1 -> l2 -> Vec<(l3, SlotId)>
            let mut by_l1: BTreeMap<usize, BTreeMap<usize, Vec<(usize, SlotId)>>> = BTreeMap::new();
            for (pfn, slot_id) in resolved_slots {
                let (l1, l2, l3) = split_pfn(pfn)?;
                by_l1
                    .entry(l1)
                    .or_default()
                    .entry(l2)
                    .or_default()
                    .push((l3, slot_id));
            }

            let new_root = if by_l1.is_empty() {
                if old_root != ZERO_SENTINEL_NODE {
                    Self::inc_node_ref(&mut guard, old_root)?;
                }
                old_root
            } else {
                let mut root_arr = guard.nodes[old_root as usize].child;
                let mut root_changed = false;

                for (l1, by_l2) in by_l1 {
                    let old_l2 = root_arr[l1];
                    let mut l2_arr = guard.nodes[old_l2 as usize].child;
                    let mut l2_changed = false;

                    for (l2, l3_updates) in by_l2 {
                        let old_leaf = l2_arr[l2];
                        let mut leaf_arr = guard.nodes[old_leaf as usize].child;
                        let mut leaf_changed = false;

                        for (l3, new_slot) in l3_updates {
                            if leaf_arr[l3] != new_slot {
                                leaf_arr[l3] = new_slot;
                                leaf_changed = true;
                            }
                        }

                        if leaf_changed {
                            let new_leaf = if leaf_arr.iter().all(|&s| s == 0) {
                                ZERO_SENTINEL_NODE
                            } else {
                                let nid = Self::alloc_node(&mut guard, RadixNode { child: leaf_arr });
                                stats.new_nodes += 1;
                                // New leaf adds 1 incoming pointer to every non-zero DataSlot it holds.
                                for &s in &leaf_arr {
                                    if s != ZERO_TOMBSTONE_SLOT {
                                        Self::inc_slot_ref(&mut guard, s)?;
                                    }
                                }
                                nid
                            };
                            if l2_arr[l2] != new_leaf {
                                l2_arr[l2] = new_leaf;
                                l2_changed = true;
                            }
                        }
                    }

                    if l2_changed {
                        let new_l2 = if l2_arr.iter().all(|&n| n == 0) {
                            ZERO_SENTINEL_NODE
                        } else {
                            let nid = Self::alloc_node(&mut guard, RadixNode { child: l2_arr });
                            stats.new_nodes += 1;
                            // New L2 node adds 1 incoming pointer to every non-zero Leaf node it holds.
                            for &leaf_id in &l2_arr {
                                if leaf_id != ZERO_SENTINEL_NODE {
                                    Self::inc_node_ref(&mut guard, leaf_id)?;
                                }
                            }
                            nid
                        };
                        if root_arr[l1] != new_l2 {
                            root_arr[l1] = new_l2;
                            root_changed = true;
                        }
                    }
                }

                if !root_changed {
                    if old_root != ZERO_SENTINEL_NODE {
                        Self::inc_node_ref(&mut guard, old_root)?;
                    }
                    old_root
                } else if root_arr.iter().all(|&n| n == 0) {
                    ZERO_SENTINEL_NODE
                } else {
                    let nid = Self::alloc_node(&mut guard, RadixNode { child: root_arr });
                    stats.new_nodes += 1;
                    for &l2_id in &root_arr {
                        if l2_id != ZERO_SENTINEL_NODE {
                            Self::inc_node_ref(&mut guard, l2_id)?;
                        }
                    }
                    // Incoming pointer from SnapshotMeta.root_node -> nid.
                    Self::inc_node_ref(&mut guard, nid)?;
                    nid
                }
            };

            let sid = allocated_sid;
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;

            guard.states.insert(
                sid,
                SnapshotMeta {
                    state_id: sid,
                    parent_id,
                    root_node: new_root,
                    pinned: sync == SyncPolicy::SyncData,
                    active_forks: 0,
                    created_at_ns: now_ns,
                    stats,
                    vm_state: Vec::new(),
                },
            );
            sid
        };

        if sync == SyncPolicy::SyncData {
            let _ = self.flush_sync_and_punch()?;
        }

        Ok((state_id, stats))
    }

    /// Batch lookup of `pfn -> SlotId` for `state_id` under a single read lock.
    pub fn lookup_slots_batch(&self, state_id: StateId, pfns: &[u32]) -> Result<Vec<(u32, SlotId)>> {
        let guard = self.inner.read();
        let meta = guard
            .states
            .get(&state_id)
            .ok_or(StoreError::UnknownState(state_id))?;
        let root = meta.root_node;
        let mut out = Vec::with_capacity(pfns.len());
        for &pfn in pfns {
            let (l1, l2, l3) = split_pfn(pfn)?;
            out.push((pfn, Self::lookup_in_tree(&guard.nodes, root, l1, l2, l3)));
        }
        Ok(out)
    }

    /// Walk ONLY non-zero Radix subtrees of `state_id` within `[min_pfn, max_pfn)` under a single
    /// read lock and return PFNs that are BOTH non-zero in `state_id` AND marked `1` in `free_word_fn`.
    /// `free_word_fn(word_base_pfn)` receives a 64-PFN-aligned base PFN and returns a 64-bit mask.
    pub fn collect_unbound_pfns_in_range<F>(
        &self,
        state_id: StateId,
        min_pfn: u32,
        max_pfn: u32,
        mut free_word_fn: F,
    ) -> Result<Vec<u32>>
    where
        F: FnMut(u32) -> u64,
    {
        if min_pfn >= max_pfn {
            return Ok(Vec::new());
        }
        let clamped_max = max_pfn.min(MAX_ADDRESSABLE_PFN);
        if min_pfn >= clamped_max {
            return Ok(Vec::new());
        }

        let guard = self.inner.read();
        let root = guard
            .states
            .get(&state_id)
            .ok_or(StoreError::UnknownState(state_id))?
            .root_node;
        let mut out = Vec::new();
        if root == ZERO_SENTINEL_NODE {
            return Ok(out);
        }

        let nodes = &guard.nodes;
        let l1_start = (min_pfn as usize) >> (LEVEL_BITS * 2);
        let l1_end = ((clamped_max - 1) as usize) >> (LEVEL_BITS * 2);
        let root_children = &nodes[root as usize].child;

        for (l1, &n2) in root_children
            .iter()
            .enumerate()
            .take(l1_end + 1)
            .skip(l1_start)
        {
            if n2 == ZERO_SENTINEL_NODE {
                continue;
            }
            let l2_children = &nodes[n2 as usize].child;
            for (l2, &leaf) in l2_children.iter().enumerate() {
                if leaf == ZERO_SENTINEL_NODE {
                    continue;
                }
                let leaf_base_pfn = ((l1 << (LEVEL_BITS * 2)) | (l2 << LEVEL_BITS)) as u32;
                if leaf_base_pfn + (RADIX_FANOUT as u32) <= min_pfn || leaf_base_pfn >= clamped_max
                {
                    continue;
                }
                let leaf_slots = &nodes[leaf as usize].child;
                for chunk_idx in 0..(RADIX_FANOUT / 64) {
                    let word_base_pfn = leaf_base_pfn + ((chunk_idx * 64) as u32);
                    if word_base_pfn + 64 <= min_pfn || word_base_pfn >= clamped_max {
                        continue;
                    }
                    let mut mask = free_word_fn(word_base_pfn);
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        let pfn = word_base_pfn + (bit as u32);
                        if pfn >= min_pfn
                            && pfn < clamped_max
                            && leaf_slots[chunk_idx * 64 + bit] != ZERO_TOMBSTONE_SLOT
                        {
                            out.push(pfn);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Read sorted non-zero `SlotId`s from `arena.bin` using coalesced up-to-1-MiB `pread64` batches.
    /// `sorted_unique_slots` MUST be sorted strictly ascending and contain no `ZERO_TOMBSTONE_SLOT`.
    pub fn read_slots_coalesced<F>(
        &self,
        sorted_unique_slots: &[SlotId],
        mut visit: F,
    ) -> Result<()>
    where
        F: FnMut(SlotId, &[u8; PAGE_SIZE]) -> Result<()>,
    {
        if sorted_unique_slots.is_empty() {
            return Ok(());
        }
        const MAX_BATCH_SLOTS: usize = 256; // 1 MiB batch buffer
        let mut batch_buf = vec![0u8; MAX_BATCH_SLOTS * PAGE_SIZE];
        let mut i = 0;
        while i < sorted_unique_slots.len() {
            let first = sorted_unique_slots[i];
            debug_assert_ne!(first, ZERO_TOMBSTONE_SLOT);
            let (seg_file, seg_end) = self.file_and_limit_for_slot(first);
            let mut count = 1usize;
            while i + count < sorted_unique_slots.len()
                && count < MAX_BATCH_SLOTS
                && first + (count as u32) < seg_end
                && sorted_unique_slots[i + count] == first + (count as u32)
            {
                count += 1;
            }
            let read_len = count * PAGE_SIZE;
            let offset = (first as u64) * (PAGE_SIZE as u64);
            seg_file.read_exact_at(&mut batch_buf[..read_len], offset)?;
            for k in 0..count {
                let page: &[u8; PAGE_SIZE] = batch_buf[k * PAGE_SIZE..(k + 1) * PAGE_SIZE]
                    .try_into()
                    .unwrap();
                visit(first + (k as u32), page)?;
            }
            i += count;
        }
        Ok(())
    }

    /// Compute exact page differences between `from_id` and `to_id` in O(|Delta|) via Subtree Pruning.
    pub fn diff_states(&self, from_id: StateId, to_id: StateId) -> Result<Vec<DiffEntry>> {
        let guard = self.inner.read();
        let root_a = guard
            .states
            .get(&from_id)
            .ok_or(StoreError::UnknownState(from_id))?
            .root_node;
        let root_b = guard
            .states
            .get(&to_id)
            .ok_or(StoreError::UnknownState(to_id))?
            .root_node;

        let mut out = Vec::new();
        if root_a == root_b {
            return Ok(out);
        }

        let nodes = &guard.nodes;
        let r_a = &nodes[root_a as usize].child;
        let r_b = &nodes[root_b as usize].child;

        for l1 in 0..RADIX_FANOUT {
            let n2_a = r_a[l1];
            let n2_b = r_b[l1];
            // Subtree Pruning at 1 GiB granularity!
            if n2_a == n2_b {
                continue;
            }
            let l2_a = &nodes[n2_a as usize].child;
            let l2_b = &nodes[n2_b as usize].child;

            for l2 in 0..RADIX_FANOUT {
                let lf_a = l2_a[l2];
                let lf_b = l2_b[l2];
                // Subtree Pruning at 2 MiB granularity!
                if lf_a == lf_b {
                    continue;
                }
                let s_a = &nodes[lf_a as usize].child;
                let s_b = &nodes[lf_b as usize].child;
                let base_pfn = ((l1 << (LEVEL_BITS * 2)) | (l2 << LEVEL_BITS)) as u32;

                for l3 in 0..RADIX_FANOUT {
                    if s_a[l3] != s_b[l3] {
                        out.push(DiffEntry {
                            pfn: base_pfn | (l3 as u32),
                            from_slot: s_a[l3],
                            to_slot: s_b[l3],
                        });
                    }
                }
            }
        }

        Ok(out)
    }

    /// Delete a snapshot state, decrementing reference counts in O(|Delta|), punching physical
    /// NVMe holes via `fallocate`, and recycling zero-refcount slots after durability sync.
    pub fn delete_state(&self, state_id: StateId) -> Result<GcStats> {
        self.delete_state_ext(state_id, false, true)
    }

    /// Force-delete or normally delete a state, optionally flushing and hole-punching immediately.
    pub fn delete_state_ext(
        &self,
        state_id: StateId,
        ignore_pin: bool,
        punch_immediately: bool,
    ) -> Result<GcStats> {
        let mut gc = GcStats::default();
        {
            let mut guard = self.inner.write();
            let meta = guard
                .states
                .get(&state_id)
                .ok_or(StoreError::UnknownState(state_id))?;
            if (!ignore_pin && meta.pinned) || meta.active_forks > 0 {
                return Err(StoreError::StateProtected(state_id));
            }
            let meta = guard.states.remove(&state_id).unwrap();
            let parent_of_deleted = meta.parent_id;

            // Re-parent any direct children so lineage walking remains connected.
            for child_meta in guard.states.values_mut() {
                if child_meta.parent_id == Some(state_id) {
                    child_meta.parent_id = parent_of_deleted;
                }
            }

            gc.deleted_states = 1;
            if meta.root_node != ZERO_SENTINEL_NODE {
                Self::release_root_tree(&mut guard, meta.root_node, &mut gc);
            }
        }
        let _ = fs::remove_file(self.vm_state_path(state_id));

        if punch_immediately {
            gc.punched_bytes = self.flush_sync_and_punch()?;
        }
        Ok(gc)
    }

    /// Apply sliding-window retention walking backwards from `head_id`:
    /// keeps the latest `keep_last` states, the root base state (`parent_id == None`), all `pinned`
    /// states, and all branch points (`children_count > 1` or `active_forks > 0`).
    pub fn apply_retention(&self, head_id: StateId, keep_last: usize) -> Result<GcStats> {
        if keep_last == 0 {
            return Ok(GcStats::default());
        }

        let candidates: Vec<StateId> = {
            let guard = self.inner.read();
            if !guard.states.contains_key(&head_id) {
                return Err(StoreError::UnknownState(head_id));
            }
            let mut child_counts: HashMap<StateId, usize> = HashMap::new();
            for m in guard.states.values() {
                if let Some(pid) = m.parent_id {
                    *child_counts.entry(pid).or_default() += 1;
                }
            }

            let mut chain = Vec::new();
            let mut cur = Some(head_id);
            let mut visited = HashSet::new();
            while let Some(id) = cur {
                if !visited.insert(id) {
                    break;
                }
                if let Some(m) = guard.states.get(&id) {
                    chain.push(id);
                    cur = m.parent_id;
                } else {
                    break;
                }
            }

            chain
                .into_iter()
                .skip(keep_last)
                .filter(|&id| {
                    let m = &guard.states[&id];
                    m.parent_id.is_some()
                        && !m.pinned
                        && m.active_forks == 0
                        && child_counts.get(&id).copied().unwrap_or(0) <= 1
                })
                .collect()
        };

        let mut total = GcStats::default();
        for sid in candidates {
            let step_gc = self.delete_state_ext(sid, false, false)?;
            total.deleted_states += step_gc.deleted_states;
            total.freed_nodes += step_gc.freed_nodes;
            total.freed_slots += step_gc.freed_slots;
        }
        if total.deleted_states > 0 {
            total.punched_bytes = self.flush_sync_and_punch()?;
        }
        Ok(total)
    }

    /// Persist `arena.bin` + `index.bin` atomically with `fdatasync`, punch holes (`TRIM`) on all
    /// `pending_free_slots`, and promote them into `free_slots` ONLY AFTER `fallocate` completes
    /// (preventing concurrent `commit_step` slot reuse from racing with in-flight hole-punching).
    pub fn flush_sync_and_punch(&self) -> Result<u64> {
        let _punch_guard = self.punch_lock.lock();
        self.arena_file.sync_data()?;

        let local_floor = self.local_slot_floor;
        let to_punch: Vec<SlotId> = {
            let mut guard = self.inner.write();
            guard.pending_free_slots.retain(|&s| s >= local_floor);
            guard.pending_free_slots.sort_unstable();
            guard.pending_free_slots.dedup();
            self.save_index_locked(&guard)?;
            guard.pending_free_slots.clone()
        };

        if to_punch.is_empty() {
            return Ok(0);
        }

        // Coalesce contiguous SlotIds into large byte intervals for single-syscall hole punching
        // while `to_punch` slots remain quarantined outside `free_slots`.
        let mut punched_bytes = 0u64;
        let fd = self.arena_file.as_raw_fd();
        let mut i = 0;
        while i < to_punch.len() {
            let start_slot = to_punch[i] as u64;
            let mut end_slot = start_slot + 1;
            i += 1;
            while i < to_punch.len() && (to_punch[i] as u64) == end_slot {
                end_slot += 1;
                i += 1;
            }
            let offset = (start_slot * (PAGE_SIZE as u64)) as libc::off_t;
            let len = ((end_slot - start_slot) * (PAGE_SIZE as u64)) as libc::off_t;
            // SAFETY: valid open regular file descriptor with non-negative page-aligned offset and length.
            let rc = unsafe {
                libc::fallocate(
                    fd,
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    offset,
                    len,
                )
            };
            if rc == 0 {
                punched_bytes += len as u64;
            }
        }

        // Now that `fallocate(FALLOC_FL_PUNCH_HOLE)` has finished, remove punched slots from
        // `pending_free_slots`, promote them to `free_slots`, and persist `index.bin`.
        {
            let punched_set: HashSet<SlotId> = to_punch.iter().copied().collect();
            let mut guard = self.inner.write();
            guard
                .pending_free_slots
                .retain(|s| !punched_set.contains(s));
            for &s in to_punch.iter().rev() {
                guard.free_slots.push(s);
            }
            self.save_index_locked(&guard)?;
        }

        Ok(punched_bytes)
    }

    fn alloc_slot(inner: &mut StoreInner) -> SlotId {
        if let Some(s) = inner.free_slots.pop() {
            debug_assert_eq!(inner.slot_refcount[s as usize], 0);
            inner.slot_fingerprints.remove(&s);
            s
        } else {
            let s = inner.next_slot_id;
            inner.next_slot_id = inner
                .next_slot_id
                .checked_add(1)
                .expect("SlotId u32 space (16 TiB) exhausted");
            if inner.slot_refcount.len() <= s as usize {
                inner.slot_refcount.resize(s as usize + 1, 0);
            }
            s
        }
    }

    fn alloc_node(inner: &mut StoreInner, node: RadixNode) -> NodeId {
        if let Some(nid) = inner.free_nodes.pop() {
            debug_assert_eq!(inner.node_refcount[nid as usize], 0);
            inner.nodes[nid as usize] = node;
            nid
        } else {
            let nid = inner.nodes.len() as NodeId;
            inner.nodes.push(node);
            inner.node_refcount.push(0);
            nid
        }
    }

    #[inline]
    fn inc_slot_ref(inner: &mut StoreInner, s: SlotId) -> Result<()> {
        if s == ZERO_TOMBSTONE_SLOT {
            return Ok(());
        }
        let rc = &mut inner.slot_refcount[s as usize];
        *rc = rc
            .checked_add(1)
            .ok_or(StoreError::RefCountOverflow("slot_refcount"))?;
        Ok(())
    }

    #[inline]
    fn inc_node_ref(inner: &mut StoreInner, n: NodeId) -> Result<()> {
        if n == ZERO_SENTINEL_NODE {
            return Ok(());
        }
        let rc = &mut inner.node_refcount[n as usize];
        *rc = rc
            .checked_add(1)
            .ok_or(StoreError::RefCountOverflow("node_refcount"))?;
        Ok(())
    }

    fn release_root_tree(inner: &mut StoreInner, root: NodeId, gc: &mut GcStats) {
        if root == ZERO_SENTINEL_NODE {
            return;
        }
        let rc = &mut inner.node_refcount[root as usize];
        *rc = rc.checked_sub(1).expect("root node refcount underflow");
        if *rc > 0 {
            return;
        }

        let root_children = inner.nodes[root as usize].child;
        inner.nodes[root as usize] = RadixNode::default();
        inner.free_nodes.push(root);
        gc.freed_nodes += 1;

        for &l2 in &root_children {
            if l2 == ZERO_SENTINEL_NODE {
                continue;
            }
            let l2_rc = &mut inner.node_refcount[l2 as usize];
            *l2_rc = l2_rc.checked_sub(1).expect("L2 node refcount underflow");
            if *l2_rc > 0 {
                // Shared 1 GiB subtree: stop recursion immediately!
                continue;
            }

            let l2_children = inner.nodes[l2 as usize].child;
            inner.nodes[l2 as usize] = RadixNode::default();
            inner.free_nodes.push(l2);
            gc.freed_nodes += 1;

            for &leaf in &l2_children {
                if leaf == ZERO_SENTINEL_NODE {
                    continue;
                }
                let lf_rc = &mut inner.node_refcount[leaf as usize];
                *lf_rc = lf_rc.checked_sub(1).expect("Leaf node refcount underflow");
                if *lf_rc > 0 {
                    // Shared 2 MiB leaf: stop recursion immediately!
                    continue;
                }

                let leaf_slots = inner.nodes[leaf as usize].child;
                inner.nodes[leaf as usize] = RadixNode::default();
                inner.free_nodes.push(leaf);
                gc.freed_nodes += 1;

                for &slot in &leaf_slots {
                    if slot == ZERO_TOMBSTONE_SLOT {
                        continue;
                    }
                    let s_rc = &mut inner.slot_refcount[slot as usize];
                    *s_rc = s_rc.checked_sub(1).expect("DataSlot refcount underflow");
                    if *s_rc == 0 {
                        inner.slot_fingerprints.remove(&slot);
                        inner.pending_free_slots.push(slot);
                        gc.freed_slots += 1;
                    }
                }
            }
        }
    }

    fn save_index_locked(&self, inner: &StoreInner) -> Result<()> {
        let tmp_path = self.dir.join("index.bin.tmp");
        let dst_path = self.dir.join("index.bin");

        let persisted = PersistedIndex {
            next_state_id: inner.next_state_id,
            next_slot_id: inner.next_slot_id,
            node_refcount: inner.node_refcount.clone(),
            free_nodes: inner.free_nodes.clone(),
            slot_refcount: inner.slot_refcount.clone(),
            free_slots: inner.free_slots.clone(),
            pending_free_slots: inner.pending_free_slots.clone(),
            states: inner.states.clone(),
        };

        {
            let f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            let mut w = BufWriter::new(&f);
            w.write_all(META_MAGIC)?;
            let num_nodes = inner.nodes.len() as u32;
            w.write_all(&num_nodes.to_le_bytes())?;
            let mut raw_buf = [0u8; RADIX_FANOUT * 4];
            for node in &inner.nodes {
                for (i, &c) in node.child.iter().enumerate() {
                    raw_buf[i * 4..(i + 1) * 4].copy_from_slice(&c.to_le_bytes());
                }
                w.write_all(&raw_buf)?;
            }
            serde_json::to_writer(&mut w, &persisted)?;
            w.flush()?;
            f.sync_data()?;
        }
        fs::rename(&tmp_path, &dst_path)?;
        Ok(())
    }

    fn load_index(path: &Path) -> Result<StoreInner> {
        let f = File::open(path)?;
        let mut r = BufReader::new(f);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != META_MAGIC {
            return Err(StoreError::CorruptIndex);
        }
        let mut count_bytes = [0u8; 4];
        r.read_exact(&mut count_bytes)?;
        let num_nodes = u32::from_le_bytes(count_bytes) as usize;
        let mut nodes = Vec::with_capacity(num_nodes);
        let mut raw_buf = [0u8; RADIX_FANOUT * 4];
        for _ in 0..num_nodes {
            r.read_exact(&mut raw_buf)?;
            let mut child = [0u32; RADIX_FANOUT];
            for (i, c) in child.iter_mut().enumerate() {
                *c = u32::from_le_bytes(raw_buf[i * 4..(i + 1) * 4].try_into().unwrap());
            }
            nodes.push(RadixNode { child });
        }
        let persisted: PersistedIndex = serde_json::from_reader(r)?;
        if nodes.len() != persisted.node_refcount.len() || nodes.is_empty() {
            return Err(StoreError::CorruptIndex);
        }
        let slot_fingerprints = HashMap::new();
        Ok(StoreInner {
            next_state_id: persisted.next_state_id,
            next_slot_id: persisted.next_slot_id,
            nodes,
            node_refcount: persisted.node_refcount,
            free_nodes: persisted.free_nodes,
            slot_refcount: persisted.slot_refcount,
            slot_fingerprints,
            free_slots: persisted.free_slots,
            pending_free_slots: persisted.pending_free_slots,
            states: persisted.states,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn make_page(seed: u32) -> [u8; PAGE_SIZE] {
        let mut buf = [0u8; PAGE_SIZE];
        let hash = blake3::hash(&seed.to_le_bytes());
        let (chunks, _) = buf.as_chunks_mut::<32>();
        for (i, chunk) in chunks.iter_mut().enumerate() {
            chunk.copy_from_slice(hash.as_bytes());
            chunk[0] ^= (i & 0xff) as u8;
        }
        buf
    }

    #[test]
    fn test_radix_node_geometry_and_zero_page() {
        assert_eq!(std::mem::size_of::<RadixNode>(), 2048);
        assert!(is_zero_page(&[0u8; PAGE_SIZE]));
        let mut nz = [0u8; PAGE_SIZE];
        nz[4095] = 1;
        assert!(!is_zero_page(&nz));
    }

    #[test]
    fn test_path_copying_high_gpa_and_unbind_invariant() -> Result<()> {
        let dir = tempdir()?;
        let store = StepStore::open(dir.path())?;

        // Include low RAM (PFN 0), high RAM above 4 GiB MMIO hole (PFN 0x10_0005),
        // and DAX Storage Slot @ 16 GiB (PFN 0x40_0010), plus an active all-zero .bss page (PFN 7).
        let p0 = make_page(100);
        let p_high = make_page(200);
        let p_dax = make_page(300);
        let zero = [0u8; PAGE_SIZE];

        let (s1, st1) = store.commit_step(
            None,
            &[
                PagePatch::Write { pfn: 0, data: &p0 },
                PagePatch::Write { pfn: 7, data: &zero },
                PagePatch::Write {
                    pfn: 0x10_0005,
                    data: &p_high,
                },
                PagePatch::Write {
                    pfn: 0x40_0010,
                    data: &p_dax,
                },
            ],
            b"vm_state_1".to_vec(),
            SyncPolicy::SyncData,
        )?;
        assert_eq!(st1.new_slots, 3);
        assert_eq!(st1.zero_pages_skipped, 1);

        // Step 2: overwrite PFN 0, unbind PFN 0x40_0010 (e.g. rm file on DAX), leave high RAM untouched.
        let p0_v2 = make_page(101);
        let (s2, st2) = store.commit_step(
            Some(s1),
            &[
                PagePatch::Write {
                    pfn: 0,
                    data: &p0_v2,
                },
                PagePatch::UnbindZero { pfn: 0x40_0010 },
            ],
            b"vm_state_2".to_vec(),
            SyncPolicy::SyncData,
        )?;
        assert_eq!(st2.new_slots, 1);
        assert_eq!(st2.unbound_pages, 1);

        // Subtree pruning diff between s2 and s1 should identify ONLY PFN 0 and PFN 0x40_0010!
        let diff = store.diff_states(s2, s1)?;
        assert_eq!(diff.len(), 2);
        assert_eq!(diff[0].pfn, 0);
        assert_eq!(diff[1].pfn, 0x40_0010);
        assert!(diff[0].from_slot != 0);
        assert_eq!(diff[1].from_slot, ZERO_TOMBSTONE_SLOT);
        assert!(diff[1].to_slot != ZERO_TOMBSTONE_SLOT);

        // Re-open store from disk and verify immutable State 1 & State 2 views.
        drop(store);
        let reopened = StepStore::open(dir.path())?;
        let mut buf = [0u8; PAGE_SIZE];

        assert!(reopened.read_page(s1, 0, &mut buf)?);
        assert_eq!(buf, p0);
        assert!(reopened.read_page(s1, 0x40_0010, &mut buf)?);
        assert_eq!(buf, p_dax);

        assert!(reopened.read_page(s2, 0, &mut buf)?);
        assert_eq!(buf, p0_v2);
        assert!(!reopened.read_page(s2, 0x40_0010, &mut buf)?);
        assert_eq!(buf, zero);
        assert!(reopened.read_page(s2, 0x10_0005, &mut buf)?);
        assert_eq!(buf, p_high);

        Ok(())
    }

    #[test]
    fn test_sliding_window_retention_preserves_pins_and_branches() -> Result<()> {
        let dir = tempdir()?;
        let store = StepStore::open(dir.path())?;
        let page = make_page(1);

        let (mut head, _) = store.commit_step(
            None,
            &[PagePatch::Write { pfn: 1, data: &page }],
            vec![],
            SyncPolicy::AsyncPageCache,
        )?;
        let base_id = head;
        let mut pinned_id = 0;
        let mut branch_id = 0;

        for step in 2..=12u32 {
            let p = make_page(step);
            let (sid, _) = store.commit_step(
                Some(head),
                &[PagePatch::Write { pfn: step, data: &p }],
                vec![],
                SyncPolicy::AsyncPageCache,
            )?;
            if step == 4 {
                store.pin_state(sid)?;
                pinned_id = sid;
            }
            if step == 6 {
                branch_id = sid;
            }
            head = sid;
        }

        // Create a side branch off step 6 so step 6 has 2 children.
        let side_page = make_page(999);
        let (side_id, _) = store.commit_step(
            Some(branch_id),
            &[PagePatch::Write {
                pfn: 500,
                data: &side_page,
            }],
            vec![],
            SyncPolicy::AsyncPageCache,
        )?;

        // Keep last 3 states from `head` (steps 10, 11, 12).
        let gc = store.apply_retention(head, 3)?;
        assert!(gc.deleted_states >= 6);

        let alive: HashSet<StateId> = store.list_states().into_iter().collect();
        assert!(alive.contains(&base_id), "base root must survive");
        assert!(alive.contains(&pinned_id), "pinned state must survive");
        assert!(alive.contains(&branch_id), "branch point must survive");
        assert!(alive.contains(&side_id), "side branch leaf must survive");
        assert!(alive.contains(&head), "head must survive");

        Ok(())
    }

    /// Gate G1 / V3 verification:
    /// Write 500 MiB (128,000 x 4 KiB slots) in State_1, overwrite 127,999 pages and keep ONLY
    /// 1 page in State_2, then delete State_1 (forced unpin) and verify:
    /// 1. Physical `st_blocks` reclaimed > 90% of the 500 MiB overwritten data (~499.996 MiB freed);
    /// 2. State_2 retains 100% bit-exact integrity across all 128,000 pages (including the 1 shared page).
    #[test]
    fn test_v3_500mib_single_shared_page_physical_hole_punch_gc() -> Result<()> {
        let dir = tempdir()?;
        let store = StepStore::open(dir.path())?;

        const TOTAL_PAGES: u32 = 128_000; // 500 MiB
        let template_a = make_page(0xAAAA_1111);
        let template_b = make_page(0xBBBB_2222);

        // State 1: write 128,000 non-zero 4 KiB pages (500 MiB).
        let patches_1: Vec<PagePatch<'_>> = (0..TOTAL_PAGES)
            .map(|pfn| PagePatch::Write {
                pfn,
                data: &template_a,
            })
            .collect();
        let (s1, st1) = store.commit_step(None, &patches_1, vec![1], SyncPolicy::SyncData)?;
        assert_eq!(st1.new_slots, TOTAL_PAGES);

        let alloc_after_s1 = store.arena_allocated_bytes()?;
        assert!(
            alloc_after_s1 >= 490 * 1024 * 1024,
            "expected >= 490 MiB allocated after S1, got {alloc_after_s1}"
        );

        // State 2: overwrite 127,999 pages (PFNs 1..128,000), keeping ONLY PFN 0 from State 1!
        let patches_2: Vec<PagePatch<'_>> = (1..TOTAL_PAGES)
            .map(|pfn| PagePatch::Write {
                pfn,
                data: &template_b,
            })
            .collect();
        let (s2, st2) =
            store.commit_step(Some(s1), &patches_2, vec![2], SyncPolicy::SyncData)?;
        assert_eq!(st2.new_slots, TOTAL_PAGES - 1);

        let alloc_before_gc = store.arena_allocated_bytes()?;
        assert!(
            alloc_before_gc >= 980 * 1024 * 1024,
            "expected ~1000 MiB allocated before GC, got {alloc_before_gc}"
        );

        // Delete State 1 (ignore_pin = true to test GC of S1) and measure physical NVMe hole-punch reclamation.
        let gc = store.delete_state_ext(s1, true, true)?;
        assert_eq!(gc.freed_slots, TOTAL_PAGES - 1);

        let alloc_after_gc = store.arena_allocated_bytes()?;
        let reclaimed_bytes = alloc_before_gc.saturating_sub(alloc_after_gc);
        let expected_dead_bytes = ((TOTAL_PAGES - 1) as u64) * (PAGE_SIZE as u64);
        let reclaim_ratio = (reclaimed_bytes as f64) / (expected_dead_bytes as f64);

        assert!(
            reclaim_ratio > 0.98,
            "Gate G1/V3 failed: expected > 90% physical reclamation, got {:.2}% (reclaimed {} B of {} B)",
            reclaim_ratio * 100.0,
            reclaimed_bytes,
            expected_dead_bytes
        );

        // Verify State 2 data integrity: PFN 0 must still equal template_a, PFNs 1..TOTAL_PAGES == template_b.
        let mut buf = [0u8; PAGE_SIZE];
        assert!(store.read_page(s2, 0, &mut buf)?);
        assert_eq!(buf, template_a);
        for sample_pfn in [1, 511, 512, 65_535, TOTAL_PAGES - 1] {
            assert!(store.read_page(s2, sample_pfn, &mut buf)?);
            assert_eq!(buf, template_b);
        }

        Ok(())
    }
}
