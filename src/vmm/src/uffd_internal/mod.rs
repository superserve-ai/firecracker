// Copyright 2026 Superserve AI. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! In-process userfaultfd handler for snapshot restore.
//!
//! A handler thread, spawned by [`setup`] and joined when the returned [`Handler`] is
//! dropped, serves guest page faults via `UFFDIO_COPY` from a memory-mapped snapshot
//! file. The snapshot is mapped `MAP_PRIVATE` without `MAP_POPULATE` so pages stay
//! demand-paged from disk.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::ops::ControlFlow;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::TryRecvError;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use userfaultfd::{Error as UffdCrateError, Event, FeatureFlags, RegisterMode, Uffd, UffdBuilder};
use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

mod fetch;

use self::fetch::{FetchPool, Fetcher, MAX_FETCH_WORKERS};
use crate::persist::GuestRegionUffdMapping;
use crate::seccomp::{BpfProgram, apply_filter};
use crate::vmm_config::machine_config::HugePageConfig;
use crate::vstate::memory::{self, GuestMemoryState, GuestRegionMmap, MemoryError};

/// Poll timeout between shutdown-channel checks. Bounds how long a handler thread takes
/// to notice that the VM is going away.
const POLL_TIMEOUT_MS: i32 = 100;

/// Largest single pre-copy. The fault handler copies one chunk at a time between
/// faults, from memory the warmer already read, so this bounds how long a fault can
/// wait behind it.
const PRECOPY_CHUNK: usize = 1 << 20;

/// Chunks the warmer may read ahead of the fault handler's copies, bounding the
/// memory its buffers hold at once.
const PRECOPY_LOOKAHEAD: usize = 4;

/// `UFFD_FEATURE_WP_ASYNC` (Linux 6.7): the kernel resolves a write to a write-protected
/// page itself, with no message to the handler.
const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;
/// What [`create_and_register`] asks of the kernel for write-protected copies.
const WP_FEATURES: FeatureFlags =
    FeatureFlags::EVENT_REMOVE.union(FeatureFlags::from_bits_retain(UFFD_FEATURE_WP_ASYNC));
/// `UFFDIO_REGISTER_MODE_WP`, which the crate exposes only behind a feature.
const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
/// `UFFDIO_COPY_MODE_WP`: map the copied pages write-protected.
const UFFDIO_COPY_MODE_WP: u64 = 1 << 1;

/// `struct uffdio_copy`.
#[repr(C)]
struct UffdioCopy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

mod ioctl {
    vmm_sys_util::ioctl_iowr_nr!(UFFDIO_COPY, 0xAA, 0x03, super::UffdioCopy);
}

/// A refused [`uffd_copy`]: EAGAIN after copying this many bytes, or another errno.
#[derive(Debug)]
enum CopyError {
    Partial(usize),
    Failed(i32),
}

/// `UFFDIO_COPY` of `len` bytes that wakes the faulting threads. With `wp` the pages
/// map write-protected, so a read installs no writable mapping and KVM logs a page
/// dirty only once the guest writes it; the async mode resolves that write in the
/// kernel.
///
/// # Safety
///
/// `src` must be readable and `dst` within a range registered with `uffd`, for `len`
/// bytes; with `wp`, registered in WP mode.
unsafe fn uffd_copy(
    uffd: &Uffd,
    src: *const libc::c_void,
    dst: *mut libc::c_void,
    len: usize,
    wp: bool,
) -> Result<usize, CopyError> {
    let mut arg = UffdioCopy {
        dst: dst as u64,
        src: src as u64,
        len: len as u64,
        mode: if wp { UFFDIO_COPY_MODE_WP } else { 0 },
        copy: 0,
    };
    // SAFETY: `arg` is a valid uffdio_copy for the call; the caller vouches for the ranges.
    if unsafe { libc::ioctl(uffd.as_raw_fd(), ioctl::UFFDIO_COPY(), &mut arg) } == 0 {
        return Ok(usize::try_from(arg.copy).unwrap_or(0));
    }
    match std::io::Error::last_os_error().raw_os_error().unwrap_or(0) {
        libc::EAGAIN => Err(CopyError::Partial(arg.copy as usize)),
        errno => Err(CopyError::Failed(errno)),
    }
}

/// Creates the handler's userfaultfd and registers guest memory with it, write-protect
/// mode included when `wp_features` (which must hold async WP) are given and the kernel
/// grants them and WP for this memory, else missing faults alone. Returns whether
/// copies must write-protect.
fn create_and_register(
    mappings: &[GuestRegionUffdMapping],
    ranges: Option<&[(u64, u64)]>,
    wp_features: Option<FeatureFlags>,
) -> Result<(Uffd, bool), InternalUffdError> {
    let create = |features: FeatureFlags| {
        UffdBuilder::new()
            .require_features(features)
            .close_on_exec(true)
            .non_blocking(true)
            .user_mode_only(false)
            .create()
            .map_err(InternalUffdError::Create)
    };
    // A kernel without async WP refuses the feature; one without WP for this memory
    // (hugetlbfs without PTE markers, or no arch support) refuses the registration.
    // Dropping a refused uffd unregisters whatever it had.
    if let Some(features) = wp_features {
        match create(features)
            .and_then(|uffd| register_ranges(&uffd, mappings, ranges, true).map(|()| uffd))
        {
            Ok(uffd) => {
                log::info!("uffd-internal: write-protected copies");
                return Ok((uffd, true));
            }
            Err(e) => log::info!("uffd-internal: plain copies, no async write protection: {e}"),
        }
    }
    let uffd = create(FeatureFlags::EVENT_REMOVE)?;
    register_ranges(&uffd, mappings, ranges, false)?;
    Ok((uffd, false))
}

/// Granularity of the ranges registered when zero holes are skipped. A block is
/// registered whole if any page in it may hold data, which bounds the range count by
/// guest RAM / 2 MiB.
const SKIP_ZERO_BLOCK: u64 = 2 << 20;

/// Most ranges registered when zero holes are skipped. Each one splits the guest
/// mapping and costs a register call on the restore path, so past this the smallest
/// holes are registered too and the largest stay with the kernel.
const SKIP_ZERO_MAX_RANGES: usize = 256;

/// Most data extents scanned for zero holes: two seeks each on the restore path.
/// Past this the rest of the file is treated as data, keeping the holes found so far.
const SKIP_ZERO_MAX_EXTENTS: usize = 64;

/// Atomic counters maintained by the handler thread. Read via [`Handler::stats`] for
/// observability; not used for synchronization, hence `Ordering::Relaxed` throughout.
#[derive(Default, Debug)]
struct Stats {
    faults_served: AtomicU64,
    faults_deferred: AtomicU64,
    faults_failed_transient: AtomicU64,
    prefetch_served: AtomicU64,
    prefetch_eexist: AtomicU64,
    prefetch_eagain: AtomicU64,
    prefetch_failed: AtomicU64,
    recorded_offsets: AtomicU64,
    fault_ns: AtomicU64,
    precopy_pages: AtomicU64,
    fault_around_pages: AtomicU64,
    precopy_cold_pages: AtomicU64,
    fault_us: Buckets<FAULT_BUCKETS>,
    faults_cold: AtomicU64,
    cold_ns: AtomicU64,
    cold_us: Buckets<FAULT_BUCKETS>,
    faults_hot: AtomicU64,
    hot_ns: AtomicU64,
    hot_us: Buckets<FAULT_BUCKETS>,
    residency_tick: AtomicU64,
    prefetch_ns: AtomicU64,
    precopy_ns: AtomicU64,
    poll_wakes: AtomicU64,
    events_per_wake: Buckets<BATCH_BUCKETS>,
    events_per_wake_max: AtomicU64,
    faults_unregistered: AtomicU64,
    fetches: AtomicU64,
    faults_fetched: AtomicU64,
    fetch_ns: AtomicU64,
    fetch_us: Buckets<FAULT_BUCKETS>,
    fetch_full: AtomicU64,
    fetch_expired: AtomicU64,
    read_ahead_pages: AtomicU64,
    recorder_flushes: AtomicU64,
    recording: AtomicBool,
    fault_around_pages_recording: AtomicU64,
}

/// Fault service-time buckets: the first holds times under 4 µs, each later one twice
/// the span of the one before, and the last 4096 µs and up.
const FAULT_BUCKETS: usize = 12;
/// Events read per poll wake-up: bucket i holds counts up to 2^i, the last the rest.
const BATCH_BUCKETS: usize = 8;
/// One fault in this many has its source's residency read, splitting cold faults from
/// hot ones at the cost of a `mincore` on that fault alone; with fault fetch or stream
/// read-ahead on, every fault's is read, as routing needs it.
const RESIDENCY_SAMPLE: u64 = 16;

/// A histogram of relaxed counters.
#[derive(Debug)]
struct Buckets<const N: usize>([AtomicU64; N]);

impl<const N: usize> Default for Buckets<N> {
    fn default() -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(0)))
    }
}

impl<const N: usize> Buckets<N> {
    fn add(&self, bucket: usize) {
        self.0[bucket.min(N - 1)].fetch_add(1, Ordering::Relaxed);
    }
    fn snapshot(&self) -> [u64; N] {
        std::array::from_fn(|i| self.0[i].load(Ordering::Relaxed))
    }
}

fn fault_bucket(ns: u64) -> usize {
    ((ns / 1000).max(1).ilog2() as usize).saturating_sub(1)
}

fn batch_bucket(events: u64) -> usize {
    events.next_power_of_two().ilog2() as usize
}

/// Whether every host page of the `len` bytes mapped at `addr` (page-aligned) is in
/// the page cache, reading at most the first 2 MiB; None if residency can't be read.
fn resident(addr: *const u8, len: usize) -> Option<bool> {
    let host = crate::arch::host_page_size();
    let mut vec = [0u8; 512];
    let n = len.div_ceil(host).min(vec.len());
    // SAFETY: `addr` is page-aligned inside a file mapping covering `n` host pages,
    // and `vec` has a byte for each.
    if unsafe { libc::mincore(addr as *mut libc::c_void, n * host, vec.as_mut_ptr()) } != 0 {
        return None;
    }
    Some(vec[..n].iter().all(|b| b & 1 == 1))
}

fn elapsed_ns(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Snapshot of [`Stats`] returned to external callers. Each field is a monotonic counter
/// of events since the handler started, except `recorded_offsets`, which is the count of
/// unique offsets the recorder has written (zero when not recording).
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StatsSnapshot {
    /// Count of guest page faults the handler resolved by copying a page from the
    /// snapshot into guest memory.
    pub faults_served: u64,
    /// Count of EAGAIN-deferred page-fault attempts. A single faulting address can
    /// contribute multiple increments if its `UFFDIO_COPY` is deferred more than once.
    pub faults_deferred: u64,
    /// Count of page-fault servicing attempts that hit an unexpected ioctl error and
    /// could not be completed. Each increment is paired with an `error!` log entry.
    pub faults_failed_transient: u64,
    /// Count of prefetcher `UFFDIO_COPY` calls that completed successfully.
    pub prefetch_served: u64,
    /// Count of prefetcher copies skipped because the page had already been faulted in
    /// by an on-demand handler call (an expected race; benign).
    pub prefetch_eexist: u64,
    /// Count of prefetcher copies that returned EAGAIN because a REMOVE event was
    /// queued ahead of them.
    pub prefetch_eagain: u64,
    /// Count of prefetcher copies that hit an unexpected error; each increment is paired
    /// with a `warn!` log entry.
    pub prefetch_failed: u64,
    /// Number of unique page offsets the recorder has written (zero when not
    /// recording).
    pub recorded_offsets: u64,
    /// Nanoseconds the handler thread spent serving guest page faults, deferred and
    /// failed attempts included. Every vCPU waits on this one thread.
    pub fault_ns: u64,
    /// Pages the eager-overlay pre-copy placed ahead of the guest.
    pub precopy_pages: u64,
    /// Pages fault-around placed beside the faulting ones.
    pub fault_around_pages: u64,
    /// Pages a resident pre-copy left to the guest's faults because their file pages
    /// were not in the page cache.
    pub precopy_cold_pages: u64,
    /// Page-fault services by time taken: the first bucket counts those under 4 µs,
    /// each later one twice the span of the one before, and the last 4096 µs and up.
    pub fault_us: [u64; FAULT_BUCKETS],
    /// Of the faults sampled for residency, those whose source was not wholly in the
    /// page cache when the handler took them up. With fault fetch or stream read-ahead
    /// on, every fault is sampled; the cold ones that waited on a fetch count in
    /// `faults_fetched`.
    pub faults_cold: u64,
    /// Nanoseconds spent serving the cold faults.
    pub cold_ns: u64,
    /// The cold faults by time taken, bucketed as `fault_us`.
    pub cold_us: [u64; FAULT_BUCKETS],
    /// Of the faults sampled for residency, those whose source was in the page cache.
    pub faults_hot: u64,
    /// Nanoseconds spent serving the hot faults.
    pub hot_ns: u64,
    /// The hot faults by time taken, bucketed as `fault_us`.
    pub hot_us: [u64; FAULT_BUCKETS],
    /// Nanoseconds the handler thread spent on access-log prefetch, which a fault
    /// arriving meanwhile waits behind.
    pub prefetch_ns: u64,
    /// Nanoseconds the handler thread spent installing pre-copied chunks.
    pub precopy_ns: u64,
    /// Poll wake-ups that read at least one event.
    pub poll_wakes: u64,
    /// Those wake-ups by events read: bucket i counts up to 2^i, the last the rest.
    pub events_per_wake: [u64; BATCH_BUCKETS],
    /// Most events read in one wake-up.
    pub events_per_wake_max: u64,
    /// Faults whose range a REMOVE unregistered before they were served: the
    /// unregister woke them, so they need no copy.
    pub faults_unregistered: u64,
    /// Cold runs fault-fetch workers read into the page cache for the handler.
    pub fetches: u64,
    /// Faults that waited on a fetch, those sharing another fault's included.
    pub faults_fetched: u64,
    /// Nanoseconds from queueing each fetch to its landing, summed over fetches.
    pub fetch_ns: u64,
    /// The fetches by time to land, bucketed as `fault_us`.
    pub fetch_us: [u64; FAULT_BUCKETS],
    /// Cold faults served inline because the fetch limit was reached.
    pub fetch_full: u64,
    /// Faults served inline because their fetch had not landed by the deadline.
    pub fetch_expired: u64,
    /// Pages queued to be read ahead of forward runs of faults.
    pub read_ahead_pages: u64,
    /// Writes the recorder made: its lines are buffered, so one write carries many.
    pub recorder_flushes: u64,
    /// Of `fault_around_pages`, those placed while the recorder was recording.
    pub fault_around_pages_recording: u64,
}

impl Stats {
    fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            faults_served: self.faults_served.load(Ordering::Relaxed),
            faults_deferred: self.faults_deferred.load(Ordering::Relaxed),
            faults_failed_transient: self.faults_failed_transient.load(Ordering::Relaxed),
            prefetch_served: self.prefetch_served.load(Ordering::Relaxed),
            prefetch_eexist: self.prefetch_eexist.load(Ordering::Relaxed),
            prefetch_eagain: self.prefetch_eagain.load(Ordering::Relaxed),
            prefetch_failed: self.prefetch_failed.load(Ordering::Relaxed),
            recorded_offsets: self.recorded_offsets.load(Ordering::Relaxed),
            fault_ns: self.fault_ns.load(Ordering::Relaxed),
            precopy_pages: self.precopy_pages.load(Ordering::Relaxed),
            fault_around_pages: self.fault_around_pages.load(Ordering::Relaxed),
            precopy_cold_pages: self.precopy_cold_pages.load(Ordering::Relaxed),
            fault_us: self.fault_us.snapshot(),
            faults_cold: self.faults_cold.load(Ordering::Relaxed),
            cold_ns: self.cold_ns.load(Ordering::Relaxed),
            cold_us: self.cold_us.snapshot(),
            faults_hot: self.faults_hot.load(Ordering::Relaxed),
            hot_ns: self.hot_ns.load(Ordering::Relaxed),
            hot_us: self.hot_us.snapshot(),
            prefetch_ns: self.prefetch_ns.load(Ordering::Relaxed),
            precopy_ns: self.precopy_ns.load(Ordering::Relaxed),
            poll_wakes: self.poll_wakes.load(Ordering::Relaxed),
            events_per_wake: self.events_per_wake.snapshot(),
            events_per_wake_max: self.events_per_wake_max.load(Ordering::Relaxed),
            faults_unregistered: self.faults_unregistered.load(Ordering::Relaxed),
            fetches: self.fetches.load(Ordering::Relaxed),
            faults_fetched: self.faults_fetched.load(Ordering::Relaxed),
            fetch_ns: self.fetch_ns.load(Ordering::Relaxed),
            fetch_us: self.fetch_us.snapshot(),
            fetch_full: self.fetch_full.load(Ordering::Relaxed),
            fetch_expired: self.fetch_expired.load(Ordering::Relaxed),
            read_ahead_pages: self.read_ahead_pages.load(Ordering::Relaxed),
            recorder_flushes: self.recorder_flushes.load(Ordering::Relaxed),
            fault_around_pages_recording: match self.recording.load(Ordering::Relaxed) {
                true => self.fault_around_pages.load(Ordering::Relaxed),
                false => self.fault_around_pages_recording.load(Ordering::Relaxed),
            },
        }
    }

    /// Counts a fault served in `ns`, with its source's residency when it was read.
    fn fault(&self, ns: u64, hot: Option<bool>) {
        self.fault_ns.fetch_add(ns, Ordering::Relaxed);
        self.fault_us.add(fault_bucket(ns));
        let (count, total, hist) = match hot {
            Some(true) => (&self.faults_hot, &self.hot_ns, &self.hot_us),
            Some(false) => (&self.faults_cold, &self.cold_ns, &self.cold_us),
            None => return,
        };
        count.fetch_add(1, Ordering::Relaxed);
        total.fetch_add(ns, Ordering::Relaxed);
        hist.add(fault_bucket(ns));
    }

    /// Counts a poll wake-up that read `events` events.
    fn wake(&self, events: u64) {
        if events == 0 {
            return;
        }
        self.poll_wakes.fetch_add(1, Ordering::Relaxed);
        self.events_per_wake.add(batch_bucket(events));
        self.events_per_wake_max.fetch_max(events, Ordering::Relaxed);
    }
}

/// Configuration for an internal-UFFD-backed restore.
#[derive(Clone, Debug)]
pub struct Config {
    /// Snapshot memory file backing guest RAM. In layered mode this is the overlay
    /// (diff) file; pages absent from it are served from `base_path`.
    pub snapshot_path: PathBuf,
    /// Base (template) memory file. When set, the restore is layered: a page is
    /// served from `snapshot_path` if present there, else from this base.
    pub base_path: Option<PathBuf>,
    /// Recorded page-access trace replayed as prefetch when present.
    pub access_log_path: Option<PathBuf>,
    /// When set, the handler records the file offset of each page a guest fault took, in
    /// first-touch order. See [`Config::records_full_trace`].
    pub record_to: Option<PathBuf>,
    /// When true, an unexpected handler exit (error or panic, not a clean shutdown)
    /// aborts the Firecracker process instead of leaving the guest to hang on its next
    /// page fault — so a supervisor sees a dead VM rather than a frozen one.
    pub abort_on_handler_death: bool,
    /// Layered restore only: copy every page the overlay provides into guest memory
    /// ahead of the guest, so it does not fault on them one page at a time.
    pub eager_overlay: bool,
    /// Leave unregistered every page that is absent from the overlay and a hole in the
    /// file backing it (the base when layered, else the snapshot itself), so the
    /// kernel zero-fills it instead of the handler copying zeros.
    pub skip_zero_holes: bool,
    /// Serve each fault by copying the aligned block of this many KiB around it; 0 is
    /// off. See [`fault_around`].
    pub fault_around_kib: u32,
    /// Copy the pages recorded resident at the snapshot (`<snapshot>.resident`) into
    /// guest memory on a background thread, from whichever file holds each. Takes the
    /// place of `eager_overlay` when the side-car is usable.
    pub prefetch_resident: bool,
    /// Advise transparent huge pages on guest memory. Only memory the handler never
    /// serves (zero holes, unplugged blocks) can get them: UFFDIO_COPY installs 4 KiB.
    pub transparent_huge_pages: bool,
    /// Hand the zero holes to KVM as memory slots without dirty logging; see
    /// [`Handler::hole_slots`].
    pub hole_huge_pages: bool,
    /// Serve the memory files while they are still being filled; see [`ChunkServer`].
    pub chunk_server: Option<ChunkServer>,
    /// Threads that read a cold fault's source into the page cache, so its copy
    /// on the handler thread does not wait on the disk; 0 reads inline. See `fetch`.
    pub fault_fetch_workers: u32,
    /// Read a forward run of faults' sources up to this many KiB ahead of the guest,
    /// and each cold fault's block alone, instead of the kernel's read-around; 0 is
    /// off. Needs fault-around. See [`ReadAhead`].
    pub stream_read_ahead_kib: u32,
    /// Recording beside a trace: hold the pre-copy back until the recording ends, so
    /// the pages it would place fault and are recorded. See [`Recorder::flush`].
    pub precopy_after_record: bool,
}

impl Config {
    /// Recording with no trace to replay builds one, so it must see every first touch:
    /// nothing that places pages ahead of the guest runs. With a trace, the restore runs
    /// as configured and records only the faults it still takes, up to
    /// [`RECORD_MISSES_MAX_PAGES`].
    fn records_full_trace(&self) -> bool {
        self.record_to.is_some() && self.access_log_path.is_none()
    }
}

/// A chunk server fills the memory files while the guest runs. A fault on a chunk
/// whose `<file>.local` bit is clear waits while the handler asks the server for it;
/// the server makes it local and answers, and the handler sets the bit and serves.
#[derive(Clone, Debug)]
pub struct ChunkServer {
    /// Unix stream socket the server listens on.
    pub socket_path: PathBuf,
    /// Chunk size in bytes; a multiple of the page size.
    pub chunk_size: u64,
    /// A chunk unanswered this long is asked for again, as urgent.
    pub soft_timeout: Duration,
    /// A chunk a fault has waited on this long fails the handler: Firecracker exits
    /// with [`HYDRATE_FAILED_EXIT_CODE`] rather than leave the guest frozen.
    pub hard_timeout: Duration,
}

impl Default for ChunkServer {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::new(),
            chunk_size: 2 << 20,
            soft_timeout: Duration::from_secs(2),
            hard_timeout: Duration::from_secs(30),
        }
    }
}

/// Owning handle for a handler thread. Drop signals shutdown and joins the thread.
pub struct Handler {
    shutdown_tx: mpsc::Sender<()>,
    drain_tx: mpsc::SyncSender<mpsc::SyncSender<()>>,
    stats: Arc<Stats>,
    thread: Option<thread::JoinHandle<()>>,
    warmer: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)>,
    hole_slots: Vec<(u64, u64)>,
    inline: Arc<AtomicBool>,
}

/// Keeps a handler serving faults inline until dropped; see [`Handler::serve_inline`].
#[derive(Debug)]
pub struct ServeInline(Arc<AtomicBool>);

impl Drop for ServeInline {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handler")
            .field("running", &self.thread.is_some())
            .finish()
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        if let Some((stop, _)) = &self.warmer {
            stop.store(true, Ordering::Relaxed);
        }
        let _ = self.shutdown_tx.send(());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // The handler has dropped its end of the chunk queue, so a warmer blocked
        // handing over a chunk returns.
        if let Some((_, t)) = self.warmer.take() {
            let _ = t.join();
        }
    }
}

impl Handler {
    /// Block until the handler thread has drained every UFFD event currently queued by the
    /// kernel. Callers must hold the VM paused so no new faults can arrive between drain
    /// and the operation that requires a stable memory view (e.g. snapshot dump).
    pub fn drain_pending(&self) -> Result<(), DrainError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(0);
        self.drain_tx
            .send(ack_tx)
            .map_err(|_| DrainError::HandlerExited)?;
        ack_rx.recv().map_err(|_| DrainError::NoAck)
    }

    /// Serves every fault on the handler thread until the guard drops, handing no
    /// reads to the fetch or read-ahead threads. Hold it while writing a memory file
    /// the handler maps: the write holds the file's I/O lock while it faults on guest
    /// memory, and their reads wait on that lock.
    pub fn serve_inline(&self) -> ServeInline {
        self.inline.store(true, Ordering::Relaxed);
        ServeInline(Arc::clone(&self.inline))
    }

    /// Snapshot of the handler's counters at the time of the call.
    pub fn stats(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    /// File-offset ranges left unregistered that hold no snapshot data, for KVM to map
    /// without dirty logging. Empty unless `hole_huge_pages` applies.
    pub fn hole_slots(&self) -> &[(u64, u64)] {
        &self.hole_slots
    }
}

/// Failure modes for [`Handler::drain_pending`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum DrainError {
    /// Handler thread has exited; the drain request was not delivered.
    HandlerExited,
    /// Drain request was delivered but the handler did not acknowledge completion (thread likely died mid-drain).
    NoAck,
}

/// Errors returned during setup of the in-process handler.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum InternalUffdError {
    /// Failed to allocate guest memory: {0}
    Memory(#[from] MemoryError),
    /// Failed to create userfaultfd: {0}
    Create(UffdCrateError),
    /// Failed to register memory region with userfaultfd: {0}
    Register(UffdCrateError),
    /// Failed to open or mmap snapshot file: {0}
    OpenSnapshot(std::io::Error),
    /// Failed to open access-log output file: {0}
    OpenRecorder(std::io::Error),
    /// Failed to duplicate userfaultfd descriptor: {0}
    DupFd(std::io::Error),
    /// Failed to spawn handler thread: {0}
    SpawnThread(std::io::Error),
    /// Invalid layered restore: {0}
    LayeredInvalid(String),
    /// Failed to inspect filesystem for layered restore: {0}
    LayeredSetup(std::io::Error),
    /// Invalid fault_around_kib {0}: must be 0 or a power of two from 8 to 2048
    FaultAroundInvalid(u32),
    /// Invalid chunk_size {0}: must be a non-zero multiple of the page size
    ChunkSizeInvalid(u64),
    /// Invalid fault_fetch_workers {0}: must be at most 64
    FetchWorkersInvalid(u32),
    /// Invalid stream_read_ahead_kib {0}: must be 0 or a power of two from the host page size up to 65536
    ReadAheadInvalid(u32),
    /// Failed to set up the chunk server: {0}
    ChunkServer(std::io::Error),
}

/// Allocate anonymous guest memory, create + register a userfaultfd, and start a handler
/// thread that serves page faults from `cfg.snapshot_path`.
///
/// All file I/O (opening + mmap of the snapshot) happens on the calling thread before the
/// handler is spawned, so the runtime filesystem syscalls do not need to be present in the
/// VMM seccomp allowlist that gates the handler thread.
pub fn setup(
    cfg: Config,
    mem_state: &GuestMemoryState,
    plugged: Option<Vec<u64>>,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
    vmm_filter: Arc<BpfProgram>,
) -> Result<(Vec<GuestRegionMmap>, Uffd, Handler), InternalUffdError> {
    let kib = cfg.fault_around_kib;
    if kib != 0 && !(kib.is_power_of_two() && (8..=2048).contains(&kib)) {
        return Err(InternalUffdError::FaultAroundInvalid(kib));
    }
    if cfg.fault_fetch_workers > MAX_FETCH_WORKERS {
        return Err(InternalUffdError::FetchWorkersInvalid(cfg.fault_fetch_workers));
    }
    let ra_kib = cfg.stream_read_ahead_kib;
    let ra_min = (crate::arch::host_page_size() >> 10) as u32;
    if ra_kib != 0 && !(ra_kib.is_power_of_two() && (ra_min..=65536).contains(&ra_kib)) {
        return Err(InternalUffdError::ReadAheadInvalid(ra_kib));
    }
    let guest_memory = memory::anonymous(mem_state.regions(), track_dirty_pages, huge_pages)?;
    if cfg.transparent_huge_pages && !huge_pages.is_hugetlbfs() {
        memory::advise_transparent_huge_pages(&guest_memory);
    }
    let page_size = huge_pages.page_size();
    let abort_on_handler_death = cfg.abort_on_handler_death;
    if let Some(cs) = cfg
        .chunk_server
        .as_ref()
        .filter(|cs| cs.chunk_size == 0 || !cs.chunk_size.is_multiple_of(page_size as u64))
    {
        return Err(InternalUffdError::ChunkSizeInvalid(cs.chunk_size));
    }

    let mut mappings = Vec::with_capacity(guest_memory.len());
    let mut offset = 0u64;
    for region in guest_memory.iter() {
        #[allow(deprecated)]
        mappings.push(GuestRegionUffdMapping {
            base_host_virt_addr: region.as_ptr() as u64,
            size: region.size(),
            offset,
            page_size,
            page_size_kib: page_size,
        });
        offset += region.size() as u64;
    }

    let total_mem = offset; // sum of region sizes = total guest RAM
    let overlay = mmap_snapshot(&cfg.snapshot_path).map_err(InternalUffdError::OpenSnapshot)?;
    // Layered restore: mmap the base (template) and resolve which pages the overlay
    // provides, so a page absent from the overlay falls through to the base. Validate
    // sizes up front so a malformed/short file fails the restore loudly instead of
    // risking an out-of-bounds page source (or a handler-thread panic) at fault time.
    let (base, mut present) = match cfg.base_path.as_deref() {
        Some(base_path) => {
            let base = mmap_snapshot(base_path).map_err(InternalUffdError::OpenSnapshot)?;
            // Presence comes from the side-car when one was saved with the overlay;
            // extent scanning is the fallback for overlays that predate it. The
            // filesystem-granularity precondition only guards the scan — a side-car
            // carries presence explicitly and is valid on any filesystem. Gate on
            // existence and validate before parsing, so geometry violations surface
            // as validate_layered's precise errors (short overlay, huge pages), not
            // as side-car mismatches.
            let has_sidecar = presence_sidecar_path(&cfg.snapshot_path).exists();
            let scan_blksize = if has_sidecar {
                None
            } else {
                Some(
                    std::fs::metadata(&cfg.snapshot_path)
                        .map_err(InternalUffdError::LayeredSetup)?
                        .blksize(),
                )
            };
            validate_layered(
                overlay.size,
                base.size,
                total_mem,
                page_size,
                crate::arch::host_page_size(),
                scan_blksize,
            )?;
            let present = match read_presence_sidecar(
                &cfg.snapshot_path,
                page_size,
                overlay.size.div_ceil(page_size),
            )? {
                Some(pm) => pm,
                // The side-car existed when the granularity gate ran but is gone at
                // parse time; refuse rather than scan extents that skipped the gate.
                None if has_sidecar => {
                    return Err(InternalUffdError::LayeredInvalid(format!(
                        "presence side-car for {:?} disappeared during restore setup",
                        cfg.snapshot_path
                    )));
                }
                // A still-filling overlay's extents say nothing about presence.
                None if cfg.chunk_server.is_some() => {
                    return Err(InternalUffdError::LayeredInvalid(format!(
                        "no presence side-car next to {:?} for a chunk-served restore",
                        cfg.snapshot_path
                    )));
                }
                None => {
                    log::warn!(
                        "uffd-internal: no presence side-car next to {:?}; falling back \
                         to extent scanning, which is only sound if the overlay was \
                         never copied by a tool that rewrites sparse extents",
                        cfg.snapshot_path
                    );
                    scan_present_pages(&cfg.snapshot_path, page_size)
                        .map_err(InternalUffdError::LayeredSetup)?
                }
            };
            (Some(base), Some(present))
        }
        None => (None, None),
    };
    let plugged = plugged.map(|bits| PresenceBitmap { bits });
    // Unplugged pages leave presence so neither the zero-hole scan nor pre-copy
    // counts them.
    if let (Some(p), Some(mask)) = (present.as_mut(), plugged.as_ref()) {
        p.retain(mask);
    }
    let present = present.map(Arc::new);
    let full_trace = cfg.records_full_trace();
    // A full trace registers everything so it sees every first touch. An
    // optimization only: if the scan fails, the restore registers whole regions.
    // A hole in a still-filling file may be data not fetched yet, not zeros.
    let ranges = if cfg.skip_zero_holes && !full_trace && cfg.chunk_server.is_none() {
        let zero_src = cfg.base_path.as_deref().unwrap_or(&cfg.snapshot_path);
        let mapped = base.as_ref().unwrap_or(&overlay);
        let started = Instant::now();
        let ranges = match nonzero_ranges(mapped, total_mem, present.as_deref(), page_size) {
            Ok(r) => r,
            Err(e) => {
                log::warn!("uffd-internal: zero-hole scan of {zero_src:?} failed: {e}");
                None
            }
        };
        let scan_us = started.elapsed().as_micros();
        match &ranges {
            Some(r) => log::info!(
                "uffd-internal: registered {} of {total_mem} bytes in {} ranges, scan {scan_us} us",
                r.iter().map(|(s, e)| e - s).sum::<u64>(),
                r.len()
            ),
            None => log::info!("uffd-internal: registering all of guest memory, scan {scan_us} us"),
        }
        ranges
    } else {
        None
    };
    // Unplugged memory stays unregistered, so a block the guest plugs again reads as
    // zeros instead of whatever the snapshot holds for it.
    let ranges = match &plugged {
        Some(mask) => Some(plugged_ranges(
            mask,
            ranges.as_deref(),
            page_size,
            total_mem as usize / page_size,
        )),
        None => ranges,
    };
    // Without dirty tracking nothing reads the dirty log, so write protection would
    // only add a fault per first write.
    let wp_features = track_dirty_pages.then_some(WP_FEATURES);
    let (uffd, wp) = create_and_register(&mappings, ranges.as_deref(), wp_features)?;
    let hole_slots = match (&ranges, cfg.hole_huge_pages) {
        (Some(r), true)
            if cfg.skip_zero_holes && track_dirty_pages && !huge_pages.is_hugetlbfs() =>
        {
            gaps(r, total_mem)
        }
        _ => Vec::new(),
    };
    // A full trace suppresses pre-copy: a pre-copied page never faults, so the trace
    // would miss it. An optimization only: if the warmer cannot start, the guest still
    // faults its pages in.
    let npages = total_mem as usize / page_size;
    let resident = match cfg.prefetch_resident && !full_trace {
        true => read_resident_sidecar(&cfg.snapshot_path, page_size, npages),
        false => None,
    };
    // A resident copy takes only pages already in the page cache, leaving cold ones to
    // the guest's faults rather than competing with them for the disk; a fork's overlay
    // copy reads its cold overlay whole, which is what it is for.
    let warm_plan = match (resident, &present) {
        (Some(r), _) => Some((Arc::new(r), cfg.base_path.as_deref(), true)),
        (None, Some(p)) if cfg.eager_overlay && !full_trace => {
            Some((Arc::clone(p), None, false))
        }
        _ => None,
    };
    let local = match &cfg.chunk_server {
        Some(cs) => Some(LocalChunks {
            size: cs.chunk_size,
            layers: [
                read_local_sidecar(&cfg.snapshot_path, overlay.size, cs.chunk_size)?,
                match (&cfg.base_path, &base) {
                    (Some(p), Some(b)) => read_local_sidecar(p, b.size, cs.chunk_size)?,
                    _ => None,
                },
            ],
        }),
        None => None,
    };
    // Connected here, so a server that isn't listening fails the load, not a fault.
    let client = match &cfg.chunk_server {
        Some(cs) => Some(ChunkClient::connect(cs).map_err(InternalUffdError::ChunkServer)?),
        None => None,
    };
    let stats = Arc::new(Stats::default());
    let (precopy, warmer) = match warm_plan {
        Some((copy, base, cached_only)) => match start_warmer(
            &cfg.snapshot_path,
            base.zip(present.clone()),
            copy,
            npages,
            page_size,
            cached_only,
            local.clone(),
            Arc::clone(&stats),
            Arc::clone(&vmm_filter),
        ) {
            Ok((mut precopy, warmer)) => {
                precopy.after_record = cfg.precopy_after_record && cfg.record_to.is_some();
                (Some(precopy), Some(warmer))
            }
            Err(e) => {
                log::warn!("uffd-precopy: not started: {e}");
                (None, None)
            }
        },
        _ => (None, None),
    };
    // A full trace keeps faults one page each so it holds only pages the guest
    // touched; a block no larger than a (huge) page has nothing around it to copy.
    let fault_around = match kib as usize * 1024 {
        bytes if !full_trace && bytes > page_size => bytes,
        _ => 0,
    };
    let inline = Arc::new(AtomicBool::new(false));
    let read_ahead = match (fault_around != 0 && ra_kib != 0)
        .then(|| ReadAhead::start(u64::from(ra_kib) << 10, Arc::clone(&inline), Arc::clone(&vmm_filter)))
    {
        Some(Ok(ra)) => {
            // The kernel's read-around reads up to the device's read-ahead (MiBs on a
            // striped array) per cold page wherever it lands; this reads what is needed.
            for m in std::iter::once(&overlay).chain(&base) {
                // SAFETY: advice on this handler's own read-only file mapping.
                unsafe { libc::madvise(m.addr as *mut libc::c_void, m.size, libc::MADV_RANDOM) };
            }
            Some(ra)
        }
        Some(Err(e)) => {
            log::warn!("uffd-readahead: not started: {e}");
            None
        }
        None => None,
    };
    let backing = Backing {
        overlay,
        base,
        present,
        page_size,
        fault_around,
        wp,
        local,
        read_ahead,
    };

    let mut prefetch_offsets = cfg
        .access_log_path
        .as_deref()
        .map(|p| load_prefetch_offsets(p, page_size))
        .unwrap_or_default();
    // A copy into an unregistered page fails, and prefetch logs each failure.
    if let Some(r) = &ranges {
        prefetch_offsets.retain(|&off| in_ranges(r, off));
    }
    let recorder = match cfg.record_to.as_deref() {
        Some(path) => {
            // A full trace stays unbounded: a template's trace is all of its boot.
            let max = if full_trace { usize::MAX } else { RECORD_MISSES_MAX_PAGES };
            let rec = Recorder::create(path, max, Arc::clone(&stats));
            Some(rec.map_err(InternalUffdError::OpenRecorder)?)
        }
        None => None,
    };

    // A full trace keeps every fault on the handler thread, in the order the guest made it;
    // recording only misses keeps the workers, which settle faults through the recorder.
    // An optimization only: if the workers can't start, faults are read inline.
    let workers = if cfg.records_full_trace() { 0 } else { cfg.fault_fetch_workers };
    let fetch = match workers {
        0 => None,
        n => match FetchPool::start(n, Arc::clone(&vmm_filter)) {
            Ok(pool) => {
                log::info!("uffd-internal: {n} fault fetch workers");
                Some(Fetcher::new(pool, n, Arc::clone(&inline)))
            }
            Err(e) => {
                log::warn!("uffd-fetch: not started: {e}");
                None
            }
        },
    };

    // Duplicate the fd so the handler thread holds an independent owner. The kernel
    // UFFD registration stays alive until every refcount on the fd is closed.
    // SAFETY: `uffd` is alive for the duration of this call and exposes a valid open fd.
    let dup_fd = unsafe { libc::dup(uffd.as_raw_fd()) };
    if dup_fd < 0 {
        return Err(InternalUffdError::DupFd(std::io::Error::last_os_error()));
    }
    // SAFETY: `dup_fd` was just returned by `dup()` and is owned exclusively by the new
    // `Uffd` from this point on. No other code retains the raw value.
    let handler_uffd = unsafe { Uffd::from_raw_fd(dup_fd) };

    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    let (drain_tx, drain_rx) = mpsc::sync_channel::<mpsc::SyncSender<()>>(0);
    let stats_for_thread = Arc::clone(&stats);
    let thread = thread::Builder::new()
        .name("uffd-internal".into())
        .spawn(move || {
            // catch_unwind so a handler panic also counts as an unexpected exit.
            // AssertUnwindSafe is sound: the captured state is never reused after this.
            let clean = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run(
                    handler_uffd,
                    mappings,
                    page_size,
                    backing,
                    prefetch_offsets,
                    recorder,
                    vmm_filter,
                    stats_for_thread,
                    shutdown_rx,
                    drain_rx,
                    precopy,
                    client,
                    fetch,
                )
            }))
            .unwrap_or_else(|_| {
                log::error!("uffd-internal: handler thread panicked");
                HandlerExit::Unexpected
            });
            handler_ended(clean, abort_on_handler_death);
        })
        .map_err(InternalUffdError::SpawnThread)?;

    Ok((
        guest_memory,
        uffd,
        Handler {
            shutdown_tx,
            drain_tx,
            stats,
            thread: Some(thread),
            warmer,
            hole_slots,
            inline,
        },
    ))
}

/// File-offset ranges, sorted and disjoint, whose restored contents may be non-zero:
/// every [`SKIP_ZERO_BLOCK`] holding a page the overlay provides or data in
/// `mapped`, the file that backs every other page. A page outside them is absent
/// from the overlay and a hole in `mapped`, so it reads as zero. A fragmented file
/// keeps its largest holes within the scan and range caps, so the restore's cost
/// stays bounded. None when the file is shorter than guest memory.
fn nonzero_ranges(
    mapped: &SnapshotMmap,
    total_mem: u64,
    present: Option<&PresenceBitmap>,
    page_size: usize,
) -> std::io::Result<Option<Vec<(u64, u64)>>> {
    let file = &mapped.file;
    // Past EOF the handler would fault on the mmap, not read zeros.
    if (mapped.size as u64) < total_mem {
        return Ok(None);
    }
    let mut blocks = vec![false; total_mem.div_ceil(SKIP_ZERO_BLOCK) as usize];
    let mut mark = |start: u64, end: u64| {
        for b in start / SKIP_ZERO_BLOCK..end.min(total_mem).div_ceil(SKIP_ZERO_BLOCK) {
            blocks[b as usize] = true;
        }
    };
    if let Some(p) = present {
        for (w, &word) in p.bits.iter().enumerate().filter(|(_, w)| **w != 0) {
            let first = (w * 64) as u64 + u64::from(word.trailing_zeros());
            let last = (w * 64 + 64) as u64 - u64::from(word.leading_zeros());
            mark(first * page_size as u64, last * page_size as u64);
        }
    }
    let mut extents = 0;
    let mut unscanned = None;
    // A break is the scan bound, recorded in `unscanned` below.
    let _ = crate::utils::sparse::try_for_each_data_extent(file, total_mem, |s, e| {
        extents += 1;
        if extents > SKIP_ZERO_MAX_EXTENTS {
            unscanned = Some(s);
            return ControlFlow::Break(());
        }
        mark(s, e);
        ControlFlow::Continue(())
    })?;
    if let Some(s) = unscanned {
        mark(s, total_mem);
    }
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (b, _) in blocks.iter().enumerate().filter(|(_, on)| **on) {
        let start = b as u64 * SKIP_ZERO_BLOCK;
        let end = (start + SKIP_ZERO_BLOCK).min(total_mem);
        if let Some(last) = ranges.last_mut() {
            if last.1 == start {
                last.1 = end;
                continue;
            }
        }
        ranges.push((start, end));
    }
    fill_smallest_holes(&mut ranges, SKIP_ZERO_MAX_RANGES);
    Ok(Some(ranges))
}

/// Merges `ranges` (sorted, disjoint) across their smallest gaps until at most `max`
/// remain, so the largest holes stay unregistered.
fn fill_smallest_holes(ranges: &mut Vec<(u64, u64)>, max: usize) {
    if ranges.len() <= max || max == 0 {
        return;
    }
    let mut gaps: Vec<(u64, usize)> = ranges
        .windows(2)
        .enumerate()
        .map(|(i, w)| (w[1].0 - w[0].1, i))
        .collect();
    // Largest gaps first; ties keep the lower offset, so the result is deterministic.
    let keep_n = max - 1;
    let by_size_desc = |a: &(u64, usize), b: &(u64, usize)| b.0.cmp(&a.0).then(a.1.cmp(&b.1));
    if keep_n > 0 {
        gaps.select_nth_unstable_by(keep_n - 1, by_size_desc);
    }
    let mut keep = vec![false; ranges.len() - 1];
    for &(_, i) in &gaps[..keep_n] {
        keep[i] = true;
    }
    let mut merged = Vec::with_capacity(max);
    merged.push(ranges[0]);
    for (i, &r) in ranges[1..].iter().enumerate() {
        if keep[i] {
            merged.push(r);
        } else if let Some(last) = merged.last_mut() {
            last.1 = r.1;
        }
    }
    *ranges = merged;
}

/// Registers the parts of each region inside `ranges` (file offsets), or every
/// region whole when there are none.
fn register_ranges(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    ranges: Option<&[(u64, u64)]>,
    wp: bool,
) -> Result<(), InternalUffdError> {
    let mode = RegisterMode::from_bits_retain(
        RegisterMode::MISSING.bits() | if wp { UFFDIO_REGISTER_MODE_WP } else { 0 },
    );
    for m in mappings {
        let (rs, re) = (m.offset, m.offset + m.size as u64);
        let whole = [(rs, re)];
        for &(s, e) in ranges.unwrap_or(&whole) {
            let (s, e) = (s.max(rs), e.min(re));
            if s < e {
                let addr = (m.base_host_virt_addr + (s - rs)) as *mut libc::c_void;
                uffd.register_with_mode(addr, (e - s) as usize, mode)
                    .map_err(InternalUffdError::Register)?;
            }
        }
    }
    Ok(())
}

/// File-offset ranges of the pages set in `plugged`, narrowed to `nonzero` when the
/// zero-hole scan produced ranges.
fn plugged_ranges(
    plugged: &PresenceBitmap,
    nonzero: Option<&[(u64, u64)]>,
    page_size: usize,
    npages: usize,
) -> Vec<(u64, u64)> {
    let runs = present_runs(plugged, page_size, npages)
        .into_iter()
        .map(|(s, len)| (s, s + len as u64));
    let Some(nonzero) = nonzero else {
        return runs.collect();
    };
    let mut ranges = Vec::new();
    for (s, e) in runs {
        let first = nonzero.partition_point(|&(_, ne)| ne <= s);
        for &(ns, ne) in nonzero[first..].iter().take_while(|&&(ns, _)| ns < e) {
            ranges.push((s.max(ns), e.min(ne)));
        }
    }
    ranges
}

/// The parts of `[0, total)` outside `ranges` (sorted, disjoint).
fn gaps(ranges: &[(u64, u64)], total: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = 0;
    for &(s, e) in ranges {
        if at < s {
            out.push((at, s));
        }
        at = at.max(e);
    }
    if at < total {
        out.push((at, total));
    }
    out
}

fn in_ranges(ranges: &[(u64, u64)], off: u64) -> bool {
    let i = ranges.partition_point(|&(_, e)| e <= off);
    ranges.get(i).is_some_and(|&(s, _)| s <= off)
}

/// Runs of pages the overlay provides, as (file offset, length) pairs.
fn present_runs(present: &PresenceBitmap, page_size: usize, npages: usize) -> Vec<(u64, usize)> {
    let mut runs = Vec::new();
    let mut i = 0;
    while i < npages {
        if i & 63 == 0 && present.bits.get(i >> 6) == Some(&0) {
            i += 64;
            continue;
        }
        if !present.is_set(i) {
            i += 1;
            continue;
        }
        let start = i;
        while i < npages && present.is_set(i) {
            i += if i & 63 == 0 && present.bits[i >> 6] == u64::MAX {
                64
            } else {
                1
            };
        }
        i = i.min(npages);
        runs.push(((start * page_size) as u64, (i - start) * page_size));
    }
    runs
}

/// Pre-copy as the fault handler runs it: chunks of the overlay the warmer has
/// already read into memory of its own, copied into guest memory only while no fault
/// is waiting. Copying on the handler thread keeps it ordered with REMOVE handling,
/// so no copy can land in a range the balloon is reclaiming.
struct Precopy {
    chunks: mpsc::Receiver<(u64, Vec<u8>)>,
    ready: EventFd,
    /// A chunk that yielded partway, as (its start, its data, where to resume).
    pending: Option<(u64, Vec<u8>, u64)>,
    copied: usize,
    skipped: usize,
    started: Instant,
    /// Held back while the recorder records; see [`Config::precopy_after_record`].
    after_record: bool,
}

/// What one pre-copy step did.
#[derive(Debug, PartialEq, Eq)]
enum PrecopyStep {
    /// Copied a chunk; more may be queued.
    Copied,
    /// Nothing queued yet; `ready` signals the next chunk.
    Idle,
    /// Finished or abandoned; drop the pre-copy.
    Done,
}

impl Precopy {
    fn step(
        &mut self,
        uffd: &Uffd,
        mappings: &[GuestRegionUffdMapping],
        page_size: usize,
        wp: bool,
        stats: &Stats,
    ) -> PrecopyStep {
        // Clear the signal before looking, so a chunk queued after this is signalled
        // again rather than missed.
        let _ = self.ready.read();
        let (start, data, from) = match self.pending.take() {
            Some(pending) => pending,
            None => match self.chunks.try_recv() {
                Ok((start, data)) => (start, data, start),
                Err(TryRecvError::Empty) => return PrecopyStep::Idle,
                Err(TryRecvError::Disconnected) => return self.finish(""),
            },
        };
        let rest = &data[(from - start) as usize..];
        match precopy(uffd, mappings, from, rest, page_size, wp, stats) {
            Some((copied, skipped, yielded_at)) => {
                self.copied += copied;
                self.skipped += skipped;
                if let Some(at) = yielded_at {
                    self.pending = Some((start, data, at));
                }
                PrecopyStep::Copied
            }
            None => self.finish(" (stopped)"),
        }
    }

    fn finish(&self, outcome: &str) -> PrecopyStep {
        log::info!(
            "uffd-precopy: copied {} pages, skipped {}, in {} ms{outcome}",
            self.copied,
            self.skipped,
            self.started.elapsed().as_millis(),
        );
        PrecopyStep::Done
    }
}

/// Starts the warmer thread on its own mapping of the overlay. Finding the runs is
/// left to it, as that scales with guest memory.
#[allow(clippy::type_complexity)]
fn start_warmer(
    overlay_path: &Path,
    base: Option<(&Path, Arc<PresenceBitmap>)>,
    copy: Arc<PresenceBitmap>,
    npages: usize,
    page_size: usize,
    cached_only: bool,
    local: Option<LocalChunks>,
    stats: Arc<Stats>,
    vmm_filter: Arc<BpfProgram>,
) -> std::io::Result<(Precopy, (Arc<AtomicBool>, thread::JoinHandle<()>))> {
    // Mapped here: the warmer's seccomp filter does not allow file-backed mmap.
    let (base, present) = match base {
        Some((path, present)) => (Some(mmap_snapshot(path)?), Some(present)),
        None => (None, None),
    };
    let source = Backing {
        overlay: mmap_snapshot(overlay_path)?,
        base,
        present,
        page_size,
        fault_around: 0,
        wp: false,
        local,
        read_ahead: None,
    };
    // Runs come from a bitmap sized to guest memory, not to these files, and setup
    // checks file sizes only for a layered restore: a shorter file would be read past
    // its end.
    let need = npages * page_size;
    let short = |m: &SnapshotMmap| m.size < need;
    if short(&source.overlay) || source.base.as_ref().is_some_and(short) {
        return Err(std::io::Error::other(format!(
            "memory file shorter than the {need} bytes of guest memory"
        )));
    }
    let ready = EventFd::new(EFD_NONBLOCK)?;
    let signal = ready.try_clone()?;
    let (tx, chunks) = mpsc::sync_channel(PRECOPY_LOOKAHEAD);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = Arc::clone(&stop);
    let thread = thread::Builder::new()
        .name("uffd-precopy".into())
        .spawn(move || {
            if let Err(e) = apply_filter(vmm_filter.as_slice()) {
                log::error!("uffd-precopy: failed to apply seccomp filter: {e:?}");
                return;
            }
            let runs = present_runs(&copy, page_size, npages);
            let cold = cached_only.then_some(&stats.precopy_cold_pages);
            warm(&source, &runs, &tx, &signal, &stop_for_thread, cold);
        })?;
    Ok((
        Precopy {
            chunks,
            ready,
            pending: None,
            copied: 0,
            skipped: 0,
            started: Instant::now(),
            after_record: false,
        },
        (stop, thread),
    ))
}

/// Reads `runs` of guest memory from `source` into buffers of at most
/// [`PRECOPY_CHUNK`], each from the one file holding all its pages, and hands each
/// to the fault handler. The handler copies from the buffer, not the file, so its
/// copies never wait on the disk even if the page cache is evicted meanwhile.
/// Touches only the file mappings, never guest memory. With `cold` set, hands over
/// only pages already in the page cache and counts the rest there, left to the
/// guest's faults. Stops on `stop` or once the handler drops its end of the queue.
fn warm(
    source: &Backing,
    runs: &[(u64, usize)],
    chunks: &mpsc::SyncSender<(u64, Vec<u8>)>,
    ready: &EventFd,
    stop: &AtomicBool,
    cold: Option<&AtomicU64>,
) {
    let ps = source.page_size as u64;
    let from_overlay = |off: u64| match (&source.base, &source.present) {
        (Some(_), Some(p)) => p.is_set((off / ps) as usize),
        _ => true,
    };
    for &(start, len) in runs {
        let end = start + len as u64;
        let mut off = start;
        while off < end {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            // A page not local yet is left to the guest's fault.
            if source.missing(off).is_some() {
                off += ps;
                continue;
            }
            let layer = from_overlay(off);
            let limit = end.min(off + PRECOPY_CHUNK as u64);
            let mut next = off + ps;
            while next < limit && from_overlay(next) == layer && source.missing(next).is_none() {
                next += ps;
            }
            let n = (next - off) as usize;
            let src = source.src_ptr(off);
            let parts = match cold {
                Some(cold) => {
                    let cached = cached_runs(src, n, source.page_size);
                    let kept: usize = cached.iter().map(|&(_, len)| len).sum();
                    cold.fetch_add(((n - kept) / source.page_size) as u64, Ordering::Relaxed);
                    cached
                }
                None => vec![(0, n)],
            };
            for (at, len) in parts {
                // SAFETY: `at + len <= n`, `off + n` is within a run and every page in it
                // comes from the file src_ptr picks for `off`; start_warmer checked both
                // files cover all guest memory.
                let data = unsafe { std::slice::from_raw_parts(src.add(at), len) };
                if chunks.send((off + at as u64, data.to_vec())).is_err() {
                    return;
                }
                let _ = ready.write(1);
            }
            off += n as u64;
        }
    }
}

/// The runs, as (byte offset, length), of the `len` bytes mapped at `addr` whose
/// `page_size` pages are wholly in the page cache. `mincore` reports per host page,
/// so a page counts only when every host page it overlaps is cached, whichever of
/// the two is larger. Empty if residency can't be read: nothing is taken cached that
/// isn't known to be.
fn cached_runs(addr: *const u8, len: usize, page_size: usize) -> Vec<(usize, usize)> {
    let host = crate::arch::host_page_size();
    let mut vec = vec![0u8; len.div_ceil(host)];
    // SAFETY: `addr` is a page-aligned address inside a file mapping covering `len`
    // bytes, and `vec` has a byte for each host page of it.
    if unsafe { libc::mincore(addr as *mut libc::c_void, len, vec.as_mut_ptr()) } != 0 {
        return Vec::new();
    }
    let cached = |pg: usize| {
        let (first, end) = (pg * page_size, ((pg + 1) * page_size).min(len));
        vec[first / host..end.div_ceil(host)]
            .iter()
            .all(|b| b & 1 == 1)
    };
    let pages = len.div_ceil(page_size);
    let mut runs = Vec::new();
    let mut i = 0;
    while i < pages {
        if !cached(i) {
            i += 1;
            continue;
        }
        let start = i;
        while i < pages && cached(i) {
            i += 1;
        }
        runs.push((
            start * page_size,
            ((i - start) * page_size).min(len - start * page_size),
        ));
    }
    runs
}

/// Copies one chunk of the overlay, `data` read from file offset `start`, into guest
/// memory, split at region boundaries. A page the guest already faulted in, or one in
/// a range the balloon unregistered, is skipped on its own so the rest of the chunk is
/// still copied. Returns (pages copied, pages skipped, the offset it yielded at if a
/// queued REMOVE stopped it), or None when a copy failed in a way that ends the
/// pre-copy. Placed pages are counted in `stats` as they land, so a stop doesn't
/// lose the ones before it.
fn precopy(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    start: u64,
    data: &[u8],
    page_size: usize,
    wp: bool,
    stats: &Stats,
) -> Option<(usize, usize, Option<u64>)> {
    let (mut copied, mut skipped) = (0, 0);
    // Copies before this offset go a page at a time; see the ENOENT arm.
    let mut single_until = 0u64;
    let end = start + data.len() as u64;
    let mut off = start;
    while off < end {
        let Some(r) = mappings
            .iter()
            .find(|r| off >= r.offset && off < r.offset + r.size as u64)
        else {
            break;
        };
        let mut n = (end.min(r.offset + r.size as u64) - off) as usize;
        if off < single_until {
            n = n.min(page_size);
        }
        let dst = (r.base_host_virt_addr + (off - r.offset)) as *mut libc::c_void;
        let src = data[(off - start) as usize..].as_ptr().cast::<libc::c_void>();
        // SAFETY: `src` is within `data` and `dst` within a region registered with this
        // UFFD, both for `n` bytes. Waking lets a vCPU already faulting on a copied page
        // resume.
        let res = unsafe { uffd_copy(uffd, src, dst, n, wp) };
        let step = match res {
            Ok(c) => {
                copied += c / page_size;
                stats
                    .precopy_pages
                    .fetch_add((c / page_size) as u64, Ordering::Relaxed);
                c.max(page_size)
            }
            // Stopped at a page the guest faulted in first; the next pass skips it.
            Err(CopyError::Partial(c)) if c > 0 && c < n => {
                copied += c / page_size;
                stats
                    .precopy_pages
                    .fetch_add((c / page_size) as u64, Ordering::Relaxed);
                c
            }
            // A queued REMOVE refuses every copy until the handler loop drains it, which
            // it cannot do while this chunk runs: yield, and resume here after.
            Err(CopyError::Partial(_)) => {
                return Some((copied, skipped, Some(off)));
            }
            // A range the balloon unregistered splits the mapping, and a copy across
            // the split fails whole: retry this chunk a page at a time.
            Err(CopyError::Failed(libc::ENOENT)) if n > page_size => {
                single_until = off + n as u64;
                0
            }
            Err(CopyError::Failed(libc::EEXIST | libc::ENOENT)) => {
                skipped += 1;
                page_size
            }
            Err(e) => {
                log::warn!("uffd-precopy: UFFDIO_COPY failed, stopping: {e:?}");
                return None;
            }
        };
        off += step as u64;
    }
    Some((copied, skipped, None))
}

struct SnapshotMmap {
    addr: *const u8,
    size: usize,
    // The mapped inode, so a hole scan reads the same file the mapping serves even
    // if the path is replaced after the mmap.
    file: std::fs::File,
}

// SAFETY: the mapping is read-only and owned exclusively by the handler thread; no
// concurrent mutation is possible across threads.
unsafe impl Send for SnapshotMmap {}

impl Drop for SnapshotMmap {
    fn drop(&mut self) {
        if !self.addr.is_null() && self.size > 0 {
            // SAFETY: `addr` and `size` are the exact arguments returned by `mmap()` in
            // `mmap_snapshot`, this is the only owner of the mapping, and no live pointer
            // into it survives past this `drop`.
            unsafe {
                libc::munmap(self.addr as *mut _, self.size);
            }
        }
    }
}

fn mmap_snapshot(path: &Path) -> std::io::Result<SnapshotMmap> {
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len() as usize;
    // MAP_POPULATE intentionally omitted so pages stay demand-paged from the file.
    // SAFETY: `file` is open and its fd is valid for the duration of the mmap call;
    // `size` is the file size in bytes; PROT_READ requires no special alignment of the
    // returned address.
    let addr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if addr == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    Ok(SnapshotMmap {
        addr: addr.cast(),
        size,
        file,
    })
}

/// One bit per guest page: set ⇒ the page is present in the overlay (diff) file,
/// clear ⇒ it must be served from the base. Built once at setup from the overlay's
/// allocated extents (see `scan_present_pages`).
#[derive(Debug)]
pub(crate) struct PresenceBitmap {
    pub(crate) bits: Vec<u64>,
}

impl PresenceBitmap {
    fn with_pages(n: usize) -> Self {
        Self {
            bits: vec![0u64; n.div_ceil(64)],
        }
    }
    fn set(&mut self, i: usize) {
        self.bits[i >> 6] |= 1u64 << (i & 63);
    }
    /// Clears every page not set in `other`.
    fn retain(&mut self, other: &PresenceBitmap) {
        for (word, other_word) in self.bits.iter_mut().zip(&other.bits) {
            *word &= other_word;
        }
    }
    fn is_set(&self, i: usize) -> bool {
        // Out-of-range ⇒ not present (fall through to base). `setup` already
        // guarantees the overlay covers all guest pages, so this is defense in
        // depth against a panic on the handler thread (which would hang the VM).
        let word = i >> 6;
        word < self.bits.len() && self.bits[word] & (1u64 << (i & 63)) != 0
    }
}

/// Validates the size and filesystem-granularity preconditions for a layered restore.
/// Both layers must cover all guest RAM; the page size must not exceed the host page
/// size (the overlay is dumped at host-page granularity); and, when presence will be
/// inferred by scanning extents (`scan_blksize` is `Some`), the filesystem's
/// allocation unit must be <= the page size so hole/data extents are page-granular.
/// A side-car-backed restore passes `None`: its presence bitmap is explicit and does
/// not depend on the extent map. Each violation would otherwise silently serve wrong
/// or zero pages, so it's a hard error. Pure (takes sizes, not files) so the reject
/// paths are unit-testable.
fn validate_layered(
    overlay_size: usize,
    base_size: usize,
    total_mem: u64,
    page_size: usize,
    host_page_size: usize,
    scan_blksize: Option<u64>,
) -> Result<(), InternalUffdError> {
    if (overlay_size as u64) < total_mem {
        return Err(InternalUffdError::LayeredInvalid(format!(
            "overlay is {overlay_size} bytes, smaller than guest RAM {total_mem}"
        )));
    }
    if (base_size as u64) < total_mem {
        return Err(InternalUffdError::LayeredInvalid(format!(
            "base is {base_size} bytes, smaller than guest RAM {total_mem}"
        )));
    }
    // dump_dirty writes dirtied pages at the host page size and the save stamps the
    // side-car with it, so layered restore requires exactly host-page granularity:
    // a huge-page guest (page_size > host) would leave a partially-dirty huge page
    // as host-page data+hole extents while presence marks the whole huge page, and
    // a sub-host page size (e.g. the default 4096 on a 16K/64K-page host) would
    // misindex the bitmap and misalign every UFFDIO_COPY.
    if page_size != host_page_size {
        return Err(InternalUffdError::LayeredInvalid(format!(
            "layered restore requires the host page size ({host_page_size}), but the \
             restore page size is {page_size}; huge-page overlays are unsupported"
        )));
    }
    // Scanned presence is page-granular only when the filesystem's allocation unit is
    // <= the page size (true on ext4 with 4K blocks). On a larger-granularity FS (e.g.
    // ZFS recordsize), SEEK_DATA over-reports clean pages as present and serves zeros.
    if let Some(blksize) = scan_blksize {
        if blksize > page_size as u64 {
            return Err(InternalUffdError::LayeredInvalid(format!(
                "overlay filesystem block size {blksize} > page size {page_size}; \
                 layered restore without a presence side-car needs page-granular holes"
            )));
        }
    }
    Ok(())
}

/// Scan `path`'s allocated extents via `SEEK_DATA`/`SEEK_HOLE` and mark every page
/// that overlaps real data. `dump_dirty` writes dirtied pages as real extents and
/// leaves clean pages as holes (no zero-skip), so a present extent == an overlay
/// page and a hole == "fall through to base".
pub(crate) fn scan_present_pages(path: &Path, page_size: usize) -> std::io::Result<PresenceBitmap> {
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    let npages = (size as usize).div_ceil(page_size);
    let mut pm = PresenceBitmap::with_pages(npages);
    crate::utils::sparse::for_each_data_extent(&file, size, |start, end| {
        let start_pg = start as usize / page_size;
        let end_pg = (end as usize).div_ceil(page_size).min(npages);
        for p in start_pg..end_pg {
            pm.set(p);
        }
    })?;
    Ok(pm)
}

/// Magic + format version prefix of the presence side-car. Bump the trailing
/// digit on any layout change; readers reject unknown prefixes outright.
///
/// The layout is deliberately a fixed hand-rolled format rather than the bitcode
/// encoding the vmstate side-car uses: this file is a cross-host durability
/// artifact that out-of-band tooling must be able to parse and regenerate, and
/// its encoding must not shift under a serialization-dependency upgrade.
const PRESENCE_MAGIC: [u8; 8] = *b"FCPRSNC1";
/// Side-car header: magic, page_size (u64 LE), npages (u64 LE). The bitmap words
/// follow, then a trailing CRC64 (LE) over everything before it.
const PRESENCE_HEADER_LEN: usize = 24;
/// Single-byte side-car content marking a memory file whose save could not
/// derive a presence bitmap (a diff merged into a pre-side-car overlay whose
/// extent scan can't be trusted). Distinct from the 0-byte torn-save sentinel so
/// a layered restore can name each cause precisely.
pub(crate) const PRESENCE_UNDERIVABLE: u8 = 0x55;

/// Path of the page-presence side-car for a given memory file path.
pub fn presence_sidecar_path(mem_path: &Path) -> PathBuf {
    let mut p = mem_path.as_os_str().to_owned();
    p.push(".presence");
    p.into()
}

/// Write `bytes` to `path` (create/truncate in place — `rename`/`unlink` are not
/// in the seccomp allowlist), fsync the file, then fsync the parent directory so
/// the dirent itself is durable. Without the directory fsync a crash can keep
/// the data but lose a newly created file's directory entry — for a presence
/// side-car that reads back as "no side-car" and silently re-enables extent
/// scanning of a torn merge.
pub fn write_file_durable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_file(path, bytes, true)
}

/// [`write_file_durable`], minus both fsyncs when `sync` is false: a snapshot taken with
/// `skip_fsync` leaves durability, directory entries included, to its caller.
pub(crate) fn write_file(path: &Path, bytes: &[u8], sync: bool) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)?;
    if !sync {
        return Ok(());
    }
    sync_all(&f)?;
    sync_parent_dir(path)
}

/// Fsync the directory holding `path`, so its creation or removal survives a crash.
pub(crate) fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    sync_all(&std::fs::File::open(dir)?)
}

/// `File::sync_all` for snapshot outputs; tests count the calls to prove `skip_fsync` skips them.
pub(crate) fn sync_all(f: &std::fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    SYNCS.with(|c| c.set(c.get() + 1));
    f.sync_all()
}

#[cfg(test)]
thread_local! {
    /// This thread's [`sync_all`] calls.
    pub(crate) static SYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl PresenceBitmap {
    /// Serialize as a presence side-car: magic, page size, page count, bitmap
    /// words, trailing CRC64. Kept as a pair with [`PresenceBitmap::decode`] so
    /// any layout change is a single-impl edit.
    fn encode(bits: &[u64], page_size: usize, npages: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PRESENCE_HEADER_LEN + bits.len() * 8 + 8);
        bytes.extend_from_slice(&PRESENCE_MAGIC);
        bytes.extend_from_slice(&(page_size as u64).to_le_bytes());
        bytes.extend_from_slice(&(npages as u64).to_le_bytes());
        for w in bits {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let crc = crc64::crc64(0, &bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes
    }

    /// Parse and validate a presence side-car produced by [`PresenceBitmap::encode`].
    /// Rejects wrong magic, page-size/page-count mismatches against the overlay,
    /// wrong total length, and CRC failures — a flipped word would otherwise
    /// silently mis-layer 64 pages.
    fn decode(
        bytes: &[u8],
        path: &Path,
        page_size: usize,
        expected_npages: usize,
    ) -> Result<PresenceBitmap, InternalUffdError> {
        let invalid = |msg: String| InternalUffdError::LayeredInvalid(msg);
        let words = expected_npages.div_ceil(64);
        let expected_len = PRESENCE_HEADER_LEN + words * 8 + 8;
        if bytes.len() < PRESENCE_HEADER_LEN + 8 || bytes[..8] != PRESENCE_MAGIC {
            return Err(invalid(format!(
                "presence side-car at {path:?} has an unrecognized header"
            )));
        }
        if bytes.len() != expected_len {
            return Err(invalid(format!(
                "presence side-car at {path:?} is {} bytes, expected {expected_len}",
                bytes.len()
            )));
        }
        let (payload, crc_bytes) = bytes.split_at(bytes.len() - 8);
        let stored_crc = u64::from_le_bytes(crc_bytes.try_into().unwrap());
        let computed_crc = crc64::crc64(0, payload);
        if stored_crc != computed_crc {
            return Err(invalid(format!(
                "presence side-car at {path:?} fails its checksum \
                 (stored {stored_crc:#x}, computed {computed_crc:#x})"
            )));
        }
        let u64_at = |off: usize| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        let (sc_page_size, sc_npages) = (u64_at(8), u64_at(16));
        if sc_page_size != page_size as u64 || sc_npages != expected_npages as u64 {
            return Err(invalid(format!(
                "presence side-car at {path:?} describes page size {sc_page_size} / \
                 {sc_npages} pages, but the overlay has page size {page_size} / \
                 {expected_npages} pages"
            )));
        }
        let mut pm = PresenceBitmap::with_pages(expected_npages);
        for (i, chunk) in payload[PRESENCE_HEADER_LEN..].chunks_exact(8).enumerate() {
            pm.bits[i] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        Ok(pm)
    }
}

/// Write `<mem_path>.presence`: an explicit page-presence bitmap for the memory
/// file. One set bit per file page whose content the memory file provides.
///
/// Persisting presence explicitly is the point of the side-car: a sparse diff's
/// extent map also encodes presence (written extent = dirty, hole = clean), but
/// file transfers don't reliably preserve extents — a copy that materializes
/// holes flips clean pages into "present, all zeros", and one that punches holes
/// through written zero pages flips dirtied-to-zero pages into "absent, read the
/// base". The bitmap survives any byte-preserving transfer.
pub fn write_presence_bitmap(
    mem_path: &Path,
    page_size: usize,
    npages: usize,
    bits: &[u64],
) -> std::io::Result<()> {
    write_presence_bitmap_sync(mem_path, page_size, npages, bits, true)
}

/// [`write_presence_bitmap`], fsynced only when `sync` (see [`write_file`]).
pub(crate) fn write_presence_bitmap_sync(
    mem_path: &Path,
    page_size: usize,
    npages: usize,
    bits: &[u64],
    sync: bool,
) -> std::io::Result<()> {
    if bits.len() != npages.div_ceil(64) {
        return Err(std::io::Error::other(format!(
            "presence bitmap has {} words, expected {} for {npages} pages",
            bits.len(),
            npages.div_ceil(64)
        )));
    }
    write_file(
        &presence_sidecar_path(mem_path),
        &PresenceBitmap::encode(bits, page_size, npages),
        sync,
    )
}

/// Path of the resident-pages side-car for a given memory file path.
pub fn resident_sidecar_path(mem_path: &Path) -> PathBuf {
    let mut p = mem_path.as_os_str().to_owned();
    p.push(".resident");
    p.into()
}

/// Write `<mem_path>.resident`: the file pages guest memory held at the snapshot,
/// in the presence side-car's format. A prefetch hint only, so it is not synced:
/// a torn write fails its checksum and the restore simply does not prefetch.
pub fn write_resident_bitmap(
    mem_path: &Path,
    page_size: usize,
    npages: usize,
    bits: &[u64],
) -> std::io::Result<()> {
    std::fs::write(
        resident_sidecar_path(mem_path),
        PresenceBitmap::encode(bits, page_size, npages),
    )
}

/// Empties `<mem_path>.resident` if there is one, so it can't outlive the snapshot it
/// describes; an empty side-car reads as no hint. Unlink is not in the seccomp
/// allowlist, hence the truncate.
pub fn clear_resident_sidecar(mem_path: &Path) {
    let path = resident_sidecar_path(mem_path);
    if std::fs::metadata(&path).is_ok() {
        let _ = std::fs::File::create(&path);
    }
}

/// `<snapshot>.resident` when it exists and describes this memory file, folded from
/// the host pages it records to the restore's `page_size` (a page is resident if any
/// host page in it was); anything else means no resident prefetch, never a failed
/// restore.
fn read_resident_sidecar(
    mem_path: &Path,
    page_size: usize,
    npages: usize,
) -> Option<PresenceBitmap> {
    let path = resident_sidecar_path(mem_path);
    let bytes = std::fs::read(&path).ok()?;
    let host = crate::arch::host_page_size();
    let per = (page_size / host).max(1);
    let recorded = PresenceBitmap::decode(&bytes, &path, page_size / per, npages * per)
        .inspect_err(|e| log::warn!("uffd-precopy: ignoring resident side-car: {e}"))
        .ok()?;
    if per == 1 {
        return Some(recorded);
    }
    let mut folded = PresenceBitmap::with_pages(npages);
    for page in (0..npages * per).filter(|&p| recorded.is_set(p)) {
        folded.set(page / per);
    }
    Some(folded)
}

/// Load `<overlay>.presence` if it exists. `Ok(None)` ⇒ no side-car (a pre-side-car
/// snapshot) and the caller falls back to scanning extents. A side-car that exists
/// but doesn't describe this overlay is a hard error, never a fallback: an empty
/// file is the sentinel for an interrupted save or a memory file with no derivable
/// presence (full snapshot, or a diff merged on a coarse-allocation filesystem),
/// and a page-size or page-count mismatch means the bitmap belongs to a different
/// memory file. Scanning extents in those cases would silently reintroduce
/// extent-inferred presence — the exact failure the side-car exists to prevent.
///
/// Known limit: validation is geometric only. A side-car from a *different
/// generation* of a same-sized overlay (e.g. a transfer replaced the overlay but
/// died before replacing the side-car) passes every check here and silently
/// resolves pages against the wrong bitmap. Nothing in the pair binds them
/// together, so the transfer layer must move the two files atomically
/// (temp names + rename) — a mismatched pair is undetectable at restore.
pub(crate) fn read_presence_sidecar(
    overlay_path: &Path,
    page_size: usize,
    expected_npages: usize,
) -> Result<Option<PresenceBitmap>, InternalUffdError> {
    let path = presence_sidecar_path(overlay_path);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(InternalUffdError::LayeredSetup(e)),
    };
    // "(torn snapshot save)" is a load-bearing marker: orchestrators match this
    // exact substring (shared with the vmstate side-car's torn error) to classify
    // the failure as data loss and re-snapshot, rather than as a permanent
    // precondition failure. Keep the wording in sync with persist.rs.
    if bytes.is_empty() {
        return Err(InternalUffdError::LayeredInvalid(format!(
            "presence side-car at {path:?} is empty (torn snapshot save)"
        )));
    }
    if bytes == [PRESENCE_UNDERIVABLE] {
        return Err(InternalUffdError::LayeredInvalid(format!(
            "presence side-car at {path:?} marks the memory file as un-layerable: its \
             save merged a diff without a prior side-car on a filesystem whose extent \
             scan cannot be trusted (see save-time warnings)"
        )));
    }
    PresenceBitmap::decode(&bytes, &path, page_size, expected_npages).map(Some)
}

/// The pages a memory file's presence side-car marks as provided by that file, for offline
/// tools that merge a diff onto its base: a present page may be a hole in the diff, and then
/// reads as zeros that must overwrite the base. `Ok(None)` when the file has no side-car.
pub fn present_pages(
    mem_path: &Path,
    page_size: usize,
) -> Result<Option<Vec<u64>>, InternalUffdError> {
    let len = std::fs::metadata(mem_path)
        .map_err(InternalUffdError::LayeredSetup)?
        .len();
    let npages = crate::utils::u64_to_usize(len.div_ceil(page_size as u64));
    Ok(read_presence_sidecar(mem_path, page_size, npages)?.map(|p| p.bits))
}

/// The memory backing a layered (or single-file) restore. `overlay` is the file
/// named by `Config::snapshot_path`; in layered mode `base` + `present` resolve
/// pages absent from the overlay to the template.
struct Backing {
    /// First, so its thread is joined before the mappings it advises are unmapped.
    read_ahead: Option<ReadAhead>,
    overlay: SnapshotMmap,
    base: Option<SnapshotMmap>,
    present: Option<Arc<PresenceBitmap>>,
    // Page size is fixed for the restore's lifetime; held here so src_ptr needn't be
    // passed it on every fault.
    page_size: usize,
    // Bytes of the aligned block a fault copies; 0 copies the faulting page alone.
    fault_around: usize,
    /// Copies map pages write-protected; see [`uffd_copy`].
    wp: bool,
    /// Which chunks of each layer are local; None when every file is.
    local: Option<LocalChunks>,
}

impl Backing {
    /// The chunk, as (layer, index), that must be fetched before the page at
    /// `file_offset` can be served; None when it is local.
    fn missing(&self, file_offset: u64) -> Option<ChunkKey> {
        let local = self.local.as_ref()?;
        let layer = match (&self.base, &self.present) {
            (Some(_), Some(p)) if !p.is_set((file_offset / self.page_size as u64) as usize) => 1,
            _ => 0,
        };
        let idx = file_offset / local.size;
        let bits = local.layers[layer as usize].as_ref()?;
        (!bits.is_set(idx)).then_some((layer, idx))
    }

    /// Source pointer for the page at `file_offset`: the overlay if the page is
    /// present there (or there is no base), else the base. The two layers are the
    /// same logical size, so `file_offset` is in bounds for whichever is chosen.
    fn src_ptr(&self, file_offset: u64) -> *const u8 {
        // setup() validates both mmaps cover all guest RAM and callers pass an in-region
        // offset; assert it so any future misuse outside setup is caught in debug builds.
        debug_assert!(
            (file_offset as usize) < self.overlay.size,
            "overlay offset out of bounds"
        );
        if let (Some(base), Some(present)) = (&self.base, &self.present) {
            debug_assert!((file_offset as usize) < base.size, "base offset out of bounds");
            let page_idx = (file_offset / self.page_size as u64) as usize;
            if !present.is_set(page_idx) {
                // SAFETY: file_offset < total guest mem size <= base mmap size.
                return unsafe { base.addr.add(file_offset as usize) };
            }
        }
        // SAFETY: file_offset < total guest mem size <= overlay mmap size.
        unsafe { self.overlay.addr.add(file_offset as usize) }
    }
}

/// Exit code used when an unexpected handler death aborts Firecracker (gated by
/// `Config::abort_on_handler_death`). 70 = EX_SOFTWARE (sysexits.h, "internal software
/// error") — chosen so the cause is recognizable in logs/process monitoring.
const UFFD_HANDLER_DEATH_EXIT_CODE: i32 = 70;

/// Exit code when a chunk the guest waits on can't be fetched within the hard
/// timeout (gated like [`UFFD_HANDLER_DEATH_EXIT_CODE`]).
pub const HYDRATE_FAILED_EXIT_CODE: i32 = 71;

/// How the handler loop ended. `Clean` is an intentional teardown (the orchestrator
/// signalled shutdown, or Firecracker unmapped the regions as the VM goes away).
/// `Unexpected` is any error path — the handler can no longer serve faults while the
/// guest may still need them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandlerExit {
    Clean,
    Unexpected,
    /// A chunk the guest needs could not be fetched in time.
    HydrateFailed,
}

/// After the handler ends: on an unexpected end, logs it and, with `abort`, exits
/// Firecracker with the matching code.
fn handler_ended(exit: HandlerExit, abort: bool) {
    let code = match exit {
        HandlerExit::Clean => return,
        HandlerExit::Unexpected => UFFD_HANDLER_DEATH_EXIT_CODE,
        HandlerExit::HydrateFailed => HYDRATE_FAILED_EXIT_CODE,
    };
    // Handler gone while the guest may still fault. Log always; abort only
    // when gated on, so the VM dies visibly instead of hanging silently.
    log::error!("uffd-internal: handler exited unexpectedly ({exit:?})");
    if abort {
        log::error!("uffd-internal: aborting Firecracker so the dead VM is surfaced, not frozen");
        std::process::exit(code);
    }
}

/// [`serve`], then, after a clean end only, joins the fetch workers and the read-ahead
/// thread and unmaps the memory files, in that order. After any other end, a fault
/// may stay unserved while a helper waits on a memory file's lock held by a write
/// that waits on that fault: joining would hang the exit, so they are leaked.
#[allow(clippy::too_many_arguments)]
fn run(
    uffd: Uffd,
    mappings: Vec<GuestRegionUffdMapping>,
    page_size: usize,
    backing: Backing,
    prefetch_offsets: Vec<u64>,
    recorder: Option<Recorder>,
    vmm_filter: Arc<BpfProgram>,
    stats: Arc<Stats>,
    shutdown_rx: mpsc::Receiver<()>,
    drain_rx: mpsc::Receiver<mpsc::SyncSender<()>>,
    precopy: Option<Precopy>,
    client: Option<ChunkClient>,
    fetch: Option<Fetcher>,
) -> HandlerExit {
    // A panic unwinds past this too, leaking them.
    let mut held = std::mem::ManuallyDrop::new((fetch, backing));
    let (fetcher, backing) = &mut *held;
    let exit = serve(
        uffd, mappings, page_size, backing, prefetch_offsets, recorder, vmm_filter, stats, shutdown_rx,
        drain_rx, precopy, client, fetcher,
    );
    if exit == HandlerExit::Clean {
        drop(std::mem::ManuallyDrop::into_inner(held));
    }
    exit
}

#[allow(clippy::too_many_arguments)]
fn serve(
    uffd: Uffd,
    mappings: Vec<GuestRegionUffdMapping>,
    page_size: usize,
    backing: &Backing,
    prefetch_offsets: Vec<u64>,
    mut recorder: Option<Recorder>,
    vmm_filter: Arc<BpfProgram>,
    stats: Arc<Stats>,
    shutdown_rx: mpsc::Receiver<()>,
    drain_rx: mpsc::Receiver<mpsc::SyncSender<()>>,
    mut precopy: Option<Precopy>,
    mut client: Option<ChunkClient>,
    fetcher: &mut Option<Fetcher>,
) -> HandlerExit {
    // Apply the same seccomp filter as the VMM thread before serving any events.
    if let Err(e) = apply_filter(vmm_filter.as_slice()) {
        log::error!("uffd-internal: failed to apply seccomp filter, exiting: {e:?}");
        return HandlerExit::Unexpected;
    }

    // Pagefault addresses that returned EAGAIN because a REMOVE event was queued ahead
    // of them; retried at the top of each iteration so the REMOVE drains first.
    let mut deferred: Vec<u64> = Vec::new();
    let mut prefetch_cursor = 0usize;
    let mut precopy_queued = false;
    let mut held_precopy = match &precopy {
        Some(p) if p.after_record && recorder.is_some() => precopy.take(),
        _ => None,
    };
    let pollfd = libc::pollfd {
        fd: uffd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    loop {
        if shutdown_rx.try_recv().is_ok() {
            // Drain anything the kernel has queued, then exit. The VM is paused before
            // snapshot save and before VM destroy, so no new faults arrive after this.
            // The recorder, when active, writes what it holds as it drops.
            drain_to_completion(
                &uffd,
                &mappings,
                backing,
                page_size,
                &mut deferred,
                recorder.as_mut(),
                &stats,
                fetcher.as_mut(),
            );
            return HandlerExit::Clean;
        }

        if let Ok(ack) = drain_rx.try_recv() {
            drain_to_completion(
                &uffd,
                &mappings,
                backing,
                page_size,
                &mut deferred,
                recorder.as_mut(),
                &stats,
                fetcher.as_mut(),
            );
            if let Some(p) = tick_recorder(&mut recorder, &mut held_precopy, Instant::now(), true) {
                (precopy, precopy_queued) = (Some(p), true);
            }
            let _ = ack.send(());
        }
        if let Some(p) = tick_recorder(&mut recorder, &mut held_precopy, Instant::now(), false) {
            (precopy, precopy_queued) = (Some(p), true);
        }

        // While prefetch entries or pre-copy chunks remain, poll non-blocking so the
        // loop can advance them when the kernel queue is empty. Incoming faults always
        // preempt both because each iteration re-enters `poll`. The warmer's signal
        // wakes the loop when its next chunk is ready, as the fetch workers' does when
        // a fetch lands; the timeout also wakes it for the next fetch deadline.
        let prefetch_ready = prefetch_cursor < prefetch_offsets.len()
            && fetcher.as_ref().is_none_or(Fetcher::can_prefetch);
        let mut poll_timeout = if prefetch_ready || precopy_queued { 0 } else { POLL_TIMEOUT_MS };
        if let Some(d) = fetcher.as_ref().and_then(|f| f.next_expiry(Instant::now())) {
            poll_timeout = poll_timeout.min(i32::try_from(d.as_millis()).unwrap_or(i32::MAX).saturating_add(1));
        }
        // Wake to flush lines still buffered, and soon enough to start a held-back
        // pre-copy once the recording's reader has taken the file.
        if let Some(r) = recorder.as_ref() {
            if !r.file.buffer().is_empty() {
                poll_timeout = poll_timeout.min(RECORD_FLUSH_INTERVAL.as_millis() as i32);
            } else if held_precopy.is_some() {
                poll_timeout = poll_timeout.min(RECORD_TAKEN_POLL_MS);
            }
        }

        // Ask for the chunks deferred faults wait on, before sleeping on the answer.
        if let Some(c) = client.as_mut() {
            let wanted = deferred
                .iter()
                .filter_map(|&a| file_offset(&mappings, page_size, a))
                .filter_map(|off| backing.missing(off))
                .collect();
            if let Err((layer, idx)) = c.sync(wanted, Instant::now()) {
                log::error!("uffd-internal: chunk {idx} of layer {layer} not fetched in time");
                return HandlerExit::HydrateFailed;
            }
        }

        let precopy_pollfd = libc::pollfd {
            fd: precopy.as_ref().map_or(-1, |p| p.ready.as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        };
        let chunk_pollfd = libc::pollfd {
            fd: client.as_ref().map_or(-1, ChunkClient::fd),
            events: libc::POLLIN,
            revents: 0,
        };
        let fetch_pollfd = libc::pollfd {
            fd: fetcher.as_ref().map_or(-1, |f| f.pool.ready.as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut pfds = [pollfd, precopy_pollfd, chunk_pollfd, fetch_pollfd];
        // SAFETY: pfds is an array on this stack frame; poll ignores a negative fd.
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, poll_timeout) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            log::error!("uffd-internal: poll failed: {err}");
            return HandlerExit::Unexpected;
        }
        if pfds[2].revents != 0 {
            if let (Some(c), Some(local)) = (client.as_mut(), backing.local.as_ref()) {
                c.receive(local);
            }
        }

        retry_deferred(
            &uffd,
            &mappings,
            backing,
            page_size,
            &mut deferred,
            recorder.as_mut(),
            &stats,
            fetcher.as_mut(),
        );
        if let Some(f) = fetcher.as_mut() {
            serve_landed(
                &uffd,
                &mappings,
                backing,
                page_size,
                f,
                pfds[3].revents != 0,
                &mut deferred,
                recorder.as_mut(),
                &stats,
            );
        }

        if pfds[0].revents == 0 {
            if let Some(p) = precopy.as_mut() {
                let started = Instant::now();
                let step = p.step(&uffd, &mappings, page_size, backing.wp, &stats);
                stats.precopy_ns.fetch_add(elapsed_ns(started), Ordering::Relaxed);
                match step {
                    PrecopyStep::Copied => {
                        precopy_queued = true;
                        continue;
                    }
                    PrecopyStep::Idle => precopy_queued = false,
                    PrecopyStep::Done => {
                        precopy = None;
                        precopy_queued = false;
                    }
                }
            }
            if prefetch_cursor < prefetch_offsets.len() {
                let started = Instant::now();
                match fetcher.as_mut() {
                    // The workers read ahead; each page is copied once it lands.
                    Some(f) => {
                        while prefetch_cursor < prefetch_offsets.len() && f.can_prefetch() {
                            let off = prefetch_offsets[prefetch_cursor];
                            if let Some(src) = prefetch_source(&mappings, backing, page_size, off) {
                                f.prefetch(off, src, page_size);
                            }
                            prefetch_cursor += 1;
                        }
                    }
                    None => {
                        prefetch_one(
                            &uffd,
                            &mappings,
                            backing,
                            page_size,
                            prefetch_offsets[prefetch_cursor],
                            &stats,
                        );
                        prefetch_cursor += 1;
                    }
                }
                stats.prefetch_ns.fetch_add(elapsed_ns(started), Ordering::Relaxed);
            }
            continue;
        }

        let mut events = 0;
        loop {
            match uffd.read_event() {
                Ok(Some(ev)) => {
                    events += 1;
                    handle_event(
                        &uffd,
                        &mappings,
                        backing,
                        page_size,
                        ev,
                        recorder.as_mut(),
                        &mut deferred,
                        &stats,
                        fetcher.as_mut(),
                    );
                    // A guest that keeps faulting keeps this loop going; an end this
                    // finds is kept for the outer loop to act on.
                    if let Some(r) = recorder.as_mut() {
                        let now = Instant::now();
                        if r.due(now) {
                            let _ = r.flush(now);
                        }
                    }
                }
                Ok(None) => break,
                Err(UffdCrateError::SystemError(e))
                    if std::io::Error::from(e).raw_os_error() == Some(libc::EAGAIN) =>
                {
                    break;
                }
                Err(UffdCrateError::SystemError(e))
                    if std::io::Error::from(e).raw_os_error() == Some(libc::EINVAL) =>
                {
                    // EINVAL on read means firecracker has already unmapped the registered
                    // memory regions; the VM is going away. Exit cleanly.
                    return HandlerExit::Clean;
                }
                Err(e) => {
                    log::error!("uffd-internal: read_event failed: {e:?}");
                    return HandlerExit::Unexpected;
                }
            }
        }
        stats.wake(events);
    }
}

#[allow(clippy::too_many_arguments)]
fn retry_deferred(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    deferred: &mut Vec<u64>,
    mut recorder: Option<&mut Recorder>,
    stats: &Stats,
    mut fetch: Option<&mut Fetcher>,
) {
    if deferred.is_empty() {
        return;
    }
    for addr in std::mem::take(deferred) {
        let outcome = serve_timed(uffd, mappings, backing, page_size, addr, stats, fetch.as_deref_mut());
        settle(outcome, addr, deferred, recorder.as_deref_mut(), mappings, page_size, stats);
    }
}

/// Counts a fault's outcome, records a served one, and keeps one that must wait in
/// `deferred` for a retry. A fault waiting on a fetch is held by the fetcher.
fn settle(
    outcome: ServeOutcome,
    addr: u64,
    deferred: &mut Vec<u64>,
    recorder: Option<&mut Recorder>,
    mappings: &[GuestRegionUffdMapping],
    page_size: usize,
    stats: &Stats,
) {
    match outcome {
        ServeOutcome::Served => {
            stats.faults_served.fetch_add(1, Ordering::Relaxed);
            record_fault(recorder, mappings, page_size, addr, stats);
        }
        ServeOutcome::Deferred => {
            stats.faults_deferred.fetch_add(1, Ordering::Relaxed);
            deferred.push(addr);
        }
        ServeOutcome::Waiting => deferred.push(addr),
        ServeOutcome::Fetching => {}
        ServeOutcome::Unregistered => {
            stats.faults_unregistered.fetch_add(1, Ordering::Relaxed);
        }
        ServeOutcome::FailedTransient => {
            stats.faults_failed_transient.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Serves the faults whose fetches landed (when `landed`, the workers' signal) or ran
/// past the deadline, inline now that their sources are cached, and copies the
/// access-log pages fetched.
#[allow(clippy::too_many_arguments)]
fn serve_landed(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    fetcher: &mut Fetcher,
    landed: bool,
    deferred: &mut Vec<u64>,
    mut recorder: Option<&mut Recorder>,
    stats: &Stats,
) {
    let (faults, prefetched) = if landed { fetcher.landed() } else { Default::default() };
    let expired = fetcher.expired(Instant::now());
    stats.fetch_expired.fetch_add(expired.len() as u64, Ordering::Relaxed);
    let waiters = faults
        .into_iter()
        .flat_map(|(waiters, queued)| {
            let ns = elapsed_ns(queued);
            stats.fetch_ns.fetch_add(ns, Ordering::Relaxed);
            stats.fetch_us.add(fault_bucket(ns));
            waiters
        })
        .chain(expired);
    for addr in waiters {
        let outcome = serve_timed(uffd, mappings, backing, page_size, addr, stats, None);
        settle(outcome, addr, deferred, recorder.as_deref_mut(), mappings, page_size, stats);
    }
    let started = Instant::now();
    for &off in &prefetched {
        prefetch_one(uffd, mappings, backing, page_size, off, stats);
    }
    if !prefetched.is_empty() {
        stats.prefetch_ns.fetch_add(elapsed_ns(started), Ordering::Relaxed);
    }
}

/// Drain every UFFD event the kernel currently has queued, retrying any deferred
/// entries until both the queue is empty and the deferred list has stopped shrinking.
/// Faults waiting on fetches, and those that arrive meanwhile, are served inline.
///
/// **Pre-condition: the caller must pause guest vCPUs before invoking this.** Without
/// that invariant a guest that keeps page-faulting will keep `read_event` returning new
/// events and this loop will never terminate. The two existing call sites (shutdown and
/// snapshot-save drain) both pair this function with an external pause.
#[allow(clippy::too_many_arguments)]
fn drain_to_completion(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    deferred: &mut Vec<u64>,
    mut recorder: Option<&mut Recorder>,
    stats: &Stats,
    fetch: Option<&mut Fetcher>,
) {
    if let Some(f) = fetch {
        deferred.extend(f.take_waiting());
    }
    loop {
        let prev_deferred = deferred.len();
        retry_deferred(
            uffd,
            mappings,
            backing,
            page_size,
            deferred,
            recorder.as_deref_mut(),
            stats,
            None,
        );

        let mut got_new = false;
        while let Ok(Some(ev)) = uffd.read_event() {
            handle_event(
                uffd,
                mappings,
                backing,
                page_size,
                ev,
                recorder.as_deref_mut(),
                deferred,
                stats,
                None,
            );
            got_new = true;
        }

        // Termination: stop only when both the kernel queue is empty (no new events)
        // and the deferred list has not shrunk (no retry progress was made). If either
        // condition fails, continue: a successful retry may have unblocked the kernel
        // queue, and a freshly-read REMOVE may have unblocked a deferred entry.
        if !got_new && deferred.len() >= prev_deferred {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_event(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    ev: Event,
    recorder: Option<&mut Recorder>,
    deferred: &mut Vec<u64>,
    stats: &Stats,
    fetch: Option<&mut Fetcher>,
) {
    match ev {
        Event::Pagefault { addr, .. } => {
            let addr = addr as u64;
            let outcome = serve_timed(uffd, mappings, backing, page_size, addr, stats, fetch);
            settle(outcome, addr, deferred, recorder, mappings, page_size, stats);
        }
        Event::Remove { start, end } => unregister_range(uffd, start, end, page_size),
        _ => {
            log::debug!("uffd-internal: unexpected event: {ev:?}");
        }
    }
}

/// [`serve_pagefault`], charging its time to `fault_ns`. With `fetch`, a fault whose
/// run is cold, or already being fetched, waits on a fetch instead.
fn serve_timed(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    addr: u64,
    stats: &Stats,
    fetch: Option<&mut Fetcher>,
) -> ServeOutcome {
    if file_offset(mappings, page_size, addr).is_some_and(|off| backing.missing(off).is_some()) {
        return ServeOutcome::Waiting;
    }
    let started = Instant::now();
    let sampled = stats.residency_tick.fetch_add(1, Ordering::Relaxed) % RESIDENCY_SAMPLE == 0;
    let mut hot = None;
    // While inline, nothing is handed to a thread that reads the memory files.
    let mut fetch = fetch.filter(|f| f.active());
    let ra = backing.read_ahead.as_ref().filter(|ra| ra.active());
    if let Some(run) = (sampled || fetch.is_some() || ra.is_some())
        .then(|| fault_run(mappings, backing, page_size, addr))
        .flatten()
    {
        if let Some(ra) = ra {
            if let Some((from, to)) = ra.fault(&run) {
                let (runs, end) = ahead_runs(mappings, backing, from, to);
                ra.asked(&run, end);
                stats.read_ahead_pages.fetch_add(read_ahead(backing, ra, &runs), Ordering::Relaxed);
            }
        }
        if let Some(f) = fetch.as_deref_mut() {
            if f.join(run.start, addr) {
                stats.faults_fetched.fetch_add(1, Ordering::Relaxed);
                return ServeOutcome::Fetching;
            }
        }
        let (src, len) = (run.src(backing, run.start), (run.end - run.start) as usize);
        hot = resident(src, len);
        if let (Some(f), Some(false)) = (fetch, hot) {
            if f.fetch(run.start, src, len, addr) {
                stats.fetches.fetch_add(1, Ordering::Relaxed);
                stats.faults_fetched.fetch_add(1, Ordering::Relaxed);
                return ServeOutcome::Fetching;
            }
            stats.fetch_full.fetch_add(1, Ordering::Relaxed);
        }
        if let (Some(ra), Some(false)) = (ra, hot) {
            // One read for the block; random advice would read it a page at a time.
            ra.queue(src, len);
        }
    }
    let outcome = match fault_around(uffd, mappings, backing, page_size, addr) {
        Some(extra) => {
            stats.fault_around_pages.fetch_add(extra, Ordering::Relaxed);
            ServeOutcome::Served
        }
        None => serve_pagefault(uffd, mappings, backing, page_size, addr),
    };
    stats.fault(elapsed_ns(started), hot);
    outcome
}

/// Record the page-aligned file offset corresponding to `addr` if a recorder is active.
/// Called only after `serve_pagefault` confirms the page is resident in guest memory.
fn record_fault(
    recorder: Option<&mut Recorder>,
    mappings: &[GuestRegionUffdMapping],
    page_size: usize,
    addr: u64,
    stats: &Stats,
) {
    let Some(rec) = recorder else { return };
    let page_addr = addr & !((page_size as u64) - 1);
    if let Some(region) = mappings.iter().find(|r| {
        page_addr >= r.base_host_virt_addr && page_addr < r.base_host_virt_addr + r.size as u64
    }) {
        let offset = region.offset + (page_addr - region.base_host_virt_addr);
        if rec.record(offset) {
            stats.recorded_offsets.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Source of the access-log page at file offset `offset`, or None when it lies
/// outside guest memory or its chunk is not local yet.
fn prefetch_source(
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    offset: u64,
) -> Option<*const u8> {
    mappings
        .iter()
        .find(|r| offset >= r.offset && offset < r.offset + r.size as u64)?;
    let off = offset & !(page_size as u64 - 1);
    backing.missing(off).is_none().then(|| backing.src_ptr(off))
}

/// Replay one entry of the recorded access trace. Outcomes are counted on `stats` so
/// EAGAIN bursts and unexpected errors are visible even though the prefetch path has no
/// caller to surface them to.
fn prefetch_one(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    offset: u64,
    stats: &Stats,
) {
    let region = match mappings
        .iter()
        .find(|r| offset >= r.offset && offset < r.offset + r.size as u64)
    {
        Some(r) => r,
        None => return,
    };
    let page_offset_in_region = (offset - region.offset) & !((page_size as u64) - 1);
    if backing.missing(region.offset + page_offset_in_region).is_some() {
        return;
    }
    let dst = (region.base_host_virt_addr + page_offset_in_region) as *mut libc::c_void;
    // Layered: resolve the page to the overlay or base. `region.offset +
    // page_offset_in_region` is bounded by the region's file extent.
    let src = backing.src_ptr(region.offset + page_offset_in_region) as *const libc::c_void;
    // SAFETY: same constraints as in `serve_pagefault` — src within snapshot mmap, dst
    // within a region registered with this UFFD.
    let res = unsafe { uffd_copy(uffd, src, dst, page_size, backing.wp) };
    match res {
        Ok(_) => {
            stats.prefetch_served.fetch_add(1, Ordering::Relaxed);
        }
        Err(CopyError::Partial(bytes))
            if bytes == 0 || bytes == (-libc::EAGAIN) as usize =>
        {
            // REMOVE event queued ahead; on-demand fault path will retry, prefetch
            // does not attempt to recover.
            stats.prefetch_eagain.fetch_add(1, Ordering::Relaxed);
        }
        Err(CopyError::Failed(libc::EEXIST)) => {
            // Guest already faulted this page in; expected race with on-demand path.
            stats.prefetch_eexist.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => {
            stats.prefetch_failed.fetch_add(1, Ordering::Relaxed);
            log::warn!("uffd-internal: prefetch UFFDIO_COPY failed: {e:?}");
        }
    }
}

/// Outcome of a single page-fault servicing attempt. Drives whether the caller defers,
/// records, or moves on.
#[derive(Debug, PartialEq, Eq)]
enum ServeOutcome {
    /// Page is now resident in guest memory (either freshly copied or already present).
    Served,
    /// `UFFDIO_COPY` returned EAGAIN because a REMOVE event is queued ahead; the caller
    /// should retry this address after draining subsequent events.
    Deferred,
    /// Servicing failed in an unexpected way (already logged); the page is not resident
    /// and there is no immediate path to fix it.
    FailedTransient,
    /// The page's chunk is not local yet; retried once the chunk server makes it so.
    Waiting,
    /// The page's range is no longer registered: a REMOVE unregistered it, which woke
    /// the fault.
    Unregistered,
    /// The page's source is being read into the page cache; served when it lands.
    Fetching,
}

fn serve_pagefault(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    addr: u64,
) -> ServeOutcome {
    let page_addr = addr & !((page_size as u64) - 1);
    let region = match mappings
        .iter()
        .find(|r| page_addr >= r.base_host_virt_addr && page_addr < r.base_host_virt_addr + r.size as u64)
    {
        Some(r) => r,
        None => {
            log::warn!("uffd-internal: page fault {page_addr:#x} outside known regions");
            return ServeOutcome::FailedTransient;
        }
    };
    let offset = page_addr - region.base_host_virt_addr;
    // Layered: resolve the page to the overlay or base. `region.offset + offset` is
    // bounded above by `region.size`, so it is in bounds for either mmap.
    let src = backing.src_ptr(region.offset + offset) as *const libc::c_void;
    let dst = page_addr as *mut libc::c_void;

    // SAFETY: `src` is within the snapshot mmap; `dst` is within a region registered with
    // this UFFD; both ranges are exactly `page_size` bytes long. Setting the wake bit
    // lets the faulting vCPU resume after the kernel installs the page.
    let res = unsafe { uffd_copy(uffd, src, dst, page_size, backing.wp) };
    match res {
        Ok(_) => ServeOutcome::Served,
        Err(CopyError::Partial(bytes))
            if bytes == 0 || bytes == (-libc::EAGAIN) as usize =>
        {
            ServeOutcome::Deferred
        }
        // A failed copy wakes nobody: wake the faulting thread so it retries
        // against the page now there, or the range now unregistered.
        Err(CopyError::Failed(libc::EEXIST)) => {
            wake_page(uffd, dst, page_size);
            ServeOutcome::Served
        }
        Err(CopyError::Failed(libc::ENOENT)) => {
            wake_page(uffd, dst, page_size);
            ServeOutcome::Unregistered
        }
        Err(e) => {
            log::error!("uffd-internal: UFFDIO_COPY failed at {page_addr:#x}: {e:?}");
            ServeOutcome::FailedTransient
        }
    }
}

/// The pages a fault at `addr` copies: guest addresses `[start, end)` around the
/// faulting page at `page`, all from one source file, contiguous there from `file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    start: u64,
    page: u64,
    end: u64,
    file: u64,
}

impl Run {
    /// Source pointer for the guest address `a` within the run.
    fn src(&self, backing: &Backing, a: u64) -> *const u8 {
        backing.src_ptr(self.file + (a - self.start))
    }
}

/// The block of `backing.fault_around` bytes (aligned in guest memory) holding the
/// page at `addr`, cut to its region and to the pages sharing the faulting page's
/// source, as a layered page comes from either file, and its local chunks; the page
/// alone without fault-around. None outside every region.
fn fault_run(
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    addr: u64,
) -> Option<Run> {
    let ps = page_size as u64;
    let page_addr = addr & !(ps - 1);
    let region = mappings.iter().find(|r| {
        page_addr >= r.base_host_virt_addr && page_addr < r.base_host_virt_addr + r.size as u64
    })?;
    let file_off = |a: u64| region.offset + (a - region.base_host_virt_addr);
    let block = backing.fault_around as u64;
    if block == 0 {
        return Some(Run { start: page_addr, page: page_addr, end: page_addr + ps, file: file_off(page_addr) });
    }
    let region_end = region.base_host_virt_addr + region.size as u64;
    let source = |a: u64| match &backing.present {
        Some(p) if backing.base.is_some() => p.is_set((file_off(a) / ps) as usize),
        _ => true,
    };
    let fault_source = source(page_addr);
    // Blocks align to guest memory offsets, as the zero-hole registration does, not
    // to host addresses, which mmap only page-aligns.
    let lo_addr = page_addr - (file_off(page_addr) & (block - 1));
    let lo = lo_addr.max(region.base_host_virt_addr);
    let hi = (lo_addr + block).min(region_end);
    let same = |a: u64| source(a) == fault_source && backing.missing(file_off(a)).is_none();
    let mut end = page_addr + ps;
    while end < hi && same(end) {
        end += ps;
    }
    let mut start = page_addr;
    while start > lo && same(start - ps) {
        start -= ps;
    }
    Some(Run { start, page: page_addr, end, file: file_off(start) })
}

/// Serves a fault by copying its [`fault_run`] instead of the page alone: from the
/// fault to the run's end first, so the faulting vCPU wakes on that copy, then the
/// run's start up to the fault. Returns the pages placed beside the faulting one once
/// that page has landed; None leaves the fault to [`serve_pagefault`], which handles
/// every refusal (a resident page, a queued REMOVE, an unregistered range).
fn fault_around(
    uffd: &Uffd,
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    page_size: usize,
    addr: u64,
) -> Option<u64> {
    if backing.fault_around == 0 {
        return None;
    }
    let run = fault_run(mappings, backing, page_size, addr)?;
    let ps = page_size as u64;
    // SAFETY (both copies): the sources lie in the file chosen for every page of the
    // run, contiguous there, and the destinations in a region registered with this
    // UFFD, each for the length given.
    let copy = |from: u64, to: u64| {
        let src = run.src(backing, from).cast::<libc::c_void>();
        let len = (to - from) as usize;
        match unsafe { uffd_copy(uffd, src, from as *mut libc::c_void, len, backing.wp) } {
            Ok(c) => Some(c as u64 / ps),
            Err(CopyError::Partial(c)) if c > 0 && c < len => Some(c as u64 / ps),
            Err(_) => None,
        }
    };
    let ahead = copy(run.page, run.end)?;
    if ahead == 0 {
        return None;
    }
    let behind = if run.start < run.page { copy(run.start, run.page).unwrap_or(0) } else { 0 };
    Some(ahead - 1 + behind)
}

/// Forward runs of faults tracked at once: about one per vCPU streaming.
const STREAMS: usize = 8;
/// Source runs read ahead per fault at most.
const MAX_AHEAD_RUNS: usize = 16;
/// Read-ahead requests queued for the read-ahead thread at most; past it one is dropped.
const ADVICE_QUEUE: usize = 256;

/// A range of a memory file's mapping to read into the page cache: (address, length).
type Advice = (usize, usize);

/// A forward run of faults: where it began, the guest address its next fault would
/// take, and how far ahead of it the sources have been asked for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Stream {
    start: u64,
    next: u64,
    frontier: u64,
}

/// Detects faults that each land just past the previous one's run, as a guest reading
/// memory in order makes, so their sources can be read ahead of the guest. The window
/// is as long as the run so far, up to `max`: a run that stops wastes at most its own
/// length. Lives on the handler thread, which only queues the reads: see [`advise`].
#[derive(Debug)]
struct ReadAhead {
    max: u64,
    streams: std::cell::RefCell<([Stream; STREAMS], usize)>,
    /// Dropped to end the thread.
    advice: Option<mpsc::SyncSender<Advice>>,
    thread: Option<thread::JoinHandle<()>>,
    /// Set while faults are served inline; see [`Handler::serve_inline`].
    inline: Arc<AtomicBool>,
}

impl Drop for ReadAhead {
    fn drop(&mut self) {
        self.advice = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl ReadAhead {
    /// A read-ahead whose requests arrive on the returned receiver.
    fn new(max: u64, inline: Arc<AtomicBool>) -> (Self, mpsc::Receiver<Advice>) {
        let (advice, rx) = mpsc::sync_channel(ADVICE_QUEUE);
        (Self { max, streams: Default::default(), advice: Some(advice), thread: None, inline }, rx)
    }

    /// A read-ahead with its thread running, confined by `filter`.
    fn start(max: u64, inline: Arc<AtomicBool>, filter: Arc<BpfProgram>) -> std::io::Result<Self> {
        let (mut ra, rx) = Self::new(max, inline);
        let thread = thread::Builder::new()
            .name("uffd-readahead".into())
            .spawn(move || {
                if let Err(e) = apply_filter(filter.as_slice()) {
                    log::error!("uffd-readahead: failed to apply seccomp filter, read-ahead stops: {e:?}");
                    return;
                }
                advise(&rx);
            })?;
        ra.thread = Some(thread);
        Ok(ra)
    }

    /// Whether read-ahead runs now: not while faults are served inline.
    fn active(&self) -> bool {
        !self.inline.load(Ordering::Relaxed)
    }

    /// Queues a read of `len` bytes of a file mapping at `addr` without waiting; false
    /// when the queue is full or the thread is gone.
    fn queue(&self, addr: *const u8, len: usize) -> bool {
        self.advice.as_ref().is_some_and(|a| a.try_send((addr as usize, len)).is_ok())
    }

    /// Notes the fault served by `run`; returns the guest addresses to read ahead, if any.
    fn fault(&self, run: &Run) -> Option<(u64, u64)> {
        let mut guard = self.streams.borrow_mut();
        let (streams, victim) = &mut *guard;
        let Some(s) = streams.iter_mut().find(|s| s.next == run.page) else {
            // A retried fault (deferred, or its fetch landed) already moved its stream on.
            if !streams.iter().any(|s| s.next == run.end) {
                streams[*victim] = Stream { start: run.start, next: run.end, frontier: run.end };
                *victim = (*victim + 1) % STREAMS;
            }
            return None;
        };
        s.next = run.end;
        s.frontier = s.frontier.max(run.end);
        // As long as the run so far, never past the cap: a run of a few pages cut by
        // layer changes inside a large block asks for a few pages.
        let window = (run.end - s.start).min(self.max);
        // Asked in batches of half a window, not a block per fault.
        if s.frontier - run.end > window / 2 {
            return None;
        }
        let from = s.frontier;
        s.frontier = run.end + window;
        Some((from, s.frontier))
    }

    /// Pulls the frontier of `run`'s stream back to `end` when fewer addresses than
    /// asked for were read, so the next batch starts there.
    fn asked(&self, run: &Run, end: u64) {
        if let Some(s) = self.streams.borrow_mut().0.iter_mut().find(|s| s.next == run.end) {
            s.frontier = s.frontier.min(end.max(run.end));
        }
    }
}

/// The sources of guest addresses `[from, to)` as (file, file offset, length) runs,
/// file 0 the overlay and 1 the base, cut at the end of the region, before the first
/// chunk not local yet, and after `MAX_AHEAD_RUNS` runs, so a fragmented layer map
/// costs the handler a bounded number of calls per fault. Also returns the guest
/// address the runs stop at when that cap cut them, else `to`.
fn ahead_runs(
    mappings: &[GuestRegionUffdMapping],
    backing: &Backing,
    from: u64,
    to: u64,
) -> (Vec<(u8, u64, u64)>, u64) {
    let Some(region) = mappings.iter().find(|r| {
        from >= r.base_host_virt_addr && from < r.base_host_virt_addr + r.size as u64
    }) else {
        return (Vec::new(), to);
    };
    let ps = backing.page_size as u64;
    let file = |a: u64| region.offset + (a - region.base_host_virt_addr);
    let guest_to = to;
    let to = file(to.min(region.base_host_virt_addr + region.size as u64));
    let layer = |off: u64| match &backing.present {
        Some(p) if backing.base.is_some() && !p.is_set((off / ps) as usize) => 1,
        _ => 0,
    };
    let mut runs: Vec<(u8, u64, u64)> = Vec::new();
    let mut off = file(from);
    while off < to && backing.missing(off).is_none() {
        let l = layer(off);
        match runs.last_mut() {
            Some((rl, o, len)) if *rl == l && *o + *len == off => *len += ps,
            _ => {
                if runs.len() == MAX_AHEAD_RUNS {
                    return (runs, region.base_host_virt_addr + (off - region.offset));
                }
                runs.push((l, off, ps));
            }
        }
        off += ps;
    }
    (runs, guest_to)
}

/// Runs on the read-ahead thread until the handler drops its [`ReadAhead`]: asks the
/// kernel to read each queued range. WILLNEED takes the file's I/O lock, which a
/// write into that file holds while it faults on guest memory, so a handler thread
/// asking itself could wait on the fault it is to serve.
fn advise(rx: &mpsc::Receiver<Advice>) {
    for (addr, len) in rx {
        // SAFETY: advice on a range of a file mapping; it only starts reads.
        unsafe { libc::madvise(addr as *mut libc::c_void, len, libc::MADV_WILLNEED) };
    }
}

/// Queues reads of `runs` (see [`ahead_runs`]) into the page cache; returns the pages
/// queued.
fn read_ahead(backing: &Backing, ra: &ReadAhead, runs: &[(u8, u64, u64)]) -> u64 {
    let mut pages = 0;
    for &(layer, off, len) in runs {
        let map = match (layer, &backing.base) {
            (1, Some(base)) => base,
            _ => &backing.overlay,
        };
        // Only a layered restore checks file sizes against guest memory: speculation
        // must not run past a shorter file's mapping.
        let len = len.min((map.size as u64).saturating_sub(off));
        if len == 0 {
            continue;
        }
        // SAFETY: `off` lies inside the file mapping.
        if ra.queue(unsafe { map.addr.add(off as usize) }, len as usize) {
            pages += len / backing.page_size as u64;
        }
    }
    pages
}

/// The guest-memory file offset of the page holding `addr`.
fn file_offset(mappings: &[GuestRegionUffdMapping], page_size: usize, addr: u64) -> Option<u64> {
    let page_addr = addr & !((page_size as u64) - 1);
    mappings
        .iter()
        .find(|r| page_addr >= r.base_host_virt_addr && page_addr < r.base_host_virt_addr + r.size as u64)
        .map(|r| r.offset + (page_addr - r.base_host_virt_addr))
}

/// A chunk of one memory file: (layer, index), layer 0 the overlay (or only file)
/// and 1 the base.
type ChunkKey = (u8, u64);

/// One bit per chunk, set once the chunk is local. Bits only ever get set, so a
/// reader that saw one set may read the chunk from then on.
#[derive(Debug)]
struct ChunkBits(Vec<AtomicU64>);

impl ChunkBits {
    fn is_set(&self, i: u64) -> bool {
        let w = (i >> 6) as usize;
        // Out of range reads as local: the file has no chunk there to fetch.
        self.0
            .get(w)
            .is_none_or(|w| w.load(Ordering::Acquire) & (1 << (i & 63)) != 0)
    }
    fn set(&self, i: u64) -> bool {
        match self.0.get((i >> 6) as usize) {
            Some(w) => {
                w.fetch_or(1 << (i & 63), Ordering::Release);
                true
            }
            None => false,
        }
    }
}

/// The chunk size and, per layer, which chunks are local (None: all of them).
#[derive(Clone, Debug)]
struct LocalChunks {
    size: u64,
    layers: [Option<Arc<ChunkBits>>; 2],
}

/// `<path>.local`: the chunks of a still-filling memory file that are local.
pub fn local_sidecar_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".local");
    PathBuf::from(p)
}

/// Reads `path`'s `.local` side-car: little-endian u64 words, one bit per chunk of
/// the `file_size`-byte file. None when there is none: the file is wholly local.
fn read_local_sidecar(
    path: &Path,
    file_size: usize,
    chunk_size: u64,
) -> Result<Option<Arc<ChunkBits>>, InternalUffdError> {
    let bytes = match std::fs::read(local_sidecar_path(path)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(InternalUffdError::ChunkServer(e)),
    };
    let words = (file_size as u64).div_ceil(chunk_size).div_ceil(64) as usize;
    if bytes.len() != words * 8 {
        return Err(InternalUffdError::ChunkServer(std::io::Error::other(format!(
            "{:?}: {} bytes, want {} for {file_size} bytes in {chunk_size}-byte chunks",
            local_sidecar_path(path),
            bytes.len(),
            words * 8
        ))));
    }
    Ok(Some(Arc::new(ChunkBits(
        bytes
            .chunks_exact(8)
            .map(|w| AtomicU64::new(u64::from_le_bytes(w.try_into().unwrap())))
            .collect(),
    ))))
}

/// Chunk-server messages are 16 bytes: op, layer, priority, 5 reserved, then the
/// little-endian chunk index. The handler sends `CHUNK_FETCH`; the server sends
/// `CHUNK_READY` once a chunk is local, asked for or not.
const CHUNK_MSG_LEN: usize = 16;
const CHUNK_FETCH: u8 = 1;
const CHUNK_READY: u8 = 2;
/// Fetch priorities: a guest fault, then the same fault past the soft timeout.
const PRIORITY_FAULT: u8 = 0;
const PRIORITY_URGENT: u8 = 1;
/// Least time between reconnects to a server that went away.
const RECONNECT_INTERVAL: Duration = Duration::from_millis(100);

fn chunk_msg(op: u8, (layer, idx): ChunkKey, priority: u8) -> [u8; CHUNK_MSG_LEN] {
    let mut m = [0u8; CHUNK_MSG_LEN];
    m[0] = op;
    m[1] = layer;
    m[2] = priority;
    m[8..].copy_from_slice(&idx.to_le_bytes());
    m
}

/// A chunk faults wait on: when they began waiting, and when it was last asked for.
#[derive(Debug)]
struct Wait {
    since: Instant,
    asked: Option<Instant>,
}

/// The handler's end of the chunk-server socket. Runs on the handler thread, so it
/// uses only syscalls the VMM's seccomp filter allows: AF_UNIX stream `socket` and
/// `connect`, and `sendto`/`recvfrom`, never blocking.
#[derive(Debug)]
struct ChunkClient {
    path: PathBuf,
    sock: Option<UnixStream>,
    connected_at: Instant,
    rbuf: Vec<u8>,
    soft: Duration,
    hard: Duration,
    waiting: HashMap<ChunkKey, Wait>,
}

/// `path` as a unix socket address and its length.
fn sockaddr_un(path: &Path) -> std::io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: an all-zero sockaddr_un is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

/// Connects without blocking: a unix-socket connect either completes at once or
/// fails, EAGAIN while the server's backlog is full, so a wedged server can never
/// hold the handler thread. Only syscalls the VMM's filter allows.
fn connect_nonblocking(path: &Path) -> std::io::Result<UnixStream> {
    // SAFETY: plain socket creation; the result is checked.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created and is owned by nothing else.
    let sock = unsafe { UnixStream::from_raw_fd(fd) };
    let mut on: libc::c_int = 1;
    // SAFETY: FIONBIO reads one c_int from the pointer given.
    if unsafe { libc::ioctl(fd, libc::FIONBIO, &mut on) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (addr, len) = sockaddr_un(path)?;
    // SAFETY: `addr` is a valid sockaddr_un of at least `len` bytes.
    let rc = unsafe { libc::connect(fd, (&raw const addr).cast(), len) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(sock)
}

impl ChunkClient {
    fn connect(cs: &ChunkServer) -> std::io::Result<Self> {
        Ok(Self {
            sock: Some(connect_nonblocking(&cs.socket_path)?),
            path: cs.socket_path.clone(),
            connected_at: Instant::now(),
            rbuf: Vec::new(),
            soft: cs.soft_timeout,
            hard: cs.hard_timeout,
            waiting: HashMap::new(),
        })
    }

    fn fd(&self) -> i32 {
        self.sock.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    /// Drops the connection; every waiting chunk is asked for again on reconnect.
    fn disconnect(&mut self, why: &str) {
        log::warn!("uffd-internal: chunk server connection lost: {why}");
        self.sock = None;
        self.rbuf.clear();
        self.waiting.values_mut().for_each(|w| w.asked = None);
    }

    /// Tracks the chunks faults wait on: asks for new ones, asks again as urgent for
    /// any unanswered past the soft timeout, and reconnects if the server went away.
    /// Err names a chunk waited on past the hard timeout.
    fn sync(&mut self, wanted: HashSet<ChunkKey>, now: Instant) -> Result<(), ChunkKey> {
        self.waiting.retain(|k, _| wanted.contains(k));
        for key in wanted {
            self.waiting.entry(key).or_insert(Wait { since: now, asked: None });
        }
        if let Some((&key, _)) = self
            .waiting
            .iter()
            .find(|(_, w)| now.duration_since(w.since) >= self.hard)
        {
            return Err(key);
        }
        if self.waiting.is_empty() {
            return Ok(());
        }
        if self.sock.is_none() && now.duration_since(self.connected_at) >= RECONNECT_INTERVAL {
            self.connected_at = now;
            match connect_nonblocking(&self.path) {
                Ok(s) => self.sock = Some(s),
                Err(e) => log::debug!("uffd-internal: chunk server reconnect: {e}"),
            }
        }
        let soft = self.soft;
        let due: Vec<(ChunkKey, u8)> = self
            .waiting
            .iter()
            .filter_map(|(&k, w)| match w.asked {
                None => Some((k, PRIORITY_FAULT)),
                Some(t) if now.duration_since(t) >= soft => Some((k, PRIORITY_URGENT)),
                Some(_) => None,
            })
            .collect();
        for (key, priority) in due {
            let Some(sock) = &self.sock else { break };
            let msg = chunk_msg(CHUNK_FETCH, key, priority);
            // SAFETY: `msg` is a live buffer of the length given.
            let n = unsafe {
                libc::send(
                    sock.as_raw_fd(),
                    msg.as_ptr().cast(),
                    msg.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            match n {
                n if n == CHUNK_MSG_LEN as isize => {
                    if let Some(w) = self.waiting.get_mut(&key) {
                        w.asked = Some(now);
                    }
                }
                // Full send buffer: asked again on the next pass.
                -1 if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock => {
                    break;
                }
                // A short send breaks framing, as does any other error.
                _ => {
                    self.disconnect("send failed");
                    break;
                }
            }
        }
        Ok(())
    }

    /// Reads every queued message and marks each ready chunk local, those read
    /// before the server went away included.
    fn receive(&mut self, local: &LocalChunks) {
        let mut buf = [0u8; 64 * CHUNK_MSG_LEN];
        let mut lost = None;
        while let Some(sock) = &self.sock {
            // SAFETY: `buf` is a live buffer of the length given.
            let n = unsafe {
                libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT)
            };
            match n {
                0 => lost = Some("closed by server".to_string()),
                n if n > 0 => {
                    self.rbuf.extend_from_slice(&buf[..n as usize]);
                    continue;
                }
                _ => match std::io::Error::last_os_error() {
                    e if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    e if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    e => lost = Some(e.to_string()),
                },
            }
            break;
        }
        let whole = self.rbuf.len() - self.rbuf.len() % CHUNK_MSG_LEN;
        for m in self.rbuf[..whole].chunks_exact(CHUNK_MSG_LEN) {
            let (op, layer) = (m[0], m[1]);
            let idx = u64::from_le_bytes(m[8..].try_into().unwrap());
            let bits = local.layers.get(layer as usize).and_then(Option::as_ref);
            if op != CHUNK_READY || !bits.is_some_and(|b| b.set(idx)) {
                // Nothing reads an unknown chunk; ignoring it is safe.
                if op == CHUNK_READY && bits.is_some() {
                    log::warn!("uffd-internal: chunk server sent unknown chunk {idx} of layer {layer}");
                }
                continue;
            }
            self.waiting.remove(&(layer, idx));
        }
        self.rbuf.drain(..whole);
        if let Some(why) = lost {
            self.disconnect(&why);
        }
    }
}

fn wake_page(uffd: &Uffd, page: *mut libc::c_void, page_size: usize) {
    if let Err(e) = uffd.wake(page, page_size) {
        log::debug!("uffd-internal: UFFDIO_WAKE at {page:?} failed: {e:?}");
    }
}

fn unregister_range(uffd: &Uffd, start: *mut libc::c_void, end: *mut libc::c_void, page_size: usize) {
    let start_usz = start as usize;
    let end_usz = end as usize;
    if end_usz <= start_usz {
        return;
    }
    if !start_usz.is_multiple_of(page_size) || !end_usz.is_multiple_of(page_size) {
        log::warn!(
            "uffd-internal: REMOVE range not page-aligned start={start_usz:#x} end={end_usz:#x}"
        );
        return;
    }
    let len = end_usz - start_usz;
    if let Err(e) = uffd.unregister(start, len) {
        log::warn!("uffd-internal: UFFDIO_UNREGISTER failed start={start:?} len={len}: {e:?}");
    }
}

/// Most pages a restore replaying a trace records: what a supervisor merges into that
/// trace, so recording stops costing anything once the guest is past its wake.
const RECORD_MISSES_MAX_PAGES: usize = 128 << 10;

/// Longest a recorded line waits in the recorder's buffer. Its reader takes the file
/// while Firecracker runs, as soon as the guest is awake.
const RECORD_FLUSH_INTERVAL: Duration = Duration::from_millis(1);

/// Longest a held-back pre-copy waits for the recording to end, should its reader
/// never take the file.
const RECORD_PRECOPY_WAIT: Duration = Duration::from_secs(30);

/// How often an idle handler holding back a pre-copy looks for the recording's end.
const RECORD_TAKEN_POLL_MS: i32 = 10;

/// Records each unique page-fault offset in first-touch order, a line each, up to
/// `max` offsets.
///
/// Lines are buffered and written whole, at most [`RECORD_FLUSH_INTERVAL`] late, so
/// recording costs no syscall per fault. A SIGKILL'd Firecracker loses at most that
/// much of the trace; [`load_prefetch_offsets`] and the supervisor's reader take any
/// prefix of it.
#[derive(Debug)]
struct Recorder {
    seen: HashSet<u64>,
    file: std::io::BufWriter<std::fs::File>,
    max: usize,
    stats: Arc<Stats>,
    flushed_at: Instant,
    started: Instant,
    /// Set once a flush finds the recording over, for the handler loop to end it.
    over: Option<RecordEnd>,
}

/// Why a recording ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordEnd {
    /// Its reader unlinked the file: whatever comes after is not read.
    Taken,
    /// It holds `max` offsets.
    Full,
    /// A held-back pre-copy waited [`RECORD_PRECOPY_WAIT`] for it to end.
    Waited,
}

/// Flushes the recorder when due (always with `force`) and ends the recording once it
/// is over, returning the pre-copy it held back, which may start now.
fn tick_recorder(
    recorder: &mut Option<Recorder>,
    held: &mut Option<Precopy>,
    now: Instant,
    force: bool,
) -> Option<Precopy> {
    let r = recorder.as_mut().filter(|r| force || r.over.is_some() || r.due(now))?;
    let waited = held.is_some() && now.duration_since(r.started) >= RECORD_PRECOPY_WAIT;
    let why = r.over.or_else(|| r.flush(now)).or(waited.then_some(RecordEnd::Waited))?;
    recorder.take()?.end(&why);
    let mut p = held.take()?;
    p.started = now;
    Some(p)
}

impl Recorder {
    fn create(path: &Path, max: usize, stats: Arc<Stats>) -> std::io::Result<Self> {
        let file = std::fs::File::create(path)?;
        stats.recording.store(true, Ordering::Relaxed);
        Ok(Self {
            seen: HashSet::new(),
            file: std::io::BufWriter::with_capacity(64 << 10, file),
            max,
            stats,
            flushed_at: Instant::now(),
            started: Instant::now(),
            over: None,
        })
    }

    /// Returns true when `offset` was newly inserted (and a line was appended), false
    /// when it was already present or the recorder is full.
    fn record(&mut self, offset: u64) -> bool {
        if self.seen.len() >= self.max || !self.seen.insert(offset) {
            return false;
        }
        let mut line = [0u8; 24];
        let mut rest = &mut line[..];
        let _ = writeln!(rest, "{offset}");
        let n = 24 - rest.len();
        // One write per line, so a flush the buffer forces leaves only whole lines.
        if self.file.buffer().len() + n > self.file.capacity() {
            self.stats.recorder_flushes.fetch_add(1, Ordering::Relaxed);
        }
        // Best-effort write: a failed append degrades prefetch coverage on the
        // next restore but is not a VM-correctness concern.
        let _ = self.file.write_all(&line[..n]);
        true
    }

    /// Whether a flush is due: lines wait, or it is time to look for the reader.
    fn due(&self, now: Instant) -> bool {
        now.duration_since(self.flushed_at) >= RECORD_FLUSH_INTERVAL
    }

    /// Writes out the buffered lines, then reports whether the recording is over. The
    /// supervisor reads the file once the guest is awake and unlinks it, which is
    /// when a held-back pre-copy (see [`Config::precopy_after_record`]) may start.
    fn flush(&mut self, now: Instant) -> Option<RecordEnd> {
        if !self.file.buffer().is_empty() {
            self.stats.recorder_flushes.fetch_add(1, Ordering::Relaxed);
            let _ = self.file.flush();
        }
        self.flushed_at = now;
        if self.seen.len() >= self.max {
            self.over = Some(RecordEnd::Full);
        } else {
            // SAFETY: an all-zero stat is valid, and fstat fills it for this open fd.
            // The raw syscall, as the seccomp filter allows fstat but not glibc's
            // fstatat or std's statx.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::syscall(libc::SYS_fstat, self.file.get_ref().as_raw_fd(), &mut st) };
            if rc == 0 && st.st_nlink == 0 {
                self.over = Some(RecordEnd::Taken);
            }
        }
        self.over
    }

    /// Ends the recording early, as its drop does at exit.
    fn end(self, why: &RecordEnd) {
        log::info!(
            "uffd-internal: recording ended ({why:?}) after {} ms at {} pages",
            self.started.elapsed().as_millis(),
            self.seen.len()
        );
    }
}

impl Drop for Recorder {
    /// Writes what is left and freezes the counters that describe the recording.
    fn drop(&mut self) {
        if !self.file.buffer().is_empty() {
            self.stats.recorder_flushes.fetch_add(1, Ordering::Relaxed);
            let _ = self.file.flush();
        }
        let st = &self.stats;
        st.fault_around_pages_recording
            .store(st.fault_around_pages.load(Ordering::Relaxed), Ordering::Relaxed);
        st.recording.store(false, Ordering::Relaxed);
    }
}

/// Parse an access log: one decimal u64 per line, blank lines and lines starting with
/// `#` skipped, misaligned offsets dropped with a warning. Returns the offsets in file
/// order so prefetch replays first-touch sequence.
fn load_prefetch_offsets(path: &Path, page_size: usize) -> Vec<u64> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            log::warn!("uffd-internal: cannot open access log {path:?}: {e}");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let page_mask = (page_size as u64) - 1;
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let off: u64 = match trimmed.parse() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if off & page_mask != 0 {
            log::warn!("uffd-internal: skipping misaligned access-log offset {off}");
            continue;
        }
        if seen.insert(off) {
            out.push(off);
        }
    }
    out
}

/// Build a [`Config`] from raw path references.
pub fn config_from_paths(
    snapshot_path: &Path,
    base_path: Option<&Path>,
    access_log_path: Option<&Path>,
    record_to: Option<&Path>,
    abort_on_handler_death: bool,
    eager_overlay: bool,
    skip_zero_holes: bool,
    fault_around_kib: u32,
    prefetch_resident: bool,
) -> Config {
    Config {
        snapshot_path: snapshot_path.to_path_buf(),
        base_path: base_path.map(Path::to_path_buf),
        access_log_path: access_log_path.map(Path::to_path_buf),
        record_to: record_to.map(Path::to_path_buf),
        abort_on_handler_death,
        eager_overlay,
        skip_zero_holes,
        fault_around_kib,
        prefetch_resident,
        transparent_huge_pages: false,
        hole_huge_pages: false,
        chunk_server: None,
        fault_fetch_workers: 0,
        stream_read_ahead_kib: 0,
        precopy_after_record: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_write_file_syncs_only_when_asked() {
        let dir = vmm_sys_util::tempdir::TempDir::new().unwrap();
        let path = dir.as_path().join("side");
        for (sync, syncs) in [(true, 2), (false, 0)] {
            let before = SYNCS.get();
            write_file(&path, b"abc", sync).unwrap();
            assert_eq!(SYNCS.get() - before, syncs);
            assert_eq!(std::fs::read(&path).unwrap(), b"abc");
        }
        // Skipping the sync never hides a failed write.
        write_file(Path::new("/dev/full"), b"abc", false).unwrap_err();
        write_file(&dir.as_path().join("missing/side"), b"abc", false).unwrap_err();
    }

    #[test]
    fn presence_bitmap_set_and_query() {
        let mut pm = PresenceBitmap::with_pages(130);
        for i in 0..130 {
            assert!(!pm.is_set(i));
        }
        pm.set(0);
        pm.set(65);
        pm.set(129);
        assert!(pm.is_set(0) && pm.is_set(65) && pm.is_set(129));
        assert!(!pm.is_set(1) && !pm.is_set(64) && !pm.is_set(128));
    }

    #[test]
    fn scan_present_pages_marks_data_pages_not_holes() {
        use std::io::{Seek, SeekFrom, Write};
        let ps = 4096usize;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.diff");
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len((4 * ps) as u64).unwrap(); // 4 pages, all holes
        // Real (non-zero) data into pages 0 and 2; leave 1 and 3 as holes — exactly
        // how dump_dirty lays out a diff (dirty = extent, clean = hole).
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&vec![1u8; ps]).unwrap();
        f.seek(SeekFrom::Start((2 * ps) as u64)).unwrap();
        f.write_all(&vec![2u8; ps]).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let pm = scan_present_pages(&path, ps).unwrap();
        assert!(pm.is_set(0), "page 0 has data");
        assert!(!pm.is_set(1), "page 1 is a hole → must fall through to base");
        assert!(pm.is_set(2), "page 2 has data");
        assert!(!pm.is_set(3), "page 3 is a hole → must fall through to base");
    }

    #[test]
    fn presence_sidecar_roundtrip_matches_scan() {
        use std::io::{Seek, SeekFrom, Write};
        let ps = 4096usize;
        let npages = 4usize;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.diff");
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len((npages * ps) as u64).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&vec![1u8; ps]).unwrap();
        f.seek(SeekFrom::Start((2 * ps) as u64)).unwrap();
        f.write_all(&vec![2u8; ps]).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let scanned = scan_present_pages(&path, ps).unwrap();
        write_presence_bitmap(&path, ps, npages, &scanned.bits).unwrap();
        let pm = read_presence_sidecar(&path, ps, npages).unwrap().unwrap();
        assert_eq!(pm.bits, scanned.bits);
        assert!(pm.is_set(0) && pm.is_set(2));
        assert!(!pm.is_set(1) && !pm.is_set(3));

        // Word-count mismatches are rejected at write time.
        assert!(write_presence_bitmap(&path, ps, npages, &[0u64; 2]).is_err());
    }

    #[test]
    fn presence_sidecar_missing_is_none_invalid_is_error() {
        let ps = 4096usize;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.diff");
        std::fs::write(&path, vec![1u8; 2 * ps]).unwrap();

        // No side-car ⇒ fall back to scanning (pre-side-car snapshots).
        assert!(read_presence_sidecar(&path, ps, 2).unwrap().is_none());

        // 0-byte side-car is the torn-save sentinel ⇒ hard error carrying the
        // exact "(torn snapshot save)" marker orchestrators classify on.
        std::fs::write(presence_sidecar_path(&path), []).unwrap();
        match read_presence_sidecar(&path, ps, 2) {
            Err(InternalUffdError::LayeredInvalid(msg)) => {
                assert!(msg.contains("(torn snapshot save)"), "message was: {msg}");
            }
            other => panic!("expected LayeredInvalid, got {other:?}"),
        }

        // The 1-byte marker means the save couldn't derive presence ⇒ a distinct
        // hard error that does NOT read as a torn save.
        std::fs::write(presence_sidecar_path(&path), [PRESENCE_UNDERIVABLE]).unwrap();
        match read_presence_sidecar(&path, ps, 2) {
            Err(InternalUffdError::LayeredInvalid(msg)) => {
                assert!(!msg.contains("(torn snapshot save)"), "message was: {msg}");
                assert!(msg.contains("un-layerable"), "message was: {msg}");
            }
            other => panic!("expected LayeredInvalid, got {other:?}"),
        }

        // A valid side-car for a *different* geometry ⇒ hard error, never a scan
        // fallback (the bitmap doesn't describe this overlay).
        let scanned = scan_present_pages(&path, ps).unwrap();
        write_presence_bitmap(&path, ps, 2, &scanned.bits).unwrap();
        assert!(read_presence_sidecar(&path, ps, 2).unwrap().is_some());
        assert!(matches!(
            read_presence_sidecar(&path, ps, 3),
            Err(InternalUffdError::LayeredInvalid(_))
        ));
        assert!(matches!(
            read_presence_sidecar(&path, 2 * ps, 1),
            Err(InternalUffdError::LayeredInvalid(_))
        ));

        // Garbage header ⇒ hard error.
        std::fs::write(presence_sidecar_path(&path), vec![0u8; 64]).unwrap();
        assert!(matches!(
            read_presence_sidecar(&path, ps, 2),
            Err(InternalUffdError::LayeredInvalid(_))
        ));

        // A single flipped bit anywhere in a valid side-car fails the checksum —
        // without it, one flipped word silently mis-layers 64 pages.
        let scanned = scan_present_pages(&path, ps).unwrap();
        write_presence_bitmap(&path, ps, 2, &scanned.bits).unwrap();
        let mut bytes = std::fs::read(presence_sidecar_path(&path)).unwrap();
        bytes[PRESENCE_HEADER_LEN] ^= 0x01;
        std::fs::write(presence_sidecar_path(&path), &bytes).unwrap();
        match read_presence_sidecar(&path, ps, 2) {
            Err(InternalUffdError::LayeredInvalid(msg)) => {
                assert!(msg.contains("checksum"), "message was: {msg}");
            }
            other => panic!("expected LayeredInvalid, got {other:?}"),
        }
    }

    #[test]
    fn presence_sidecar_survives_extent_rewrite() {
        use std::io::{Seek, SeekFrom, Write};
        let ps = 4096usize;
        let npages = 4usize;
        let dir = tempfile::tempdir().unwrap();

        // Base: every page 0xBB.
        let base_path = dir.path().join("mem.base");
        std::fs::write(&base_path, vec![0xBBu8; npages * ps]).unwrap();

        // Overlay as dump_dirty lays it out: page 1 dirtied to 0xAA, page 2 dirtied
        // to ZEROS (written extent — a freshly zeroed guest page), pages 0/3 clean holes.
        let ov_path = dir.path().join("mem.diff");
        let mut f = std::fs::File::create(&ov_path).unwrap();
        f.set_len((npages * ps) as u64).unwrap();
        f.seek(SeekFrom::Start(ps as u64)).unwrap();
        f.write_all(&vec![0xAAu8; ps]).unwrap();
        f.seek(SeekFrom::Start((2 * ps) as u64)).unwrap();
        f.write_all(&vec![0u8; ps]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        let scanned = scan_present_pages(&ov_path, ps).unwrap();
        write_presence_bitmap(&ov_path, ps, npages, &scanned.bits).unwrap();

        // Rewrite the overlay the way a zero-eliding transfer would: identical bytes,
        // but the written-zero page 2 becomes a hole. Byte-level verification (hashes)
        // cannot distinguish the two files.
        let mut f = std::fs::File::create(&ov_path).unwrap();
        f.set_len((npages * ps) as u64).unwrap();
        f.seek(SeekFrom::Start(ps as u64)).unwrap();
        f.write_all(&vec![0xAAu8; ps]).unwrap();
        f.sync_all().unwrap();
        drop(f);

        // The scan now mistakes page 2 for clean and would serve the base's stale
        // 0xBB where the guest wrote zeros — the corruption this side-car prevents.
        let scanned = scan_present_pages(&ov_path, ps).unwrap();
        assert!(!scanned.is_set(2), "extent rewrite made page 2 look clean");

        let pm = read_presence_sidecar(&ov_path, ps, npages).unwrap().unwrap();
        assert!(pm.is_set(1) && pm.is_set(2));
        assert!(!pm.is_set(0) && !pm.is_set(3));

        let backing = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: Some(mmap_snapshot(&base_path).unwrap()),
            present: Some(Arc::new(pm)),
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        let read = |pg: usize| -> u8 {
            let p = backing.src_ptr((pg * ps) as u64);
            // SAFETY: `p` points at a mapped, readable page of `ps` bytes.
            unsafe { *p }
        };
        assert_eq!(read(0), 0xBB, "clean page 0 from base");
        assert_eq!(read(1), 0xAA, "dirty page 1 from overlay");
        assert_eq!(read(2), 0x00, "dirtied-to-zero page 2 must stay overlay zeros");
        assert_eq!(read(3), 0xBB, "clean page 3 from base");
    }

    #[test]
    fn layered_src_ptr_serves_overlay_when_present_else_base() {
        use std::io::{Seek, SeekFrom, Write};
        let ps = 4096usize;
        let npages = 4usize;
        let dir = tempfile::tempdir().unwrap();

        // Base: a complete image, every page filled with 0xBB.
        let base_path = dir.path().join("mem.base");
        std::fs::write(&base_path, vec![0xBBu8; npages * ps]).unwrap();

        // Overlay: full-size sparse file with only page 1 written (0xAA); the rest are
        // holes — exactly the on-disk shape of a layered diff over the base above.
        let ov_path = dir.path().join("mem.diff");
        let mut f = std::fs::File::create(&ov_path).unwrap();
        f.set_len((npages * ps) as u64).unwrap();
        f.seek(SeekFrom::Start(ps as u64)).unwrap();
        f.write_all(&vec![0xAAu8; ps]).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let present = scan_present_pages(&ov_path, ps).unwrap();
        let backing = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: Some(mmap_snapshot(&base_path).unwrap()),
            present: Some(Arc::new(present)),
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };

        // The resolution that, if wrong, silently corrupts guest memory: a present page
        // must come from the overlay; a hole must fall through to the base (serving it
        // from the overlay would read it as a zero hole, not the base's real bytes).
        let read = |pg: usize| -> u8 {
            let p = backing.src_ptr((pg * ps) as u64);
            // SAFETY: `p` points at a mapped, readable page of `ps` bytes.
            unsafe { *p }
        };
        assert_eq!(read(0), 0xBB, "hole page 0 must come from base");
        assert_eq!(read(1), 0xAA, "present page 1 must come from overlay");
        assert_eq!(read(2), 0xBB, "hole page 2 must come from base");
        assert_eq!(read(3), 0xBB, "hole page 3 must come from base");
    }

    #[test]
    fn monolithic_src_ptr_always_serves_overlay() {
        let ps = 4096usize;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        std::fs::write(&path, vec![0x5Au8; 2 * ps]).unwrap();
        // No base/present ⇒ single-file (monolithic) restore: every page from overlay.
        // This is the backward-compat path — the layered loader is its superset.
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        for pg in 0..2 {
            let p = backing.src_ptr((pg * ps) as u64);
            // SAFETY: `p` points at a mapped, readable page of `ps` bytes.
            assert_eq!(unsafe { *p }, 0x5A);
        }
    }

    #[test]
    fn validate_layered_rejects_bad_preconditions() {
        let ps = 4096usize;
        let total = (4 * ps) as u64; // 4 pages of guest RAM
        let bad = |r: Result<(), InternalUffdError>| matches!(r, Err(InternalUffdError::LayeredInvalid(_)));

        // Happy path: both layers cover RAM, host-page granularity, small blocks.
        assert!(validate_layered(4 * ps, 4 * ps, total, ps, ps, Some(ps as u64)).is_ok());

        // Overlay too small.
        assert!(bad(validate_layered(2 * ps, 4 * ps, total, ps, ps, Some(ps as u64))));
        // Base too small.
        assert!(bad(validate_layered(4 * ps, 2 * ps, total, ps, ps, Some(ps as u64))));
        // Huge-page guest (page_size > host page size) — would serve clean sub-pages as zeros.
        assert!(bad(validate_layered(
            4 * ps,
            4 * ps,
            total,
            2 * 1024 * 1024,
            ps,
            Some(ps as u64)
        )));
        // Sub-host page size (e.g. default 4096 on a 16K-page host) — would misindex
        // the presence bitmap and misalign UFFDIO_COPY.
        assert!(bad(validate_layered(
            4 * ps,
            4 * ps,
            total,
            ps,
            4 * ps,
            Some(ps as u64)
        )));
        // Filesystem block size larger than the page — scanned holes wouldn't be
        // page-granular. With an explicit side-car (None) the same block size is fine.
        assert!(bad(validate_layered(4 * ps, 4 * ps, total, ps, ps, Some((ps * 16) as u64))));
        assert!(validate_layered(4 * ps, 4 * ps, total, ps, ps, None).is_ok());
    }

    #[test]
    fn serve_pagefault_copies_overlay_when_present_else_base() {
        use std::io::{Seek, SeekFrom, Write};
        let ps = 4096usize;
        let npages = 4usize;
        let total = npages * ps;

        // A user-mode-only uffd needs no privileges for self-registered anon memory, but
        // some kernels gate even that (vm.unprivileged_userfaultfd=0). Skip if unavailable
        // rather than fail spuriously — this still exercises the real copy path where it can.
        let uffd = match UffdBuilder::new().close_on_exec(true).user_mode_only(true).create() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping serve_pagefault test: userfaultfd unavailable: {e:?}");
                return;
            }
        };

        // "Guest memory": an anon region registered MISSING so the first touch faults.
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        uffd.register(mem, total).expect("register region");

        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("mem.base");
        std::fs::write(&base_path, vec![0xBBu8; total]).unwrap();
        let ov_path = dir.path().join("mem.diff");
        let mut f = std::fs::File::create(&ov_path).unwrap();
        f.set_len(total as u64).unwrap();
        f.seek(SeekFrom::Start(ps as u64)).unwrap(); // page 1 only
        f.write_all(&vec![0xAAu8; ps]).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let backing = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: Some(mmap_snapshot(&base_path).unwrap()),
            present: Some(Arc::new(scan_present_pages(&ov_path, ps).unwrap())),
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: total,
            offset: 0,
            page_size: ps,
            page_size_kib: ps,
        }];

        // Serve each page through the real UFFDIO_COPY path, then read the now-installed
        // guest page back: present page from the overlay (0xAA), holes from base (0xBB).
        for pg in 0..npages {
            let addr = mem as u64 + (pg * ps) as u64;
            assert_eq!(
                serve_pagefault(&uffd, &mappings, &backing, ps, addr),
                ServeOutcome::Served,
                "serve page {pg}"
            );
            // SAFETY: the page at `addr` was just installed by UFFDIO_COPY.
            let got = unsafe { *(addr as *const u8) };
            let want = if pg == 1 { 0xAA } else { 0xBB };
            assert_eq!(got, want, "page {pg}");
        }

        // SAFETY: unmap the region we mapped above.
        unsafe { libc::munmap(mem, total) };
    }

    #[test]
    fn fault_around_copies_the_block_cut_to_the_faulting_pages_source() {
        let ps = 4096usize;
        let npages = 16usize;
        let total = npages * ps;
        let uffd = match UffdBuilder::new().close_on_exec(true).user_mode_only(true).create() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping fault_around test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        uffd.register(mem, total).expect("register region");

        // Overlay holds pages 5 and 6; every other page comes from the base.
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("mem.base");
        std::fs::write(&base_path, vec![0xBBu8; total]).unwrap();
        let ov_path = dir.path().join("mem.diff");
        sparse_file(&ov_path, total as u64, &[(5 * ps as u64, 2 * ps, 0xAA)]);
        let backing = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: Some(mmap_snapshot(&base_path).unwrap()),
            present: Some(Arc::new(scan_present_pages(&ov_path, ps).unwrap())),
            page_size: ps,
            fault_around: 8 * ps,
            wp: false,
            local: None,
            read_ahead: None,
        };
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: total,
            offset: 0,
            page_size: ps,
            page_size_kib: ps,
        }];
        let at = |pg: usize| mem as u64 + (pg * ps) as u64;
        // SAFETY: only called on pages resident_pages reports installed.
        let byte = |pg: usize| unsafe { *(at(pg) as *const u8) };
        assert_eq!(
            serve_pagefault(&uffd, &mappings, &backing, ps, at(3)),
            ServeOutcome::Served
        );

        // A block wholly from the base lands in one copy.
        assert_eq!(fault_around(&uffd, &mappings, &backing, ps, at(10)), Some(7));
        // In the first block the run from page 2 stops at the resident page 3 and
        // before the overlay's page 5; the pages behind it land too.
        assert_eq!(fault_around(&uffd, &mappings, &backing, ps, at(2)), Some(2));
        // An overlay fault takes only the overlay's run.
        assert_eq!(fault_around(&uffd, &mappings, &backing, ps, at(5)), Some(1));
        // A resident faulting page is left to the single-page path.
        assert_eq!(fault_around(&uffd, &mappings, &backing, ps, at(3)), None);

        let mut want = vec![true; npages];
        want[4] = false;
        want[7] = false;
        assert_eq!(resident_pages(mem, npages), want);
        for pg in [0, 2, 8, 15] {
            assert_eq!(byte(pg), 0xBB, "page {pg}");
        }
        assert_eq!(byte(6), 0xAA);
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, total) };
    }

    #[test]
    fn setup_rejects_an_invalid_fault_around() {
        for kib in [4, 12, 4096] {
            let cfg = config_from_paths(Path::new("/nonexistent"), None, None, None, false, false, false, kib, false);
            let err = setup(
                cfg,
                &GuestMemoryState::default(),
                None,
                false,
                HugePageConfig::None,
                Arc::new(Vec::new()),
            )
            .unwrap_err();
            assert!(matches!(err, InternalUffdError::FaultAroundInvalid(k) if k == kib), "{kib}: {err}");
        }
    }

    /// A sparse file of `len` bytes with `fill` written at each `(offset, len)`.
    fn sparse_file(path: &Path, len: u64, data: &[(u64, usize, u8)]) {
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::create(path).unwrap();
        f.set_len(len).unwrap();
        for &(off, n, fill) in data {
            f.write_all_at(&vec![fill; n], off).unwrap();
        }
    }

    #[test]
    fn skip_zero_holes_serves_overlay_and_base_data_and_leaves_zero_blocks_to_the_kernel() {
        let ps = 4096usize;
        let block = SKIP_ZERO_BLOCK as usize;
        // Two regions of two blocks each, so registration must split at a region
        // boundary that is not file offset zero.
        let region = 2 * block;
        let total = 2 * region;
        let npages = total / ps;
        // Base data in blocks 0 and 3. Block 2 is a base hole holding one overlay
        // page, so it must stay registered. Block 1 is zero in both layers.
        let dir = tempfile::tempdir().unwrap();
        let ov_path = dir.path().join("mem.diff");
        let base_path = dir.path().join("mem.base");
        let ov_page = 2 * block / ps + 3;
        let base_data = [(ps as u64, ps, 0x11), ((3 * block + 5 * ps) as u64, ps, 0x33)];
        sparse_file(&base_path, total as u64, &base_data);
        sparse_file(&ov_path, total as u64, &[((ov_page * ps) as u64, ps, 0xAB)]);
        let mut pm = PresenceBitmap::with_pages(npages);
        pm.set(ov_page);
        let present = Arc::new(pm);

        let base_map = mmap_snapshot(&base_path).unwrap();
        let ranges = nonzero_ranges(&base_map, total as u64, Some(&present), ps)
            .unwrap()
            .expect("ranges within the caps");
        assert_eq!(ranges, vec![(0, block as u64), (2 * block as u64, total as u64)]);

        let uffd = match UffdBuilder::new()
            .close_on_exec(true)
            .non_blocking(true)
            .user_mode_only(true)
            .create()
        {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping handler test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        let mut regions = Vec::new();
        #[allow(deprecated)]
        let mappings: Vec<GuestRegionUffdMapping> = (0..2)
            .map(|i| {
                // SAFETY: standard anonymous mmap; checked against MAP_FAILED.
                let mem = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        region,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
                regions.push(mem);
                GuestRegionUffdMapping {
                    base_host_virt_addr: mem as u64,
                    size: region,
                    offset: (i * region) as u64,
                    page_size: ps,
                    page_size_kib: ps,
                }
            })
            .collect();

        register_ranges(&uffd, &mappings, Some(&ranges), false).unwrap();

        let backing = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: Some(mmap_snapshot(&base_path).unwrap()),
            present: Some(present),
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        // SAFETY: `uffd` is alive; the duplicate is owned only by the handler.
        let handler_uffd = unsafe { Uffd::from_raw_fd(libc::dup(uffd.as_raw_fd())) };
        let stats = Arc::new(Stats::default());
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let (_drain_tx, drain_rx) = mpsc::sync_channel(0);
        let handler = {
            let (mappings, stats) = (mappings.clone(), Arc::clone(&stats));
            thread::spawn(move || {
                run(
                    handler_uffd,
                    mappings,
                    ps,
                    backing,
                    Vec::new(),
                    None,
                    Arc::new(Vec::new()),
                    stats,
                    shutdown_rx,
                    drain_rx,
                    None,
                    None,
                    None,
                )
            })
        };

        let read = |off: usize| {
            let m = &mappings[off / region];
            // SAFETY: `off` lies within the mapped guest regions.
            unsafe { ptr::read_volatile((m.base_host_virt_addr as *const u8).add(off % region)) }
        };
        // (offset, expected byte, served by the handler)
        let cases = [
            (ps, 0x11, true),
            (block + 7 * ps, 0, false),
            (ov_page * ps, 0xAB, true),
            (2 * block + 9 * ps, 0, true),
            (3 * block + 5 * ps, 0x33, true),
        ];
        for (off, want, _) in cases {
            assert_eq!(read(off), want, "byte at offset {off:#x}");
        }
        shutdown_tx.send(()).unwrap();
        assert_eq!(handler.join().unwrap(), HandlerExit::Clean);
        // Read after the join: the copy wakes the reader before the counter moves.
        let served = cases.iter().filter(|c| c.2).count() as u64;
        assert_eq!(stats.snapshot().faults_served, served, "only registered pages fault");
        assert!(stats.snapshot().fault_ns > 0, "served faults are timed");
        for mem in regions {
            // SAFETY: unmap the regions mapped above.
            unsafe { libc::munmap(mem, region) };
        }
    }

    #[test]
    fn nonzero_ranges_keep_their_largest_holes_past_the_caps() {
        let ps = 4096u64;
        let block = SKIP_ZERO_BLOCK;
        let dir = tempfile::tempdir().unwrap();
        let ranges = |path: &Path, total: u64| {
            nonzero_ranges(&mmap_snapshot(path).unwrap(), total, None, ps as usize)
        };

        // Overlay pages in every other block need more ranges than the cap, and one
        // gap is wider than the rest: the cap is kept and the widest hole survives.
        let blocks = 2 * (SKIP_ZERO_MAX_RANGES as u64 + 10);
        let wide = 10;
        let spread = dir.path().join("spread");
        sparse_file(&spread, blocks * block, &[]);
        let pages = (blocks * block / ps) as usize;
        let mut present = PresenceBitmap { bits: vec![0; pages.div_ceil(64)] };
        for b in (0..blocks).step_by(2).filter(|b| !(wide..wide + 6).contains(b)) {
            let page = (b * block / ps) as usize;
            present.bits[page / 64] |= 1 << (page % 64);
        }
        let r = nonzero_ranges(&mmap_snapshot(&spread).unwrap(), blocks * block, Some(&present), ps as usize)
            .unwrap()
            .unwrap();
        assert_eq!(r.len(), SKIP_ZERO_MAX_RANGES);
        assert!(
            r.windows(2).any(|w| w[1].0 - w[0].1 >= 7 * block),
            "the widest hole stays unregistered"
        );
        assert!(r.windows(2).all(|w| w[0].1 < w[1].0), "ranges stay sorted and disjoint");

        // More extents than the scan bound: blocks before the bound keep their holes,
        // everything from the first unscanned extent on is treated as data.
        let extents = SKIP_ZERO_MAX_EXTENTS as u64 + 4;
        let frag = dir.path().join("frag");
        let len = 2 * extents * block;
        let data: Vec<_> = (0..extents).map(|i| (2 * i * block, ps as usize, 1u8)).collect();
        sparse_file(&frag, len, &data);
        let r = ranges(&frag, len).unwrap().unwrap();
        let tail_start = 2 * SKIP_ZERO_MAX_EXTENTS as u64 * block;
        assert_eq!(r.last(), Some(&(tail_start, len)), "the unscanned tail is registered");
        assert_eq!(r.len(), SKIP_ZERO_MAX_EXTENTS + 1, "scanned holes are kept");

        // A file shorter than guest memory cannot vouch for the pages past its end.
        let short = dir.path().join("short");
        sparse_file(&short, block, &[]);
        assert_eq!(ranges(&short, 2 * block).unwrap(), None);
    }

    #[test]
    fn gaps_complement_the_ranges() {
        assert_eq!(gaps(&[(2, 4), (6, 10)], 12), vec![(0, 2), (4, 6), (10, 12)]);
        assert_eq!(gaps(&[(0, 12)], 12), vec![]);
    }

    #[test]
    fn fill_smallest_holes_keeps_the_widest_gaps() {
        let mut r = vec![(0, 10), (12, 20), (40, 50), (51, 60), (100, 110)];
        fill_smallest_holes(&mut r, 3);
        assert_eq!(r, vec![(0, 20), (40, 60), (100, 110)]);
        let mut one = vec![(0, 1), (5, 6)];
        fill_smallest_holes(&mut one, 1);
        assert_eq!(one, vec![(0, 6)]);
    }

    #[test]
    fn unplugged_pages_are_neither_registered_nor_precopied() {
        let ps = 4096usize;
        let p = |n: u64| n * ps as u64;
        let npages = 256;
        // Pages 64..192 are unplugged.
        let plugged = PresenceBitmap {
            bits: vec![u64::MAX, 0, 0, u64::MAX],
        };

        let mut present = PresenceBitmap {
            bits: vec![1, 1 << 5, 0, 1 << 63],
        };
        present.retain(&plugged);
        assert_eq!(
            present_runs(&present, ps, npages),
            vec![(0, ps), (p(255), ps)]
        );

        assert_eq!(
            plugged_ranges(&plugged, None, ps, npages),
            vec![(0, p(64)), (p(192), p(256))]
        );
        let ranges = plugged_ranges(
            &plugged,
            Some(&[(p(1), p(200)), (p(250), p(256))]),
            ps,
            npages,
        );
        assert_eq!(
            ranges,
            vec![(p(1), p(64)), (p(192), p(200)), (p(250), p(256))]
        );

        // setup() drops prefetch offsets outside the registered ranges.
        let mut prefetch = vec![p(2), p(70), p(195)];
        prefetch.retain(|&off| in_ranges(&ranges, off));
        assert_eq!(prefetch, vec![p(2), p(195)]);
    }

    #[test]
    fn present_runs_merges_adjacent_pages_across_words_and_stops_at_npages() {
        let mut pm = PresenceBitmap::with_pages(256);
        for pg in [1, 2, 3, 5, 200, 250] {
            pm.set(pg);
        }
        for pg in 60..=130 {
            pm.set(pg);
        }
        // Page 250 is past npages; word 3 is empty and skipped whole.
        let ps = 4096usize;
        assert_eq!(
            present_runs(&pm, ps, 201),
            vec![
                (ps as u64, 3 * ps),
                (5 * ps as u64, ps),
                (60 * ps as u64, 71 * ps),
                (200 * ps as u64, ps),
            ]
        );
        assert!(present_runs(&PresenceBitmap::with_pages(256), ps, 256).is_empty());
        // Whole words of presence are taken at once, still stopping at npages.
        let full = PresenceBitmap {
            bits: vec![u64::MAX; 4],
        };
        assert_eq!(present_runs(&full, ps, 201), vec![(0, 201 * ps)]);
    }

    #[test]
    fn precopy_splits_a_chunk_at_region_boundaries() {
        use std::io::Write;
        let ps = 4096usize;
        let region_pages = 384usize;
        let region_len = region_pages * ps;

        let uffd = match UffdBuilder::new().close_on_exec(true).user_mode_only(true).create() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping precopy test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        // Two separate guest regions, so file offsets and host addresses diverge
        // at the boundary.
        let regions: Vec<*mut libc::c_void> = (0..2)
            .map(|_| {
                // SAFETY: standard anonymous mmap; checked against MAP_FAILED.
                let mem = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        region_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
                uffd.register(mem, region_len).expect("register region");
                mem
            })
            .collect();
        #[allow(deprecated)]
        let mappings: Vec<GuestRegionUffdMapping> = regions
            .iter()
            .enumerate()
            .map(|(i, &mem)| GuestRegionUffdMapping {
                base_host_virt_addr: mem as u64,
                size: region_len,
                offset: (i * region_len) as u64,
                page_size: ps,
                page_size_kib: ps,
            })
            .collect();

        // Every page of the overlay carries its own index, so a page copied to the
        // wrong place is caught.
        let dir = tempfile::tempdir().unwrap();
        let ov_path = dir.path().join("mem.diff");
        let mut f = std::fs::File::create(&ov_path).unwrap();
        for pg in 0..2 * region_pages {
            f.write_all(&vec![(pg % 251) as u8; ps]).unwrap();
        }
        f.sync_all().unwrap();
        drop(f);

        let (first, last) = (100usize, 700usize);
        let overlay = std::fs::read(&ov_path).unwrap();
        let chunk = &overlay[first * ps..last * ps];
        assert_eq!(
            precopy(&uffd, &mappings, (first * ps) as u64, chunk, ps, false, &Stats::default()),
            Some((last - first, 0, None))
        );

        for (i, &mem) in regions.iter().enumerate() {
            for (j, r) in resident_pages(mem, region_pages).into_iter().enumerate() {
                let pg = i * region_pages + j;
                assert_eq!(r, (first..last).contains(&pg), "residency of page {pg}");
                if (first..last).contains(&pg) {
                    // SAFETY: the page is resident, installed by UFFDIO_COPY above.
                    let got = unsafe { *mem.cast::<u8>().add(j * ps) };
                    assert_eq!(got, (pg % 251) as u8, "contents of page {pg}");
                }
            }
        }
        for mem in regions {
            // SAFETY: unmap the regions mapped above.
            unsafe { libc::munmap(mem, region_len) };
        }
    }

    fn resident_pages(mem: *mut libc::c_void, npages: usize) -> Vec<bool> {
        let mut resident = vec![0u8; npages];
        // SAFETY: `mem` is page-aligned and `resident` has one byte per page.
        let rc = unsafe { libc::mincore(mem, npages * 4096, resident.as_mut_ptr()) };
        assert_eq!(rc, 0);
        resident.iter().map(|b| b & 1 == 1).collect()
    }

    #[test]
    fn handler_precopies_the_overlay_between_faults_and_shuts_down_cleanly() {
        let ps = 4096usize;
        let npages = 3 * PRECOPY_CHUNK / ps + 5;
        let total = npages * ps;
        let uffd = match UffdBuilder::new()
            .close_on_exec(true)
            .non_blocking(true)
            .user_mode_only(true)
            .create()
        {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping handler test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        uffd.register(mem, total).expect("register region");
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: total,
            offset: 0,
            page_size: ps,
            page_size_kib: ps,
        }];

        // Every overlay page is present and carries its own index; the base is zeros.
        let dir = tempfile::tempdir().unwrap();
        let ov_path = dir.path().join("mem.diff");
        let base_path = dir.path().join("mem.base");
        let overlay: Vec<u8> = (0..npages).flat_map(|pg| vec![(pg % 251) as u8; ps]).collect();
        std::fs::write(&ov_path, overlay).unwrap();
        std::fs::write(&base_path, vec![0u8; total]).unwrap();
        let mut pm = PresenceBitmap::with_pages(npages);
        (0..npages).for_each(|pg| pm.set(pg));
        let present = Arc::new(pm);
        let backing = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: Some(mmap_snapshot(&base_path).unwrap()),
            present: Some(Arc::clone(&present)),
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };

        let filter: Arc<BpfProgram> = Arc::new(Vec::new());
        let (precopy, (stop, warmer)) =
            start_warmer(&ov_path, None, present, npages, ps, false, None, Arc::default(), Arc::clone(&filter)).unwrap();
        // SAFETY: `uffd` is alive; the duplicate is owned only by the handler.
        let handler_uffd = unsafe { Uffd::from_raw_fd(libc::dup(uffd.as_raw_fd())) };
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let (_drain_tx, drain_rx) = mpsc::sync_channel(0);
        let handler = thread::spawn(move || {
            run(
                handler_uffd,
                mappings,
                ps,
                backing,
                Vec::new(),
                None,
                filter,
                Arc::new(Stats::default()),
                shutdown_rx,
                drain_rx,
                Some(precopy),
                None,
                None,
            )
        });

        // A fault while the pre-copy runs is still served.
        let last = npages - 1;
        // SAFETY: the page lies within the registered region; the handler serves it.
        let got = unsafe { ptr::read_volatile(mem.cast::<u8>().add(last * ps)) };
        assert_eq!(got, (last % 251) as u8);

        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while resident_pages(mem, npages).contains(&false) {
            assert!(Instant::now() < deadline, "pre-copy did not finish");
            thread::sleep(std::time::Duration::from_millis(5));
        }
        for pg in 0..npages {
            // SAFETY: every page is resident now.
            let got = unsafe { *mem.cast::<u8>().add(pg * ps) };
            assert_eq!(got, (pg % 251) as u8, "contents of page {pg}");
        }

        stop.store(true, Ordering::Relaxed);
        shutdown_tx.send(()).unwrap();
        assert_eq!(handler.join().unwrap(), HandlerExit::Clean);
        warmer.join().unwrap();
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, total) };
    }

    /// A chunk server on a temp socket, plus the local bits of a one-file restore
    /// of `nchunks` chunks of `chunk` bytes with `missing` clear.
    fn chunk_fixture(
        dir: &Path,
        chunk: u64,
        nchunks: u64,
        missing: &[u64],
        soft: Duration,
        hard: Duration,
    ) -> (std::os::unix::net::UnixListener, ChunkClient, LocalChunks) {
        let sock = dir.join("chunks.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let cs = ChunkServer {
            socket_path: sock,
            chunk_size: chunk,
            soft_timeout: soft,
            hard_timeout: hard,
        };
        let client = ChunkClient::connect(&cs).unwrap();
        let bits = ChunkBits((0..nchunks.div_ceil(64)).map(|_| AtomicU64::new(u64::MAX)).collect());
        for &i in missing {
            bits.0[(i >> 6) as usize].fetch_and(!(1 << (i & 63)), Ordering::Relaxed);
        }
        let local = LocalChunks {
            size: chunk,
            layers: [Some(Arc::new(bits)), None],
        };
        (listener, client, local)
    }

    fn read_msg(s: &mut UnixStream) -> [u8; CHUNK_MSG_LEN] {
        use std::io::Read;
        let mut m = [0u8; CHUNK_MSG_LEN];
        s.read_exact(&mut m).unwrap();
        m
    }

    #[test]
    fn local_sidecar_is_optional_sized_to_the_file_and_read_bit_per_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let mem = dir.path().join("mem.diff");
        let chunk = 2u64 << 20;
        // 130 chunks: three words.
        let size = (130 * chunk) as usize;
        assert!(read_local_sidecar(&mem, size, chunk).unwrap().is_none());
        std::fs::write(local_sidecar_path(&mem), [0u8; 16]).unwrap();
        assert!(read_local_sidecar(&mem, size, chunk).is_err());
        let mut words = [0u64; 3];
        words[0] = 1 << 5;
        words[2] = 1 << 1; // chunk 129
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        std::fs::write(local_sidecar_path(&mem), bytes).unwrap();
        let bits = read_local_sidecar(&mem, size, chunk).unwrap().unwrap();
        assert!(bits.is_set(5) && bits.is_set(129));
        assert!(!bits.is_set(0) && !bits.is_set(128));
        assert!(bits.set(128) && bits.is_set(128));
        assert!(!bits.set(500), "a chunk past the file is refused");
    }

    #[test]
    fn missing_resolves_each_page_to_its_layers_chunk() {
        let ps = 4096usize;
        let dir = tempfile::tempdir().unwrap();
        let ov = dir.path().join("mem.diff");
        let base = dir.path().join("mem.base");
        std::fs::write(&ov, vec![0u8; 8 * ps]).unwrap();
        std::fs::write(&base, vec![0u8; 8 * ps]).unwrap();
        // Chunks of 4 pages; page 1 is in the overlay, the rest come from the base.
        let mut pm = PresenceBitmap::with_pages(8);
        pm.set(1);
        let bits = |clear: u64| Some(Arc::new(ChunkBits(vec![AtomicU64::new(!(1 << clear))])));
        let backing = Backing {
            overlay: mmap_snapshot(&ov).unwrap(),
            base: Some(mmap_snapshot(&base).unwrap()),
            present: Some(Arc::new(pm)),
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: Some(LocalChunks {
                size: 4 * ps as u64,
                layers: [bits(0), bits(1)],
            }),
            read_ahead: None,
        };
        let at = |pg: usize| backing.missing((pg * ps) as u64);
        assert_eq!(at(1), Some((0, 0)), "overlay page, overlay chunk 0 missing");
        assert_eq!(at(0), None, "base page, base chunk 0 local");
        assert_eq!(at(5), Some((1, 1)), "base page, base chunk 1 missing");
        let mut local = backing;
        local.local = None;
        assert_eq!(local.missing(5 * ps as u64), None, "no chunk server: all local");
    }

    #[test]
    fn chunk_client_asks_once_then_urgently_then_gives_up_at_the_hard_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (soft, hard) = (Duration::from_secs(2), Duration::from_secs(30));
        let (listener, mut client, _) = chunk_fixture(dir.path(), 4096, 8, &[3], soft, hard);
        let (mut server, _) = listener.accept().unwrap();
        let t0 = Instant::now();
        let want = |k: ChunkKey| HashSet::from([k]);

        client.sync(want((0, 3)), t0).unwrap();
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 3), PRIORITY_FAULT));
        client.sync(want((0, 3)), t0 + soft / 2).unwrap();
        client.sync(want((0, 3)), t0 + soft).unwrap();
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 3), PRIORITY_URGENT));
        // Not asked twice in between: the next message is the second urgent ask.
        client.sync(want((0, 3)), t0 + 2 * soft).unwrap();
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 3), PRIORITY_URGENT));
        assert_eq!(client.sync(want((0, 3)), t0 + hard), Err((0, 3)));
        // A chunk no fault waits on any longer stops counting.
        assert_eq!(client.sync(HashSet::new(), t0 + hard), Ok(()));
        assert!(client.waiting.is_empty());
    }

    #[test]
    fn chunk_client_reconnects_and_asks_again_after_the_server_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let (soft, hard) = (Duration::from_secs(2), Duration::from_secs(30));
        let (listener, mut client, local) = chunk_fixture(dir.path(), 4096, 8, &[3, 4], soft, hard);
        let (server, _) = listener.accept().unwrap();
        let t0 = Instant::now();
        client.sync(HashSet::from([(0, 3)]), t0).unwrap();
        drop(server);
        client.receive(&local);
        assert_eq!(client.fd(), -1, "a closed connection is dropped");
        client.sync(HashSet::from([(0, 3)]), Instant::now() + RECONNECT_INTERVAL).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 3), PRIORITY_FAULT));

        // A ready chunk, asked for or not, turns local; a torn message waits for the rest.
        let mut out = chunk_msg(CHUNK_READY, (0, 3), 0).to_vec();
        out.extend_from_slice(&chunk_msg(CHUNK_READY, (0, 4), 0)[..5]);
        server.write_all(&out).unwrap();
        thread::sleep(Duration::from_millis(50));
        client.receive(&local);
        let bits = local.layers[0].as_ref().unwrap();
        assert!(bits.is_set(3) && !bits.is_set(4));
        assert!(client.waiting.is_empty());
        server.write_all(&chunk_msg(CHUNK_READY, (0, 4), 0)[5..]).unwrap();
        thread::sleep(Duration::from_millis(50));
        client.receive(&local);
        assert!(bits.is_set(4));
    }

    #[test]
    fn a_reply_sent_just_before_the_server_closes_still_lands() {
        let dir = tempfile::tempdir().unwrap();
        let (soft, hard) = (Duration::from_secs(2), Duration::from_secs(30));
        let (listener, mut client, local) = chunk_fixture(dir.path(), 4096, 8, &[2], soft, hard);
        let (mut server, _) = listener.accept().unwrap();
        server.write_all(&chunk_msg(CHUNK_READY, (0, 2), 0)).unwrap();
        drop(server);
        thread::sleep(Duration::from_millis(50));
        client.receive(&local);
        assert!(local.layers[0].as_ref().unwrap().is_set(2));
        assert_eq!(client.fd(), -1);
    }

    #[test]
    fn connecting_never_waits_on_a_server_that_does_not_accept() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s");
        // A listener with a one-deep backlog that never accepts: once full,
        // connects fail at once.
        // SAFETY: socket, bind and listen on a fresh fd, each checked.
        let listener = unsafe {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0);
            let (addr, len) = sockaddr_un(&sock).unwrap();
            assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0);
            assert_eq!(libc::listen(fd, 1), 0);
            std::os::fd::OwnedFd::from_raw_fd(fd)
        };
        let started = Instant::now();
        let mut held = Vec::new();
        let err = loop {
            match connect_nonblocking(&sock) {
                Ok(s) => held.push(s),
                Err(e) => break e,
            }
            assert!(held.len() < 64, "backlog never filled");
        };
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(listener);
        assert!(connect_nonblocking(&dir.path().join("missing")).is_err());
    }

    /// Guest memory of `npages` 4 KiB pages registered with a fresh uffd, or None
    /// where userfaultfd is unavailable.
    fn registered_guest(npages: usize) -> Option<(Uffd, *mut libc::c_void, Vec<GuestRegionUffdMapping>)> {
        registered_guest_with(npages, true)
    }

    /// As [`registered_guest`]; without `user_mode_only` the kernel's own accesses to
    /// guest memory, as a write from it into a file makes, fault to the handler too.
    fn registered_guest_with(
        npages: usize,
        user_mode_only: bool,
    ) -> Option<(Uffd, *mut libc::c_void, Vec<GuestRegionUffdMapping>)> {
        let ps = 4096usize;
        let uffd = match UffdBuilder::new()
            .close_on_exec(true)
            .non_blocking(true)
            .user_mode_only(user_mode_only)
            .require_features(FeatureFlags::EVENT_REMOVE)
            .create()
        {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping: userfaultfd unavailable: {e:?}");
                return None;
            }
        };
        // SAFETY: standard anonymous mmap; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                npages * ps,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED);
        uffd.register(mem, npages * ps).unwrap();
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: npages * ps,
            offset: 0,
            page_size: ps,
            page_size_kib: ps,
        }];
        Some((uffd, mem, mappings))
    }

    #[test]
    fn a_fault_on_a_missing_chunk_waits_for_the_server_and_nothing_reads_it_before() {
        use std::os::unix::fs::FileExt;
        let ps = 4096usize;
        let chunk = 4 * ps;
        let npages = 16;
        let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        let page = |pg: usize| vec![(pg % 251 + 1) as u8; ps];
        // Chunk 1 (pages 4..8) is a hole until the server fills it.
        let f = std::fs::File::create(&path).unwrap();
        f.set_len((npages * ps) as u64).unwrap();
        for pg in (0..npages).filter(|pg| !(4..8).contains(pg)) {
            f.write_at(&page(pg), (pg * ps) as u64).unwrap();
        }
        let (soft, hard) = (Duration::from_secs(5), Duration::from_secs(30));
        let (listener, client, local) = chunk_fixture(dir.path(), chunk as u64, 4, &[1], soft, hard);
        let (mut server, _) = listener.accept().unwrap();
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            // A block spanning chunks 0 and 1: fault-around must stop at chunk 1.
            fault_around: 2 * chunk,
            wp: false,
            local: Some(local),
            read_ahead: None,
        };
        // SAFETY: `uffd` is alive; the duplicate is owned only by the handler.
        let handler_uffd = unsafe { Uffd::from_raw_fd(libc::dup(uffd.as_raw_fd())) };
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let (_drain_tx, drain_rx) = mpsc::sync_channel(0);
        let handler = thread::spawn(move || {
            run(
                handler_uffd,
                mappings,
                ps,
                backing,
                // Prefetch of a missing page is skipped, not copied from the hole.
                vec![(6 * ps) as u64],
                None,
                Arc::new(Vec::new()),
                Arc::new(Stats::default()),
                shutdown_rx,
                drain_rx,
                None,
                Some(client),
                None,
            )
        });
        let read = move |pg: usize| {
            // SAFETY: the page lies within the registered region; the handler serves it.
            unsafe { ptr::read_volatile((mem as *const u8).add(pg * ps)) }
        };
        assert_eq!(read(0), 1);
        thread::sleep(Duration::from_millis(100));
        let resident = resident_pages(mem, npages);
        assert!(resident[..4].iter().all(|&r| r), "fault-around fills local chunk 0");
        assert!(!resident[4..8].contains(&true), "missing chunk 1 left alone");

        let mem_addr = mem as usize;
        let guest = thread::spawn(move || {
            // SAFETY: as above.
            unsafe { ptr::read_volatile((mem_addr as *const u8).add(5 * ps)) }
        });
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 1), PRIORITY_FAULT));
        for pg in 4..8 {
            f.write_at(&page(pg), (pg * ps) as u64).unwrap();
        }
        server.write_all(&chunk_msg(CHUNK_READY, (0, 1), 0)).unwrap();
        assert_eq!(guest.join().unwrap(), page(5)[0]);
        assert_eq!(read(7), page(7)[0]);

        shutdown_tx.send(()).unwrap();
        assert_eq!(handler.join().unwrap(), HandlerExit::Clean);
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, npages * ps) };
    }

    #[test]
    fn a_chunk_the_server_never_sends_is_asked_again_then_fails_the_handler() {
        let ps = 4096usize;
        let npages = 8;
        let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        std::fs::write(&path, vec![7u8; npages * ps]).unwrap();
        let (soft, hard) = (Duration::from_millis(100), Duration::from_millis(600));
        let (listener, client, local) = chunk_fixture(dir.path(), 4 * ps as u64, 2, &[1], soft, hard);
        let (mut server, _) = listener.accept().unwrap();
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: Some(local),
            read_ahead: None,
        };
        // SAFETY: `uffd` is alive; the duplicate is owned only by the handler.
        let handler_uffd = unsafe { Uffd::from_raw_fd(libc::dup(uffd.as_raw_fd())) };
        let (_shutdown_tx, shutdown_rx) = mpsc::channel();
        let (_drain_tx, drain_rx) = mpsc::sync_channel(0);
        let handler = thread::spawn(move || {
            run(
                handler_uffd,
                mappings,
                ps,
                backing,
                Vec::new(),
                None,
                Arc::new(Vec::new()),
                Arc::new(Stats::default()),
                shutdown_rx,
                drain_rx,
                None,
                Some(client),
                None,
            )
        });
        let mem_addr = mem as usize;
        let guest = thread::spawn(move || {
            // SAFETY: the page lies within the registered region.
            unsafe { ptr::read_volatile((mem_addr as *const u8).add(5 * ps)) }
        });
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 1), PRIORITY_FAULT));
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 1), PRIORITY_URGENT));
        let started = Instant::now();
        assert_eq!(handler.join().unwrap(), HandlerExit::HydrateFailed);
        assert!(started.elapsed() < Duration::from_secs(5));
        // Closing the uffd releases the stuck vCPU, as Firecracker's exit would.
        drop(uffd);
        guest.join().unwrap();
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, npages * ps) };
    }

    /// A handler that fails on a chunk the server never sends exits Firecracker with
    /// its code even while a helper thread is stuck, as on a memory file's lock held
    /// by a write that waits on the unserved fault. Runs itself in a child process.
    #[test]
    fn a_hydration_failure_exits_past_a_stuck_helper() {
        const CHILD: &str = "FC_TEST_UFFD_EXIT_CHILD";
        let ps = 4096usize;
        let npages = 8;
        if std::env::var_os(CHILD).is_none() {
            let Some((_uffd, mem, _)) = registered_guest(1) else { return };
            // SAFETY: unmap the region mapped by registered_guest.
            unsafe { libc::munmap(mem, ps) };
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "uffd_internal::tests::a_hydration_failure_exits_past_a_stuck_helper"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let started = Instant::now();
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if started.elapsed() > Duration::from_secs(30) {
                    let _ = child.kill();
                    panic!("the handler's exit hung on the stuck helper");
                }
                thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(status.code(), Some(HYDRATE_FAILED_EXIT_CODE));
            return;
        }
        let (uffd, mem, mappings) = registered_guest(npages).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        std::fs::write(&path, vec![7u8; npages * ps]).unwrap();
        let (soft, hard) = (Duration::from_millis(50), Duration::from_millis(300));
        let (listener, client, local) = chunk_fixture(dir.path(), 4 * ps as u64, 2, &[1], soft, hard);
        let _server = listener.accept().unwrap();
        // A read-ahead thread that never finishes its advice.
        let (mut ra, _advice) = ReadAhead::new(1 << 20, Arc::default());
        ra.thread = Some(thread::spawn(|| loop {
            thread::park();
        }));
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: Some(local),
            read_ahead: Some(ra),
        };
        let mem_addr = mem as usize;
        thread::spawn(move || {
            // SAFETY: the page lies within the registered region.
            unsafe { ptr::read_volatile((mem_addr as *const u8).add(5 * ps)) }
        });
        // SAFETY: `uffd` is alive; the duplicate is owned only by the handler.
        let handler_uffd = unsafe { Uffd::from_raw_fd(libc::dup(uffd.as_raw_fd())) };
        let (_shutdown_tx, shutdown_rx) = mpsc::channel();
        let (_drain_tx, drain_rx) = mpsc::sync_channel(0);
        let exit = run(
            handler_uffd,
            mappings,
            ps,
            backing,
            Vec::new(),
            None,
            Arc::new(Vec::new()),
            Arc::new(Stats::default()),
            shutdown_rx,
            drain_rx,
            None,
            Some(client),
            None,
        );
        handler_ended(exit, true);
        unreachable!("the handler ended {exit:?} without exiting");
    }

    #[test]
    fn warm_leaves_chunks_not_yet_local_to_faults() {
        let ps = 4096usize;
        let npages = 12;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        std::fs::write(&path, vec![1u8; npages * ps]).unwrap();
        let (_l, _c, local) = chunk_fixture(
            dir.path(),
            4 * ps as u64,
            3,
            &[1],
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let source = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: Some(local),
            read_ahead: None,
        };
        let (tx, rx) = mpsc::sync_channel(16);
        let ready = EventFd::new(EFD_NONBLOCK).unwrap();
        warm(&source, &[(0, npages * ps)], &tx, &ready, &AtomicBool::new(false), None);
        drop(tx);
        let got: Vec<(u64, usize)> = rx.iter().map(|(off, d)| (off, d.len())).collect();
        assert_eq!(got, vec![(0, 4 * ps), (8 * ps as u64, 4 * ps)]);
    }

    #[test]
    fn warm_hands_over_runs_in_chunks_and_stops_when_asked() {
        let ps = 4096usize;
        let chunk_pages = PRECOPY_CHUNK / ps;
        let npages = chunk_pages * 2 + 8;
        let dir = tempfile::tempdir().unwrap();
        let ov_path = dir.path().join("mem.diff");
        let contents: Vec<u8> = (0..npages).flat_map(|pg| vec![(pg % 251) as u8; ps]).collect();
        std::fs::write(&ov_path, &contents).unwrap();
        let overlay = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        let ready = EventFd::new(EFD_NONBLOCK).unwrap();
        let stop = AtomicBool::new(false);

        // One run longer than two chunks, and a short one after a gap.
        let runs = vec![(0u64, (chunk_pages * 2 + 3) * ps), (((npages - 2) * ps) as u64, ps)];
        let (tx, rx) = mpsc::sync_channel(8);
        warm(&overlay, &runs, &tx, &ready, &stop, None);
        drop(tx);
        let chunks: Vec<_> = rx.iter().collect();
        for (start, data) in &chunks {
            let at = *start as usize;
            assert_eq!(data[..], contents[at..at + data.len()], "chunk at {start}");
        }
        let chunks: Vec<_> = chunks.iter().map(|(s, d)| (*s, d.len())).collect();
        assert_eq!(
            chunks,
            vec![
                (0, PRECOPY_CHUNK),
                (PRECOPY_CHUNK as u64, PRECOPY_CHUNK),
                ((2 * PRECOPY_CHUNK) as u64, 3 * ps),
                (((npages - 2) * ps) as u64, ps),
            ]
        );
        assert_eq!(ready.read().unwrap(), 4, "each chunk is signalled");

        stop.store(true, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(8);
        warm(&overlay, &runs, &tx, &ready, &stop, None);
        drop(tx);
        assert_eq!(rx.iter().count(), 0, "a stopped warmer hands over nothing");
    }

    #[test]
    fn warmer_refuses_a_memory_file_shorter_than_guest_memory() {
        let dir = tempfile::tempdir().unwrap();
        let mem = dir.path().join("mem.snap");
        std::fs::write(&mem, vec![1u8; 4096]).unwrap();
        let mut copy = PresenceBitmap::with_pages(2);
        copy.set(0);
        copy.set(1);
        let err = start_warmer(&mem, None, Arc::new(copy), 2, 4096, false, None, Arc::default(), Arc::new(Vec::new()))
            .err()
            .expect("a two-page warm over a one-page file must not start");
        assert!(err.to_string().contains("shorter"), "{err}");
    }

    /// A synced file of `npages` host pages with `cold` dropped from the page cache, or
    /// None when this filesystem keeps them anyway (tmpfs), where the test can't run.
    fn file_with_cold_pages(dir: &Path, npages: usize, cold: &[usize]) -> Option<PathBuf> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        let hp = crate::arch::host_page_size();
        let path = dir.join("mem.snap");
        let f = std::fs::File::create(&path).unwrap();
        f.write_all_at(&vec![7u8; npages * hp], 0).unwrap();
        f.sync_all().unwrap();
        for &pg in cold {
            // SAFETY: a valid fd and an in-file range.
            unsafe {
                libc::posix_fadvise(
                    f.as_raw_fd(),
                    (pg * hp) as i64,
                    hp as i64,
                    libc::POSIX_FADV_DONTNEED,
                )
            };
        }
        let map = mmap_snapshot(&path).unwrap();
        let runs = cached_runs(map.addr, npages * hp, hp);
        let resident: usize = runs.iter().map(|&(_, len)| len / hp).sum();
        (resident == npages - cold.len()).then_some(path)
    }

    #[test]
    fn cached_runs_takes_a_larger_page_only_when_all_its_host_pages_are_cached() {
        let dir = tempfile::tempdir().unwrap();
        // Eight host pages as four two-host-page pages; dropping host page 3 makes the
        // second of those cold.
        let Some(path) = file_with_cold_pages(dir.path(), 8, &[3]) else {
            eprintln!("skipping: this filesystem keeps dropped pages cached");
            return;
        };
        let map = mmap_snapshot(&path).unwrap();
        let hp = crate::arch::host_page_size();
        assert_eq!(
            cached_runs(map.addr, 8 * hp, 2 * hp),
            vec![(0, 2 * hp), (4 * hp, 4 * hp)]
        );
        // Pages smaller than a host page take its residency.
        let small = hp / 2;
        assert_eq!(
            cached_runs(map.addr, 8 * hp, small),
            vec![(0, 6 * small), (8 * small, 8 * small)]
        );
    }

    #[test]
    fn resident_warm_copies_cached_pages_and_leaves_cold_ones_to_faults() {
        let dir = tempfile::tempdir().unwrap();
        let Some(path) = file_with_cold_pages(dir.path(), 8, &[2, 3, 6]) else {
            eprintln!("skipping: this filesystem keeps dropped pages cached");
            return;
        };
        let hp = crate::arch::host_page_size();
        let source = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: hp,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        let cold = AtomicU64::new(0);
        let (tx, rx) = mpsc::sync_channel(16);
        warm(
            &source,
            &[(0, 8 * hp)],
            &tx,
            &EventFd::new(EFD_NONBLOCK).unwrap(),
            &AtomicBool::new(false),
            Some(&cold),
        );
        drop(tx);
        let chunks: Vec<_> = rx
            .iter()
            .map(|(off, d)| (off / hp as u64, d.len() / hp))
            .collect();
        assert_eq!(chunks, vec![(0, 2), (4, 2), (7, 1)]);
        assert_eq!(cold.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn warm_reads_each_page_from_the_layer_holding_it() {
        let ps = 4096usize;
        let npages = 8usize;
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("mem.base");
        std::fs::write(&base_path, vec![0xBBu8; npages * ps]).unwrap();
        let ov_path = dir.path().join("mem.diff");
        sparse_file(&ov_path, (npages * ps) as u64, &[(2 * ps as u64, 2 * ps, 0xAA)]);
        let source = Backing {
            overlay: mmap_snapshot(&ov_path).unwrap(),
            base: Some(mmap_snapshot(&base_path).unwrap()),
            present: Some(Arc::new(scan_present_pages(&ov_path, ps).unwrap())),
            page_size: ps,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        let (tx, rx) = mpsc::sync_channel(8);
        // One run across base, overlay and base again splits at each change of layer.
        warm(&source, &[(ps as u64, 4 * ps)], &tx, &EventFd::new(EFD_NONBLOCK).unwrap(), &AtomicBool::new(false), None);
        drop(tx);
        let chunks: Vec<_> = rx.iter().map(|(s, d)| (s, d.len(), d[0], d.iter().all(|&b| b == d[0]))).collect();
        assert_eq!(
            chunks,
            vec![
                (ps as u64, ps, 0xBB, true),
                ((2 * ps) as u64, 2 * ps, 0xAA, true),
                ((4 * ps) as u64, ps, 0xBB, true),
            ]
        );
    }

    #[test]
    fn resident_sidecar_round_trips_and_a_mismatch_reads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let mem = dir.path().join("mem.diff");
        let bits = vec![0b1011u64, 1 << 63];
        write_resident_bitmap(&mem, 4096, 128, &bits).unwrap();
        assert_eq!(read_resident_sidecar(&mem, 4096, 128).unwrap().bits, bits);
        assert!(
            read_resident_sidecar(&mem, 4096, 64).is_none(),
            "another size is ignored"
        );
        std::fs::write(resident_sidecar_path(&mem), b"torn").unwrap();
        assert!(
            read_resident_sidecar(&mem, 4096, 128).is_none(),
            "a torn side-car is ignored"
        );
        assert!(read_resident_sidecar(&dir.path().join("none"), 4096, 128).is_none());

        write_resident_bitmap(&mem, 4096, 128, &bits).unwrap();
        clear_resident_sidecar(&mem);
        assert!(
            read_resident_sidecar(&mem, 4096, 128).is_none(),
            "a cleared side-car is no hint"
        );
    }

    #[test]
    fn resident_sidecar_folds_host_pages_into_huge_pages() {
        let dir = tempfile::tempdir().unwrap();
        let mem = dir.path().join("mem.snap");
        // Two 2 MiB pages of 512 host pages each; host page 600 lies in the second.
        let mut bits = vec![0u64; 1024 / 64];
        bits[600 / 64] |= 1 << (600 % 64);
        write_resident_bitmap(&mem, 4096, 1024, &bits).unwrap();
        let folded = read_resident_sidecar(&mem, 2 << 20, 2).unwrap();
        assert!(!folded.is_set(0) && folded.is_set(1));
    }

    #[test]
    fn precopy_retries_a_chunk_split_by_an_unregistered_range_a_page_at_a_time() {
        let ps = 4096usize;
        let npages = 8usize;
        let total = npages * ps;
        let uffd = match UffdBuilder::new().close_on_exec(true).user_mode_only(true).create() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping precopy test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        uffd.register(mem, total).expect("register region");
        // As a balloon REMOVE would: page 5 unregistered, splitting the mapping.
        // SAFETY: page 5 lies within the registered region.
        let page5 = unsafe { mem.cast::<u8>().add(5 * ps) };
        uffd.unregister(page5.cast(), ps).unwrap();

        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: total,
            offset: 0,
            page_size: ps,
            page_size_kib: ps,
        }];

        assert_eq!(
            precopy(&uffd, &mappings, 0, &vec![0xAAu8; total], ps, false, &Stats::default()),
            Some((npages - 1, 1, None))
        );
        let mut want = vec![true; npages];
        want[5] = false;
        assert_eq!(resident_pages(mem, npages), want);
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, total) };
    }

    #[test]
    fn precopy_counts_pages_placed_before_a_failure_that_stops_it() {
        let ps = 4096usize;
        let total = 8 * ps;
        let uffd = match UffdBuilder::new().close_on_exec(true).user_mode_only(true).create() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping precopy test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        uffd.register(mem, total).expect("register region");
        // The second region's address is misaligned, so its copy fails with EINVAL
        // after the first region's four pages have landed.
        #[allow(deprecated)]
        let mappings = vec![
            GuestRegionUffdMapping {
                base_host_virt_addr: mem as u64,
                size: 4 * ps,
                offset: 0,
                page_size: ps,
                page_size_kib: ps,
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: mem as u64 + 4 * ps as u64 + 1,
                size: 4 * ps,
                offset: 4 * ps as u64,
                page_size: ps,
                page_size_kib: ps,
            },
        ];
        let stats = Stats::default();
        assert_eq!(precopy(&uffd, &mappings, 0, &vec![0xAAu8; total], ps, false, &stats), None);
        assert_eq!(stats.snapshot().precopy_pages, 4);
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, total) };
    }

    #[test]
    fn precopy_yields_to_a_queued_remove_and_resumes_after_it() {
        let ps = 4096usize;
        let npages = 4usize;
        let total = npages * ps;
        let uffd = match UffdBuilder::new()
            .close_on_exec(true)
            .non_blocking(true)
            .user_mode_only(true)
            .require_features(FeatureFlags::EVENT_REMOVE)
            .create()
        {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping precopy test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        uffd.register(mem, total).expect("register region");
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: total,
            offset: 0,
            page_size: ps,
            page_size_kib: ps,
        }];

        // As the balloon does: discard the last page. The madvise waits until its
        // REMOVE is read, and copies are refused until then.
        let last = mem as usize + (npages - 1) * ps;
        let balloon = thread::spawn(move || {
            // SAFETY: the page lies within the region mapped above.
            unsafe { libc::madvise(last as *mut libc::c_void, ps, libc::MADV_DONTNEED) }
        });
        let mut pfd = [libc::pollfd {
            fd: uffd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        // SAFETY: pfd is a single-element array on this stack frame.
        assert_eq!(unsafe { libc::poll(pfd.as_mut_ptr(), 1, 5000) }, 1, "REMOVE queued");

        let data = vec![0xAAu8; total];
        assert_eq!(
            precopy(&uffd, &mappings, 0, &data, ps, false, &Stats::default()),
            Some((0, 0, Some(0))),
            "a queued REMOVE makes the copy yield, not skip"
        );
        assert!(matches!(uffd.read_event(), Ok(Some(Event::Remove { .. }))));
        assert_eq!(balloon.join().unwrap(), 0);
        assert_eq!(
            precopy(&uffd, &mappings, 0, &data, ps, false, &Stats::default()),
            Some((npages, 0, None)),
            "once drained, the same chunk copies in full"
        );
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, total) };
    }

    #[test]
    fn precopy_installs_overlay_pages_and_skips_ones_already_faulted() {
        use std::io::{Seek, SeekFrom, Write};
        let ps = 4096usize;
        let npages = 6usize;
        let total = npages * ps;

        let uffd = match UffdBuilder::new().close_on_exec(true).user_mode_only(true).create() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("skipping precopy test: userfaultfd unavailable: {e:?}");
                return;
            }
        };
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        uffd.register(mem, total).expect("register region");

        // Overlay provides pages 1, 2, 3 and 5; the rest come from the base.
        let dir = tempfile::tempdir().unwrap();
        let ov_path = dir.path().join("mem.diff");
        let mut f = std::fs::File::create(&ov_path).unwrap();
        f.set_len(total as u64).unwrap();
        for pg in [1u64, 2, 3, 5] {
            f.seek(SeekFrom::Start(pg * ps as u64)).unwrap();
            f.write_all(&vec![0xAAu8; ps]).unwrap();
        }
        f.sync_all().unwrap();
        drop(f);
        let runs = present_runs(&scan_present_pages(&ov_path, ps).unwrap(), ps, npages);

        // The guest already faulted page 2 in, with its own contents.
        let other = vec![0xCCu8; ps];
        // SAFETY: `other` is `ps` bytes; page 2 lies within the registered region.
        unsafe {
            uffd.copy(other.as_ptr().cast(), mem.cast::<u8>().add(2 * ps).cast(), ps, true)
                .expect("fault page 2 in");
        }

        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: total,
            offset: 0,
            page_size: ps,
            page_size_kib: ps,
        }];
        let overlay = std::fs::read(&ov_path).unwrap();
        let copies: Vec<_> = runs
            .iter()
            .map(|&(start, len)| {
                let at = start as usize;
                precopy(&uffd, &mappings, start, &overlay[at..at + len], ps, false, &Stats::default())
            })
            .collect();
        assert_eq!(copies, vec![Some((2, 1, None)), Some((1, 0, None))]);

        // Pages 0 and 4 are left to the fault path: not resident, so never touched here.
        assert_eq!(
            resident_pages(mem, npages),
            vec![false, true, true, true, false, true]
        );
        for (pg, want) in [(1, 0xAA), (2, 0xCC), (3, 0xAA), (5, 0xAA)] {
            // SAFETY: the page is resident, installed by UFFDIO_COPY above.
            let got = unsafe { *mem.cast::<u8>().add(pg * ps) };
            assert_eq!(got, want, "page {pg}");
        }

        // SAFETY: unmap the region we mapped above.
        unsafe { libc::munmap(mem, total) };
    }

    #[test]
    fn recorder_writes_one_line_per_unique_offset_in_first_touch_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let mut r = Recorder::create(&path, usize::MAX, Arc::default()).unwrap();
        assert!(r.record(4096));
        assert!(r.record(8192));
        assert!(!r.record(4096));
        assert!(r.record(12288));
        assert!(!r.record(8192));
        // Drop the recorder so the writes are visible (the File's buffer is flushed
        // by Drop and the kernel exposes the writes to subsequent reads).
        drop(r);
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents, "4096\n8192\n12288\n");
    }

    #[test]
    fn recorder_create_fails_on_unwritable_path() {
        Recorder::create(Path::new("/nonexistent/dir/access.log"), usize::MAX, Arc::default()).unwrap_err();
    }

    #[test]
    fn load_prefetch_offsets_skips_blank_comment_and_misaligned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        std::fs::write(
            &path,
            "# header comment\n\n0\n4096\n4097\n8192\n4096\nnot-a-number\n12288\n",
        )
        .unwrap();
        let offsets = load_prefetch_offsets(&path, 4096);
        assert_eq!(offsets, vec![0, 4096, 8192, 12288]);
    }

    #[test]
    fn load_prefetch_offsets_returns_empty_when_file_missing() {
        let path = Path::new("/nonexistent/path/that/does/not/exist.log");
        assert!(load_prefetch_offsets(path, 4096).is_empty());
    }

    #[test]
    fn record_fault_skips_when_recorder_is_none() {
        // The "no recorder" branch is the hot path on normal restores; a no-op call must
        // not panic even when the mappings table is empty.
        let stats = Stats::default();
        record_fault(None, &[], 4096, 0x1000, &stats);
        assert_eq!(stats.recorded_offsets.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn record_fault_writes_file_offset_for_in_range_addr() {
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: 0x1000_0000,
            size: 0x4000,
            offset: 0x2000,
            page_size: 4096,
            page_size_kib: 4096,
        }];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let mut rec = Recorder::create(&path, usize::MAX, Arc::default()).unwrap();
        let stats = Stats::default();
        // Fault at virt 0x1000_1000 → page-aligned to itself → in-region offset 0x1000
        // → file offset 0x2000 + 0x1000 = 0x3000.
        record_fault(Some(&mut rec), &mappings, 4096, 0x1000_1000, &stats);
        drop(rec);
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents, "12288\n"); // 0x3000
        assert_eq!(stats.recorded_offsets.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn record_fault_drops_addr_outside_any_region() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let mut rec = Recorder::create(&path, usize::MAX, Arc::default()).unwrap();
        let stats = Stats::default();
        record_fault(Some(&mut rec), &[], 4096, 0x1000, &stats);
        drop(rec);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        assert_eq!(stats.recorded_offsets.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn record_fault_counter_only_increments_on_new_offsets() {
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: 0x1000_0000,
            size: 0x4000,
            offset: 0,
            page_size: 4096,
            page_size_kib: 4096,
        }];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let mut rec = Recorder::create(&path, usize::MAX, Arc::default()).unwrap();
        let stats = Stats::default();
        record_fault(Some(&mut rec), &mappings, 4096, 0x1000_0000, &stats);
        record_fault(Some(&mut rec), &mappings, 4096, 0x1000_0000, &stats);
        record_fault(Some(&mut rec), &mappings, 4096, 0x1000_1000, &stats);
        assert_eq!(stats.recorded_offsets.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn recorder_stops_at_its_page_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rec");
        let mut r = Recorder::create(&path, 2, Arc::default()).unwrap();
        assert!(r.record(0));
        assert!(!r.record(0));
        assert!(r.record(4096));
        assert!(!r.record(8192), "full");
        assert!(!r.record(0));
        assert_eq!(r.flush(Instant::now()), Some(RecordEnd::Full));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "0\n4096\n");
    }

    #[test]
    fn recorder_buffers_lines_until_a_flush_and_ends_once_its_file_is_unlinked() {
        // The supervisor reads the file while Firecracker runs, then unlinks it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rec");
        let stats = Arc::new(Stats::default());
        let mut r = Recorder::create(&path, usize::MAX, Arc::clone(&stats)).unwrap();
        assert!(r.record(4096) && r.record(8192));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "", "no write per line");
        assert_eq!(r.flush(Instant::now()), None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "4096\n8192\n");
        assert_eq!(r.flush(Instant::now()), None, "nothing to write");
        assert_eq!(stats.recorder_flushes.load(Ordering::Relaxed), 1);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(r.flush(Instant::now()), Some(RecordEnd::Taken));
    }

    #[test]
    fn only_a_recorder_without_a_trace_to_replay_takes_a_full_trace() {
        let (log, rec) = (Some(Path::new("/access.log")), Some(Path::new("/rec")));
        let cfg = |log, rec| config_from_paths(Path::new("/mem"), None, log, rec, false, true, true, 16, true);
        assert!(cfg(None, rec).records_full_trace());
        assert!(!cfg(log, rec).records_full_trace());
        assert!(!cfg(log, None).records_full_trace());
        assert!(!cfg(None, None).records_full_trace());
    }

    /// Restores a guest of two [`SKIP_ZERO_BLOCK`]s through [`setup`] with fault-around
    /// and zero-hole skipping requested, recording to a file and replaying `access_log`
    /// when given. The first block holds data, the second is a hole. Touches `touch`
    /// (page indices) in order once the prefetch is done, and returns the recorded
    /// trace and the handler's counters; None without userfaultfd.
    fn record_restore(access_log: Option<&[usize]>, touch: &[usize]) -> Option<(String, StatsSnapshot)> {
        let ps = 4096usize;
        let block = SKIP_ZERO_BLOCK as usize;
        // The same kernel-mode faults `setup` asks for, which an unprivileged host may refuse.
        if let Err(e) = UffdBuilder::new().user_mode_only(false).create() {
            eprintln!("skipping record test: userfaultfd unavailable: {e:?}");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let mem_path = dir.path().join("mem");
        let data: Vec<u8> = (0..block / ps).flat_map(|pg| vec![(pg % 251) as u8 + 1; ps]).collect();
        sparse_file(&mem_path, 2 * block as u64, &[]);
        std::fs::OpenOptions::new().write(true).open(&mem_path).unwrap().write_all(&data).unwrap();
        let log_path = dir.path().join("access.log");
        if let Some(pages) = access_log {
            let lines: String = pages.iter().map(|pg| format!("{}\n", pg * ps)).collect();
            std::fs::write(&log_path, lines).unwrap();
        }
        let rec_path = dir.path().join("rec");
        let cfg = config_from_paths(
            &mem_path,
            None,
            access_log.map(|_| log_path.as_path()),
            Some(&rec_path),
            false,
            false,
            true,
            16,
            false,
        );
        let state = GuestMemoryState {
            regions: vec![memory::GuestMemoryRegionState {
                base_address: 0,
                size: 2 * block,
                region_type: memory::GuestRegionType::Dram,
                plugged: vec![true],
            }],
        };
        let (guest, _uffd, handler) =
            setup(cfg, &state, None, false, HugePageConfig::None, Arc::new(Vec::new())).unwrap();
        let want = access_log.map_or(0, |p| p.len() as u64);
        let deadline = Instant::now() + Duration::from_secs(10);
        while handler.stats().prefetch_served < want {
            assert!(Instant::now() < deadline, "prefetch did not finish");
            thread::sleep(Duration::from_millis(1));
        }
        let base = guest[0].as_ptr();
        for &pg in touch {
            let want = if pg < block / ps { (pg % 251) as u8 + 1 } else { 0 };
            // SAFETY: the page lies within guest memory; the handler or kernel fills it.
            assert_eq!(unsafe { ptr::read_volatile(base.add(pg * ps)) }, want, "page {pg}");
        }
        // Counters move after the copy that wakes the reader; a drain waits them out.
        handler.drain_pending().unwrap();
        let stats = handler.stats();
        drop(handler);
        Some((std::fs::read_to_string(&rec_path).unwrap(), stats))
    }

    #[test]
    fn recording_without_a_trace_still_records_every_first_touch() {
        // The trace's first recording: fault-around and zero-hole skipping stay off,
        // so every page touched faults, the hole included, and is recorded once.
        let hole = SKIP_ZERO_BLOCK as usize / 4096 + 3;
        let Some((rec, st)) = record_restore(None, &[9, 10, 9, hole]) else { return };
        assert_eq!(rec, format!("{}\n{}\n{}\n", 9 * 4096, 10 * 4096, hole * 4096));
        assert_eq!(st.recorded_offsets, 3);
        assert_eq!((st.faults_served, st.fault_around_pages, st.prefetch_served), (3, 0, 0));
    }

    #[test]
    fn recording_beside_a_trace_records_only_the_pages_the_restore_missed() {
        // Prefetched pages, fault-around neighbours and zero holes never fault, so
        // only page 9, the one fault the guest took, is recorded.
        let hole = SKIP_ZERO_BLOCK as usize / 4096 + 3;
        let Some((rec, st)) = record_restore(Some(&[0, 1]), &[0, 1, 9, 10, 8, hole]) else { return };
        assert_eq!(rec, format!("{}\n", 9 * 4096));
        assert_eq!(st.recorded_offsets, 1);
        assert_eq!((st.faults_served, st.fault_around_pages, st.prefetch_served), (1, 3, 2));
    }

    #[test]
    fn a_held_back_precopy_starts_once_the_reader_takes_the_recording() {
        let ps = 4096usize;
        let block = SKIP_ZERO_BLOCK as usize;
        let npages = 2 * block / ps;
        if let Err(e) = UffdBuilder::new().user_mode_only(false).create() {
            eprintln!("skipping precopy-after-record test: userfaultfd unavailable: {e:?}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mem_path = dir.path().join("mem");
        let data: Vec<u8> = (0..block / ps).flat_map(|pg| vec![(pg % 251) as u8 + 1; ps]).collect();
        sparse_file(&mem_path, 2 * block as u64, &[]);
        std::fs::OpenOptions::new().write(true).open(&mem_path).unwrap().write_all(&data).unwrap();
        // The first block was resident at the snapshot and is in the page cache.
        let mut bits = vec![0u64; npages / 64];
        bits[..block / ps / 64].fill(u64::MAX);
        write_resident_bitmap(&mem_path, ps, npages, &bits).unwrap();
        let log_path = dir.path().join("access.log");
        std::fs::write(&log_path, "").unwrap();
        let rec_path = dir.path().join("rec");
        let mut cfg =
            config_from_paths(&mem_path, None, Some(&log_path), Some(&rec_path), false, false, false, 16, true);
        cfg.precopy_after_record = true;
        let state = GuestMemoryState {
            regions: vec![memory::GuestMemoryRegionState {
                base_address: 0,
                size: 2 * block,
                region_type: memory::GuestRegionType::Dram,
                plugged: vec![true],
            }],
        };
        let (guest, _uffd, handler) =
            setup(cfg, &state, None, false, HugePageConfig::None, Arc::new(Vec::new())).unwrap();
        let base = guest[0].as_ptr();
        let read = |pg: usize| {
            // SAFETY: the page lies within guest memory; the handler fills it.
            unsafe { ptr::read_volatile(base.add(pg * ps)) }
        };
        // Held back, the pre-copy places nothing, so a resident page faults and is
        // recorded, its fault-around block with it.
        thread::sleep(Duration::from_millis(20));
        assert_eq!(read(9), 10);
        handler.drain_pending().unwrap();
        let st = handler.stats();
        assert_eq!((st.precopy_pages, st.recorded_offsets, st.fault_around_pages), (0, 1, 3));
        assert_eq!(st.fault_around_pages_recording, 3);
        assert_eq!(std::fs::read_to_string(&rec_path).unwrap(), format!("{}\n", 9 * ps));
        assert!(st.recorder_flushes >= 1);

        std::fs::remove_file(&rec_path).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while handler.stats().precopy_pages == 0 {
            assert!(Instant::now() < deadline, "pre-copy did not start");
            thread::sleep(Duration::from_millis(1));
        }
        // The recording is over: a hole page still faults, but nothing records it.
        assert_eq!(read(block / ps + 3), 0);
        for pg in [0, 9, 200, block / ps - 1] {
            assert_eq!(read(pg), (pg % 251) as u8 + 1, "page {pg}");
        }
        handler.drain_pending().unwrap();
        let st = handler.stats();
        assert_eq!((st.recorded_offsets, st.fault_around_pages_recording), (1, 3));
    }

    /// An anonymous mapping of `total` bytes and its handler mapping, as guest memory.
    fn anon_guest(total: usize) -> (*mut libc::c_void, Vec<GuestRegionUffdMapping>) {
        // SAFETY: standard anonymous mmap of `total` bytes; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED, "mmap guest region");
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: mem as u64,
            size: total,
            offset: 0,
            page_size: 4096,
            page_size_kib: 4096,
        }];
        (mem, mappings)
    }

    /// Whether the page at `addr` is userfaultfd write-protected (pagemap bit 57).
    fn uffd_wp(addr: *const libc::c_void) -> bool {
        use std::os::unix::fs::FileExt;
        let mut entry = [0u8; 8];
        std::fs::File::open("/proc/self/pagemap")
            .unwrap()
            .read_exact_at(&mut entry, addr as u64 / 4096 * 8)
            .unwrap();
        u64::from_ne_bytes(entry) >> 57 & 1 == 1
    }

    /// Whether this host must grant write-protected copies: x86_64 on Linux 6.7 or later,
    /// where async WP exists for anonymous memory. A fallback there is a bug, not a skip.
    fn wp_required() -> bool {
        // SAFETY: `uname` fills the zeroed struct it is given.
        let mut u: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if !cfg!(target_arch = "x86_64") || unsafe { libc::uname(&mut u) } != 0 {
            return false;
        }
        // SAFETY: `release` is NUL-terminated by uname.
        let release = unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) };
        let mut v = release.to_str().unwrap_or("").split(['.', '-']);
        let mut next = || v.next().and_then(|n| n.parse::<u32>().ok()).unwrap_or(0);
        (next(), next()) >= (6, 7)
    }

    #[test]
    fn fault_and_batch_buckets_double_in_span() {
        let us = |n: u64| fault_bucket(n * 1000);
        assert_eq!([us(0), us(3), us(4), us(7), us(8), us(2047), us(2048)], [0, 0, 1, 1, 2, 9, 10]);
        assert_eq!([us(4095), us(4096), us(1 << 30)], [10, 11, 29]);
        let b = batch_bucket;
        assert_eq!([b(1), b(2), b(3), b(4), b(5), b(64), b(65)], [0, 1, 2, 2, 3, 6, 7]);
        let stats = Stats::default();
        stats.fault(5_000_000_000, None);
        stats.wake(1000);
        let s = stats.snapshot();
        assert_eq!(s.fault_us[FAULT_BUCKETS - 1], 1, "past the last edge lands in the last bucket");
        assert_eq!(s.events_per_wake[BATCH_BUCKETS - 1], 1);
    }

    #[test]
    fn stats_split_sampled_faults_by_residency_and_count_wakes() {
        let stats = Stats::default();
        stats.fault(3_000, Some(true));
        stats.fault(200_000, Some(false));
        stats.fault(10_000, None);
        stats.wake(0);
        stats.wake(3);
        stats.wake(1);
        let s = stats.snapshot();
        assert_eq!((s.fault_ns, s.fault_us.iter().sum::<u64>()), (213_000, 3));
        assert_eq!((s.faults_hot, s.hot_ns, s.hot_us[0]), (1, 3_000, 1));
        assert_eq!((s.faults_cold, s.cold_ns, s.cold_us[fault_bucket(200_000)]), (1, 200_000, 1));
        assert_eq!((s.poll_wakes, s.events_per_wake_max), (2, 3));
        assert_eq!(&s.events_per_wake[..3], &[1, 0, 1]);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["fault_us"].as_array().unwrap().len(), FAULT_BUCKETS);
        assert_eq!(json["events_per_wake"].as_array().unwrap().len(), BATCH_BUCKETS);
    }

    #[test]
    fn serve_timed_samples_one_fault_in_sixteen_for_residency() {
        let hp = crate::arch::host_page_size();
        if hp != 4096 {
            return;
        }
        let npages = 2 * RESIDENCY_SAMPLE as usize;
        let dir = tempfile::tempdir().unwrap();
        // Page 0 is cold; the sampled faults are the first and the seventeenth.
        let Some(path) = file_with_cold_pages(dir.path(), npages, &[0]) else {
            eprintln!("skipping: this filesystem keeps dropped pages cached");
            return;
        };
        let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: hp,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        let stats = Stats::default();
        for pg in 0..npages {
            let addr = mem as u64 + (pg * hp) as u64;
            assert_eq!(serve_timed(&uffd, &mappings, &backing, hp, addr, &stats, None), ServeOutcome::Served);
        }
        let s = stats.snapshot();
        assert_eq!((s.faults_cold, s.faults_hot), (1, 1));
        assert_eq!(s.fault_us.iter().sum::<u64>(), npages as u64);
        assert!(s.cold_ns > 0 && s.hot_ns > 0 && s.fault_ns >= s.cold_ns + s.hot_ns);
        // SAFETY: unmap the region mapped by registered_guest.
        unsafe { libc::munmap(mem, npages * hp) };
    }

    #[test]
    fn a_fault_on_a_range_unregistered_since_counts_as_unregistered_not_failed() {
        let Some((uffd, mem, mappings)) = registered_guest(2) else { return };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        std::fs::write(&path, vec![1u8; 2 * 4096]).unwrap();
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: 4096,
            fault_around: 8192,
            wp: false,
            local: None,
            read_ahead: None,
        };
        // As a balloon REMOVE leaves it: page 1 unregistered after its fault was read.
        // SAFETY: page 1 lies within the registered region.
        uffd.unregister(unsafe { mem.cast::<u8>().add(4096) }.cast(), 4096).unwrap();
        let addr = mem as u64 + 4096;
        assert_eq!(serve_pagefault(&uffd, &mappings, &backing, 4096, addr), ServeOutcome::Unregistered);
        // A retry after the REMOVE that deferred it, as the handler loop makes.
        let mut deferred = vec![addr];
        let stats = Stats::default();
        retry_deferred(&uffd, &mappings, &backing, 4096, &mut deferred, None, &stats, None);
        let s = stats.snapshot();
        assert_eq!((s.faults_unregistered, s.faults_failed_transient, deferred.len()), (1, 0, 0));
        // SAFETY: unmap the region mapped by registered_guest.
        unsafe { libc::munmap(mem, 2 * 4096) };
    }

    #[test]
    fn resident_reads_whole_ranges_and_caps_at_two_mib() {
        let dir = tempfile::tempdir().unwrap();
        let Some(path) = file_with_cold_pages(dir.path(), 8, &[5]) else {
            eprintln!("skipping: this filesystem keeps dropped pages cached");
            return;
        };
        let map = mmap_snapshot(&path).unwrap();
        let hp = crate::arch::host_page_size();
        assert_eq!(resident(map.addr, 5 * hp), Some(true));
        assert_eq!(resident(map.addr, 6 * hp), Some(false));
        // SAFETY: page 6 lies within the mapping.
        assert_eq!(resident(unsafe { map.addr.add(6 * hp) }, 2 * hp), Some(true));
    }

    #[test]
    fn fault_run_is_the_faulting_page_alone_without_fault_around() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        std::fs::write(&path, vec![1u8; 8 * 4096]).unwrap();
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: 4096,
            fault_around: 0,
            wp: false,
            local: None,
            read_ahead: None,
        };
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: 0x10_0000,
            size: 8 * 4096,
            offset: 4096,
            page_size: 4096,
            page_size_kib: 4096,
        }];
        let run = fault_run(&mappings, &backing, 4096, 0x10_2010).unwrap();
        assert_eq!(run, Run { start: 0x10_2000, page: 0x10_2000, end: 0x10_3000, file: 3 * 4096 });
        assert_eq!(run.src(&backing, run.start), backing.src_ptr(3 * 4096));
        assert!(fault_run(&mappings, &backing, 4096, 0x20_0000).is_none());
    }


    /// Word `w` of page `pg`'s content under `seed`; never zero, so a page that reads
    /// as zeros was never copied.
    fn golden_word(seed: u64, pg: usize, w: usize) -> u64 {
        let mut x = seed ^ ((pg as u64) << 20) ^ w as u64 ^ 0x9e37_79b9_7f4a_7c15;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)) | 1
    }

    fn golden_page(seed: u64, pg: usize) -> Vec<u8> {
        (0..4096 / 8).flat_map(|w| golden_word(seed, pg, w).to_ne_bytes()).collect()
    }

    /// A memory file of `npages` pages, each `golden_page(seed, pg)`, only those set in
    /// `only` when given (a sparse overlay), dropped from the page cache. Returns it
    /// and whether this filesystem let the pages go cold.
    fn golden_file(dir: &Path, name: &str, npages: usize, seed: u64, only: Option<&PresenceBitmap>) -> (PathBuf, bool) {
        use std::os::unix::fs::FileExt;
        let path = dir.join(name);
        let f = std::fs::File::create(&path).unwrap();
        f.set_len((npages * 4096) as u64).unwrap();
        for pg in (0..npages).filter(|&pg| only.is_none_or(|p| p.is_set(pg))) {
            f.write_all_at(&golden_page(seed, pg), (pg * 4096) as u64).unwrap();
        }
        f.sync_all().unwrap();
        // SAFETY: a valid fd and an in-file range.
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, (npages * 4096) as i64, libc::POSIX_FADV_DONTNEED) };
        let map = mmap_snapshot(&path).unwrap();
        let cold = resident(map.addr, 4096) == Some(false);
        (path, cold)
    }

    /// xorshift64, seeded: deterministic shuffles and choices for the stress tests.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn shuffled(&mut self, n: usize) -> Vec<usize> {
            let mut v: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                v.swap(i, self.below(i + 1));
            }
            v
        }
    }

    /// A handler thread running [`run`] over guest memory registered with `uffd`.
    struct Running {
        shutdown: mpsc::Sender<()>,
        drain: mpsc::SyncSender<mpsc::SyncSender<()>>,
        stats: Arc<Stats>,
        thread: thread::JoinHandle<HandlerExit>,
    }

    impl Running {
        fn start(uffd: &Uffd, mappings: &[GuestRegionUffdMapping], backing: Backing, workers: u32) -> Self {
            let fetch = (workers > 0).then(|| Fetcher::new(FetchPool::start(workers, Arc::new(Vec::new())).unwrap(), workers, Arc::default()));
            Self::with_fetcher(uffd, mappings, backing, fetch)
        }

        fn with_fetcher(uffd: &Uffd, mappings: &[GuestRegionUffdMapping], backing: Backing, fetch: Option<Fetcher>) -> Self {
            // SAFETY: `uffd` is alive; the duplicate is owned only by the handler.
            let handler_uffd = unsafe { Uffd::from_raw_fd(libc::dup(uffd.as_raw_fd())) };
            let (shutdown, shutdown_rx) = mpsc::channel();
            let (drain, drain_rx) = mpsc::sync_channel(0);
            let stats = Arc::new(Stats::default());
            let (mappings, s) = (mappings.to_vec(), Arc::clone(&stats));
            let page_size = backing.page_size;
            let thread = thread::spawn(move || {
                run(
                    handler_uffd,
                    mappings,
                    page_size,
                    backing,
                    Vec::new(),
                    None,
                    Arc::new(Vec::new()),
                    s,
                    shutdown_rx,
                    drain_rx,
                    None,
                    None,
                    fetch,
                )
            });
            Self { shutdown, drain, stats, thread }
        }

        fn drain(&self) {
            let (ack, done) = mpsc::sync_channel(0);
            self.drain.send(ack).unwrap();
            done.recv().unwrap();
        }

        fn stop(self) -> StatsSnapshot {
            self.shutdown.send(()).unwrap();
            assert_eq!(self.thread.join().unwrap(), HandlerExit::Clean);
            self.stats.snapshot()
        }
    }

    /// The bytes of guest page `pg`, read the way a vCPU would: faulting if absent.
    fn guest_page(mem: usize, pg: usize) -> Vec<u8> {
        // SAFETY: the page lies within registered guest memory the handler serves.
        (0..4096).step_by(8).flat_map(|i| unsafe { ptr::read_volatile((mem + pg * 4096 + i) as *const u64) }.to_ne_bytes()).collect()
    }

    /// Many threads fault every page of a cold memory file in their own order, each
    /// checking every byte, then every page is checked again: through the handler alone
    /// and through fetch workers, from one file and from an overlay over a base whose
    /// layers interleave within each fault-around block, with and without read-ahead;
    /// some threads fault in order, so read-ahead runs.
    #[test]
    fn parallel_faults_serve_every_page_from_its_layer() {
        let npages = 2048;
        for (layered, workers, ra) in [false, true]
            .into_iter()
            .flat_map(|l| [0u32, 1, 4].into_iter().flat_map(move |w| [false, true].map(|r| (l, w, r))))
        {
            {
                let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
                let dir = tempfile::tempdir().unwrap();
                let mut rng = Rng(0x5eed + u64::from(workers));
                let mut present = PresenceBitmap::with_pages(npages);
                // Runs of 1-7 pages flip layer, so blocks mix overlay and base pages.
                let mut pg = 0;
                let mut on = false;
                while pg < npages {
                    let len = 1 + rng.below(7);
                    for p in pg..(pg + len).min(npages) {
                        if on {
                            present.set(p);
                        }
                    }
                    pg += len;
                    on = !on;
                }
                let (overlay, cold) = golden_file(dir.path(), "mem.diff", npages, 1, layered.then_some(&present));
                let (base, present) = match layered {
                    true => (Some(mmap_snapshot(&golden_file(dir.path(), "mem.base", npages, 2, None).0).unwrap()), Some(Arc::new(present))),
                    false => (None, None),
                };
                let want = |pg: usize| match &present {
                    Some(p) if !p.is_set(pg) => golden_page(2, pg),
                    _ => golden_page(1, pg),
                };
                let backing = Backing {
                    overlay: mmap_snapshot(&overlay).unwrap(),
                    base,
                    present: present.clone(),
                    page_size: 4096,
                    fault_around: 64 << 10,
                    wp: false,
                    local: None,
                    read_ahead: ra.then(|| ReadAhead::start(1 << 20, Arc::default(), Arc::new(Vec::new())).unwrap()),
                };
                let handler = Running::start(&uffd, &mappings, backing, workers);
                let memu = mem as usize;
                let faulters: Vec<_> = (0..8u64)
                    .map(|t| {
                        let order = match t {
                            0 => (0..npages).collect(),
                            1 => (npages / 2..npages).chain(0..npages / 2).collect(),
                            _ => Rng(t + 1).shuffled(npages),
                        };
                        let present = present.clone();
                        thread::spawn(move || {
                            for pg in order {
                                let want = match &present {
                                    Some(p) if !p.is_set(pg) => golden_page(2, pg),
                                    _ => golden_page(1, pg),
                                };
                                assert!(guest_page(memu, pg) == want, "page {pg}");
                            }
                        })
                    })
                    .collect();
                faulters.into_iter().for_each(|f| f.join().unwrap());
                for pg in 0..npages {
                    assert!(guest_page(memu, pg) == want(pg), "layered={layered} workers={workers} ra={ra} page {pg}");
                }
                let st = handler.stop();
                assert_eq!(st.faults_failed_transient, 0);
                if !ra {
                    assert_eq!(st.read_ahead_pages, 0);
                }
                if workers > 0 && cold {
                    assert!(st.fetches > 0 && st.faults_fetched >= st.fetches, "{st:?}");
                    assert_eq!(st.fetch_us.iter().sum::<u64>(), st.fetches);
                }
                if workers == 0 {
                    assert_eq!((st.fetches, st.faults_fetched), (0, 0));
                }
                // SAFETY: unmap the region mapped by registered_guest.
                unsafe { libc::munmap(mem, npages * 4096) };
            }
        }
    }

    /// Faulting threads race a balloon discarding random ranges and a stream of drains,
    /// with fetch workers on. A discarded range must read as zeros from the moment its
    /// discard returns, as no copy may land after the REMOVE is handled; every other
    /// page holds its snapshot content; nothing reads as a mix of the two.
    #[test]
    fn discards_and_drains_racing_fetched_faults_never_resurrect_snapshot_data() {
        for seed in [1u64, 2, 3] {
            discard_stress(seed);
        }
    }

    fn discard_stress(seed: u64) {
        use std::sync::atomic::AtomicBool;
        let npages = 4096;
        let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = golden_file(dir.path(), "mem.snap", npages, seed, None);
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: 4096,
            fault_around: 64 << 10,
            wp: false,
            local: None,
            read_ahead: None,
        };
        let handler = Arc::new(Running::start(&uffd, &mappings, backing, 4));
        let discarded: Arc<Vec<AtomicBool>> = Arc::new((0..npages).map(|_| AtomicBool::new(false)).collect());
        let memu = mem as usize;
        let zero = vec![0u8; 4096];
        let faulters: Vec<_> = (0..6u64)
            .map(|t| {
                let (discarded, zero) = (Arc::clone(&discarded), zero.clone());
                thread::spawn(move || {
                    let mut rng = Rng(seed * 100 + t + 1);
                    for _ in 0..3000 {
                        let pg = rng.below(npages);
                        let was = discarded[pg].load(Ordering::Acquire);
                        let got = guest_page(memu, pg);
                        if was {
                            assert!(got == zero, "seed {seed}: page {pg} read snapshot data after its discard");
                        } else {
                            // A discard can zap the page between word reads; any other
                            // word means a wrong copy.
                            let want = golden_page(seed, pg);
                            let ok = got == want
                                || got == zero
                                || got.chunks(8).zip(want.chunks(8)).all(|(g, w)| g == w || g == [0u8; 8]);
                            assert!(ok, "seed {seed}: page {pg} holds neither its content nor zeros");
                        }
                    }
                })
            })
            .collect();
        let balloon = {
            let (discarded, zero) = (Arc::clone(&discarded), zero.clone());
            thread::spawn(move || {
                let mut rng = Rng(seed * 1000 + 7);
                for _ in 0..60 {
                    // 1-16 pages anywhere: discards split fault-around blocks and runs.
                    let (start, len) = (rng.below(npages), 1 + rng.below(16));
                    let len = len.min(npages - start);
                    // SAFETY: the range lies within registered guest memory.
                    let rc = unsafe { libc::madvise((memu + start * 4096) as *mut libc::c_void, len * 4096, libc::MADV_DONTNEED) };
                    assert_eq!(rc, 0);
                    for pg in start..start + len {
                        discarded[pg].store(true, Ordering::Release);
                    }
                    for pg in start..start + len {
                        assert!(guest_page(memu, pg) == zero, "seed {seed}: page {pg} not zero after discard");
                    }
                    thread::sleep(Duration::from_micros(200));
                }
            })
        };
        let drainer = {
            let handler = Arc::clone(&handler);
            thread::spawn(move || {
                for _ in 0..40 {
                    handler.drain();
                    thread::sleep(Duration::from_micros(500));
                }
            })
        };
        faulters.into_iter().for_each(|f| f.join().unwrap());
        balloon.join().unwrap();
        drainer.join().unwrap();
        for pg in 0..npages {
            let want = if discarded[pg].load(Ordering::Acquire) { zero.clone() } else { golden_page(seed, pg) };
            assert!(guest_page(memu, pg) == want, "seed {seed}: page {pg} final");
        }
        let st = Arc::into_inner(handler).unwrap().stop();
        assert_eq!(st.faults_failed_transient, 0, "{st:?}");
        // SAFETY: unmap the region mapped by registered_guest.
        unsafe { libc::munmap(mem, npages * 4096) };
    }

    /// Faults waiting on fetches that never land (a pool without workers) are served
    /// by a drain, and otherwise by the deadline.
    #[test]
    fn a_drain_or_the_deadline_serves_faults_whose_fetch_never_lands() {
        let npages = 64;
        for drain in [true, false] {
            let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
            let dir = tempfile::tempdir().unwrap();
            let (path, cold) = golden_file(dir.path(), "mem.snap", npages, 9, None);
            if !cold {
                eprintln!("skipping: this filesystem keeps dropped pages cached");
                return;
            }
            let backing = Backing {
                overlay: mmap_snapshot(&path).unwrap(),
                base: None,
                present: None,
                page_size: 4096,
                fault_around: 0,
                wp: false,
                local: None,
                read_ahead: None,
            };
            let deadline = if drain { Duration::from_secs(60) } else { Duration::from_millis(50) };
            let fetcher = Fetcher::new(FetchPool::start(0, Arc::new(Vec::new())).unwrap(), 0, Arc::default()).with_deadline(deadline);
            let handler = Running::with_fetcher(&uffd, &mappings, backing, Some(fetcher));
            let memu = mem as usize;
            // Every eighth page: far enough apart that read-around keeps each cold.
            let pages: Vec<usize> = (0..npages).step_by(8).collect();
            let faulters: Vec<_> = pages.iter().map(|&pg| thread::spawn(move || guest_page(memu, pg))).collect();
            let started = Instant::now();
            while handler.stats.faults_fetched.load(Ordering::Relaxed) < pages.len() as u64 {
                assert!(started.elapsed() < Duration::from_secs(10), "faults did not reach the fetcher");
                thread::sleep(Duration::from_millis(1));
            }
            if drain {
                handler.drain();
            }
            for (f, &pg) in faulters.into_iter().zip(&pages) {
                assert!(f.join().unwrap() == golden_page(9, pg), "page {pg}");
            }
            let st = handler.stop();
            assert_eq!(st.fetch_expired, if drain { 0 } else { pages.len() as u64 });
            assert_eq!(st.faults_served, pages.len() as u64);
            // SAFETY: unmap the region mapped by registered_guest.
            unsafe { libc::munmap(mem, npages * 4096) };
        }
    }

    /// With fetch workers, a fault on a chunk not yet local still waits for the chunk
    /// server and nothing reads the chunk early, while local cold pages are fetched.
    #[test]
    fn fetch_workers_leave_chunks_not_yet_local_to_the_chunk_server() {
        use std::os::unix::fs::FileExt;
        let ps = 4096usize;
        let npages = 16;
        let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len((npages * ps) as u64).unwrap();
        for pg in (0..npages).filter(|pg| !(4..8).contains(pg)) {
            f.write_at(&golden_page(5, pg), (pg * ps) as u64).unwrap();
        }
        f.sync_all().unwrap();
        // SAFETY: a valid fd and an in-file range.
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, (npages * ps) as i64, libc::POSIX_FADV_DONTNEED) };
        let (soft, hard) = (Duration::from_secs(5), Duration::from_secs(30));
        let (listener, client, local) = chunk_fixture(dir.path(), 4 * ps as u64, 4, &[1], soft, hard);
        let (mut server, _) = listener.accept().unwrap();
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            fault_around: 8 * ps,
            wp: false,
            local: Some(local),
            read_ahead: None,
        };
        // SAFETY: `uffd` is alive; the duplicate is owned only by the handler.
        let handler_uffd = unsafe { Uffd::from_raw_fd(libc::dup(uffd.as_raw_fd())) };
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let (_drain_tx, drain_rx) = mpsc::sync_channel(0);
        let stats = Arc::new(Stats::default());
        let s = Arc::clone(&stats);
        let handler = thread::spawn(move || {
            let fetch = Fetcher::new(FetchPool::start(2, Arc::new(Vec::new())).unwrap(), 2, Arc::default());
            run(
                handler_uffd, mappings, ps, backing, Vec::new(), None, Arc::new(Vec::new()), s, shutdown_rx, drain_rx, None,
                Some(client), Some(fetch),
            )
        });
        let memu = mem as usize;
        assert!(guest_page(memu, 1) == golden_page(5, 1));
        thread::sleep(Duration::from_millis(100));
        let resident = resident_pages(mem, npages);
        assert!(resident[..4].iter().all(|&r| r), "the fetched run fills local chunk 0");
        assert!(!resident[4..8].contains(&true), "missing chunk 1 left alone");
        let guest = thread::spawn(move || guest_page(memu, 6));
        assert_eq!(read_msg(&mut server), chunk_msg(CHUNK_FETCH, (0, 1), PRIORITY_FAULT));
        for pg in 4..8 {
            f.write_at(&golden_page(5, pg), (pg * ps) as u64).unwrap();
        }
        server.write_all(&chunk_msg(CHUNK_READY, (0, 1), 0)).unwrap();
        assert!(guest.join().unwrap() == golden_page(5, 6));
        for pg in 0..npages {
            assert!(guest_page(memu, pg) == golden_page(5, pg), "page {pg}");
        }
        shutdown_tx.send(()).unwrap();
        assert_eq!(handler.join().unwrap(), HandlerExit::Clean);
        assert_eq!(stats.snapshot().faults_failed_transient, 0);
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, npages * ps) };
    }

    /// Pages installed after a fetch are write-protected like any other copy, so a read
    /// served through the workers never makes a page writable or dirty.
    #[test]
    fn fetched_pages_install_write_protected() {
        let npages = 256;
        let (mem, mappings) = anon_guest(npages * 4096);
        let (uffd, wp) = match create_and_register(&mappings, None, Some(WP_FEATURES)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("skipping: userfaultfd unavailable: {e}");
                return;
            }
        };
        if !wp {
            assert!(!wp_required(), "this kernel offers async WP, yet copies fell back");
            eprintln!("skipping: no async userfaultfd write protection on this kernel");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = golden_file(dir.path(), "mem.snap", npages, 3, None);
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: 4096,
            fault_around: 64 << 10,
            wp: true,
            local: None,
            read_ahead: None,
        };
        let handler = Running::start(&uffd, &mappings, backing, 4);
        let memu = mem as usize;
        let readers: Vec<_> = (0..4u64)
            .map(|t| thread::spawn(move || Rng(t + 11).shuffled(npages).into_iter().all(|pg| guest_page(memu, pg) == golden_page(3, pg))))
            .collect();
        assert!(readers.into_iter().all(|r| r.join().unwrap()));
        for pg in 0..npages {
            assert!(uffd_wp((memu + pg * 4096) as *const libc::c_void), "page {pg} lost write protection on a read");
        }
        handler.stop();
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, npages * 4096) };
    }

    /// KVM's dirty log when a vCPU reads page 2 and writes page 3, both served by the
    /// handler through `workers` fetch workers; the code page is copied up front.
    #[cfg(target_arch = "x86_64")]
    fn guest_dirty_log_served(workers: u32) -> Option<(u64, bool)> {
        use kvm_bindings::{KVM_MEM_LOG_DIRTY_PAGES, kvm_userspace_memory_region};
        use kvm_ioctls::{Kvm, VcpuExit};

        let ps = 4096usize;
        let total = 4 * ps;
        let (mem, mappings) = anon_guest(total);
        let (uffd, wp) = create_and_register(&mappings, None, Some(WP_FEATURES)).ok()?;
        // Real mode at 0x1000: mov al, [0x2000]; mov [0x3000], al; hlt.
        let mut code = vec![0u8; 2 * ps];
        code[ps..ps + 7].copy_from_slice(&[0xa0, 0x00, 0x20, 0xa2, 0x00, 0x30, 0xf4]);
        // SAFETY: `code` covers pages 0 and 1, both registered.
        unsafe { uffd_copy(&uffd, code.as_ptr().cast(), mem, 2 * ps, wp) }.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        let mut image = vec![0u8; total];
        image[2 * ps] = 0x5a;
        std::fs::write(&path, &image).unwrap();
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: ps,
            fault_around: 0,
            wp,
            local: None,
            read_ahead: None,
        };
        let handler = Running::start(&uffd, &mappings, backing, workers);

        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let region = kvm_userspace_memory_region {
            slot: 0,
            flags: KVM_MEM_LOG_DIRTY_PAGES,
            guest_phys_addr: 0,
            memory_size: total as u64,
            userspace_addr: mem as u64,
        };
        // SAFETY: `mem` stays mapped until the VM is dropped below.
        unsafe { vm.set_user_memory_region(region) }.unwrap();
        let mut vcpu = vm.create_vcpu(0).unwrap();
        let mut sregs = vcpu.get_sregs().unwrap();
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        vcpu.set_sregs(&sregs).unwrap();
        let mut regs = vcpu.get_regs().unwrap();
        regs.rip = ps as u64;
        regs.rflags = 2;
        vcpu.set_regs(&regs).unwrap();
        assert!(matches!(vcpu.run().unwrap(), VcpuExit::Hlt));
        let dirty = vm.get_dirty_log(0, total).unwrap()[0];
        // SAFETY: page 3 was written by the guest.
        assert_eq!(unsafe { *mem.cast::<u8>().add(3 * ps) }, 0x5a);
        drop(vcpu);
        drop(vm);
        let st = handler.stop();
        assert!(st.faults_served >= 2, "{st:?}");
        // SAFETY: the VM no longer maps the region.
        unsafe { libc::munmap(mem, total) };
        Some((dirty, wp))
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn kvm_logs_only_written_pages_dirty_when_faults_are_fetched() {
        for workers in [0u32, 2] {
            match guest_dirty_log_served(workers) {
                Some((dirty, true)) => assert_eq!(dirty, 0b1000, "workers {workers}: only the written page"),
                Some((_, false)) => {
                    assert!(!wp_required(), "this kernel offers async WP, yet copies fell back");
                    eprintln!("skipping: no async userfaultfd write protection here");
                    return;
                }
                None => {
                    eprintln!("skipping: userfaultfd unavailable");
                    return;
                }
            }
        }
    }

    #[test]
    fn setup_rejects_too_many_fetch_workers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem.snap");
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let mut cfg = config_from_paths(&path, None, None, None, false, false, false, 0, false);
        cfg.fault_fetch_workers = MAX_FETCH_WORKERS + 1;
        let state = GuestMemoryState::default();
        let err = setup(cfg, &state, None, false, HugePageConfig::None, Arc::new(Vec::new())).err().unwrap();
        assert!(matches!(err, InternalUffdError::FetchWorkersInvalid(65)), "{err}");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        /// A fault's run holds its page, stays within its block and region, takes only
        /// pages of the faulting page's layer whose chunks are local, and stops only at
        /// the block, the region, a change of layer or a missing chunk.
        #[test]
        fn fault_run_is_the_largest_same_source_local_run_in_the_block(
            presence in proptest::collection::vec(proptest::prelude::any::<u64>(), 4),
            local in proptest::prelude::any::<u64>(),
            region_pages in 64usize..256,
            region_offset_pages in 0usize..4,
            block_log in 1u32..7,
            fault in 0usize..256,
        ) {
            let ps = 4096u64;
            let npages = 256usize;
            let dir = tempfile::tempdir().unwrap();
            let (ov, base) = (dir.path().join("mem.diff"), dir.path().join("mem.base"));
            std::fs::write(&ov, vec![0u8; npages * 4096]).unwrap();
            std::fs::write(&base, vec![0u8; npages * 4096]).unwrap();
            let present = PresenceBitmap { bits: presence };
            // Chunks of four pages; set bits are local, in both layers alike.
            let chunks = || Some(Arc::new(ChunkBits(vec![AtomicU64::new(local)])));
            let backing = Backing {
                overlay: mmap_snapshot(&ov).unwrap(),
                base: Some(mmap_snapshot(&base).unwrap()),
                present: Some(Arc::new(present)),
                page_size: 4096,
                fault_around: (4096usize) << block_log,
                wp: false,
                local: Some(LocalChunks { size: 4 * ps, layers: [chunks(), chunks()] }),
                read_ahead: None,
            };
            let region_offset = region_offset_pages as u64 * ps;
            let region_pages = region_pages.min(npages - region_offset_pages);
            #[allow(deprecated)]
            let mappings = vec![GuestRegionUffdMapping {
                base_host_virt_addr: 0x4000_0000,
                size: region_pages * 4096,
                offset: region_offset,
                page_size: 4096,
                page_size_kib: 4096,
            }];
            let fault = fault % region_pages;
            let addr = 0x4000_0000 + fault as u64 * ps + 123;
            let run = fault_run(&mappings, &backing, 4096, addr).unwrap();
            let base_addr = 0x4000_0000u64;
            let file = |a: u64| region_offset + (a - base_addr);
            let layer = |a: u64| backing.present.as_ref().unwrap().is_set((file(a) / ps) as usize);
            let page = base_addr + fault as u64 * ps;
            let block = ps << block_log;
            let lo = (page - (file(page) & (block - 1))).max(base_addr);
            let hi = (page - (file(page) & (block - 1)) + block).min(base_addr + (region_pages as u64) * ps);
            proptest::prop_assert_eq!(run.page, page);
            proptest::prop_assert!(lo <= run.start && run.start <= page && page < run.end && run.end <= hi);
            proptest::prop_assert_eq!(run.file, file(run.start));
            let same = |a: u64| layer(a) == layer(page) && backing.missing(file(a)).is_none();
            for a in (run.start..run.end).step_by(4096) {
                proptest::prop_assert!(a == page || same(a), "page {:#x} of the run is from elsewhere", a);
            }
            proptest::prop_assert!(run.start == lo || !same(run.start - ps));
            proptest::prop_assert!(run.end == hi || !same(run.end));
        }
    }

    fn run_at(k: u64, block: u64) -> Run {
        let start = 0x4000_0000 + k * block;
        Run { start, page: start, end: start + block, file: k * block }
    }

    #[test]
    fn read_ahead_follows_forward_runs_as_far_ahead_as_they_have_run() {
        let block = 64u64 << 10;
        let ra = ReadAhead::new(16 * block, Arc::default()).0;
        // A lone fault starts a stream but reads nothing ahead.
        assert_eq!(ra.fault(&run_at(0, block)), None);
        // Its retry, as for a deferred fault, neither reads nor replaces it.
        assert_eq!(ra.fault(&run_at(0, block)), None);
        let mut frontier = run_at(1, block).end;
        for k in 1..64 {
            let run = run_at(k, block);
            if let Some((from, to)) = ra.fault(&run) {
                // Contiguous with what was asked before, ahead of the guest, and never
                // further than the run so far or the max.
                assert_eq!(from, frontier, "fault {k}");
                assert!(to > run.end && to - run.end <= (k + 1).clamp(2, 16) * block, "fault {k}: {to:#x}");
                frontier = to;
            }
            // The guest never catches up with the reads.
            assert!(frontier > run.end, "fault {k}");
        }
        // A fault elsewhere starts its own stream; the first one carries on.
        assert_eq!(ra.fault(&run_at(1000, block)), None);
        assert!(ra.fault(&run_at(64, block)).is_none_or(|(from, _)| from == frontier));
    }

    #[test]
    fn read_ahead_never_reads_past_a_cap_smaller_than_the_block() {
        let block = 2048u64 << 10;
        let ra = ReadAhead::new(64 << 10, Arc::default()).0;
        assert_eq!(ra.fault(&run_at(0, block)), None);
        for k in 1..8 {
            let run = run_at(k, block);
            if let Some((from, to)) = ra.fault(&run) {
                assert!(from >= run.end && to - run.end <= 64 << 10, "fault {k}: {from:#x}..{to:#x}");
                assert!(to - from <= 64 << 10 && (to - from).is_multiple_of(4096), "fault {k}: {from:#x}..{to:#x}");
            }
        }
    }

    #[test]
    fn read_ahead_window_follows_page_runs_inside_a_large_block() {
        // Layer changes cut a 2 MiB block's faults to a page each: two in a row ask for
        // the two pages they span, not a block's worth.
        let ps = 4096u64;
        let ra = ReadAhead::new(4 << 20, Arc::default()).0;
        let page = |k: u64| Run { start: 0x4000_0000 + k * ps, page: 0x4000_0000 + k * ps, end: 0x4000_0000 + (k + 1) * ps, file: k * ps };
        assert_eq!(ra.fault(&page(0)), None);
        assert_eq!(ra.fault(&page(1)), Some((page(1).end, page(1).end + 2 * ps)));
    }

    #[test]
    fn ahead_runs_stop_after_a_bounded_number_of_runs() {
        let npages = 1024;
        let dir = tempfile::tempdir().unwrap();
        let (ov, base) = (dir.path().join("mem.diff"), dir.path().join("mem.base"));
        std::fs::write(&ov, vec![0u8; npages * 4096]).unwrap();
        std::fs::write(&base, vec![0u8; npages * 4096]).unwrap();
        // Overlay and base pages alternate: every page is its own run.
        let mut present = PresenceBitmap::with_pages(npages);
        (0..npages).step_by(2).for_each(|pg| present.set(pg));
        let backing = Backing {
            overlay: mmap_snapshot(&ov).unwrap(),
            base: Some(mmap_snapshot(&base).unwrap()),
            present: Some(Arc::new(present)),
            page_size: 4096,
            fault_around: 2048 << 10,
            wp: false,
            local: None,
            read_ahead: None,
        };
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: 0x4000_0000,
            size: npages * 4096,
            offset: 0,
            page_size: 4096,
            page_size_kib: 4096,
        }];
        let (runs, end) = ahead_runs(&mappings, &backing, 0x4000_0000, 0x4000_0000 + (npages as u64) * 4096);
        assert_eq!(runs.len(), MAX_AHEAD_RUNS);
        assert!(runs.iter().all(|&(_, _, len)| len == 4096));
        // The next batch starts where this one stopped.
        assert_eq!(end, 0x4000_0000 + (MAX_AHEAD_RUNS as u64) * 4096);
        let ra = ReadAhead::new(4 << 20, Arc::default()).0;
        let page = |k: u64| Run { start: 0x4000_0000 + k * 4096, page: 0x4000_0000 + k * 4096, end: 0x4000_0000 + (k + 1) * 4096, file: k * 4096 };
        ra.fault(&page(0));
        // Pages 2-3 asked for, only page 2 read: the next batch starts at page 3.
        assert_eq!(ra.fault(&page(1)), Some((page(2).start, page(4).start)));
        ra.asked(&page(1), page(3).start);
        assert_eq!(ra.fault(&page(2)).map(|(from, _)| from), Some(page(3).start));
    }

    /// A monolithic file shorter than guest memory: faults in order over all of it are
    /// served while read-ahead never advises past the file's end.
    #[test]
    fn read_ahead_stops_at_the_end_of_a_short_file() {
        let (file_pages, npages) = (48, 128);
        let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
        let dir = tempfile::tempdir().unwrap();
        let (overlay, _) = golden_file(dir.path(), "mem", file_pages, 1, None);
        let backing = Backing {
            overlay: mmap_snapshot(&overlay).unwrap(),
            base: None,
            present: None,
            page_size: 4096,
            fault_around: 64 << 10,
            wp: false,
            local: None,
            read_ahead: Some(ReadAhead::start(1 << 20, Arc::default(), Arc::new(Vec::new())).unwrap()),
        };
        let handler = Running::start(&uffd, &mappings, backing, 0);
        for pg in 0..file_pages {
            assert!(guest_page(mem as usize, pg) == golden_page(1, pg), "page {pg}");
        }
        let st = handler.stop();
        assert!(st.read_ahead_pages > 0 && st.read_ahead_pages <= file_pages as u64, "{st:?}");
    }

    /// A read-ahead thread stuck in its advice, as on a file whose I/O lock a write
    /// holds while it faults on guest memory, holds up no fault: requests past its
    /// queue are dropped.
    #[test]
    fn a_stuck_read_ahead_thread_holds_up_no_fault() {
        let npages = 256;
        let Some((uffd, mem, mappings)) = registered_guest(npages) else { return };
        let dir = tempfile::tempdir().unwrap();
        let (overlay, _) = golden_file(dir.path(), "mem", npages, 1, None);
        let (ra, _stuck) = ReadAhead::new(1 << 20, Arc::default());
        while ra.queue(ptr::null(), 0) {}
        let backing = Backing {
            overlay: mmap_snapshot(&overlay).unwrap(),
            base: None,
            present: None,
            page_size: 4096,
            fault_around: 64 << 10,
            wp: false,
            local: None,
            read_ahead: Some(ra),
        };
        let handler = Running::start(&uffd, &mappings, backing, 0);
        for pg in 0..npages {
            assert!(guest_page(mem as usize, pg) == golden_page(1, pg), "page {pg}");
        }
        let st = handler.stop();
        assert_eq!((st.read_ahead_pages, st.faults_failed_transient), (0, 0), "{st:?}");
        // SAFETY: unmap the region mapped by registered_guest.
        unsafe { libc::munmap(mem, npages * 4096) };
    }

    /// While serving inline, faults taken by a write of guest memory into the very
    /// memory file they are served from, as a diff snapshot makes, are served on the
    /// handler thread alone: nothing is fetched or read ahead, which on a filesystem
    /// whose advice takes the file's I/O lock would wait on the write. Afterwards
    /// faults are fetched and read ahead again.
    #[test]
    fn a_write_into_the_served_file_is_served_inline() {
        use std::os::unix::fs::FileExt;
        let npages = 512;
        let Some((uffd, mem, mappings)) = registered_guest_with(npages, false) else { return };
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = golden_file(dir.path(), "mem.diff", npages, 3, None);
        let inline = Arc::new(AtomicBool::new(false));
        let (ra, advice) = ReadAhead::new(1 << 20, Arc::clone(&inline));
        let backing = Backing {
            overlay: mmap_snapshot(&path).unwrap(),
            base: None,
            present: None,
            page_size: 4096,
            fault_around: 64 << 10,
            wp: false,
            local: None,
            read_ahead: Some(ra),
        };
        let pool = FetchPool::start(2, Arc::new(Vec::new())).unwrap();
        let handler = Running::with_fetcher(&uffd, &mappings, backing, Some(Fetcher::new(pool, 2, Arc::clone(&inline))));
        let half = npages / 2 * 4096;
        let guard = ServeInline(Arc::clone(&inline));
        inline.store(true, Ordering::Relaxed);
        handler.drain();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        // SAFETY: the first half of registered guest memory, faulted in by the write.
        file.write_all_at(unsafe { std::slice::from_raw_parts(mem as *const u8, half) }, 0).unwrap();
        let st = handler.stats.snapshot();
        assert_eq!((st.fetches, st.faults_fetched, st.read_ahead_pages), (0, 0, 0), "{st:?}");
        assert_eq!(advice.try_iter().count(), 0);
        drop(guard);
        // SAFETY: a valid fd and an in-file range.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), half as i64, half as i64, libc::POSIX_FADV_DONTNEED) };
        let cold = resident(mmap_snapshot(&path).unwrap().addr.wrapping_add(half), 4096) == Some(false);
        for pg in 0..npages {
            assert!(guest_page(mem as usize, pg) == golden_page(3, pg), "page {pg}");
        }
        let st = handler.stop();
        assert!(st.read_ahead_pages > 0 && advice.try_iter().count() > 0, "{st:?}");
        if cold {
            assert!(st.fetches > 0, "{st:?}");
        }
        // SAFETY: unmap the region mapped by registered_guest.
        unsafe { libc::munmap(mem, npages * 4096) };
    }

    /// On XFS, read-ahead advice takes the file's I/O lock, which a write into the
    /// file holds while it faults on guest memory. A write of guest memory into the
    /// memory file the handler serves it from, in order so read-ahead runs, completes:
    /// on the handler thread alone, and with fetch workers while serving inline. Runs
    /// where FC_TEST_XFS_DIR names a directory on XFS.
    #[test]
    fn a_write_into_the_served_file_completes_on_xfs() {
        use std::os::unix::fs::FileExt;
        let Some(xfs) = std::env::var_os("FC_TEST_XFS_DIR") else {
            eprintln!("skipping: FC_TEST_XFS_DIR unset");
            return;
        };
        let npages = 4096;
        for (workers, inline) in [(0u32, false), (2, true)] {
            let Some((uffd, mem, mappings)) = registered_guest_with(npages, false) else { return };
            let dir = tempfile::tempdir_in(&xfs).unwrap();
            let (path, _) = golden_file(dir.path(), "mem.diff", npages, 5, None);
            let flag = Arc::new(AtomicBool::new(inline));
            let backing = Backing {
                overlay: mmap_snapshot(&path).unwrap(),
                base: None,
                present: None,
                page_size: 4096,
                fault_around: 64 << 10,
                wp: false,
                local: None,
                read_ahead: Some(ReadAhead::start(1 << 20, Arc::clone(&flag), Arc::new(Vec::new())).unwrap()),
            };
            let fetch = (workers > 0)
                .then(|| Fetcher::new(FetchPool::start(workers, Arc::new(Vec::new())).unwrap(), workers, Arc::clone(&flag)));
            let handler = Running::with_fetcher(&uffd, &mappings, backing, fetch);
            let (memu, (done, wrote)) = (mem as usize, mpsc::channel());
            thread::spawn(move || {
                let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                // SAFETY: registered guest memory, faulted in by the write.
                let guest = unsafe { std::slice::from_raw_parts(memu as *const u8, npages * 4096) };
                let _ = done.send(file.write_all_at(guest, 0).is_ok());
            });
            assert_eq!(wrote.recv_timeout(Duration::from_secs(30)), Ok(true), "workers={workers}: the write is stuck");
            for pg in 0..npages {
                assert!(guest_page(memu, pg) == golden_page(5, pg), "workers={workers} page {pg}");
            }
            let st = handler.stop();
            assert_eq!(st.faults_failed_transient, 0, "{st:?}");
            if inline {
                assert_eq!((st.fetches, st.read_ahead_pages), (0, 0), "{st:?}");
            }
            // SAFETY: unmap the region mapped by registered_guest.
            unsafe { libc::munmap(mem, npages * 4096) };
        }
    }

    #[test]
    fn read_ahead_tracks_streams_side_by_side_and_replaces_the_oldest() {
        let block = 64u64 << 10;
        let ra = ReadAhead::new(1 << 20, Arc::default()).0;
        let (a, b) = (0u64, 500u64);
        for k in 0..3 {
            let (ra_a, ra_b) = (ra.fault(&run_at(a + k, block)), ra.fault(&run_at(b + k, block)));
            assert_eq!((ra_a.is_some(), ra_b.is_some()), (k > 0, k > 0), "fault {k}");
        }
        // STREAMS lone faults push both streams out.
        for k in 0..STREAMS as u64 {
            ra.fault(&run_at(2000 + 10 * k, block));
        }
        assert_eq!(ra.fault(&run_at(a + 3, block)), None);
    }

    #[test]
    fn ahead_runs_split_by_layer_and_stop_at_the_region_end_and_missing_chunks() {
        let ps = 4096u64;
        let dir = tempfile::tempdir().unwrap();
        let (ov, base) = (dir.path().join("mem.diff"), dir.path().join("mem.base"));
        std::fs::write(&ov, vec![0u8; 64 * 4096]).unwrap();
        std::fs::write(&base, vec![0u8; 64 * 4096]).unwrap();
        let mut present = PresenceBitmap::with_pages(64);
        for pg in [2, 3, 6] {
            present.set(pg);
        }
        // Chunks of 8 pages; chunk 3 (pages 24-31) is not local in the base.
        let chunks = |missing: u64| Some(Arc::new(ChunkBits(vec![AtomicU64::new(!(1 << missing))])));
        let backing = Backing {
            overlay: mmap_snapshot(&ov).unwrap(),
            base: Some(mmap_snapshot(&base).unwrap()),
            present: Some(Arc::new(present)),
            page_size: 4096,
            fault_around: 16 * 4096,
            wp: false,
            local: Some(LocalChunks { size: 8 * ps, layers: [chunks(63), chunks(3)] }),
            read_ahead: None,
        };
        // A region of 20 pages at file page 1.
        #[allow(deprecated)]
        let mappings = vec![GuestRegionUffdMapping {
            base_host_virt_addr: 0x4000_0000,
            size: 20 * 4096,
            offset: ps,
            page_size: 4096,
            page_size_kib: 4096,
        }];
        let g = |file_pg: u64| 0x4000_0000 + (file_pg - 1) * ps;
        assert_eq!(
            ahead_runs(&mappings, &backing, g(1), g(9)).0,
            vec![(1, ps, ps), (0, 2 * ps, 2 * ps), (1, 4 * ps, 2 * ps), (0, 6 * ps, ps), (1, 7 * ps, 2 * ps)]
        );
        assert_eq!(ahead_runs(&mappings, &backing, g(15), g(40)).0, vec![(1, 15 * ps, 6 * ps)], "cut at the region end");
        let mappings = [GuestRegionUffdMapping { size: 40 * 4096, ..mappings[0] }];
        assert_eq!(ahead_runs(&mappings, &backing, g(20), g(40)).0, vec![(1, 20 * ps, 4 * ps)], "cut at the missing chunk");
        assert_eq!(ahead_runs(&mappings, &backing, g(60), g(70)).0, vec![], "outside every region");
        let (ra, advice) = ReadAhead::new(1 << 20, Arc::default());
        assert_eq!(read_ahead(&backing, &ra, &ahead_runs(&mappings, &backing, g(1), g(9)).0), 8);
        // Queued for the read-ahead thread, one range per run, each in its own file.
        let at = |m: &SnapshotMmap, pg: u64| m.addr as usize + (pg * ps) as usize;
        let (ov, base) = (&backing.overlay, backing.base.as_ref().unwrap());
        let want = [(at(base, 1), 4096), (at(ov, 2), 8192), (at(base, 4), 8192), (at(ov, 6), 4096), (at(base, 7), 8192)];
        assert_eq!(advice.try_iter().collect::<Vec<_>>(), want);
    }

    #[test]
    fn setup_rejects_an_invalid_stream_read_ahead() {
        // Below a page, not a power of two, above the max.
        for kib in [1u32, 2, 3, 100, 131072] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = config_from_paths(&dir.path().join("none"), None, None, None, false, false, false, 64, false);
            cfg.stream_read_ahead_kib = kib;
            let err = setup(cfg, &GuestMemoryState::default(), None, false, HugePageConfig::None, Arc::new(Vec::new())).err().unwrap();
            assert!(matches!(err, InternalUffdError::ReadAheadInvalid(k) if k == kib), "{kib}: {err}");
        }
    }

    #[test]
    fn uffdio_copy_request_matches_the_linux_uapi() {
        assert_eq!(ioctl::UFFDIO_COPY(), 0xC028_AA03);
    }

    #[test]
    fn wp_copies_stay_write_protected_until_the_kernel_resolves_the_first_write() {
        let ps = 4096usize;
        let (mem, mappings) = anon_guest(2 * ps);
        let (uffd, wp) = match create_and_register(&mappings, None, Some(WP_FEATURES)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("skipping: userfaultfd unavailable: {e}");
                return;
            }
        };
        if !wp {
            assert!(!wp_required(), "this kernel offers async WP, yet copies fell back");
            eprintln!("skipping: no async userfaultfd write protection on this kernel");
            return;
        }
        let src = vec![0xAAu8; ps];
        // SAFETY: `src` holds a page and `mem` is registered in WP mode.
        unsafe { uffd_copy(&uffd, src.as_ptr().cast(), mem, ps, true) }.unwrap();
        // SAFETY: the page was just installed.
        assert_eq!(unsafe { *mem.cast::<u8>() }, 0xAA);
        assert!(uffd_wp(mem), "a read leaves the page write-protected");
        // No handler runs here: async mode resolves the write without one.
        // SAFETY: as above.
        unsafe { *mem.cast::<u8>() = 1 };
        assert!(!uffd_wp(mem), "the first write lifts write protection");
        assert!(uffd.read_event().unwrap().is_none(), "no message for the write");
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, 2 * ps) };
    }

    #[test]
    fn refused_wp_features_fall_back_to_plain_copies() {
        let ps = 4096usize;
        let (mem, mappings) = anon_guest(ps);
        // No kernel knows bit 63, so the feature request is refused.
        let refused = WP_FEATURES | FeatureFlags::from_bits_retain(1 << 63);
        let (uffd, wp) = match create_and_register(&mappings, None, Some(refused)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("skipping: userfaultfd unavailable: {e}");
                return;
            }
        };
        assert!(!wp);
        let src = vec![0xAAu8; ps];
        // SAFETY: `src` holds a page and `mem` is registered.
        unsafe { uffd_copy(&uffd, src.as_ptr().cast(), mem, ps, false) }.unwrap();
        assert!(!uffd_wp(mem));
        // SAFETY: unmap the region mapped above.
        unsafe { libc::munmap(mem, ps) };
    }

    /// KVM's dirty log after a guest reads page 2 and writes page 3 of memory filled by
    /// userfaultfd copies, with whether the copies write-protected.
    #[cfg(target_arch = "x86_64")]
    fn guest_dirty_log(wp_features: Option<FeatureFlags>) -> Option<(u64, bool)> {
        use kvm_bindings::{KVM_MEM_LOG_DIRTY_PAGES, kvm_userspace_memory_region};
        use kvm_ioctls::{Kvm, VcpuExit};

        let ps = 4096usize;
        let total = 4 * ps;
        let (mem, mappings) = anon_guest(total);
        let (uffd, wp) = create_and_register(&mappings, None, wp_features).ok()?;
        // Real mode at 0x1000: mov al, [0x2000]; mov [0x3000], al; hlt.
        let mut image = vec![0u8; total];
        image[ps..ps + 7].copy_from_slice(&[0xa0, 0x00, 0x20, 0xa2, 0x00, 0x30, 0xf4]);
        // SAFETY: `image` and `mem` are both `total` bytes; `mem` is registered.
        unsafe { uffd_copy(&uffd, image.as_ptr().cast(), mem, total, wp) }.unwrap();

        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let region = kvm_userspace_memory_region {
            slot: 0,
            flags: KVM_MEM_LOG_DIRTY_PAGES,
            guest_phys_addr: 0,
            memory_size: total as u64,
            userspace_addr: mem as u64,
        };
        // SAFETY: `mem` stays mapped until the VM is dropped below.
        unsafe { vm.set_user_memory_region(region) }.unwrap();
        let mut vcpu = vm.create_vcpu(0).unwrap();
        let mut sregs = vcpu.get_sregs().unwrap();
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        vcpu.set_sregs(&sregs).unwrap();
        let mut regs = vcpu.get_regs().unwrap();
        regs.rip = ps as u64;
        regs.rflags = 2;
        vcpu.set_regs(&regs).unwrap();
        assert!(matches!(vcpu.run().unwrap(), VcpuExit::Hlt));
        let dirty = vm.get_dirty_log(0, total).unwrap()[0];
        drop(vcpu);
        drop(vm);
        // SAFETY: the VM no longer maps the region.
        unsafe { libc::munmap(mem, total) };
        Some((dirty, wp))
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn kvm_logs_a_wp_copied_page_dirty_only_once_the_guest_writes_it() {
        let Some((plain, false)) = guest_dirty_log(None) else {
            eprintln!("skipping: userfaultfd unavailable");
            return;
        };
        // A plain copy leaves the page writable, so KVM maps it writable on a read too
        // and logs it dirty: the code page and the page read, beside the page written.
        assert_eq!(plain, 0b1110);
        match guest_dirty_log(Some(WP_FEATURES)) {
            Some((wp, true)) => assert_eq!(wp, 0b1000, "only the written page"),
            _ => {
                assert!(!wp_required(), "this kernel offers async WP, yet copies fell back");
                eprintln!("skipping WP: no async userfaultfd write protection here");
            }
        }
    }
}
