// Copyright 2026 Superserve AI. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Parallel fetch for the fault handler: worker threads read cold source pages into
//! the page cache so the handler thread's own `UFFDIO_COPY` finds them there. The
//! workers touch only the memory files' mappings, never guest memory, and issue no
//! userfaultfd ioctls, so every install stays ordered with REMOVE handling on the one
//! handler thread. A fetch only speeds a copy up: any fault waiting on one can be
//! served inline at any time and still be correct.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

use crate::seccomp::{BpfProgram, apply_filter};

/// Most fetch workers a restore may ask for.
pub(super) const MAX_FETCH_WORKERS: u32 = 64;
/// Most fault fetches queued or running at once, expired ones included; past it a
/// fault is served inline, as with no workers, so neither a fault storm nor stalled
/// workers can grow the queue without bound.
pub(super) const MAX_FETCHES: usize = 256;
/// Access-log pages each worker may be fetching ahead of the guest.
const PREFETCH_PER_WORKER: usize = 2;
/// A fetch outstanding this long has its faults served inline: a worker that is gone
/// or stuck costs a fault no more than the inline read it replaced.
pub(super) const FETCH_DEADLINE: Duration = Duration::from_secs(1);
/// Workers only touch pages and wait on locks.
const WORKER_STACK: usize = 256 << 10;

/// What a fetch is for: the faults waiting on the run that starts at this guest
/// address, or the access-log page at this file offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum FetchTag {
    Fault(u64),
    Prefetch(u64),
}

/// `len` bytes of a memory file's mapping at `addr` to bring into the page cache.
#[derive(Debug, Clone, Copy)]
struct Job {
    addr: usize,
    len: usize,
    tag: FetchTag,
    queued: Instant,
}

/// Fault fetches go before prefetches, each in the order queued.
#[derive(Debug, Default)]
struct Queue {
    faults: VecDeque<Job>,
    prefetch: VecDeque<Job>,
    stop: bool,
}

impl Queue {
    fn pop(&mut self) -> Option<Job> {
        self.faults.pop_front().or_else(|| self.prefetch.pop_front())
    }
}

type Shared = Arc<(Mutex<Queue>, Condvar)>;

/// Reads `len` bytes of a memory file's mapping at `addr` (page-aligned) into the page
/// cache: one readahead request for the run, then a read of each host page so this
/// returns once all of them have landed.
///
/// # Safety
///
/// `addr` must be a readable file mapping of at least `len` bytes.
unsafe fn fetch_into_cache(addr: *const u8, len: usize) {
    let host = crate::arch::host_page_size();
    // SAFETY: the caller vouches for the range; WILLNEED only starts reads.
    unsafe { libc::madvise(addr as *mut libc::c_void, len, libc::MADV_WILLNEED) };
    for off in (0..len).step_by(host) {
        // SAFETY: as above.
        unsafe { std::ptr::read_volatile(addr.add(off)) };
    }
}

/// The worker threads and the channel their completions come back on.
#[derive(Debug)]
pub(super) struct FetchPool {
    shared: Shared,
    done: mpsc::Receiver<(FetchTag, Instant)>,
    /// Signalled after each completion, for the handler's poll.
    pub(super) ready: EventFd,
    /// Set when a worker could not start; fetching then stops.
    broken: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl FetchPool {
    /// Starts `n` workers, each confined by `filter` before it takes a job.
    pub(super) fn start(n: u32, filter: Arc<BpfProgram>) -> std::io::Result<Self> {
        let shared: Shared = Arc::default();
        let (tx, done) = mpsc::channel();
        let ready = EventFd::new(EFD_NONBLOCK)?;
        let broken = Arc::new(AtomicBool::new(false));
        let mut pool = Self {
            shared,
            done,
            ready,
            broken,
            workers: Vec::new(),
        };
        for i in 0..n {
            let (shared, tx, ready, broken, filter) = (
                Arc::clone(&pool.shared),
                tx.clone(),
                pool.ready.try_clone()?,
                Arc::clone(&pool.broken),
                Arc::clone(&filter),
            );
            let worker = thread::Builder::new()
                .name(format!("uffd-fetch-{i}"))
                .stack_size(WORKER_STACK)
                .spawn(move || {
                    if let Err(e) = apply_filter(filter.as_slice()) {
                        log::error!("uffd-fetch: failed to apply seccomp filter, fetching stops: {e:?}");
                        broken.store(true, Ordering::Relaxed);
                        return;
                    }
                    work(&shared, &tx, &ready);
                })?;
            pool.workers.push(worker);
        }
        Ok(pool)
    }

    fn push(&self, job: Job) {
        let (lock, cvar) = &*self.shared;
        let mut q = lock.lock().unwrap_or_else(PoisonError::into_inner);
        match job.tag {
            FetchTag::Fault(_) => q.faults.push_back(job),
            FetchTag::Prefetch(_) => q.prefetch.push_back(job),
        }
        cvar.notify_one();
    }

    /// Drops every job no worker has taken yet, returning how many were fault fetches
    /// and how many prefetches.
    fn clear(&self) -> (usize, usize) {
        let mut q = self.shared.0.lock().unwrap_or_else(PoisonError::into_inner);
        let cleared = (q.faults.len(), q.prefetch.len());
        q.faults.clear();
        q.prefetch.clear();
        cleared
    }
}

impl Drop for FetchPool {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        lock.lock().unwrap_or_else(PoisonError::into_inner).stop = true;
        cvar.notify_all();
        // A worker mid-read finishes it first; the mappings outlive the pool.
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

fn work(shared: &Shared, done: &mpsc::Sender<(FetchTag, Instant)>, ready: &EventFd) {
    let (lock, cvar) = &**shared;
    loop {
        let job = {
            let mut q = lock.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if q.stop {
                    return;
                }
                if let Some(job) = q.pop() {
                    break job;
                }
                q = cvar.wait(q).unwrap_or_else(PoisonError::into_inner);
            }
        };
        // SAFETY: jobs name ranges of the handler's memory file mappings, which stay
        // mapped until the pool is dropped.
        unsafe { fetch_into_cache(job.addr as *const u8, job.len) };
        if done.send((job.tag, job.queued)).is_err() {
            return;
        }
        let _ = ready.write(1);
    }
}

/// The handler thread's side of the pool: which faults wait on which fetch.
#[derive(Debug)]
pub(super) struct Fetcher {
    pub(super) pool: FetchPool,
    /// Faulting addresses waiting on each run being fetched, by the run's start.
    waiting: HashMap<u64, Vec<u64>>,
    /// Fault fetches in the order queued, for the deadline; stale entries are skipped.
    order: VecDeque<(Instant, u64)>,
    /// Fault fetches queued or running, whether or not a fault still waits on them.
    fetching: usize,
    prefetching: usize,
    prefetch_cap: usize,
    deadline: Duration,
    /// Set while faults are served inline; see `Handler::serve_inline`.
    inline: Arc<AtomicBool>,
}

/// A fault fetch that landed: the faults waiting on it, and when it was queued.
pub(super) type Landed = (Vec<u64>, Instant);

impl Fetcher {
    pub(super) fn new(pool: FetchPool, workers: u32, inline: Arc<AtomicBool>) -> Self {
        Self {
            pool,
            waiting: HashMap::new(),
            order: VecDeque::new(),
            fetching: 0,
            prefetching: 0,
            prefetch_cap: workers as usize * PREFETCH_PER_WORKER,
            deadline: FETCH_DEADLINE,
            inline,
        }
    }

    /// Whether faults may wait on fetches now: not while they are served inline.
    pub(super) fn active(&self) -> bool {
        !self.inline.load(Ordering::Relaxed)
    }

    /// Whether the fault at `addr` waits on the run starting at `start` that is
    /// already being fetched; if so it is added to that run's waiters.
    pub(super) fn join(&mut self, start: u64, addr: u64) -> bool {
        match self.waiting.get_mut(&start) {
            Some(w) => {
                w.push(addr);
                true
            }
            None => false,
        }
    }

    /// Queues a fetch of the run starting at `start`, `len` source bytes at `src`, for
    /// the fault at `addr`. False when fetching is off or full: serve it inline.
    pub(super) fn fetch(&mut self, start: u64, src: *const u8, len: usize, addr: u64) -> bool {
        if self.fetching >= MAX_FETCHES || self.pool.broken.load(Ordering::Relaxed) {
            return false;
        }
        self.fetching += 1;
        let queued = Instant::now();
        self.pool.push(Job {
            addr: src as usize,
            len,
            tag: FetchTag::Fault(start),
            queued,
        });
        self.waiting.insert(start, vec![addr]);
        self.order.push_back((queued, start));
        true
    }

    /// Whether another access-log page may be fetched now: not while faults are
    /// served inline, which keeps the handler's place in the log until then.
    pub(super) fn can_prefetch(&self) -> bool {
        self.prefetching < self.prefetch_cap && !self.pool.broken.load(Ordering::Relaxed) && self.active()
    }

    /// Queues a fetch of the access-log page at file offset `off`, `len` bytes at `src`.
    pub(super) fn prefetch(&mut self, off: u64, src: *const u8, len: usize) {
        self.prefetching += 1;
        self.pool.push(Job {
            addr: src as usize,
            len,
            tag: FetchTag::Prefetch(off),
            queued: Instant::now(),
        });
    }

    /// Fetches that landed since the last call: the faults each fault fetch held and
    /// when it was queued, and the access-log offsets now cached.
    pub(super) fn landed(&mut self) -> (Vec<Landed>, Vec<u64>) {
        // Cleared before draining, so a completion sent after this is signalled again.
        let _ = self.pool.ready.read();
        let (mut faults, mut prefetched) = (Vec::new(), Vec::new());
        while let Ok((tag, queued)) = self.pool.done.try_recv() {
            match tag {
                FetchTag::Fault(start) => {
                    self.fetching = self.fetching.saturating_sub(1);
                    if let Some(w) = self.waiting.remove(&start) {
                        faults.push((w, queued));
                    }
                }
                FetchTag::Prefetch(off) => {
                    self.prefetching = self.prefetching.saturating_sub(1);
                    prefetched.push(off);
                }
            }
        }
        (faults, prefetched)
    }

    /// Faults whose fetch has been outstanding past the deadline, to serve inline.
    pub(super) fn expired(&mut self, now: Instant) -> Vec<u64> {
        let mut out = Vec::new();
        while let Some(&(queued, start)) = self.order.front() {
            match self.waiting.get(&start) {
                // Served already, or a later fetch of the same run; its own entry follows.
                None => {}
                Some(_) if now.duration_since(queued) < self.deadline => break,
                Some(_) => out.extend(self.waiting.remove(&start).unwrap_or_default()),
            }
            self.order.pop_front();
        }
        out
    }

    /// Every fault waiting on a fetch, for a drain to serve inline; queued fetches are
    /// dropped, and those already taken land later to no waiters.
    pub(super) fn take_waiting(&mut self) -> Vec<u64> {
        let (faults, prefetches) = self.pool.clear();
        self.fetching = self.fetching.saturating_sub(faults);
        self.prefetching = self.prefetching.saturating_sub(prefetches);
        self.order.clear();
        self.waiting.drain().flat_map(|(_, w)| w).collect()
    }

    /// How long the handler may sleep before a fetch expires, if one is outstanding.
    pub(super) fn next_expiry(&self, now: Instant) -> Option<Duration> {
        self.order
            .iter()
            .find(|(_, start)| self.waiting.contains_key(start))
            .map(|&(queued, _)| (queued + self.deadline).saturating_duration_since(now))
    }

    #[cfg(test)]
    pub(super) fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.values().map(Vec::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(tag: FetchTag) -> Job {
        Job {
            addr: 0,
            len: 0,
            tag,
            queued: Instant::now(),
        }
    }

    #[test]
    fn fault_fetches_go_before_prefetches_in_queue_order() {
        let mut q = Queue::default();
        q.prefetch.push_back(job(FetchTag::Prefetch(1)));
        q.faults.push_back(job(FetchTag::Fault(2)));
        q.prefetch.push_back(job(FetchTag::Prefetch(3)));
        q.faults.push_back(job(FetchTag::Fault(4)));
        let order: Vec<_> = std::iter::from_fn(|| q.pop().map(|j| j.tag)).collect();
        assert_eq!(
            order,
            [FetchTag::Fault(2), FetchTag::Fault(4), FetchTag::Prefetch(1), FetchTag::Prefetch(3)]
        );
    }

    fn landed_within(f: &mut Fetcher, want: usize) -> (Vec<Landed>, Vec<u64>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut faults, mut prefetched) = (Vec::new(), Vec::new());
        while faults.len() + prefetched.len() < want {
            assert!(Instant::now() < deadline, "fetches did not land");
            let (a, b) = f.landed();
            faults.extend(a);
            prefetched.extend(b);
            thread::sleep(Duration::from_millis(1));
        }
        (faults, prefetched)
    }

    #[test]
    fn faults_on_one_run_share_its_fetch_and_land_together() {
        let src = vec![7u8; 64 << 10];
        let pool = FetchPool::start(2, Arc::new(Vec::new())).unwrap();
        let mut f = Fetcher::new(pool, 2, Arc::default());
        assert!(!f.join(0x1000, 0x1000), "nothing in flight yet");
        assert!(f.fetch(0x1000, src.as_ptr(), src.len(), 0x3000));
        assert!(f.join(0x1000, 0x1000));
        assert!(f.fetch(0x20000, src.as_ptr(), 4096, 0x20000));
        assert_eq!(f.waiting(), 3);
        let (mut faults, prefetched) = landed_within(&mut f, 2);
        faults.sort();
        assert_eq!(faults.iter().map(|(w, _)| w.clone()).collect::<Vec<_>>(), [vec![0x3000, 0x1000], vec![0x20000]]);
        assert!(prefetched.is_empty());
        assert_eq!(f.waiting(), 0);
        assert!(!f.join(0x1000, 0x1000), "a landed run takes no more waiters");
    }

    #[test]
    fn prefetches_are_bounded_per_worker_and_counted_back_as_they_land() {
        let src = vec![1u8; 4096];
        let mut f = Fetcher::new(FetchPool::start(1, Arc::new(Vec::new())).unwrap(), 1, Arc::default());
        let mut queued = 0;
        while f.can_prefetch() {
            f.prefetch(queued * 4096, src.as_ptr(), src.len());
            queued += 1;
        }
        assert_eq!(queued, PREFETCH_PER_WORKER as u64);
        let (_, mut prefetched) = landed_within(&mut f, PREFETCH_PER_WORKER);
        prefetched.sort_unstable();
        assert_eq!(prefetched, (0..queued).map(|i| i * 4096).collect::<Vec<_>>());
        assert!(f.can_prefetch());
    }

    #[test]
    fn no_prefetch_while_serving_inline() {
        let inline = Arc::new(AtomicBool::new(true));
        let f = Fetcher::new(FetchPool::start(1, Arc::new(Vec::new())).unwrap(), 1, Arc::clone(&inline));
        assert!(!f.can_prefetch());
        inline.store(false, Ordering::Relaxed);
        assert!(f.can_prefetch());
    }

    #[test]
    fn fetches_are_capped_and_a_pool_without_workers_expires_them_inline() {
        let src = vec![1u8; 4096];
        let mut f = Fetcher::new(FetchPool::start(0, Arc::new(Vec::new())).unwrap(), 0, Arc::default())
            .with_deadline(Duration::from_millis(30));
        for i in 0..MAX_FETCHES as u64 {
            assert!(f.fetch(i << 12, src.as_ptr(), 4096, i << 12));
        }
        assert!(!f.fetch(1 << 40, src.as_ptr(), 4096, 1 << 40), "past the cap a fault is served inline");
        assert!(!f.can_prefetch(), "no workers, no prefetch");
        let now = Instant::now();
        assert!(f.expired(now).is_empty());
        assert!(f.next_expiry(now).unwrap() <= Duration::from_millis(30));
        let late = now + Duration::from_millis(31);
        assert_eq!(f.expired(late).len(), MAX_FETCHES);
        assert_eq!((f.waiting(), f.next_expiry(late)), (0, None));
        assert!(!f.fetch(1 << 40, src.as_ptr(), 4096, 1 << 40), "expired fetches still queued hold the cap");
        assert_eq!(f.take_waiting(), Vec::<u64>::new());
        assert!(f.fetch(1 << 40, src.as_ptr(), 4096, 1 << 40), "a drain drops the queue and frees the cap");
    }

    #[test]
    fn a_drain_takes_every_waiter_and_drops_queued_fetches() {
        let src = vec![1u8; 4096];
        let mut f = Fetcher::new(FetchPool::start(0, Arc::new(Vec::new())).unwrap(), 2, Arc::default());
        assert!(f.fetch(0, src.as_ptr(), 4096, 0x10));
        assert!(f.join(0, 0x20));
        assert!(f.fetch(1 << 12, src.as_ptr(), 4096, 0x30));
        f.prefetch(0, src.as_ptr(), 4096);
        let mut taken = f.take_waiting();
        taken.sort_unstable();
        assert_eq!(taken, [0x10, 0x20, 0x30]);
        assert!(f.pool.shared.0.lock().unwrap().pop().is_none(), "queued jobs dropped");
        assert!(f.can_prefetch(), "dropped prefetches are counted back");
        assert_eq!(f.landed(), (Vec::new(), Vec::new()));
    }

    #[test]
    fn a_broken_pool_turns_fetching_off() {
        let src = vec![1u8; 4096];
        let mut f = Fetcher::new(FetchPool::start(1, Arc::new(Vec::new())).unwrap(), 1, Arc::default());
        f.pool.broken.store(true, Ordering::Relaxed);
        assert!(!f.fetch(0, src.as_ptr(), 4096, 0));
        assert!(!f.can_prefetch());
    }

    /// Fetch throughput over a cold file: one thread reading 64 KiB runs in turn, as
    /// the handler does today, against the pool. `cargo test -p vmm --lib
    /// fetch_pool_throughput -- --ignored --nocapture`; set `FETCH_BENCH_DIR` to a
    /// directory on the disk to measure.
    #[test]
    #[ignore]
    fn fetch_pool_throughput() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        let dir = std::env::var("FETCH_BENCH_DIR").unwrap_or_else(|_| "/var/tmp".into());
        let dir = tempfile::tempdir_in(dir).unwrap();
        let path = dir.path().join("mem.snap");
        let (run, runs) = (64usize << 10, 4096usize);
        let file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        let chunk: Vec<u8> = (0..run).map(|i| i as u8).collect();
        for r in 0..runs {
            file.write_all_at(&chunk, (r * run) as u64).unwrap();
        }
        file.sync_all().unwrap();
        let len = run * runs;
        // SAFETY: a read-only private mapping of the whole file, unmapped below.
        let map = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_PRIVATE, file.as_raw_fd(), 0) };
        assert_ne!(map, libc::MAP_FAILED);
        let map = map.cast::<u8>().cast_const();
        // A shuffled order, as a wake's faults land.
        let mut order: Vec<usize> = (0..runs).collect();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for i in (1..runs).rev() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            order.swap(i, (x % (i as u64 + 1)) as usize);
        }
        let drop_cache = || {
            // SAFETY: valid fd; drops the file's clean pages and our mapping of them.
            unsafe {
                libc::madvise(map as *mut libc::c_void, len, libc::MADV_DONTNEED);
                libc::posix_fadvise(file.as_raw_fd(), 0, len as i64, libc::POSIX_FADV_DONTNEED);
            }
        };
        drop_cache();
        let t = Instant::now();
        for &r in &order {
            // SAFETY: within the mapping.
            unsafe { fetch_into_cache(map.add(r * run), run) };
        }
        let serial = t.elapsed();
        println!("serial: {runs} x 64 KiB in {serial:?} ({:.0} MiB/s)", len as f64 / serial.as_secs_f64() / 1048576.0);
        for workers in [1u32, 4, 8, 16, 32] {
            drop_cache();
            let mut f = Fetcher::new(FetchPool::start(workers, Arc::new(Vec::new())).unwrap(), workers, Arc::default());
            let t = Instant::now();
            let (mut next, mut landed) = (0, 0);
            // Keep 4 x workers in flight, as faults from that many vCPUs would.
            while landed < runs {
                while next < runs && f.waiting() < 4 * workers as usize {
                    let r = order[next];
                    // SAFETY: within the mapping.
                    assert!(f.fetch((r * run) as u64, unsafe { map.add(r * run) }, run, 0));
                    next += 1;
                }
                let (got, _) = f.landed();
                landed += got.len();
                if got.is_empty() {
                    let mut pfd = libc::pollfd { fd: f.pool.ready.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                    // SAFETY: one pollfd on this stack frame.
                    unsafe { libc::poll(&mut pfd, 1, 100) };
                }
            }
            let took = t.elapsed();
            println!(
                "workers {workers:2}: {took:?} ({:.0} MiB/s, {:.1}x)",
                len as f64 / took.as_secs_f64() / 1048576.0,
                serial.as_secs_f64() / took.as_secs_f64()
            );
        }
        // SAFETY: unmap the mapping made above.
        unsafe { libc::munmap(map as *mut libc::c_void, len) };
    }
}
