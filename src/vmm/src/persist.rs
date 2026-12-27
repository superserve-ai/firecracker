// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Defines state structures for saving/restoring a Firecracker microVM.

use std::fmt::Debug;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::forget;
use std::num::NonZeroUsize;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use semver::Version;
use serde::{Deserialize, Serialize};
use userfaultfd::{FeatureFlags, Uffd, UffdBuilder};
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::vcpu::get_manufacturer_id_from_host;
use crate::builder::{self, BuildMicrovmFromSnapshotError};
use crate::cpu_config::templates::StaticCpuTemplate;
#[cfg(target_arch = "x86_64")]
use crate::cpu_config::x86_64::cpuid::CpuidTrait;
#[cfg(target_arch = "x86_64")]
use crate::cpu_config::x86_64::cpuid::common::get_vendor_id_from_host;
use crate::device_manager::{DevicePersistError, DevicesState};
use crate::devices::virtio::mem::{VIRTIO_MEM_DEV_ID, VirtioMem};
use crate::logger::{info, warn};
use crate::resources::VmResources;
use crate::seccomp::BpfThreadMap;
use crate::snapshot::Snapshot;
use crate::utils::{u64_to_usize, usize_to_u64};
use crate::vmm_config::boot_source::BootSourceConfig;
use crate::vmm_config::instance_info::InstanceInfo;
use crate::vmm_config::machine_config::{HugePageConfig, MachineConfigError, MachineConfigUpdate};
use crate::vmm_config::snapshot::{
    CreateSnapshotParams, LoadSnapshotParams, MemBackendType, SnapshotType,
};
use crate::vstate::kvm::KvmState;
use crate::vstate::memory::{
    self, GuestAddress, GuestMemory, GuestMemoryExtension, GuestMemoryState, GuestRegionMmap,
    GuestRegionType, MemoryError,
};
use crate::vstate::vcpu::{VcpuSendEventError, VcpuState};
use crate::vstate::vm::{DiffDump, DumpStats, VmError, VmState};
use crate::{EventManager, Vmm, VmmError, vstate};

/// Holds information related to the VM that is not part of VmState.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct VmInfo {
    /// Guest memory size.
    pub mem_size_mib: u64,
    /// smt information
    pub smt: bool,
    /// CPU template type
    pub cpu_template: StaticCpuTemplate,
    /// Boot source information.
    pub boot_source: BootSourceConfig,
    /// Huge page configuration
    pub huge_pages: HugePageConfig,
}

impl From<&VmResources> for VmInfo {
    fn from(value: &VmResources) -> Self {
        Self {
            mem_size_mib: value.machine_config.mem_size_mib as u64,
            smt: value.machine_config.smt,
            cpu_template: StaticCpuTemplate::from(&value.machine_config.cpu_template),
            boot_source: value.boot_source.config.clone(),
            huge_pages: value.machine_config.huge_pages,
        }
    }
}

impl From<&Vmm> for VmInfo {
    fn from(value: &Vmm) -> Self {
        let machine_config = &value.machine_config;
        Self {
            mem_size_mib: machine_config.mem_size_mib as u64,
            smt: machine_config.smt,
            cpu_template: StaticCpuTemplate::from(&machine_config.cpu_template),
            boot_source: value.boot_source_config.clone(),
            huge_pages: machine_config.huge_pages,
        }
    }
}

/// Contains the necessary state for saving/restoring a microVM.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct MicrovmState {
    /// Miscellaneous VM info.
    pub vm_info: VmInfo,
    /// KVM KVM state.
    pub kvm_state: KvmState,
    /// VM KVM state.
    pub vm_state: VmState,
    /// Vcpu states.
    pub vcpu_states: Vec<VcpuState>,
    /// Device states.
    pub device_states: DevicesState,
}

/// This describes the mapping between Firecracker base virtual address and
/// offset in the buffer or file backend for a guest memory region. It is used
/// to tell an external process/thread where to populate the guest memory data
/// for this range.
///
/// E.g. Guest memory contents for a region of `size` bytes can be found in the
/// backend at `offset` bytes from the beginning, and should be copied/populated
/// into `base_host_address`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestRegionUffdMapping {
    /// Base host virtual address where the guest memory contents for this
    /// region should be copied/populated.
    pub base_host_virt_addr: u64,
    /// Region size.
    pub size: usize,
    /// Offset in the backend file/buffer where the region contents are.
    pub offset: u64,
    /// The configured page size for this memory region.
    pub page_size: usize,
    /// The configured page size **in bytes** for this memory region. The name is
    /// wrong but cannot be changed due to being API, so this field is deprecated,
    /// to be removed in 2.0.
    #[deprecated]
    pub page_size_kib: usize,
}

/// Errors related to saving and restoring Microvm state.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MicrovmStateError {
    /// Operation not allowed: {0}
    NotAllowed(String),
    /// Cannot restore devices: {0}
    RestoreDevices(#[from] DevicePersistError),
    /// Cannot save Vcpu state: {0}
    SaveVcpuState(vstate::vcpu::VcpuError),
    /// Cannot save Vm state: {0}
    SaveVmState(vstate::vm::ArchVmError),
    /// Cannot signal Vcpu: {0}
    SignalVcpu(VcpuSendEventError),
    /// Vcpu is in unexpected state.
    UnexpectedVcpuResponse,
}

/// Errors associated with creating a snapshot.
#[rustfmt::skip]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum CreateSnapshotError {
    /// Cannot get dirty bitmap: {0}
    DirtyBitmap(#[from] VmError),
    /// Cannot write memory file: {0}
    Memory(#[from] MemoryError),
    /// Cannot perform {0} on the memory backing file: {1}
    MemoryBackingFile(&'static str, io::Error),
    /// Cannot save the microVM state: {0}
    MicrovmState(MicrovmStateError),
    /// Cannot serialize the microVM state: {0}
    SerializeMicrovmState(#[from] crate::snapshot::SnapshotError),
    /// Cannot perform {0} on the snapshot backing file: {1}
    SnapshotBackingFile(&'static str, io::Error),
    // Both restore branches (with/without delta_dir) would be correct after
    // flatten. This check exists for on-disk layout consistency: sandboxes
    // always pass delta_dir and expect to find an (empty-form) delta file.
    /// `flatten: true` requires `block_delta_dir` to be set
    FlattenRequiresDeltaDir,
    /// Flatten overlays into base failed: {0}
    FlattenOverlays(
        crate::devices::virtio::block::virtio::io::overlay_io::OverlayIoError,
    ),
    /// Dirty-tracking session mismatch: the live dirty bitmap is not the baseline the caller armed
    DirtyTrackingSessionMismatch,
}

/// Compares a guarded request's expected token against the live session, then
/// consumes the current generation. A token must match exactly (id and
/// generation) or the request is rejected before any side effect; a request
/// without a token is never rejected but still consumes. On counter overflow
/// the session is dropped rather than wrapped, so later guarded requests
/// mismatch — the safe direction.
fn consume_dirty_tracking_generation(
    live: &mut Option<(String, u64)>,
    expected_session_id: Option<&str>,
    expected_generation: Option<u64>,
) -> Result<(), CreateSnapshotError> {
    if expected_session_id.is_some() || expected_generation.is_some() {
        let matched = matches!(
            (live.as_ref(), expected_session_id, expected_generation),
            (Some((id, generation)), Some(expected_id), Some(expected))
                if id == expected_id && *generation == expected
        );
        if !matched {
            return Err(CreateSnapshotError::DirtyTrackingSessionMismatch);
        }
    }
    *live = match live.take() {
        Some((id, generation)) => generation.checked_add(1).map(|next| (id, next)),
        None => None,
    };
    Ok(())
}

/// Snapshot version. Kept at v1.15.0's 9.0.0: the overlay state is
/// persisted out-of-band in a side-car file, so the bitcode payload of
/// `vmstate.snap` is byte-identical to vanilla Firecracker. Bumping the
/// minor here would make vanilla reject this binary's saves
/// (`Snapshot::load` requires `minor <= ours`), creating a one-way door
/// with no operational benefit.
pub const SNAPSHOT_VERSION: Version = Version::new(9, 0, 0);

/// Where one snapshot's time went, logged as a single `snapshot_phases` line.
#[derive(Debug, Default)]
struct SnapshotPhases {
    /// Session check, overlay flatten and `save_state`.
    prep: Duration,
    /// vmstate open + serialize + write + flush.
    vmstate: Duration,
    /// vmstate `sync_all`.
    vmstate_fsync: Duration,
    /// Overlay and presence side-car reads, derivation and durable writes.
    sidecar: Duration,
    /// Resident-pages scan and side-car write, when requested.
    resident: Duration,
    /// Block device delta files, when requested.
    block_delta: Duration,
    mem: DumpStats,
    total: Duration,
    /// The fsyncs were skipped on request; the `*_fsync` phases then time no sync.
    skip_fsync: bool,
}

impl SnapshotPhases {
    fn log_and_record(&self, snapshot_type: SnapshotType, page_size: usize) {
        use crate::logger::{METRICS, StoreMetric};
        let us = |d: Duration| u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        let m = &METRICS.latencies_us;
        m.vmm_snapshot_vmstate.store(us(self.vmstate));
        m.vmm_snapshot_vmstate_fsync.store(us(self.vmstate_fsync));
        m.vmm_snapshot_mem_dump.store(us(self.mem.dump));
        m.vmm_snapshot_mem_fsync.store(us(self.mem.fsync));
        info!("{}", self.line(snapshot_type, page_size));
    }

    fn line(&self, snapshot_type: SnapshotType, page_size: usize) -> String {
        let us = |d: Duration| d.as_micros();
        format!(
            "snapshot_phases type={snapshot_type:?} total_us={} prep_us={} vmstate_us={} \
             vmstate_fsync_us={} sidecar_us={} resident_us={} dump_us={} mem_fsync_us={} \
             close_us={} block_delta_us={} bytes={} pages={} runs={} dump_threads={} skip_fsync={}",
            us(self.total),
            us(self.prep),
            us(self.vmstate),
            us(self.vmstate_fsync),
            us(self.sidecar),
            us(self.resident),
            us(self.mem.dump),
            us(self.mem.fsync),
            us(self.mem.close),
            us(self.block_delta),
            self.mem.bytes,
            self.mem.bytes / page_size as u64,
            self.mem.runs,
            self.mem.threads,
            self.skip_fsync,
        )
    }
}

/// Creates a Microvm snapshot.
pub fn create_snapshot(
    vmm: &mut Vmm,
    vm_info: &VmInfo,
    params: &CreateSnapshotParams,
) -> Result<(), CreateSnapshotError> {
    let saved = save_snapshot(vmm, vm_info, params);
    if saved.is_err() {
        // A Diff reads only the dirty pages of the balloon's pending discards, and a failed
        // save may have spent the bits of pages rewritten since: the next dump must read them.
        let mem = vmm.vm.guest_memory();
        for (addr, len) in mem.discarded_ranges(SnapshotType::Diff) {
            mem.mark_dirty(GuestAddress(addr), u64_to_usize(len));
        }
    }
    saved
}

fn save_snapshot(
    vmm: &mut Vmm,
    vm_info: &VmInfo,
    params: &CreateSnapshotParams,
) -> Result<(), CreateSnapshotError> {
    let started = Instant::now();
    let mut phases = SnapshotPhases {
        skip_fsync: params.skip_fsync,
        ..Default::default()
    };
    let sync = !params.skip_fsync;
    if params.flatten && params.block_delta_dir.is_none() {
        return Err(CreateSnapshotError::FlattenRequiresDeltaDir);
    }

    // Guarded snapshot: compare the caller's expected token against the live
    // session BEFORE any side effect, then invalidate the current generation.
    // The increment covers every snapshot attempt — Diff reads the KVM dirty
    // bitmap destructively per memslot and Full resets it, and an attempt that
    // fails midway has still consumed part of the baseline.
    consume_dirty_tracking_generation(
        &mut vmm.dirty_tracking_session,
        params.expected_session_id.as_deref(),
        params.expected_generation,
    )?;

    // Flatten before save_state so the captured microvm_state reflects
    // post-flatten engine state — no separate side-car mutation needed.
    if params.flatten {
        vmm.device_manager
            .flatten_overlays_into_base()
            .map_err(CreateSnapshotError::FlattenOverlays)?;
    }

    let microvm_state = vmm
        .save_state(vm_info)
        .map_err(CreateSnapshotError::MicrovmState)?;
    phases.prep = started.elapsed();

    snapshot_state_to_file(&microvm_state, &params.snapshot_path, sync, &mut phases)?;

    // The dump may write the very file the handler serves from, so its faults are
    // served inline, never waiting on a helper thread that waits on the dump.
    let _inline = vmm
        .uffd_handler
        .as_ref()
        .map(crate::uffd_internal::Handler::serve_inline);
    // Ensure the in-process UFFD handler has drained any kernel-queued events before the
    // memory dump runs concurrently with it.
    if let Some(handler) = &vmm.uffd_handler {
        if let Err(e) = handler.drain_pending() {
            log::warn!("uffd-internal: drain before snapshot save failed: {e}");
        }
    }

    // Presence side-car lifecycle around the memory dump. Read the prior side-car
    // first: when a diff merges into a pre-existing memory file, the prior bitmap
    // is the only trustworthy record of which of that file's pages hold real
    // content (its extent map may descend from a transfer that rewrote extents —
    // the exact signal the side-car replaces). Then zero the side-car so a torn
    // save leaves a 0-byte sentinel rather than a fresh memory file next to a
    // stale bitmap (same discipline as the vmstate `.overlay` side-car above).
    let page_size = crate::arch::host_page_size();
    let sidecar_started = Instant::now();
    let memory_file = std::fs::metadata(&params.mem_file_path).ok();
    let prior_presence = memory_file.as_ref().and_then(|md| {
        let npages = u64_to_usize(md.len().div_ceil(page_size as u64));
        crate::uffd_internal::read_presence_sidecar(&params.mem_file_path, page_size, npages)
            .ok()
            .flatten()
            .map(|pm| pm.bits)
    });
    crate::uffd_internal::write_file(
        &crate::uffd_internal::presence_sidecar_path(&params.mem_file_path),
        &[],
        sync,
    )
    .map_err(|err| CreateSnapshotError::SnapshotBackingFile("presence_sidecar_zero", err))?;
    phases.sidecar += sidecar_started.elapsed();

    // Blocks plugged since the last snapshot read as zeros unless the guest wrote them, so a
    // diff punches them out of the file rather than writing them. Write them instead when a
    // hole could be misread. A layered merge with no trusted prior side-car falls back to an
    // extent scan that takes any hole, including ones punched by earlier saves, for "read the
    // base", so every plugged block is written. Without dirty tracking the guest's writes
    // there would not be dumped over the holes.
    let (fresh, plugged) = vmm
        .device_manager
        .with_virtio_device(VIRTIO_MEM_DEV_ID, |dev: &mut VirtioMem| {
            (dev.fresh_ranges(), dev.plugged_ranges())
        })
        .unwrap_or_default();
    let untrusted_merge =
        vmm.uffd_handler.is_some() && prior_presence.is_none() && memory_file.is_some();
    let tracked = vmm
        .vm
        .guest_memory()
        .iter()
        .filter(|r| r.region_type == GuestRegionType::Hotpluggable)
        .all(|r| (**r).bitmap().is_some());
    let mark_dirty = |vmm: &Vmm, ranges: &[(u64, u64)]| {
        for &(addr, len) in ranges {
            vmm.vm
                .guest_memory()
                .mark_dirty(GuestAddress(addr), u64_to_usize(len));
        }
    };
    let mark_fresh_dirty = |vmm: &Vmm| mark_dirty(vmm, &fresh);
    let zero_ranges = if untrusted_merge {
        mark_dirty(vmm, &plugged);
        Vec::new()
    } else if !tracked {
        mark_fresh_dirty(vmm);
        Vec::new()
    } else {
        file_ranges(&microvm_state.vm_state.memory, &fresh)
    };
    // Residency is read before the dump, which faults in every page a Full snapshot
    // reads. Any earlier hint is emptied first so a failed or unrecorded save never
    // leaves one describing another snapshot.
    crate::uffd_internal::clear_resident_sidecar(&params.mem_file_path);
    let resident = params.record_resident.then(|| {
        let started = Instant::now();
        (vmm.vm.resident_pages(), started.elapsed())
    });
    // A lost presence bitmap makes an old balloon-created zero hole indistinguishable
    // from a page inherited from the base. Rebuild an authoritative image, including when
    // the guest has reported nothing since restore and the old hole is in boot RAM.
    let devices = &microvm_state.device_states;
    let has_balloon = devices.mmio_state.balloon_device.is_some()
        || devices.pci_state.balloon_device.is_some();
    let dumped = vmm.vm.snapshot_memory_to_file(
        &params.mem_file_path,
        params.snapshot_type,
        &zero_ranges,
        !untrusted_merge,
        has_balloon.then_some(&microvm_state.vm_state.memory),
        untrusted_merge,
        sync,
        params.mem_dump_threads.map_or(1, NonZeroUsize::get),
        &mut phases.mem,
    );
    // A failed dump may already have consumed the dirty bits, so a later punch could erase
    // guest writes: hand the fresh blocks back to the dirty bitmap, which dumps their contents.
    if dumped.is_err() {
        mark_fresh_dirty(vmm);
    }
    if !fresh.is_empty() {
        let _ = vmm
            .device_manager
            .with_virtio_device(VIRTIO_MEM_DEV_ID, |dev: &mut VirtioMem| dev.clear_fresh());
    }
    let diff_dump = dumped?;
    if let Some((pages, scan)) = resident {
        let started = Instant::now();
        record_resident(pages, scan, &params.mem_file_path, page_size);
        phases.resident = scan + started.elapsed();
    }

    let sidecar_started = Instant::now();
    let md = std::fs::metadata(&params.mem_file_path)
        .map_err(|err| CreateSnapshotError::SnapshotBackingFile("presence_sidecar_stat", err))?;
    let npages = u64_to_usize(md.len().div_ceil(page_size as u64));
    let presence = derive_presence(
        &params.mem_file_path,
        page_size,
        npages,
        md.blksize(),
        // An in-process UFFD handler means this VM was restored from a layered
        // overlay, so the memory file is part of a layered chain.
        vmm.uffd_handler.is_some(),
        diff_dump,
        prior_presence,
        plugged_page_mask(&microvm_state, page_size).as_deref(),
    )
    .map_err(|err| CreateSnapshotError::SnapshotBackingFile("presence_sidecar", err))?;
    match presence {
        Some(bits) => crate::uffd_internal::write_presence_bitmap_sync(
            &params.mem_file_path,
            page_size,
            npages,
            &bits,
            sync,
        )
        .map_err(|err| CreateSnapshotError::SnapshotBackingFile("presence_sidecar", err))?,
        // Replace the torn-save sentinel with the explicit "no presence derivable"
        // marker so a layered restore of this file names the real cause instead of
        // reporting a torn save.
        None => crate::uffd_internal::write_file(
            &crate::uffd_internal::presence_sidecar_path(&params.mem_file_path),
            &[crate::uffd_internal::PRESENCE_UNDERIVABLE],
            sync,
        )
        .map_err(|err| CreateSnapshotError::SnapshotBackingFile("presence_sidecar", err))?,
    }
    phases.sidecar += sidecar_started.elapsed();

    // Write delta files for overlay block devices if a delta directory is specified.
    if let Some(ref delta_dir) = params.block_delta_dir {
        let started = Instant::now();
        vmm.device_manager
            .write_block_deltas(delta_dir)
            .map_err(|e| {
                CreateSnapshotError::SnapshotBackingFile(
                    "write_block_deltas",
                    std::io::Error::new(std::io::ErrorKind::Other, format!("{:?}", e)),
                )
            })?;
        phases.block_delta = started.elapsed();
    }

    // We need to mark queues as dirty again for all activated devices. The reason we
    // do it here is that we don't mark pages as dirty during runtime
    // for queue objects.
    vmm.device_manager
        .mark_virtio_queue_memory_dirty(vmm.vm.guest_memory());

    if has_balloon {
        vmm.vm.guest_memory().clear_pending_discards();
    }
    phases.total = started.elapsed();
    phases.log_and_record(params.snapshot_type, page_size);
    Ok(())
}

/// Presence bitmap for the memory file a dump just produced, or `None` when none
/// can be derived — the 0-byte sentinel then stays in place and a layered restore
/// of this file refuses loudly.
///
/// A full dump provides every page. A diff dump into a fresh file provides exactly
/// the pages it wrote. A diff merged into a pre-existing file provides the union of
/// the prior file's pages and this dump's — the prior side-car is the authority on
/// the former; extent scanning is only the fallback for merges into pre-side-car
/// overlays of a layered chain, and is refused (with a warning) when the
/// filesystem's allocation unit is coarser than a page, since the scan would
/// over-report presence there. Merges outside a layered chain (`layered` false —
/// e.g. upstream-style in-place diffs of a full-size memory file) skip the scan
/// entirely: nothing will layer the file, so the scan would be pure hot-path cost.
fn derive_presence(
    mem_path: &Path,
    page_size: usize,
    npages: usize,
    blksize: u64,
    layered: bool,
    diff_dump: Option<DiffDump>,
    prior_presence: Option<Vec<u64>>,
    plugged: Option<&[u64]>,
) -> Result<Option<Vec<u64>>, io::Error> {
    let words = npages.div_ceil(64);
    let Some(diff) = diff_dump else {
        // Full dump; mask the tail so bits past npages stay clear.
        let mut bits = vec![u64::MAX; words];
        if npages % 64 != 0 {
            bits[words - 1] = (1u64 << (npages % 64)) - 1;
        }
        return Ok(Some(and_plugged(bits, plugged)));
    };
    let mut bits = if !diff.merged {
        // Fresh file: this dump is its entire content; any prior side-car
        // described a file that no longer exists.
        vec![0u64; words]
    } else if let Some(prior) = prior_presence.filter(|p| p.len() == words) {
        prior
    } else if !layered {
        return Ok(None);
    } else if blksize > page_size as u64 {
        warn!(
            "presence side-car skipped for {mem_path:?}: diff merged into a memory file \
             with no prior side-car on a filesystem without page-granular allocation \
             (block size {blksize} > page size {page_size}); this file cannot be \
             layered-restored"
        );
        return Ok(None);
    } else {
        crate::uffd_internal::scan_present_pages(mem_path, page_size)?.bits
    };
    for (bit_word, dumped) in bits.iter_mut().zip(diff.dumped_pages.iter()) {
        *bit_word |= dumped;
    }
    Ok(Some(and_plugged(bits, plugged)))
}

/// Clears the pages of unplugged virtio-mem blocks: a dump still writes those inside
/// a plugged slot, and a merged diff inherits prior bits for blocks unplugged since.
fn and_plugged(mut bits: Vec<u64>, plugged: Option<&[u64]>) -> Vec<u64> {
    if let Some(mask) = plugged {
        for (bit_word, plugged_word) in bits.iter_mut().zip(mask) {
            *bit_word &= plugged_word;
        }
    }
    bits
}

/// Writes the resident-pages side-car for a restore to prefetch. Best effort: a VM
/// without it only restores without the prefetch. `scan` is the residency read
/// alone; the dump between it and this write is timed by the snapshot itself.
fn record_resident(
    pages: Result<(Vec<u64>, usize), VmError>,
    scan: std::time::Duration,
    mem_file_path: &Path,
    page_size: usize,
) {
    let started = std::time::Instant::now();
    let result = pages.map_err(|e| e.to_string()).and_then(|(bits, npages)| {
        crate::uffd_internal::write_resident_bitmap(mem_file_path, page_size, npages, &bits)
            .map(|()| bits.iter().map(|w| w.count_ones()).sum::<u32>())
            .map_err(|e| e.to_string())
    });
    match result {
        Ok(n) => log::info!(
            "recorded {n} resident pages: scan {} us, write {} us",
            scan.as_micros(),
            started.elapsed().as_micros()
        ),
        Err(e) => log::warn!("resident pages not recorded: {e}"),
    }
}

/// Bitmap over the memory file's `page_size` pages (all regions back to back, in
/// dump order) of the pages backing memory the guest has plugged. `None` when there
/// is no virtio-mem device or none of its blocks is unplugged, so VMs without
/// hotplug do no extra work.
pub(crate) fn plugged_page_mask(state: &MicrovmState, page_size: usize) -> Option<Vec<u64>> {
    let devices = &state.device_states;
    let dev = match &devices.mmio_state.memory_device {
        Some(d) => &d.device_state,
        None => &devices.pci_state.memory_device.as_ref()?.device_state,
    };
    page_mask_without(&state.vm_state.memory, &dev.unplugged_ranges(), page_size)
}

fn page_mask_without(
    mem: &GuestMemoryState,
    unplugged: &[(u64, u64)],
    page_size: usize,
) -> Option<Vec<u64>> {
    if unplugged.is_empty() {
        return None;
    }
    let npages = mem.regions.iter().map(|r| r.size).sum::<usize>() / page_size;
    let mut bits = vec![u64::MAX; npages.div_ceil(64)];
    if npages % 64 != 0 {
        bits[npages / 64] = (1u64 << (npages % 64)) - 1;
    }
    let mut file_off = 0u64;
    for region in &mem.regions {
        let (start, end) = (
            region.base_address,
            region.base_address + usize_to_u64(region.size),
        );
        for &(gpa, len) in unplugged {
            let (s, e) = (gpa.max(start), (gpa + len).min(end));
            if s >= e {
                continue;
            }
            // Only pages wholly inside the range: a partly plugged page stays.
            let mut p = u64_to_usize((file_off + s - start).div_ceil(page_size as u64));
            let last = u64_to_usize((file_off + e - start) / page_size as u64);
            while p < last {
                if p % 64 == 0 && last - p >= 64 {
                    bits[p / 64] = 0;
                    p += 64;
                } else {
                    bits[p / 64] &= !(1u64 << (p % 64));
                    p += 1;
                }
            }
        }
        file_off += usize_to_u64(region.size);
    }
    Some(bits)
}

/// Memory file `(offset, len)` ranges (all regions back to back, in dump order) of the
/// given guest `(addr, len)` ranges.
pub(crate) fn file_ranges(mem: &GuestMemoryState, guest: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut file_off = 0u64;
    for region in &mem.regions {
        let (start, end) = (
            region.base_address,
            region.base_address + usize_to_u64(region.size),
        );
        for &(gpa, len) in guest {
            let (s, e) = (gpa.max(start), (gpa + len).min(end));
            if s < e {
                out.push((file_off + s - start, e - s));
            }
        }
        file_off += usize_to_u64(region.size);
    }
    out
}

fn snapshot_state_to_file(
    microvm_state: &MicrovmState,
    snapshot_path: &Path,
    sync: bool,
    phases: &mut SnapshotPhases,
) -> Result<(), CreateSnapshotError> {
    use self::CreateSnapshotError::*;
    let sidecar_zero = Instant::now();

    // Zero side-car before main: a torn save leaves a 0-byte sentinel rather
    // than NEW main + STALE OverlayState. `rename` isn't in the seccomp allowlist.
    // The block map stays durable even with `skip_fsync`: with the drives flushed
    // in `prepare_save`, it lets the disk boot fresh if unsynced memory is lost.
    crate::uffd_internal::write_file_durable(&overlay_sidecar_path(snapshot_path), &[])
        .map_err(|err| SnapshotBackingFile("overlay_sidecar_zero", err))?;
    let started = Instant::now();
    phases.sidecar += started - sidecar_zero;

    let mut snapshot_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(snapshot_path)
        .map_err(|err| SnapshotBackingFile("open", err))?;

    let snapshot = Snapshot::new(microvm_state);
    snapshot.save(&mut snapshot_file)?;
    snapshot_file
        .flush()
        .map_err(|err| SnapshotBackingFile("flush", err))?;
    let synced = Instant::now();
    phases.vmstate = synced - started;
    if sync {
        crate::uffd_internal::sync_all(&snapshot_file)
            .map_err(|err| SnapshotBackingFile("sync_all", err))?;
    }
    let sidecar = Instant::now();
    phases.vmstate_fsync = sidecar - synced;

    write_overlay_sidecar(microvm_state, snapshot_path).map_err(|err| {
        SnapshotBackingFile(
            "overlay_sidecar",
            io::Error::new(io::ErrorKind::Other, format!("{err}")),
        )
    })?;
    phases.sidecar += sidecar.elapsed();
    Ok(())
}

/// Path of the overlay side-car for a given vmstate snapshot path.
fn overlay_sidecar_path(snapshot_path: &Path) -> std::path::PathBuf {
    let mut p = snapshot_path.as_os_str().to_owned();
    p.push(".overlay");
    p.into()
}

/// Side-car payload: maps drive_id → OverlayState. Bitcode-encoded.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct OverlaySidecar {
    pub(crate) devices: Vec<(
        String,
        crate::devices::virtio::block::virtio::persist::OverlayState,
    )>,
}

/// Walk the block devices in `microvm_state`, extract any `overlay_state`
/// populated by `VirtioBlock::save`, and write them to the side-car file.
/// No-op (no file written) when no block device has overlay state, keeping
/// vanilla snapshots indistinguishable on disk.
fn write_overlay_sidecar(
    microvm_state: &MicrovmState,
    snapshot_path: &Path,
) -> Result<(), io::Error> {
    use crate::devices::virtio::block::persist::BlockState;

    let mut sidecar = OverlaySidecar::default();
    for block_state in &microvm_state.device_states.mmio_state.block_devices {
        if let BlockState::Virtio(ref vs) = block_state.device_state {
            if let Some(ref overlay) = vs.overlay_state {
                sidecar.devices.push((vs.id.clone(), overlay.clone()));
            }
        }
    }

    // Always write the side-car, even when `sidecar.devices` is empty.
    //
    // `snapshot_state_to_file` opens the main vmstate.snap with
    // `truncate(true)`, so the same path can legitimately be reused. If a
    // prior save at this path had overlay state, a stale `.overlay` would
    // sit alongside the new (non-overlay) vmstate.snap and `read_overlay_sidecar`
    // would happily inject phantom OverlayState into the wrong devices on
    // load. Writing an empty side-car here truncates any stale content via
    // `OpenOptions::truncate(true)` — the same syscall path the main
    // snapshot write uses, so it's already in Firecracker's seccomp allowlist
    // (no `unlink` involved).
    let path = overlay_sidecar_path(snapshot_path);
    let bytes = bitcode::serialize(&sidecar)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("encode sidecar: {e}")))?;
    crate::uffd_internal::write_file_durable(&path, &bytes)
}

/// Load the overlay side-car (if it exists) and inject its `OverlayState`
/// entries back into the matching block devices in `microvm_state`. Snapshots
/// produced by vanilla Firecracker (or by this binary on a host with no
/// overlay devices) won't have a side-car, in which case this is a no-op.
/// Decode an overlay side-car; `Ok(None)` when there is no file at `path`.
fn decode_overlay_sidecar(path: &Path) -> Result<Option<OverlaySidecar>, io::Error> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // 0-byte file is the torn-save sentinel from `snapshot_state_to_file`.
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("overlay side-car at {path:?} is empty (torn snapshot save)"),
        ));
    }
    bitcode::deserialize(&bytes)
        .map(Some)
        .map_err(|e| io::Error::other(format!("decode sidecar: {e}")))
}

/// The saved overlay state for `drive_id` in the side-car at `path`, for a
/// drive booted fresh from an overlay whose snapshot-time side-car was kept
/// beside it. `Ok(None)` when no side-car exists; a side-car that exists but
/// does not name the drive is a misplaced file and an error.
pub fn overlay_state_from_sidecar(
    path: &Path,
    drive_id: &str,
) -> Result<Option<crate::devices::virtio::block::virtio::persist::OverlayState>, io::Error> {
    let Some(sidecar) = decode_overlay_sidecar(path)? else {
        return Ok(None);
    };
    sidecar
        .devices
        .into_iter()
        .find(|(id, _)| id == drive_id)
        .map(|(_, state)| Some(state))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("overlay side-car at {path:?} carries no state for drive {drive_id}"),
            )
        })
}

fn read_overlay_sidecar(
    microvm_state: &mut MicrovmState,
    snapshot_path: &Path,
) -> Result<(), io::Error> {
    use crate::devices::virtio::block::persist::BlockState;

    let path = overlay_sidecar_path(snapshot_path);
    let Some(sidecar) = decode_overlay_sidecar(&path)? else {
        return Ok(());
    };
    let mut by_id: std::collections::HashMap<String, _> =
        sidecar.devices.into_iter().collect();
    for block_state in microvm_state
        .device_states
        .mmio_state
        .block_devices
        .iter_mut()
    {
        if let BlockState::Virtio(ref mut vs) = block_state.device_state {
            if let Some(overlay) = by_id.remove(&vs.id) {
                vs.overlay_state = Some(overlay);
            }
        }
    }
    Ok(())
}

/// Validates that snapshot CPU vendor matches the host CPU vendor.
///
/// # Errors
///
/// When:
/// - Failed to read host vendor.
/// - Failed to read snapshot vendor.
#[cfg(target_arch = "x86_64")]
pub fn validate_cpu_vendor(microvm_state: &MicrovmState) {
    let host_vendor_id = get_vendor_id_from_host();
    let snapshot_vendor_id = microvm_state.vcpu_states[0].cpuid.vendor_id();
    match (host_vendor_id, snapshot_vendor_id) {
        (Ok(host_id), Some(snapshot_id)) => {
            info!("Host CPU vendor ID: {host_id:?}");
            info!("Snapshot CPU vendor ID: {snapshot_id:?}");
            if host_id != snapshot_id {
                warn!("Host CPU vendor ID differs from the snapshotted one",);
            }
        }
        (Ok(host_id), None) => {
            info!("Host CPU vendor ID: {host_id:?}");
            warn!("Snapshot CPU vendor ID: couldn't get from the snapshot");
        }
        (Err(_), Some(snapshot_id)) => {
            warn!("Host CPU vendor ID: couldn't get from the host");
            info!("Snapshot CPU vendor ID: {snapshot_id:?}");
        }
        (Err(_), None) => {
            warn!("Host CPU vendor ID: couldn't get from the host");
            warn!("Snapshot CPU vendor ID: couldn't get from the snapshot");
        }
    }
}

/// Validate that Snapshot Manufacturer ID matches
/// the one from the Host
///
/// The manufacturer ID for the Snapshot is taken from each VCPU state.
/// # Errors
///
/// When:
/// - Failed to read host vendor.
/// - Failed to read snapshot vendor.
#[cfg(target_arch = "aarch64")]
pub fn validate_cpu_manufacturer_id(microvm_state: &MicrovmState) {
    let host_cpu_id = get_manufacturer_id_from_host();
    let snapshot_cpu_id = microvm_state.vcpu_states[0].regs.manifacturer_id();
    match (host_cpu_id, snapshot_cpu_id) {
        (Some(host_id), Some(snapshot_id)) => {
            info!("Host CPU manufacturer ID: {host_id:?}");
            info!("Snapshot CPU manufacturer ID: {snapshot_id:?}");
            if host_id != snapshot_id {
                warn!("Host CPU manufacturer ID differs from the snapshotted one",);
            }
        }
        (Some(host_id), None) => {
            info!("Host CPU manufacturer ID: {host_id:?}");
            warn!("Snapshot CPU manufacturer ID: couldn't get from the snapshot");
        }
        (None, Some(snapshot_id)) => {
            warn!("Host CPU manufacturer ID: couldn't get from the host");
            info!("Snapshot CPU manufacturer ID: {snapshot_id:?}");
        }
        (None, None) => {
            warn!("Host CPU manufacturer ID: couldn't get from the host");
            warn!("Snapshot CPU manufacturer ID: couldn't get from the snapshot");
        }
    }
}
/// Error type for [`snapshot_state_sanity_check`].
#[derive(Debug, thiserror::Error, displaydoc::Display, PartialEq, Eq)]
pub enum SnapShotStateSanityCheckError {
    /// No memory region defined.
    NoMemory,
    /// No DRAM memory region defined.
    NoDramMemory,
    /// DRAM memory has more than a single slot.
    DramMemoryTooManySlots,
    /// DRAM memory is unplugged.
    DramMemoryUnplugged,
}

/// Performs sanity checks against the state file and returns specific errors.
pub fn snapshot_state_sanity_check(
    microvm_state: &MicrovmState,
) -> Result<(), SnapShotStateSanityCheckError> {
    // Check that the snapshot contains at least 1 mem region, that at least one is Dram,
    // and that Dram region contains a single plugged slot.
    // Upper bound check will be done when creating guest memory by comparing against
    // KVM max supported value kvm_context.max_memslots().
    let regions = &microvm_state.vm_state.memory.regions;

    if regions.is_empty() {
        return Err(SnapShotStateSanityCheckError::NoMemory);
    }

    if !regions
        .iter()
        .any(|r| r.region_type == GuestRegionType::Dram)
    {
        return Err(SnapShotStateSanityCheckError::NoDramMemory);
    }

    for dram_region in regions
        .iter()
        .filter(|r| r.region_type == GuestRegionType::Dram)
    {
        if dram_region.plugged.len() != 1 {
            return Err(SnapShotStateSanityCheckError::DramMemoryTooManySlots);
        }

        if !dram_region.plugged[0] {
            return Err(SnapShotStateSanityCheckError::DramMemoryUnplugged);
        }
    }

    #[cfg(target_arch = "x86_64")]
    validate_cpu_vendor(microvm_state);
    #[cfg(target_arch = "aarch64")]
    validate_cpu_manufacturer_id(microvm_state);

    Ok(())
}

/// Error type for [`restore_from_snapshot`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum RestoreFromSnapshotError {
    /// Failed to get snapshot state from file: {0}
    File(#[from] SnapshotStateFromFileError),
    /// Invalid snapshot state: {0}
    Invalid(#[from] SnapShotStateSanityCheckError),
    /// Failed to load guest memory: {0}
    GuestMemory(#[from] RestoreFromSnapshotGuestMemoryError),
    /// Failed to build microVM from snapshot: {0}
    Build(#[from] BuildMicrovmFromSnapshotError),
    /// Failed to set the restored memory hotplug target: {0}
    MemoryHotplug(#[from] VmmError),
}
/// Sub-Error type for [`restore_from_snapshot`] to contain either [`GuestMemoryFromFileError`] or
/// [`GuestMemoryFromUffdError`] within [`RestoreFromSnapshotError`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum RestoreFromSnapshotGuestMemoryError {
    /// Error creating guest memory from file: {0}
    File(#[from] GuestMemoryFromFileError),
    /// Error creating guest memory from uffd: {0}
    Uffd(#[from] GuestMemoryFromUffdError),
}

/// Loads a Microvm snapshot producing a 'paused' Microvm.
pub fn restore_from_snapshot(
    instance_info: &InstanceInfo,
    event_manager: &mut EventManager,
    seccomp_filters: &BpfThreadMap,
    params: &LoadSnapshotParams,
    vm_resources: &mut VmResources,
) -> Result<Arc<Mutex<Vmm>>, RestoreFromSnapshotError> {
    let mut microvm_state = snapshot_state_from_file(&params.snapshot_path)?;
    for entry in &params.network_overrides {
        microvm_state
            .device_states
            .mmio_state
            .net_devices
            .iter_mut()
            .map(|device| &mut device.device_state)
            .chain(
                microvm_state
                    .device_states
                    .pci_state
                    .net_devices
                    .iter_mut()
                    .map(|device| &mut device.device_state),
            )
            .find(|x| x.id == entry.iface_id)
            .map(|device_state| device_state.tap_if_name.clone_from(&entry.host_dev_name))
            .ok_or(SnapshotStateFromFileError::UnknownNetworkDevice)?;
    }

    // If block_delta_dir is set, stamp it onto overlay block device states
    // so they apply deltas during restore (for cloning).
    if let Some(ref delta_dir) = params.block_delta_dir {
        use crate::devices::virtio::block::persist::BlockState;
        for block_state in microvm_state
            .device_states
            .mmio_state
            .block_devices
            .iter_mut()
        {
            if let BlockState::Virtio(ref mut vs) = block_state.device_state {
                if let Some(ref mut overlay) = vs.overlay_state {
                    overlay.delta_dir = Some(delta_dir.clone());
                }
            }
        }
    }

    let track_dirty_pages = params.track_dirty_pages;

    let vcpu_count = microvm_state
        .vcpu_states
        .len()
        .try_into()
        .map_err(|_| MachineConfigError::InvalidVcpuCount)
        .map_err(BuildMicrovmFromSnapshotError::VmUpdateConfig)?;

    vm_resources
        .update_machine_config(&MachineConfigUpdate {
            vcpu_count: Some(vcpu_count),
            mem_size_mib: Some(u64_to_usize(microvm_state.vm_info.mem_size_mib)),
            smt: Some(microvm_state.vm_info.smt),
            cpu_template: Some(microvm_state.vm_info.cpu_template),
            track_dirty_pages: Some(track_dirty_pages),
            huge_pages: Some(microvm_state.vm_info.huge_pages),
            transparent_huge_pages: None,
            #[cfg(feature = "gdb")]
            gdb_socket_path: None,
        })
        .map_err(BuildMicrovmFromSnapshotError::VmUpdateConfig)?;

    // Some sanity checks before building the microvm.
    snapshot_state_sanity_check(&microvm_state)?;

    let mem_backend_path = &params.mem_backend.backend_path;
    let mem_state = &microvm_state.vm_state.memory;

    let (guest_memory, uffd, uffd_handler) = match params.mem_backend.backend_type {
        MemBackendType::File => {
            if vm_resources.machine_config.huge_pages.is_hugetlbfs() {
                return Err(RestoreFromSnapshotGuestMemoryError::File(
                    GuestMemoryFromFileError::HugetlbfsSnapshot,
                )
                .into());
            }
            (
                guest_memory_from_file(mem_backend_path, mem_state, track_dirty_pages)
                    .map_err(RestoreFromSnapshotGuestMemoryError::File)?,
                None,
                None,
            )
        }
        MemBackendType::Uffd => {
            let (memory, uffd) = guest_memory_from_uffd(
                mem_backend_path,
                mem_state,
                track_dirty_pages,
                vm_resources.machine_config.huge_pages,
            )
            .map_err(RestoreFromSnapshotGuestMemoryError::Uffd)?;
            (memory, uffd, None)
        }
        MemBackendType::UffdInternal => {
            let vmm_filter = seccomp_filters
                .get("vmm")
                .cloned()
                .ok_or(RestoreFromSnapshotGuestMemoryError::Uffd(
                    GuestMemoryFromUffdError::InternalHandler(std::io::Error::other(
                        "missing seccomp filter for vmm thread",
                    )),
                ))?;
            guest_memory_from_uffd_internal(
                mem_backend_path,
                params.mem_backend.base_path.as_deref(),
                params.mem_backend.access_log_path.as_deref(),
                params.mem_backend.record_to.as_deref(),
                params.mem_backend.abort_on_handler_death,
                params.mem_backend.eager_overlay,
                params.mem_backend.skip_zero_holes,
                params.mem_backend.fault_around_kib,
                params.mem_backend.prefetch_resident,
                params.mem_backend.transparent_huge_pages,
                params.mem_backend.hole_huge_pages,
                params.mem_backend.chunk_server.as_ref(),
                params.mem_backend.fault_fetch_workers,
                params.mem_backend.stream_read_ahead_kib,
                mem_state,
                plugged_page_mask(
                    &microvm_state,
                    vm_resources.machine_config.huge_pages.page_size(),
                ),
                track_dirty_pages,
                vm_resources.machine_config.huge_pages,
                vmm_filter,
            )
            .map_err(RestoreFromSnapshotGuestMemoryError::Uffd)?
        }
    };
    let vmm = builder::build_microvm_from_snapshot(
        instance_info,
        event_manager,
        microvm_state,
        guest_memory,
        uffd,
        uffd_handler,
        seccomp_filters,
        vm_resources,
        params.clock_realtime,
    )?;
    if let Some(target) = params.hotplug_requested_size_mib {
        // The config interrupt must be pending before any restored vCPU can run.
        vmm.lock()
            .expect("Poisoned lock")
            .device_manager
            .with_virtio_device(VIRTIO_MEM_DEV_ID, |dev: &mut VirtioMem| {
                dev.set_restore_target(target)
            })
            .map_err(VmmError::from)?
            .map_err(VmmError::from)?;
    }
    Ok(vmm)
}

/// Error type for [`snapshot_state_from_file`]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum SnapshotStateFromFileError {
    /// Failed to open snapshot file: {0}
    Open(#[from] std::io::Error),
    /// Failed to load snapshot state from file: {0}
    Load(#[from] crate::snapshot::SnapshotError),
    /// Unknown Network Device.
    UnknownNetworkDevice,
    /// Failed to read overlay side-car: {0}
    Io(std::io::Error),
}

fn snapshot_state_from_file(
    snapshot_path: &Path,
) -> Result<MicrovmState, SnapshotStateFromFileError> {
    let mut snapshot_reader = File::open(snapshot_path)?;
    let snapshot = Snapshot::load(&mut snapshot_reader)?;
    let mut state = snapshot.data;

    // Vanilla / pre-overlay snapshots have no side-car and this is a no-op,
    // which is exactly the backward-compat path: old snapshots load fine, the
    // restored block devices simply use the sync engine.
    read_overlay_sidecar(&mut state, snapshot_path).map_err(SnapshotStateFromFileError::Io)?;

    Ok(state)
}

/// Error type for [`guest_memory_from_file`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum GuestMemoryFromFileError {
    /// Failed to load guest memory: {0}
    File(#[from] std::io::Error),
    /// Failed to restore guest memory: {0}
    Restore(#[from] MemoryError),
    /// Cannot restore hugetlbfs backed snapshot by mapping the memory file. Please use uffd.
    HugetlbfsSnapshot,
}

fn guest_memory_from_file(
    mem_file_path: &Path,
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
) -> Result<Vec<GuestRegionMmap>, GuestMemoryFromFileError> {
    let mem_file = File::open(mem_file_path)?;
    let guest_mem = memory::snapshot_file(mem_file, mem_state.regions(), track_dirty_pages)?;
    Ok(guest_mem)
}

/// Error type for [`guest_memory_from_uffd`]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum GuestMemoryFromUffdError {
    /// Failed to restore guest memory: {0}
    Restore(#[from] MemoryError),
    /// Failed to UFFD object: {0}
    Create(userfaultfd::Error),
    /// Failed to register memory address range with the userfaultfd object: {0}
    Register(userfaultfd::Error),
    /// Failed to connect to UDS Unix stream: {0}
    Connect(#[from] std::io::Error),
    /// Failed to sends file descriptor: {0}
    Send(#[from] vmm_sys_util::errno::Error),
    /// Failed to set up in-process UFFD handler: {0}
    InternalHandler(std::io::Error),
    /// Layered restore overlay/base pairing is invalid (permanent — do not retry): {0}
    LayeredInvalid(String),
}

fn guest_memory_from_uffd(
    mem_uds_path: &Path,
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<(Vec<GuestRegionMmap>, Option<Uffd>), GuestMemoryFromUffdError> {
    let (guest_memory, backend_mappings) =
        create_guest_memory(mem_state, track_dirty_pages, huge_pages)?;

    let mut uffd_builder = UffdBuilder::new();

    // We only make use of this if balloon devices are present, but we can enable it unconditionally
    // because the only place the kernel checks this is in a hook from madvise, e.g. it doesn't
    // actively change the behavior of UFFD, only passively. Without balloon devices
    // we never call madvise anyway, so no need to put this into a conditional.
    uffd_builder.require_features(FeatureFlags::EVENT_REMOVE);

    let uffd = uffd_builder
        .close_on_exec(true)
        .non_blocking(true)
        .user_mode_only(false)
        .create()
        .map_err(GuestMemoryFromUffdError::Create)?;

    for mem_region in guest_memory.iter() {
        uffd.register(mem_region.as_ptr().cast(), mem_region.size() as _)
            .map_err(GuestMemoryFromUffdError::Register)?;
    }

    send_uffd_handshake(mem_uds_path, &backend_mappings, &uffd)?;

    Ok((guest_memory, Some(uffd)))
}

fn guest_memory_from_uffd_internal(
    snapshot_path: &Path,
    base_path: Option<&Path>,
    access_log_path: Option<&Path>,
    record_to: Option<&Path>,
    abort_on_handler_death: bool,
    eager_overlay: bool,
    skip_zero_holes: bool,
    fault_around_kib: u32,
    prefetch_resident: bool,
    transparent_huge_pages: bool,
    hole_huge_pages: bool,
    chunk_server: Option<&crate::vmm_config::snapshot::ChunkServerConfig>,
    fault_fetch_workers: u32,
    stream_read_ahead_kib: u32,
    mem_state: &GuestMemoryState,
    plugged: Option<Vec<u64>>,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
    vmm_filter: std::sync::Arc<crate::seccomp::BpfProgram>,
) -> Result<
    (
        Vec<GuestRegionMmap>,
        Option<Uffd>,
        Option<crate::uffd_internal::Handler>,
    ),
    GuestMemoryFromUffdError,
> {
    let mut cfg = crate::uffd_internal::config_from_paths(
        snapshot_path,
        base_path,
        access_log_path,
        record_to,
        abort_on_handler_death,
        eager_overlay,
        skip_zero_holes,
        fault_around_kib,
        prefetch_resident,
    );
    cfg.transparent_huge_pages = transparent_huge_pages;
    cfg.hole_huge_pages = hole_huge_pages;
    cfg.fault_fetch_workers = fault_fetch_workers;
    cfg.stream_read_ahead_kib = stream_read_ahead_kib;
    cfg.chunk_server = chunk_server.map(|c| crate::uffd_internal::ChunkServer {
        socket_path: c.socket_path.clone(),
        chunk_size: c.chunk_size,
        ..Default::default()
    });
    let (guest_memory, uffd, handler) = crate::uffd_internal::setup(
        cfg,
        mem_state,
        plugged,
        track_dirty_pages,
        huge_pages,
        vmm_filter,
    )
    .map_err(|e| match e {
        crate::uffd_internal::InternalUffdError::Memory(m) => GuestMemoryFromUffdError::Restore(m),
        crate::uffd_internal::InternalUffdError::Create(c) => GuestMemoryFromUffdError::Create(c),
        crate::uffd_internal::InternalUffdError::Register(r) => {
            GuestMemoryFromUffdError::Register(r)
        }
        crate::uffd_internal::InternalUffdError::OpenSnapshot(e)
        | crate::uffd_internal::InternalUffdError::OpenRecorder(e)
        | crate::uffd_internal::InternalUffdError::DupFd(e)
        | crate::uffd_internal::InternalUffdError::SpawnThread(e)
        | crate::uffd_internal::InternalUffdError::LayeredSetup(e)
        | crate::uffd_internal::InternalUffdError::ChunkServer(e) => {
            GuestMemoryFromUffdError::InternalHandler(e)
        }
        crate::uffd_internal::InternalUffdError::LayeredInvalid(s) => {
            // Keep this distinct from InternalHandler (transient I/O): a bad
            // overlay/base pairing never restores, so the caller must fall back to a
            // Full restore rather than retry the layered path.
            GuestMemoryFromUffdError::LayeredInvalid(s)
        }
        e @ (crate::uffd_internal::InternalUffdError::FaultAroundInvalid(_)
        | crate::uffd_internal::InternalUffdError::ChunkSizeInvalid(_)
        | crate::uffd_internal::InternalUffdError::FetchWorkersInvalid(_)
        | crate::uffd_internal::InternalUffdError::ReadAheadInvalid(_)) => {
            GuestMemoryFromUffdError::InternalHandler(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                e.to_string(),
            ))
        }
    })?;
    Ok((guest_memory, Some(uffd), Some(handler)))
}

fn create_guest_memory(
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<(Vec<GuestRegionMmap>, Vec<GuestRegionUffdMapping>), GuestMemoryFromUffdError> {
    let guest_memory = memory::anonymous(mem_state.regions(), track_dirty_pages, huge_pages)?;
    let mut backend_mappings = Vec::with_capacity(guest_memory.len());
    let mut offset = 0;
    for mem_region in guest_memory.iter() {
        #[allow(deprecated)]
        backend_mappings.push(GuestRegionUffdMapping {
            base_host_virt_addr: mem_region.as_ptr() as u64,
            size: mem_region.size(),
            offset,
            page_size: huge_pages.page_size(),
            page_size_kib: huge_pages.page_size(),
        });
        offset += mem_region.size() as u64;
    }

    Ok((guest_memory, backend_mappings))
}

fn send_uffd_handshake(
    mem_uds_path: &Path,
    backend_mappings: &[GuestRegionUffdMapping],
    uffd: &impl AsRawFd,
) -> Result<(), GuestMemoryFromUffdError> {
    // This is safe to unwrap() because we control the contents of the vector
    // (i.e GuestRegionUffdMapping entries).
    let backend_mappings = serde_json::to_string(backend_mappings).unwrap();

    let socket = UnixStream::connect(mem_uds_path)?;
    socket.send_with_fd(
        backend_mappings.as_bytes(),
        // In the happy case we can close the fd since the other process has it open and is
        // using it to serve us pages.
        //
        // The problem is that if other process crashes/exits, firecracker guest memory
        // will simply revert to anon-mem behavior which would lead to silent errors and
        // undefined behavior.
        //
        // To tackle this scenario, the page fault handler can notify Firecracker of any
        // crashes/exits. There is no need for Firecracker to explicitly send its process ID.
        // The external process can obtain Firecracker's PID by calling `getsockopt` with
        // `libc::SO_PEERCRED` option like so:
        //
        // let mut val = libc::ucred { pid: 0, gid: 0, uid: 0 };
        // let mut ucred_size: u32 = mem::size_of::<libc::ucred>() as u32;
        // libc::getsockopt(
        //      socket.as_raw_fd(),
        //      libc::SOL_SOCKET,
        //      libc::SO_PEERCRED,
        //      &mut val as *mut _ as *mut _,
        //      &mut ucred_size as *mut libc::socklen_t,
        // );
        //
        // Per this linux man page: https://man7.org/linux/man-pages/man7/unix.7.html,
        // `SO_PEERCRED` returns the credentials (PID, UID and GID) of the peer process
        // connected to this socket. The returned credentials are those that were in effect
        // at the time of the `connect` call.
        //
        // Moreover, Firecracker holds a copy of the UFFD fd as well, so that even if the
        // page fault handler process does not tear down Firecracker when necessary, the
        // uffd will still be alive but with no one to serve faults, leading to guest freeze.
        uffd.as_raw_fd(),
    )?;

    // We prevent Rust from closing the socket file descriptor to avoid a potential race condition
    // between the mappings message and the connection shutdown. If the latter arrives at the UFFD
    // handler first, the handler never sees the mappings.
    forget(socket);

    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_snapshot_phases_line() {
        let phases = SnapshotPhases {
            prep: Duration::from_micros(1),
            vmstate: Duration::from_micros(2),
            vmstate_fsync: Duration::from_micros(3),
            sidecar: Duration::from_micros(4),
            resident: Duration::from_micros(5),
            block_delta: Duration::from_micros(6),
            mem: DumpStats {
                bytes: 3 * 4096,
                runs: 2,
                dump: Duration::from_micros(7),
                fsync: Duration::from_micros(8),
                close: Duration::from_micros(9),
                threads: 4,
            },
            total: Duration::from_micros(40),
            skip_fsync: true,
        };
        assert_eq!(
            phases.line(SnapshotType::Diff, 4096),
            "snapshot_phases type=Diff total_us=40 prep_us=1 vmstate_us=2 vmstate_fsync_us=3 \
             sidecar_us=4 resident_us=5 dump_us=7 mem_fsync_us=8 close_us=9 block_delta_us=6 \
             bytes=12288 pages=3 runs=2 dump_threads=4 skip_fsync=true"
        );
    }

    #[test]
    fn test_skip_fsync_writes_same_bytes_without_syncing() {
        use std::time::Duration;

        use crate::rpc_interface::{RuntimeApiController, VmmAction};
        use crate::uffd_internal::{SYNCS, presence_sidecar_path};

        let (vmm, _evmgr) = crate::test_utils::create_vmm(None, false, true, false, false);
        let mut controller = RuntimeApiController::new(vmm.clone());
        std::thread::sleep(Duration::from_millis(200));
        controller.handle_request(VmmAction::Pause).unwrap();
        let dir = vmm_sys_util::tempdir::TempDir::new().unwrap();
        let params = |name: &str, skip_fsync| CreateSnapshotParams {
            snapshot_type: SnapshotType::Full,
            snapshot_path: dir.as_path().join(format!("{name}.vmstate")),
            mem_file_path: dir.as_path().join(format!("{name}.mem")),
            block_delta_dir: None,
            flatten: false,
            expected_session_id: None,
            expected_generation: None,
            record_resident: false,
            skip_fsync,
            mem_dump_threads: None,
        };
        let mut snapshot = |p: CreateSnapshotParams| {
            let before = SYNCS.get();
            let res = controller.handle_request(VmmAction::CreateSnapshot(p));
            (res, SYNCS.get() - before)
        };

        // Synced: vmstate, the memory file, and the presence and block-map side-cars
        // (zeroed, then written; file and directory each). Unsynced: the block map alone.
        let (res, synced) = snapshot(params("synced", false));
        res.unwrap();
        assert_eq!(synced, 10);
        let (res, synced) = snapshot(params("unsynced", true));
        res.unwrap();
        assert_eq!(synced, 4);

        // The paused guest's memory and presence side-car come out identical either way;
        // the vmstate carries clocks, so it only has to load.
        let read = |name: &str| std::fs::read(dir.as_path().join(name)).unwrap();
        assert_eq!(read("synced.mem"), read("unsynced.mem"));
        let presence =
            |name: &str| std::fs::read(presence_sidecar_path(&dir.as_path().join(name))).unwrap();
        assert_eq!(presence("synced.mem"), presence("unsynced.mem"));
        assert_eq!(
            read("synced.vmstate.overlay"),
            read("unsynced.vmstate.overlay")
        );
        let _: MicrovmState = Snapshot::load(&mut read("unsynced.vmstate").as_slice())
            .unwrap()
            .data;

        // Unsynced saves still fail on a write error.
        let mut bad = params("unsynced", true);
        bad.mem_file_path = dir.as_path().join("missing/x.mem");
        snapshot(bad).0.unwrap_err();
        let mut bad = params("unsynced", true);
        bad.snapshot_path = dir.as_path().join("missing/x.vmstate");
        snapshot(bad).0.unwrap_err();
        vmm.lock().unwrap().stop(crate::FcExitCode::Ok);
    }

    #[test]
    fn test_failed_save_keeps_discarded_pages_rewritten_since() {
        use std::os::unix::fs::FileExt;
        use std::time::Duration;

        use crate::rpc_interface::{RuntimeApiController, VmmAction};
        use crate::vmm_config::balloon::BalloonDeviceConfig;
        use crate::vstate::memory::{Address, Bytes, GuestMemoryRegion};
        use crate::vstate::vm::tests::FAIL_AFTER_DUMP;

        let (vmm, _evmgr) =
            crate::test_utils::create_vmm_with(None, true, true, false, false, |resources| {
                resources
                    .set_balloon_device(BalloonDeviceConfig {
                        amount_mib: 0,
                        deflate_on_oom: false,
                        stats_polling_interval_s: 0,
                        free_page_hinting: false,
                        free_page_reporting: false,
                    })
                    .unwrap();
            });
        let mut controller = RuntimeApiController::new(vmm.clone());
        std::thread::sleep(Duration::from_millis(200));
        controller.handle_request(VmmAction::Pause).unwrap();
        let dir = vmm_sys_util::tempdir::TempDir::new().unwrap();
        let mem_file_path = dir.as_path().join("diff.mem");
        let params = || CreateSnapshotParams {
            snapshot_type: SnapshotType::Diff,
            snapshot_path: dir.as_path().join("diff.vmstate"),
            mem_file_path: mem_file_path.clone(),
            block_delta_dir: None,
            flatten: false,
            expected_session_id: None,
            expected_generation: None,
            record_resident: false,
            skip_fsync: true,
            mem_dump_threads: None,
        };

        // A page 64 MiB into guest memory is given back, then written again.
        let ps = crate::arch::host_page_size();
        let offset = 64 << 20;
        {
            let vmm = vmm.lock().unwrap();
            let mem = vmm.vm.guest_memory();
            let addr = mem
                .iter()
                .next()
                .unwrap()
                .start_addr()
                .unchecked_add(offset);
            mem.discard_free_range(addr, ps).unwrap();
            mem.write(&vec![2u8; ps], addr).unwrap();
        }

        // The dump spends the dirty bits, then the save fails; the retry merges into the same
        // file and holes the page again, so it must still find the rewrite.
        FAIL_AFTER_DUMP.set(true);
        controller
            .handle_request(VmmAction::CreateSnapshot(params()))
            .unwrap_err();
        controller
            .handle_request(VmmAction::CreateSnapshot(params()))
            .unwrap();

        let mut back = vec![0u8; ps];
        std::fs::File::open(&mem_file_path)
            .unwrap()
            .read_exact_at(&mut back, offset)
            .unwrap();
        assert_eq!(back, vec![2u8; ps]);
        vmm.lock().unwrap().stop(crate::FcExitCode::Ok);
    }

    #[test]
    fn test_consume_dirty_tracking_generation() {
        use super::consume_dirty_tracking_generation as consume;
        // A matching guarded request consumes the generation.
        let mut live = Some(("s1".to_string(), 0));
        consume(&mut live, Some("s1"), Some(0)).unwrap();
        assert_eq!(live, Some(("s1".to_string(), 1)));
        // A stale generation is rejected and consumes nothing.
        let err = consume(&mut live, Some("s1"), Some(0)).unwrap_err();
        assert!(matches!(
            err,
            CreateSnapshotError::DirtyTrackingSessionMismatch
        ));
        assert_eq!(live, Some(("s1".to_string(), 1)));
        // A wrong session id is rejected.
        assert!(consume(&mut live, Some("other"), Some(1)).is_err());
        // A half-specified token never matches.
        assert!(consume(&mut live, Some("s1"), None).is_err());
        // A guarded request against no live session is rejected.
        let mut none: Option<(String, u64)> = None;
        assert!(consume(&mut none, Some("s1"), Some(0)).is_err());
        // An unguarded request is never rejected but still consumes.
        let mut live = Some(("s1".to_string(), 3));
        consume(&mut live, None, None).unwrap();
        assert_eq!(live, Some(("s1".to_string(), 4)));
        // Counter overflow drops the session instead of wrapping.
        let mut live = Some(("s1".to_string(), u64::MAX));
        consume(&mut live, None, None).unwrap();
        assert_eq!(live, None);
    }
    use std::os::unix::net::UnixListener;

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::Vmm;
    #[cfg(target_arch = "x86_64")]
    use crate::builder::tests::insert_vmclock_device;
    #[cfg(target_arch = "x86_64")]
    use crate::builder::tests::insert_vmgenid_device;
    use crate::builder::tests::{
        CustomBlockConfig, default_kernel_cmdline, default_vmm, insert_balloon_device,
        insert_block_devices, insert_net_device, insert_vsock_device,
    };
    #[cfg(target_arch = "aarch64")]
    use crate::construct_kvm_mpidrs;
    use crate::devices::virtio::block::CacheType;
    use crate::snapshot::Persist;
    use crate::vmm_config::balloon::BalloonDeviceConfig;
    use crate::vmm_config::net::NetworkInterfaceConfig;
    use crate::vmm_config::vsock::tests::default_config;
    use crate::vstate::memory::{GuestMemoryRegionState, GuestRegionType};

    #[test]
    fn derive_presence_covers_every_dump_shape() {
        use std::io::{Seek, SeekFrom, Write};
        let ps = 4096usize;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mem");

        // Full dump: all pages present, tail bits past npages masked off.
        let bits = derive_presence(&path, ps, 70, ps as u64, true, None, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(bits, vec![u64::MAX, (1u64 << 6) - 1]);

        // Fresh-file diff: exactly the dumped pages; a prior side-car described a
        // file that was truncated away and must be ignored.
        let diff = DiffDump {
            dumped_pages: vec![0b1010],
            merged: false,
        };
        let bits = derive_presence(
            &path,
            ps,
            4,
            ps as u64,
            true,
            Some(diff),
            Some(vec![0b0001]),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(bits, vec![0b1010]);

        // Merged diff with a prior side-car: prior ∪ dumped, never a rescan of the
        // merged file's extents.
        let diff = DiffDump {
            dumped_pages: vec![0b1010],
            merged: true,
        };
        let bits = derive_presence(
            &path,
            ps,
            4,
            ps as u64,
            true,
            Some(diff),
            Some(vec![0b0101]),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(bits, vec![0b1111]);

        // A prior side-car of the wrong geometry is ignored, and with a coarse
        // filesystem the scan is refused too: no bitmap (marker gets written).
        let diff = DiffDump {
            dumped_pages: vec![0b1010],
            merged: true,
        };
        let refused = derive_presence(
            &path,
            ps,
            4,
            (ps * 32) as u64,
            true,
            Some(diff),
            Some(vec![0b1, 0b1]),
            None,
        )
        .unwrap();
        assert!(refused.is_none());

        // A merge outside a layered chain never scans: no bitmap, regardless of
        // the filesystem.
        let diff = DiffDump {
            dumped_pages: vec![0b1010],
            merged: true,
        };
        let refused =
            derive_presence(&path, ps, 4, ps as u64, false, Some(diff), None, None).unwrap();
        assert!(refused.is_none());

        // Merged diff in a layered chain, no prior side-car, page-granular
        // filesystem: legacy fallback scans the merged file's extents and unions
        // the dump.
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len((4 * ps) as u64).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&vec![7u8; ps]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        let diff = DiffDump {
            dumped_pages: vec![0b1010],
            merged: true,
        };
        let bits = derive_presence(&path, ps, 4, ps as u64, true, Some(diff), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(bits, vec![0b1011]);

        // Unplugged virtio-mem pages are never present: cleared from a full dump,
        // from a fresh diff, and from a merged diff's prior bits.
        let plugged = [0b1001u64];
        let bits = derive_presence(&path, ps, 4, ps as u64, true, None, None, Some(&plugged))
            .unwrap()
            .unwrap();
        assert_eq!(bits, vec![0b1001]);
        let diff = DiffDump {
            dumped_pages: vec![0b1010],
            merged: false,
        };
        let bits = derive_presence(
            &path,
            ps,
            4,
            ps as u64,
            true,
            Some(diff),
            None,
            Some(&plugged),
        )
        .unwrap()
        .unwrap();
        assert_eq!(bits, vec![0b1000]);
        let diff = DiffDump {
            dumped_pages: vec![0b1000],
            merged: true,
        };
        let bits = derive_presence(
            &path,
            ps,
            4,
            ps as u64,
            true,
            Some(diff),
            Some(vec![0b0111]),
            Some(&plugged),
        )
        .unwrap()
        .unwrap();
        assert_eq!(bits, vec![0b1001]);
    }

    #[test]
    fn plugged_page_mask_maps_hotplug_region_after_dram() {
        let ps = 4096usize;
        let mib = 1usize << 20;
        let hp_base = 0x1_0000_0000u64;
        let mem = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: 2 * mib,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: hp_base,
                    size: 8 * mib,
                    region_type: GuestRegionType::Hotpluggable,
                    plugged: vec![true, false],
                },
            ],
        };
        assert!(page_mask_without(&mem, &[], ps).is_none());

        // Hotplug offset 2 MiB is file offset 4 MiB (after 2 MiB of DRAM).
        let bits =
            page_mask_without(&mem, &[(hp_base + 2 * mib as u64, 6 * mib as u64)], ps).unwrap();
        let npages = 10 * mib / ps;
        let first_unplugged = 4 * mib / ps;
        assert_eq!(bits.len(), npages / 64);
        for p in 0..npages {
            let set = bits[p / 64] & (1u64 << (p % 64)) != 0;
            assert_eq!(set, p < first_unplugged, "page {p}");
        }

        // The same layout maps fresh hotplug blocks to their memory file offsets.
        let fresh = [
            (hp_base, 2 * mib as u64),
            (hp_base + 6 * mib as u64, 2 * mib as u64),
        ];
        assert_eq!(
            file_ranges(&mem, &fresh),
            vec![
                (2 * mib as u64, 2 * mib as u64),
                (8 * mib as u64, 2 * mib as u64)
            ]
        );
        assert!(file_ranges(&mem, &[]).is_empty());
    }

    fn default_vmm_with_devices() -> Vmm {
        let mut event_manager = EventManager::new().expect("Cannot create EventManager");
        let mut vmm = default_vmm();
        let mut cmdline = default_kernel_cmdline();

        // Add a balloon device.
        let balloon_config = BalloonDeviceConfig {
            amount_mib: 0,
            deflate_on_oom: false,
            stats_polling_interval_s: 0,
            free_page_hinting: false,
            free_page_reporting: false,
        };
        insert_balloon_device(&mut vmm, &mut cmdline, &mut event_manager, balloon_config);

        // Add a block device.
        let drive_id = String::from("root");
        let block_configs = vec![CustomBlockConfig::new(
            drive_id,
            true,
            None,
            true,
            CacheType::Unsafe,
        )];
        insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);

        // Add net device.
        let network_interface = NetworkInterfaceConfig {
            iface_id: String::from("netif"),
            host_dev_name: String::from("hostname"),
            guest_mac: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
        };
        insert_net_device(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            network_interface,
        );

        // Add vsock device.
        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();
        let vsock_config = default_config(&tmp_sock_file);

        insert_vsock_device(&mut vmm, &mut cmdline, &mut event_manager, vsock_config);

        #[cfg(target_arch = "x86_64")]
        insert_vmgenid_device(&mut vmm);
        #[cfg(target_arch = "x86_64")]
        insert_vmclock_device(&mut vmm);

        vmm
    }

    #[test]
    fn test_microvm_state_snapshot() {
        let vmm = default_vmm_with_devices();
        let states = vmm.device_manager.save();

        // Only checking that all devices are saved, actual device state
        // is tested by that device's tests.
        assert_eq!(states.mmio_state.block_devices.len(), 1);
        assert_eq!(states.mmio_state.net_devices.len(), 1);
        assert!(states.mmio_state.vsock_device.is_some());
        assert!(states.mmio_state.balloon_device.is_some());

        let vcpu_states = vec![VcpuState::default()];
        #[cfg(target_arch = "aarch64")]
        let mpidrs = construct_kvm_mpidrs(&vcpu_states);
        let microvm_state = MicrovmState {
            device_states: states,
            vcpu_states,
            kvm_state: Default::default(),
            vm_info: VmInfo {
                mem_size_mib: 1u64,
                ..Default::default()
            },
            #[cfg(target_arch = "aarch64")]
            vm_state: vmm.vm.save_state(&mpidrs).unwrap(),
            #[cfg(target_arch = "x86_64")]
            vm_state: vmm.vm.save_state().unwrap(),
        };

        let serialized_data = bitcode::serialize(&microvm_state).unwrap();

        let restored_microvm_state: MicrovmState = bitcode::deserialize(&serialized_data).unwrap();

        assert_eq!(restored_microvm_state.vm_info, microvm_state.vm_info);
        assert_eq!(
            restored_microvm_state.device_states.mmio_state,
            microvm_state.device_states.mmio_state
        )
    }

    #[test]
    fn test_create_guest_memory() {
        let mem_state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                base_address: 0,
                size: 0x20000,
                region_type: GuestRegionType::Dram,
                plugged: vec![true],
            }],
        };

        let (_, uffd_regions) =
            create_guest_memory(&mem_state, false, HugePageConfig::None).unwrap();

        assert_eq!(uffd_regions.len(), 1);
        assert_eq!(uffd_regions[0].size, 0x20000);
        assert_eq!(uffd_regions[0].offset, 0);
        assert_eq!(uffd_regions[0].page_size, HugePageConfig::None.page_size());
    }

    #[test]
    fn test_send_uffd_handshake() {
        #[allow(deprecated)]
        let uffd_regions = vec![
            GuestRegionUffdMapping {
                base_host_virt_addr: 0,
                size: 0x100000,
                offset: 0,
                page_size: HugePageConfig::None.page_size(),
                page_size_kib: HugePageConfig::None.page_size(),
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: 0x100000,
                size: 0x200000,
                offset: 0,
                page_size: HugePageConfig::Hugetlbfs2M.page_size(),
                page_size_kib: HugePageConfig::Hugetlbfs2M.page_size(),
            },
        ];

        let uds_path = TempFile::new().unwrap();
        let uds_path = uds_path.as_path();
        std::fs::remove_file(uds_path).unwrap();

        let listener = UnixListener::bind(uds_path).expect("Cannot bind to socket path");

        send_uffd_handshake(uds_path, &uffd_regions, &std::io::stdin()).unwrap();

        let (stream, _) = listener.accept().expect("Cannot listen on UDS socket");

        let mut message_buf = vec![0u8; 1024];
        let (bytes_read, _) = stream
            .recv_with_fd(&mut message_buf[..])
            .expect("Cannot recv_with_fd");
        message_buf.resize(bytes_read, 0);

        let deserialized: Vec<GuestRegionUffdMapping> =
            serde_json::from_slice(&message_buf).unwrap();

        assert_eq!(uffd_regions, deserialized);
    }
}
