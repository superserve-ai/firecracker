// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Configurations used in the snapshotting context.

use std::path::PathBuf;

/// For crates that depend on `vmm` we export.
pub use semver::Version;
use serde::{Deserialize, Serialize};

/// The snapshot type options that are available when
/// creating a new snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum SnapshotType {
    /// Diff snapshot.
    Diff,
    /// Full snapshot.
    #[default]
    Full,
    /// Full snapshot that leaves verified zero pages sparse in a fresh memory image.
    SparseFull,
}

/// Specifies the method through which guest memory will get populated when
/// resuming from a snapshot:
/// 1) A file that contains the guest memory to be loaded,
/// 2) An UDS where a custom page-fault handler process is listening for the UFFD set up by
///    Firecracker to handle its guest memory page faults,
/// 3) An in-process UFFD handler that lives inside firecracker — UFFD lifecycle equals VM
///    lifecycle, no external coordination required.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub enum MemBackendType {
    /// Guest memory contents will be loaded from a file.
    File,
    /// Guest memory will be served through UFFD by a separate process.
    Uffd,
    /// Guest memory will be served through UFFD by a handler thread inside firecracker.
    /// `backend_path` points to the snapshot memory file (mem.snap).
    UffdInternal,
}

/// Stores the configuration that will be used for creating a snapshot.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotParams {
    /// This marks the type of snapshot we want to create.
    /// The default value is `Full`, which means a full snapshot.
    #[serde(default = "SnapshotType::default")]
    pub snapshot_type: SnapshotType,
    /// Path to the file that will contain the microVM state.
    pub snapshot_path: PathBuf,
    /// Path to the file that will contain the guest memory.
    pub mem_file_path: PathBuf,
    /// Optional directory for block device delta files. When set, overlay block
    /// devices will write delta files (containing only dirty blocks) into this
    /// directory, named `{drive_id}.delta`.
    #[serde(default)]
    pub block_delta_dir: Option<PathBuf>,
    /// If true, bake each overlay's dirty blocks into its base.ext4 in place
    /// and zero the side-car bitmap. Restores skip apply_delta. Only safe at
    /// template-creation time — corrupts bases shared with other live VMs.
    /// Requires `block_delta_dir`.
    #[serde(default)]
    pub flatten: bool,
    /// Expected dirty-tracking session id for a guarded snapshot. When set
    /// (together with `expected_generation`), the snapshot is created only if
    /// the token matches the live session installed at snapshot-load time; a
    /// mismatch is rejected before the dirty bitmap or any output file is
    /// touched.
    #[serde(default)]
    pub expected_session_id: Option<String>,
    /// Expected dirty-bitmap generation accompanying `expected_session_id`.
    /// The generation starts at 0 when tracking is armed and increments on
    /// every snapshot attempt (any type consumes or resets the bitmap).
    #[serde(default)]
    pub expected_generation: Option<u64>,
    /// Also write `<mem_file_path>.resident`, the memory file pages guest memory holds,
    /// for a later restore to prefetch.
    #[serde(default)]
    pub record_resident: bool,
    /// Return without fsyncing the memory file, its presence side-car or the vmstate:
    /// they are written and write errors still fail the snapshot, but they survive only
    /// a process exit, not a host crash, until the caller syncs them. Disk state (drive
    /// flush, block map side-car, block deltas) stays durable.
    #[serde(default)]
    pub skip_fsync: bool,
}

/// Allows for changing the mapping between tap devices and host devices
/// during snapshot restore
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct NetworkOverride {
    /// The index of the interface to modify
    pub iface_id: String,
    /// The new name of the interface to be assigned
    pub host_dev_name: String,
}

/// Stores the configuration that will be used for loading a snapshot.
#[derive(Debug, PartialEq, Eq)]
pub struct LoadSnapshotParams {
    /// Path to the file that contains the microVM state to be loaded.
    pub snapshot_path: PathBuf,
    /// Specifies guest memory backend configuration.
    pub mem_backend: MemBackendConfig,
    /// Whether KVM dirty page tracking should be enabled, to space optimization
    /// of differential snapshots.
    pub track_dirty_pages: bool,
    /// When set to true, the vm is also resumed if the snapshot load
    /// is successful.
    pub resume_vm: bool,
    /// Requested size of the virtio-mem region in MiB, excluding boot memory.
    pub hotplug_requested_size_mib: Option<u32>,
    /// The network devices to override on load.
    pub network_overrides: Vec<NetworkOverride>,
    /// Optional directory containing block device delta files for cloning.
    /// Each overlay device will look for `{drive_id}.delta` in this directory
    /// and apply it to a fresh overlay, enabling fast VM cloning.
    pub block_delta_dir: Option<PathBuf>,
    /// [x86_64 only] Controls kvmclock on restore. `Some(true)` passes `KVM_CLOCK_REALTIME` to
    /// `KVM_SET_CLOCK`, advancing kvmclock by the wall-clock time elapsed since the snapshot was
    /// taken. `Some(false)` resumes kvmclock from where it was at snapshot time. `None` restores
    /// the flags the snapshot itself carries, which is what callers got before this option existed.
    pub clock_realtime: Option<bool>,
    /// Caller-chosen dirty-tracking session id. Only meaningful with
    /// `track_dirty_pages`; installs a `(session_id, generation=0)` token that
    /// guarded snapshot requests can later compare against. Must be fresh per
    /// load: every process re-arms at generation 0, so a reused id would let a
    /// token from an earlier process validate against a bitmap it never
    /// described. The API layer checks only the shape; freshness is the
    /// caller's contract.
    pub tracking_session_id: Option<String>,
}

/// Stores the configuration for loading a snapshot that is provided by the user.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadSnapshotConfig {
    /// Path to the file that contains the microVM state to be loaded.
    pub snapshot_path: PathBuf,
    /// Path to the file that contains the guest memory to be loaded. To be used only if
    /// `mem_backend` is not specified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_file_path: Option<PathBuf>,
    /// Guest memory backend configuration. Is not to be used in conjunction with `mem_file_path`.
    /// None value is allowed only if `mem_file_path` is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_backend: Option<MemBackendConfig>,
    /// Whether or not to enable KVM dirty page tracking.
    #[serde(default)]
    #[deprecated]
    pub enable_diff_snapshots: bool,
    /// Whether KVM dirty page tracking should be enabled.
    #[serde(default)]
    pub track_dirty_pages: bool,
    /// Whether or not to resume the vm post snapshot load.
    #[serde(default)]
    pub resume_vm: bool,
    /// Requested size of the virtio-mem region in MiB, excluding boot memory.
    pub hotplug_requested_size_mib: Option<u32>,
    /// The network devices to override on load.
    #[serde(default)]
    pub network_overrides: Vec<NetworkOverride>,
    /// Optional directory containing block device delta files for cloning.
    #[serde(default)]
    pub block_delta_dir: Option<PathBuf>,
    /// [x86_64 only] Controls kvmclock on restore. Omit to restore the flags the snapshot
    /// carries — the behaviour callers got before this option existed, and the only one that
    /// works for every snapshot. `false` freezes guest monotonic time across the snapshot;
    /// `true` advances it by the elapsed wall-clock time and fails if the snapshot cannot
    /// support that.
    ///
    /// Diverges from upstream, which deserializes an omitted field as `false`. The binary and
    /// the client that drives it are deployed independently here, so omission must mean "as
    /// before" rather than silently changing guest clock behaviour. Keep this when syncing
    /// upstream.
    #[serde(default)]
    pub clock_realtime: Option<bool>,
    /// Caller-chosen dirty-tracking session id; see `LoadSnapshotParams`.
    #[serde(default)]
    pub tracking_session_id: Option<String>,
}

/// Stores the configuration used for managing snapshot memory.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemBackendConfig {
    /// Path to the backend used to handle the guest memory. For `Uffd` this is the UDS
    /// where the external handler is listening; for `File` and `UffdInternal` this is
    /// the path to the snapshot memory file. In layered `UffdInternal` restore this is
    /// the overlay (diff) file; pages absent from it are served from `base_path`.
    pub backend_path: PathBuf,
    /// Specifies the guest memory backend type.
    pub backend_type: MemBackendType,
    /// Base (template) memory file for a layered `UffdInternal` restore. When set, a page
    /// is served from `backend_path` if present there, else from this base. Only
    /// meaningful for `UffdInternal`; ignored otherwise.
    #[serde(default)]
    pub base_path: Option<PathBuf>,
    /// When true, an unexpected `UffdInternal` handler death aborts Firecracker instead
    /// of leaving the guest to freeze on its next page fault. Only meaningful for
    /// `UffdInternal`; ignored otherwise. Defaults to false (opt-in).
    #[serde(default)]
    pub abort_on_handler_death: bool,
    /// Path to a recorded page-access trace to replay as prefetch. Only meaningful for
    /// `UffdInternal`; ignored otherwise. Absent or unreadable → no prefetch.
    #[serde(default)]
    pub access_log_path: Option<PathBuf>,
    /// Copy every page the overlay provides into guest memory on a background thread
    /// after load. Only meaningful for a layered `UffdInternal` restore (`base_path`
    /// set); ignored otherwise.
    #[serde(default)]
    pub eager_overlay: bool,
    /// Leave unregistered every page absent from the overlay and a hole in the file
    /// backing it, so the kernel zero-fills it instead of the handler copying zeros.
    /// Only meaningful for `UffdInternal`; ignored otherwise.
    #[serde(default)]
    pub skip_zero_holes: bool,
    /// Serve each page fault by copying the aligned block of this many KiB around it,
    /// not just the faulting page. 0 (the default) or a power of two from 8 to 2048.
    /// Only meaningful for `UffdInternal` with 4 KiB guest pages; ignored otherwise.
    #[serde(default)]
    pub fault_around_kib: u32,
    /// Copy the pages recorded resident at the snapshot (`<backend_path>.resident`,
    /// written when it was taken with `record_resident`) into guest memory on a
    /// background thread after load, ahead of the guest. Only meaningful for
    /// `UffdInternal`; ignored otherwise or when the side-car is missing or stale.
    #[serde(default)]
    pub prefetch_resident: bool,
    /// Threads that read a cold page fault's source into the page cache in parallel, so
    /// faults from several vCPUs wait on the disk together rather than in turn. 0 (the
    /// default) reads on the handler thread; at most 64. Only meaningful for
    /// `UffdInternal`; ignored otherwise and when recording.
    #[serde(default)]
    pub fault_fetch_workers: u32,
    /// Read the sources of a forward run of page faults up to this many KiB ahead of
    /// the guest, and each cold fault's block alone, in place of the kernel's
    /// read-around. 0 (the default) is off; else a power of two from the host page
    /// size in KiB up to 65536. Only meaningful for `UffdInternal` with
    /// `fault_around_kib` set; ignored otherwise.
    #[serde(default)]
    pub stream_read_ahead_kib: u32,
    /// Advise the host to back guest memory with transparent huge pages. Only memory
    /// the handler never serves benefits. Only meaningful for `UffdInternal`.
    #[serde(default)]
    pub transparent_huge_pages: bool,
    /// Register each large zero hole as its own KVM memory slot without dirty logging and
    /// advise it for transparent huge pages, so fresh guest memory can be mapped 2 MiB at a
    /// time; a diff saves the non-zero pages present there. Only meaningful for
    /// `UffdInternal` with `skip_zero_holes` and dirty tracking; ignored otherwise.
    #[serde(default)]
    pub hole_huge_pages: bool,
    /// If set, the internal UFFD handler writes the file offset of each page a guest
    /// fault took to this path. Only meaningful for `UffdInternal`; ignored otherwise.
    /// Without `access_log_path`, prefetch, pre-copy, fault-around and zero-hole
    /// skipping are off so the trace sees every first touch; with it, they run as
    /// configured and only the pages they miss are recorded, up to 128 Ki pages.
    #[serde(default)]
    pub record_to: Option<PathBuf>,
    /// With `record_to` beside `access_log_path`, start the pre-copy `prefetch_resident`
    /// or `eager_overlay` asks for only once the recording ends: when its file is
    /// unlinked, it fills, or 30 s pass. Until then the pages it would place fault and
    /// are recorded. Only meaningful for `UffdInternal`; ignored otherwise.
    #[serde(default)]
    pub precopy_after_record: bool,
    /// Serve guest memory while its files are still being filled: a page whose chunk
    /// is not yet local waits for the chunk server to fetch it. Only meaningful for
    /// `UffdInternal`; ignored otherwise.
    #[serde(default)]
    pub chunk_server: Option<ChunkServerConfig>,
}

/// Where a lazily filled `UffdInternal` restore asks for missing chunks. A memory file
/// with a `<file>.local` side-car (one bit per chunk, set when local) is served only
/// where its bit is set; one without is wholly local.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkServerConfig {
    /// Unix stream socket of the chunk server.
    pub socket_path: PathBuf,
    /// Chunk size in bytes: a multiple of the guest page size.
    pub chunk_size: u64,
}

/// The microVM state options.
#[derive(Debug, Deserialize, Serialize)]
pub enum VmState {
    /// The microVM is paused, which means that we can create a snapshot of it.
    Paused,
    /// The microVM is resumed; this state should be set after we load a snapshot.
    Resumed,
}

/// Keeps the microVM state necessary in the snapshotting context.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Vm {
    /// The microVM state, which can be `paused` or `resumed`.
    pub state: VmState,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_server_is_optional_and_strict() {
        let parse = |extra: &str| {
            serde_json::from_str::<MemBackendConfig>(&format!(
                r#"{{"backend_path": "m", "backend_type": "UffdInternal"{extra}}}"#
            ))
        };
        assert_eq!(parse("").unwrap().chunk_server, None);
        let cs = parse(r#", "chunk_server": {"socket_path": "s", "chunk_size": 2097152}"#)
            .unwrap()
            .chunk_server
            .unwrap();
        assert_eq!(cs.socket_path, PathBuf::from("s"));
        assert_eq!(cs.chunk_size, 2 << 20);
        parse(r#", "chunk_server": {"socket_path": "s"}"#).unwrap_err();
        parse(r#", "chunk_server": {"socket_path": "s", "chunk_size": 1, "x": 1}"#).unwrap_err();
    }
}
