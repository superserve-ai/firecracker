// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::fs::File;
use std::io::SeekFrom;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bitvec::vec::BitVec;
use kvm_bindings::{KVM_MEM_LOG_DIRTY_PAGES, kvm_userspace_memory_region};
use log::{error, warn};
use serde::{Deserialize, Serialize};
pub use vm_memory::bitmap::{AtomicBitmap, BS, Bitmap, BitmapSlice};
pub use vm_memory::mmap::MmapRegionBuilder;
use vm_memory::mmap::{MmapRegionError, NewBitmap};
pub use vm_memory::{
    Address, ByteValued, Bytes, FileOffset, GuestAddress, GuestMemory, GuestMemoryRegion,
    GuestUsize, MemoryRegionAddress, MmapRegion, address,
};
use vm_memory::{GuestMemoryError, GuestMemoryRegionBytes, VolatileSlice, WriteVolatile};
use vmm_sys_util::errno;

use crate::arch::host_page_size;
use crate::utils::{get_page_size, u64_to_usize};
use crate::vmm_config::machine_config::HugePageConfig;
use crate::vmm_config::snapshot::SnapshotType;
use crate::vstate::vm::VmError;
use crate::{DirtyBitmap, Vm};

/// Type of GuestRegionMmap.
pub type GuestRegionMmap = vm_memory::GuestRegionMmap<Option<AtomicBitmap>>;
/// Type of GuestMemoryMmap.
pub type GuestMemoryMmap = vm_memory::GuestRegionCollection<GuestRegionMmapExt>;
/// Type of GuestMmapRegion.
pub type GuestMmapRegion = vm_memory::MmapRegion<Option<AtomicBitmap>>;

/// Errors associated with dumping guest memory to file.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MemoryError {
    /// Cannot fetch system's page size: {0}
    PageSize(errno::Error),
    /// Cannot dump memory: {0}
    WriteMemory(GuestMemoryError),
    /// Cannot create mmap region: {0}
    MmapRegionError(MmapRegionError),
    /// Cannot create guest memory
    VmMemoryError,
    /// Cannot create memfd: {0}
    Memfd(memfd::Error),
    /// Cannot resize memfd file: {0}
    MemfdSetLen(std::io::Error),
    /// Total sum of memory regions exceeds largest possible file offset
    OffsetTooLarge,
    /// Cannot retrieve snapshot file metadata: {0}
    FileMetadata(std::io::Error),
    /// Memory region is not aligned
    Unaligned,
    /// Error protecting memory slot: {0}
    Mprotect(std::io::Error),
    /// Size too large for i64 conversion
    SlotSizeTooLarge,
    /// Dirty bitmap not found for memory slot {0}
    DirtyBitmapNotFound(u32),
    /// Dirty bitmap is larger than the slot size
    DirtyBitmapTooLarge,
    /// Dirty bitmap is smaller than the slot size
    DirtyBitmapTooSmall,
    /// Seek error: {0}
    SeekError(std::io::Error),
    /// Volatile memory error: {0}
    VolatileMemoryError(vm_memory::VolatileMemoryError),
}

impl From<vm_memory::VolatileMemoryError> for MemoryError {
    fn from(e: vm_memory::VolatileMemoryError) -> Self {
        MemoryError::VolatileMemoryError(e)
    }
}

/// Type of the guest region
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum GuestRegionType {
    /// Guest DRAM
    Dram,
    /// Hotpluggable memory
    Hotpluggable,
}

/// An extension to GuestMemoryRegion that can be split into multiple KVM slots of
/// the same slot_size, and stores the type of region, and the starting KVM slot number.
#[derive(Debug)]
pub struct GuestRegionMmapExt {
    /// the wrapped GuestRegionMmap
    pub inner: GuestRegionMmap,
    /// the type of region
    pub region_type: GuestRegionType,
    /// the starting KVM slot number assigned to this region
    pub slot_from: u32,
    /// the size of the slots of this region
    pub slot_size: usize,
    /// a bitvec indicating whether slot `i` is plugged into KVM (1) or not (0)
    pub plugged: Mutex<BitVec>,
    /// KVM slots backing parts of this region's slots, offsets relative to the region.
    /// A slot with none here is one KVM slot, logged when the region tracks dirty pages.
    pub(crate) sub_slots: Vec<KvmSubSlot>,
    /// Allocated only after the balloon's first discard.
    discarded: Mutex<Option<BalloonDiscards>>,
}

#[derive(Debug)]
struct BalloonDiscards {
    /// A full image can omit a previously reported page if it still reads zero.
    all: BitVec,
    /// A diff must override the previous image for every newly reported page.
    pending: Option<BitVec>,
}

/// A KVM memory slot backing part of a [`GuestMemorySlot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KvmSubSlot {
    /// KVM memory slot number
    pub slot: u32,
    /// Byte offset of the range
    pub offset: usize,
    /// Byte length of the range
    pub len: usize,
    /// Whether KVM logs dirty pages here.
    pub logged: bool,
    /// Whether this is a zero hole of the restored snapshot, unlogged: what the guest has
    /// populated in it is what changed, and an all-zero page there is unchanged.
    pub zero_base: bool,
}

/// A guest memory slot, which is a slice of a guest memory region
#[derive(Debug)]
pub struct GuestMemorySlot<'a> {
    /// KVM memory slot number
    pub(crate) slot: u32,
    /// Start guest address of the slot
    pub(crate) guest_addr: GuestAddress,
    /// Corresponding slice in host memory
    pub(crate) slice: VolatileSlice<'a, BS<'a, Option<AtomicBitmap>>>,
    /// The KVM slots backing this slot, sorted, offsets relative to the slot
    pub(crate) sub_slots: Vec<KvmSubSlot>,
}

impl<'a> GuestMemorySlot<'a> {
    /// The KVM memory regions backing this slot.
    pub(crate) fn kvm_regions(&self) -> Vec<kvm_userspace_memory_region> {
        self.sub_slots
            .iter()
            .map(|sub| kvm_userspace_memory_region {
                flags: if sub.logged {
                    KVM_MEM_LOG_DIRTY_PAGES
                } else {
                    0
                },
                slot: sub.slot,
                guest_phys_addr: self.guest_addr.raw_value() + sub.offset as u64,
                memory_size: sub.len as u64,
                userspace_addr: self.slice.ptr_guard().as_ptr() as u64 + sub.offset as u64,
            })
            .collect()
    }

    /// Whether the page at `offset` lies in a zero-base sub-slot and reads all zero.
    fn hole_zero_page(&self, offset: usize, page_size: usize) -> bool {
        let i = self
            .sub_slots
            .partition_point(|s| s.offset + s.len <= offset);
        if self.sub_slots.get(i).is_none_or(|s| !s.zero_base) {
            return false;
        }
        self.zero_page(offset, page_size)
    }

    fn zero_page(&self, offset: usize, page_size: usize) -> bool {
        // SAFETY: the page is within the slice, page aligned, and the VM is paused.
        let words = unsafe {
            std::slice::from_raw_parts(
                self.slice.ptr_guard().as_ptr().add(offset).cast::<u64>(),
                page_size / 8,
            )
        };
        words.iter().all(|&w| w == 0)
    }

    /// Writes the whole slot except the pages of the sorted guest address ranges that
    /// still read all zero, which are seeked over.
    fn dump_skipping_zero_pages<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        scan_ranges: &[(u64, u64)],
        page_size: usize,
    ) -> Result<(), MemoryError> {
        let base = self.guest_addr.raw_value();
        let end = base + self.slice.len() as u64;
        // `done` is how much of the slot the writer has passed; `zeros` a pending run.
        let mut done = 0;
        let mut zeros: Option<(usize, usize)> = None;
        let flush = |writer: &mut T, run: (usize, usize), done: &mut usize| {
            if run.0 > *done {
                writer.write_all_volatile(&self.slice.subslice(*done, run.0 - *done)?)?;
            }
            let skip = i64::try_from(run.1 - run.0).map_err(|_| MemoryError::SlotSizeTooLarge)?;
            writer
                .seek(SeekFrom::Current(skip))
                .map_err(MemoryError::SeekError)?;
            *done = run.1;
            Ok::<(), MemoryError>(())
        };
        let first = scan_ranges.partition_point(|&(addr, len)| addr + len <= base);
        for &(addr, len) in &scan_ranges[first..] {
            if addr >= end {
                break;
            }
            let (s, e) = (addr.max(base), (addr + len).min(end));
            for off in (u64_to_usize(s - base)..u64_to_usize(e - base)).step_by(page_size) {
                if !self.zero_page(off, page_size) {
                    continue;
                }
                zeros = match zeros {
                    Some((a, b)) if b == off => Some((a, off + page_size)),
                    Some(run) => {
                        flush(writer, run, &mut done)?;
                        Some((off, off + page_size))
                    }
                    None => Some((off, off + page_size)),
                };
            }
        }
        if let Some(run) = zeros {
            flush(writer, run, &mut done)?;
        }
        if self.slice.len() > done {
            writer.write_all_volatile(&self.slice.subslice(done, self.slice.len() - done)?)?;
        }
        Ok(())
    }

    /// Writes the dirty pages of bitmap words `words` into `file`, the slot starting at
    /// `file_offset`, one positional write per contiguous run. Returns which pages of those
    /// words it wrote, one word per bitmap word, and how many writes it made.
    ///
    /// A page is dirty if KVM or Firecracker logged it. With `zero_skip`, an all-zero page in
    /// a zero-base sub-slot is neither written nor recorded: it still reads as the zero hole
    /// it was restored from. A dirty page of the guest `discarded` ranges is written only if
    /// it no longer reads zero; the caller has holed those ranges.
    #[allow(clippy::too_many_arguments)]
    fn dump_dirty_words(
        &self,
        file: &File,
        file_offset: usize,
        kvm_bitmap: &[u64],
        words: std::ops::Range<usize>,
        page_size: usize,
        zero_skip: bool,
        discarded: &[(u64, u64)],
    ) -> Result<(Vec<u64>, u64), MemoryError> {
        let firecracker_bitmap = self.slice.bitmap();
        let pages = self.slice.len() / page_size;
        let mut dumped = vec![0u64; words.len()];
        let mut writes = 0;
        let mut run: Option<(usize, usize)> = None;
        for (k, i) in words.enumerate() {
            let mut dirty = kvm_bitmap[i];
            for j in 0..(pages - i * 64).min(64) {
                if firecracker_bitmap.dirty_at((i * 64 + j) * page_size) {
                    dirty |= 1 << j;
                }
            }
            while dirty != 0 {
                let j = dirty.trailing_zeros() as usize;
                dirty &= dirty - 1;
                let page = i * 64 + j;
                let offset = page * page_size;
                // A discarded page reads zero until written and every write sets a dirty bit,
                // so only a dirty one is read: rewritten since the discard, it overrides the hole.
                let write_page =
                    if in_ranges(discarded, self.guest_addr.raw_value() + offset as u64) {
                        !self.zero_page(offset, page_size)
                    } else {
                        !(zero_skip && self.hole_zero_page(offset, page_size))
                    };
                if !write_page {
                    continue;
                }
                dumped[k] |= 1 << j;
                run = match run {
                    Some((first, end)) if end == page => Some((first, page + 1)),
                    Some(prev) => {
                        self.write_pages_at(file, file_offset, prev, page_size)?;
                        writes += 1;
                        Some((page, page + 1))
                    }
                    None => Some((page, page + 1)),
                };
            }
        }
        if let Some(prev) = run {
            self.write_pages_at(file, file_offset, prev, page_size)?;
            writes += 1;
        }
        Ok((dumped, writes))
    }

    /// Writes slot pages `[first, end)` at their place in `file`, the slot starting at
    /// `file_offset`, without moving the file position, so workers can share the file.
    fn write_pages_at(
        &self,
        file: &File,
        file_offset: usize,
        (first, end): (usize, usize),
        page_size: usize,
    ) -> Result<(), MemoryError> {
        use std::os::fd::AsRawFd;
        let len = (end - first) * page_size;
        let at = file_offset + first * page_size;
        let mut done = 0;
        while done < len {
            // SAFETY: the range lies within the slice, and the VM is paused.
            let n = unsafe {
                libc::pwrite64(
                    file.as_raw_fd(),
                    self.slice
                        .ptr_guard()
                        .as_ptr()
                        .add(first * page_size + done)
                        .cast(),
                    len - done,
                    i64::try_from(at + done).map_err(|_| MemoryError::OffsetTooLarge)?,
                )
            };
            let err = match n {
                0 => std::io::Error::from(std::io::ErrorKind::WriteZero),
                n if n > 0 => {
                    done += n.unsigned_abs();
                    continue;
                }
                _ => std::io::Error::last_os_error(),
            };
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(vm_memory::VolatileMemoryError::IOError(err).into());
            }
        }
        Ok(())
    }

    /// Makes the slot host memory PROT_NONE (true) or PROT_READ|PROT_WRITE (false)
    pub(crate) fn protect(&self, protected: bool) -> Result<(), MemoryError> {
        let prot = if protected {
            libc::PROT_NONE
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        // SAFETY: Parameters refer to an existing host memory region
        let ret = unsafe {
            libc::mprotect(
                self.slice.ptr_guard_mut().as_ptr().cast(),
                self.slice.len(),
                prot,
            )
        };
        if ret != 0 {
            Err(MemoryError::Mprotect(std::io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }
}

impl GuestRegionMmapExt {
    /// Adds a DRAM region which only contains a single plugged slot
    pub(crate) fn dram_from_mmap_region(region: GuestRegionMmap, slot: u32) -> Self {
        let slot_size = u64_to_usize(region.len());
        GuestRegionMmapExt {
            inner: region,
            region_type: GuestRegionType::Dram,
            slot_from: slot,
            slot_size,
            plugged: Mutex::new(BitVec::repeat(true, 1)),
            sub_slots: Vec::new(),
            discarded: Mutex::new(None),
        }
    }

    /// Adds an hotpluggable region which can contain multiple slots and is initially unplugged
    pub(crate) fn hotpluggable_from_mmap_region(
        region: GuestRegionMmap,
        slot_from: u32,
        slot_size: usize,
    ) -> Self {
        let slot_cnt = (u64_to_usize(region.len())) / slot_size;

        GuestRegionMmapExt {
            inner: region,
            region_type: GuestRegionType::Hotpluggable,
            slot_from,
            slot_size,
            plugged: Mutex::new(BitVec::repeat(false, slot_cnt)),
            sub_slots: Vec::new(),
            discarded: Mutex::new(None),
        }
    }

    pub(crate) fn from_state(
        region: GuestRegionMmap,
        state: &GuestMemoryRegionState,
        slot_from: u32,
    ) -> Result<Self, MemoryError> {
        let slot_cnt = state.plugged.len();
        let slot_size = u64_to_usize(region.len())
            .checked_div(slot_cnt)
            .ok_or(MemoryError::Unaligned)?;

        Ok(GuestRegionMmapExt {
            inner: region,
            slot_size,
            region_type: state.region_type,
            slot_from,
            plugged: Mutex::new(BitVec::from_iter(state.plugged.iter())),
            sub_slots: Vec::new(),
            discarded: Mutex::new(None),
        })
    }

    pub(crate) fn slot_cnt(&self) -> u32 {
        u32::try_from(u64_to_usize(self.len()) / self.slot_size).unwrap()
    }

    pub(crate) fn mem_slot(&self, slot: u32) -> GuestMemorySlot<'_> {
        assert!(slot >= self.slot_from && slot < self.slot_from + self.slot_cnt());

        let offset = ((slot - self.slot_from) as u64) * (self.slot_size as u64);
        let start = u64_to_usize(offset);
        let mut sub_slots: Vec<KvmSubSlot> = self
            .sub_slots
            .iter()
            .filter(|s| (start..start + self.slot_size).contains(&s.offset))
            .map(|s| KvmSubSlot {
                offset: s.offset - start,
                ..*s
            })
            .collect();
        if sub_slots.is_empty() {
            sub_slots.push(KvmSubSlot {
                slot,
                offset: 0,
                len: self.slot_size,
                logged: self.inner.bitmap().is_some(),
                zero_base: false,
            });
        }

        GuestMemorySlot {
            slot,
            guest_addr: self.start_addr().unchecked_add(offset),
            slice: self
                .inner
                .get_slice(MemoryRegionAddress(offset), self.slot_size)
                .expect("slot range should be valid"),
            sub_slots,
        }
    }

    /// Returns a snapshot of the slots and their state at the time of calling
    ///
    /// Note: to avoid TOCTOU races use only within VMM thread.
    pub(crate) fn slots(&self) -> impl Iterator<Item = (GuestMemorySlot<'_>, bool)> {
        self.plugged
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, b)| {
                (
                    self.mem_slot(self.slot_from + u32::try_from(i).unwrap()),
                    *b,
                )
            })
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Returns a snapshot of the plugged slots at the time of calling
    ///
    /// Note: to avoid TOCTOU races use only within VMM thread.
    pub(crate) fn plugged_slots(&self) -> impl Iterator<Item = GuestMemorySlot<'_>> {
        self.slots()
            .filter(|(_, plugged)| *plugged)
            .map(|(slot, _)| slot)
    }

    pub(crate) fn slots_intersecting_range(
        &self,
        from: GuestAddress,
        len: usize,
    ) -> impl Iterator<Item = (GuestMemorySlot<'_>, bool)> {
        self.slots().filter(move |(slot, _)| {
            // Two intervals [a, b) and [c, d) intersect iff a < d && c < b.
            // This correctly handles the containment case where the slot fully
            // contains the range (or vice versa).
            let slot_start = slot.guest_addr;
            let Some(slot_end) = slot_start.checked_add(slot.slice.len() as u64) else {
                return false;
            };
            let Some(range_end) = from.checked_add(len as u64) else {
                return false;
            };
            // An empty range intersects nothing, even strictly inside a slot.
            len != 0 && slot_start < range_end && from < slot_end
        })
    }

    /// (un)plug a slot from an Hotpluggable memory region
    pub(crate) fn update_slot(
        &self,
        vm: &Vm,
        mem_slot: &GuestMemorySlot<'_>,
        plug: bool,
    ) -> Result<(), VmError> {
        // This function can only be called on hotpluggable regions!
        assert!(self.region_type == GuestRegionType::Hotpluggable);

        let mut bitmap_guard = self.plugged.lock().unwrap();
        let idx = (mem_slot.slot - self.slot_from) as usize;
        if bitmap_guard[idx] == plug {
            return Ok(());
        }

        // Commit the bitmap only once the protection and the KVM slot have both changed, rolling
        // back the first step if the second fails. A failed rollback has no way back, so it panics.
        // Hotplug slots are never split, so each is one KVM slot.
        let [kvm_region] = mem_slot.kvm_regions()[..] else {
            unreachable!("a hotplug slot backed by several KVM slots");
        };
        if plug {
            // make it accessible _before_ adding it to KVM
            mem_slot.protect(false)?;
            if let Err(err) = vm.set_user_memory_region(kvm_region) {
                mem_slot
                    .protect(true)
                    .expect("cannot roll back the virtio-mem slot protection");
                return Err(err);
            }
            bitmap_guard.set(idx, true);
        } else {
            // to remove it we need to pass a size of zero
            let mut removed_region = kvm_region;
            removed_region.memory_size = 0;
            vm.set_user_memory_region(removed_region)?;
            // make it protected _after_ removing it from KVM
            if let Err(err) = mem_slot.protect(true) {
                vm.set_user_memory_region(kvm_region)
                    .expect("cannot roll back the virtio-mem slot in KVM");
                return Err(err.into());
            }
            bitmap_guard.set(idx, false);
        }
        Ok(())
    }

    /// Records a discarded range, already validated by [`Self::discard_range`].
    fn record_discarded(&self, caddr: MemoryRegionAddress, len: usize) {
        let page_size = host_page_size();
        let first = u64_to_usize(caddr.raw_value()) / page_size;
        let npages = u64_to_usize(self.len()) / page_size;
        let pages = first..first + len / page_size;
        let mut guard = self.discarded.lock().unwrap();
        let discarded = guard.get_or_insert_with(|| BalloonDiscards {
            all: BitVec::repeat(false, npages),
            pending: None,
        });
        discarded.all[pages.clone()].fill(true);
        let pending = discarded.pending.get_or_insert_with(|| BitVec::repeat(false, npages));
        pending[pages].fill(true);
    }

    pub(crate) fn discard_range(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
    ) -> Result<(), GuestMemoryError> {
        // The address and length can come straight from a guest descriptor (balloon), so reject
        // unaligned input here rather than letting the mmap/madvise below fail on it.
        let page_size = host_page_size() as u64;
        if !caddr.raw_value().is_multiple_of(page_size) || !(len as u64).is_multiple_of(page_size) {
            return Err(GuestMemoryError::InvalidGuestAddress(
                self.start_addr().unchecked_add(caddr.raw_value()),
            ));
        }
        // An empty guest descriptor would otherwise reach the replacement mmap with length zero,
        // which fails and now aborts the VMM.
        if len == 0 {
            return Ok(());
        }

        match (self.inner.file_offset(), self.inner.flags()) {
            // If and only if we are resuming from a snapshot file, we have a file and it's mapped
            // private
            (Some(_), flags) if flags & libc::MAP_PRIVATE != 0 => {
                // Mmap a new anonymous region over the present one in order to create a hole
                // with zero pages.
                // This workaround is (only) needed after resuming from a snapshot file because the
                // guest memory is mmaped from file as private. In this case, MADV_DONTNEED on the
                // file only drops any anonymous pages in range, but subsequent accesses would read
                // whatever page is stored on the backing file. Mmapping anonymous pages ensures
                // it's zeroed.
                // Keep MAP_NORESERVE to match the flags the region was created with (see `create`).
                // Without it the replacement is subject to overcommit accounting and can fail with
                // ENOMEM, by which point MAP_FIXED has already unmapped the range.
                // TODO: this does not re-apply the region's madvise flags, so it would drop the
                // MADV_HUGEPAGE hint on a THP + file-restore VM. That combination is unsupported
                // today; revisit if it becomes supported.
                //
                // Map each intersecting slot directly to its final protection: fully unplugged
                // slots get PROT_NONE, plugged (or mixed) slots stay PROT_READ | PROT_WRITE. This
                // avoids mapping the whole range PROT_READ | PROT_WRITE and then reprotecting the
                // unplugged slots.
                let base = self.start_addr().raw_value();
                let from = base
                    .checked_add(caddr.raw_value())
                    .expect("caddr should be within the region");
                let to = from
                    .checked_add(len as u64)
                    .expect("range should be within the region");
                for (slot, plugged) in self.slots_intersecting_range(GuestAddress(from), len) {
                    let slot_start = slot.guest_addr.raw_value();
                    let slot_end = slot_start
                        .checked_add(slot.slice.len() as u64)
                        .expect("slot should be within the region");
                    let start = slot_start.max(from);
                    let end = slot_end.min(to);
                    let host = self.get_host_address(MemoryRegionAddress(start - base))?;
                    let prot = if plugged {
                        libc::PROT_READ | libc::PROT_WRITE
                    } else {
                        libc::PROT_NONE
                    };
                    // SAFETY: [start, end) is clamped to this slot, so `host` and the length are
                    // within the region's existing mapping. MAP_FIXED replaces exactly that range.
                    let ret = unsafe {
                        libc::mmap(
                            host.cast(),
                            u64_to_usize(end - start),
                            prot,
                            libc::MAP_FIXED
                                | libc::MAP_ANONYMOUS
                                | libc::MAP_PRIVATE
                                | libc::MAP_NORESERVE,
                            -1,
                            0,
                        )
                    };
                    // MAP_FIXED has already unmapped the old range, so a failure here cannot be
                    // recovered from.
                    if ret == libc::MAP_FAILED {
                        panic!(
                            "discard_range: mmap failed: {:?}",
                            std::io::Error::last_os_error()
                        );
                    }
                }
                Ok(())
            }
            // Match either the case of an anonymous mapping, or the case
            // of a shared file mapping.
            // TODO: madvise(MADV_DONTNEED) doesn't actually work with memfd
            // (or in general MAP_SHARED of a fd). In those cases we should use
            // fallocate64(FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE).
            // We keep falling to the madvise branch to keep the previous behaviour.
            _ => {
                // Madvise the region in order to mark it as not used.
                let host_addr = self.get_host_address(caddr)?;
                // SAFETY: The address and length are known to be valid.
                let ret = unsafe { libc::madvise(host_addr.cast(), len, libc::MADV_DONTNEED) };
                if ret < 0 {
                    let os_error = std::io::Error::last_os_error();
                    error!("discard_range: madvise failed: {:?}", os_error);
                    Err(GuestMemoryError::IOError(os_error))
                } else {
                    Ok(())
                }
            }
        }
    }
}

impl Deref for GuestRegionMmapExt {
    type Target = MmapRegion<Option<AtomicBitmap>>;

    fn deref(&self) -> &MmapRegion<Option<AtomicBitmap>> {
        &self.inner
    }
}

impl GuestMemoryRegionBytes for GuestRegionMmapExt {}

#[allow(clippy::cast_possible_wrap)]
#[allow(clippy::cast_possible_truncation)]
impl GuestMemoryRegion for GuestRegionMmapExt {
    type B = Option<AtomicBitmap>;

    fn len(&self) -> GuestUsize {
        self.inner.len()
    }

    fn start_addr(&self) -> GuestAddress {
        self.inner.start_addr()
    }

    fn bitmap(&self) -> BS<'_, Self::B> {
        self.inner.bitmap()
    }

    fn get_host_address(
        &self,
        addr: MemoryRegionAddress,
    ) -> vm_memory::guest_memory::Result<*mut u8> {
        self.inner.get_host_address(addr)
    }

    fn file_offset(&self) -> Option<&FileOffset> {
        self.inner.file_offset()
    }

    fn get_slice(
        &self,
        offset: MemoryRegionAddress,
        count: usize,
    ) -> vm_memory::guest_memory::Result<VolatileSlice<'_, BS<'_, Self::B>>> {
        self.inner.get_slice(offset, count)
    }
}

/// Creates a `Vec` of `GuestRegionMmap` with the given configuration
pub fn create(
    regions: impl Iterator<Item = (GuestAddress, usize)>,
    mmap_flags: libc::c_int,
    file: Option<File>,
    track_dirty_pages: bool,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    let mut offset = 0;
    let file = file.map(Arc::new);
    regions
        .map(|(start, size)| {
            let mut builder = MmapRegionBuilder::new_with_bitmap(
                size,
                track_dirty_pages.then(|| AtomicBitmap::with_len(size)),
            )
            .with_mmap_prot(libc::PROT_READ | libc::PROT_WRITE)
            .with_mmap_flags(libc::MAP_NORESERVE | mmap_flags);

            if let Some(ref file) = file {
                let file_offset = FileOffset::from_arc(Arc::clone(file), offset);

                builder = builder.with_file_offset(file_offset);
            }

            offset = match offset.checked_add(size as u64) {
                None => return Err(MemoryError::OffsetTooLarge),
                Some(new_off) if new_off >= i64::MAX as u64 => {
                    return Err(MemoryError::OffsetTooLarge);
                }
                Some(new_off) => new_off,
            };

            GuestRegionMmap::new(
                builder.build().map_err(MemoryError::MmapRegionError)?,
                start,
            )
            .ok_or(MemoryError::VmMemoryError)
        })
        .collect::<Result<Vec<_>, _>>()
}

/// Smallest DRAM zero hole given its own KVM slot without dirty logging.
const HOLE_SLOT_MIN: usize = 2 << 20;

/// Most DRAM zero holes given their own KVM slots, the largest first. Each costs up to two
/// slot registrations on the restore path.
const HOLE_SLOT_MAX: usize = 32;

/// Region-relative `(offset, len)` ranges, sorted, for each region of `state` to register in
/// KVM without dirty logging, given `holes`: memory file ranges that hold no snapshot data.
/// These are the largest DRAM holes trimmed to 2 MiB, and every hotplug slot wholly in a hole.
pub(crate) fn unlogged_ranges(
    state: &GuestMemoryState,
    holes: &[(u64, u64)],
) -> Vec<Vec<(usize, usize)>> {
    const HUGE_PAGE: usize = 2 << 20;
    let mut out = vec![Vec::new(); state.regions.len()];
    let mut dram = Vec::new();
    let mut base = 0;
    for (i, region) in state.regions.iter().enumerate() {
        let slot_size = region.size / region.plugged.len().max(1);
        for &(s, e) in holes {
            let s = u64_to_usize(s).clamp(base, base + region.size) - base;
            let e = u64_to_usize(e).clamp(base, base + region.size) - base;
            match region.region_type {
                GuestRegionType::Dram => {
                    let (s, e) = (s.next_multiple_of(HUGE_PAGE), e / HUGE_PAGE * HUGE_PAGE);
                    if e >= s + HOLE_SLOT_MIN {
                        dram.push((e - s, i, s));
                    }
                }
                GuestRegionType::Hotpluggable => {
                    for slot in s.div_ceil(slot_size)..e / slot_size {
                        out[i].push((slot * slot_size, slot_size));
                    }
                }
            }
        }
        base += region.size;
    }
    dram.sort_unstable_by_key(|&(len, i, s)| (std::cmp::Reverse(len), i, s));
    for (len, i, s) in dram.into_iter().take(HOLE_SLOT_MAX) {
        out[i].push((s, len));
    }
    out.iter_mut().for_each(|ranges| ranges.sort_unstable());
    out
}

/// Splits `[0, len)` around the sorted, disjoint `unlogged` ranges into
/// `(offset, len, logged)` pieces.
pub(crate) fn split_logged(len: usize, unlogged: &[(usize, usize)]) -> Vec<(usize, usize, bool)> {
    let mut pieces = Vec::new();
    let mut at = 0;
    for &(offset, n) in unlogged {
        if at < offset {
            pieces.push((at, offset - at, true));
        }
        pieces.push((offset, n, false));
        at = offset + n;
    }
    if at < len {
        pieces.push((at, len - at, true));
    }
    pieces
}

/// Asks the host to back anonymous guest memory with transparent huge pages, so a first
/// touch of memory no handler serves takes one host fault per 2 MiB instead of 512.
/// Advisory: a refusal or an unaligned region only costs the speedup, never the VM.
pub fn advise_transparent_huge_pages(regions: &[GuestRegionMmap]) {
    const HUGE_PAGE: usize = 2 << 20;
    for region in regions {
        let addr = region.as_ptr();
        if !(addr as usize).is_multiple_of(HUGE_PAGE) {
            warn!(
                "guest memory at {addr:p} is not 2 MiB aligned; huge pages cover only its aligned part"
            );
        }
        // SAFETY: the range is exactly this region's live mapping.
        if unsafe { libc::madvise(addr.cast(), region.size(), libc::MADV_HUGEPAGE) } < 0 {
            warn!(
                "madvise(MADV_HUGEPAGE) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Creates a GuestMemoryMmap with `size` in MiB backed by a memfd.
pub fn memfd_backed(
    regions: &[(GuestAddress, usize)],
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    let size = regions.iter().map(|&(_, size)| size as u64).sum();
    let memfd_file = create_memfd(size, huge_pages.into())?.into_file();

    create(
        regions.iter().copied(),
        libc::MAP_SHARED | huge_pages.mmap_flags(),
        Some(memfd_file),
        track_dirty_pages,
    )
}

/// Creates a GuestMemoryMmap from raw regions.
pub fn anonymous(
    regions: impl Iterator<Item = (GuestAddress, usize)>,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    create(
        regions,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | huge_pages.mmap_flags(),
        None,
        track_dirty_pages,
    )
}

/// Creates a GuestMemoryMmap given a `file` containing the data
/// and a `state` containing mapping information.
pub fn snapshot_file(
    file: File,
    regions: impl Iterator<Item = (GuestAddress, usize)>,
    track_dirty_pages: bool,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    let regions: Vec<_> = regions.collect();
    let memory_size = regions
        .iter()
        .try_fold(0u64, |acc, (_, size)| acc.checked_add(*size as u64))
        .ok_or(MemoryError::OffsetTooLarge)?;
    let file_size = file.metadata().map_err(MemoryError::FileMetadata)?.len();

    // ensure we do not mmap beyond EOF. The kernel would allow that but a SIGBUS is triggered
    // on an attempted access to a page of the buffer that lies beyond the end of the mapped file.
    if memory_size > file_size {
        return Err(MemoryError::OffsetTooLarge);
    }

    create(
        regions.into_iter(),
        libc::MAP_PRIVATE,
        Some(file),
        track_dirty_pages,
    )
}

/// Defines the interface for snapshotting memory.
pub trait GuestMemoryExtension
where
    Self: Sized,
{
    /// Describes GuestMemoryMmap through a GuestMemoryState struct.
    fn describe(&self) -> GuestMemoryState;

    /// Mark memory range as dirty
    fn mark_dirty(&self, addr: GuestAddress, len: usize);

    /// Dumps all contents of GuestMemoryMmap to a writer, seeking over the all-zero pages
    /// of the supplied sorted guest address ranges.
    fn dump<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        scan_ranges: &[(u64, u64)],
    ) -> Result<(), MemoryError>;

    /// Leaves every verified zero page unwritten. The destination must already
    /// read as zero over the full logical length of the dump.
    fn dump_sparse<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
    ) -> Result<(), MemoryError> {
        self.dump(writer, &[(0, u64::MAX)])
    }

    /// Writes all pages of GuestMemoryMmap present in `dirty_bitmap` at their offsets in
    /// `file`, on up to `threads` threads, the calling one included.
    ///
    /// `zero_skip` leaves out all-zero pages of zero-base sub-slots, and every all-zero
    /// page of the sorted guest `discarded` ranges is left out too.
    fn dump_dirty(
        &self,
        file: &File,
        dirty_bitmap: &DirtyBitmap,
        zero_skip: bool,
        discarded: &[(u64, u64)],
        threads: usize,
    ) -> Result<DirtyDump, MemoryError>;

    /// Resets all the memory region bitmaps
    fn reset_dirty(&self);

    /// Store the dirty bitmap in internal store
    fn store_dirty_bitmap(&self, dirty_bitmap: &DirtyBitmap, page_size: usize);

    /// Apply a function to each region in a memory range
    fn try_for_each_region_in_range<F>(
        &self,
        addr: GuestAddress,
        range_len: usize,
        f: F,
    ) -> Result<(), GuestMemoryError>
    where
        F: FnMut(&GuestRegionMmapExt, MemoryRegionAddress, usize) -> Result<(), GuestMemoryError>;

    /// Discards a memory range, freeing up memory pages
    fn discard_range(&self, addr: GuestAddress, range_len: usize) -> Result<(), GuestMemoryError>;

    /// Discards a range the guest gave back as free and records it, so a snapshot can
    /// leave out the pages the guest has not written since.
    fn discard_free_range(
        &self,
        addr: GuestAddress,
        range_len: usize,
    ) -> Result<(), GuestMemoryError>;

    /// The guest `(addr, len)` ranges recorded by [`Self::discard_free_range`], sorted.
    fn discarded_ranges(&self, snapshot_type: SnapshotType) -> Vec<(u64, u64)>;

    /// Starts a new interval for incremental snapshots.
    fn clear_pending_discards(&self);
}

/// What [`GuestMemoryExtension::dump_dirty`] wrote.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DirtyDump {
    /// The file pages written, one bit per host page, LSB-first per word.
    pub pages: Vec<u64>,
    /// Write calls made: one per contiguous run of a work unit.
    pub writes: u64,
    /// Threads that wrote, the calling one included.
    pub threads: usize,
}

/// Most threads a dirty dump uses.
pub const MAX_DUMP_THREADS: usize = 64;
/// Bitmap words per unit of dump work: 64 MiB of 4 KiB pages, so a skewed dirty set still
/// spreads over the threads, while claims stay rare.
const DUMP_UNIT_WORDS: usize = 256;

/// One unit of dump work: bitmap words of a plugged slot.
struct DumpUnit<'a> {
    slot: usize,
    file_offset: usize,
    kvm_bitmap: &'a [u64],
    words: std::ops::Range<usize>,
}

/// The slots of guest memory, in file order, for the dump threads to share.
struct DumpSlots<'a>(Vec<(GuestMemorySlot<'a>, bool)>);

// SAFETY: the dump threads only read guest memory, and the VM is paused while they run.
unsafe impl Sync for DumpSlots<'_> {}

fn dump_dirty_slots(
    mem: &GuestMemoryMmap,
    file: &File,
    dirty_bitmap: &DirtyBitmap,
    zero_skip: bool,
    discarded: &[(u64, u64)],
    threads: usize,
) -> Result<DirtyDump, MemoryError> {
    let page_size = get_page_size().map_err(MemoryError::PageSize)?;
    let slots = DumpSlots(mem.iter().flat_map(|region| region.slots()).collect());
    // Every bitmap is checked before anything is written.
    let mut units = Vec::new();
    let mut file_offset = 0;
    for (i, (mem_slot, plugged)) in slots.0.iter().enumerate() {
        if *plugged {
            let kvm_bitmap = dirty_bitmap
                .get(&mem_slot.slot)
                .ok_or(MemoryError::DirtyBitmapNotFound(mem_slot.slot))?;
            check_dirty_bitmap(kvm_bitmap, mem_slot.slice.len() / page_size)?;
            for start in (0..kvm_bitmap.len()).step_by(DUMP_UNIT_WORDS) {
                units.push(DumpUnit {
                    slot: i,
                    file_offset,
                    kvm_bitmap,
                    words: start..(start + DUMP_UNIT_WORDS).min(kvm_bitmap.len()),
                });
            }
        }
        file_offset += mem_slot.slice.len();
    }

    let slots = &slots;
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let work = || {
        let mut done = Vec::new();
        while !failed.load(Ordering::Relaxed) {
            let Some(unit) = units.get(next.fetch_add(1, Ordering::Relaxed)) else {
                break;
            };
            let written = slots.0[unit.slot].0.dump_dirty_words(
                file,
                unit.file_offset,
                unit.kvm_bitmap,
                unit.words.clone(),
                page_size,
                zero_skip,
                discarded,
            );
            match written {
                Ok((pages, writes)) => done.push((unit, pages, writes)),
                Err(err) => {
                    failed.store(true, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }
        Ok(done)
    };
    let threads = threads.clamp(1, MAX_DUMP_THREADS).min(units.len().max(1));
    let results = std::thread::scope(|scope| {
        // A thread that fails to start leaves its share to the others.
        let spawned: Vec<_> = (1..threads)
            .map_while(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
            .collect();
        let mut results = vec![work()];
        for handle in spawned {
            results.push(
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            );
        }
        results
    });

    let mut dump = DirtyDump {
        pages: vec![0u64; (file_offset / page_size).div_ceil(64)],
        writes: 0,
        threads: results.len(),
    };
    for done in results {
        for (unit, pages, writes) in done? {
            dump.writes += writes;
            let first = unit.file_offset / page_size + unit.words.start * 64;
            for (k, word) in pages.into_iter().enumerate() {
                or_bits(&mut dump.pages, first + k * 64, word);
            }
        }
    }
    Ok(dump)
}

/// Checks that `kvm_bitmap` has exactly the words of a slot of `pages` pages, and no bit set
/// past its last page.
fn check_dirty_bitmap(kvm_bitmap: &[u64], pages: usize) -> Result<(), MemoryError> {
    let words = pages.div_ceil(64);
    if kvm_bitmap.len() > words {
        return Err(MemoryError::DirtyBitmapTooLarge);
    } else if kvm_bitmap.len() < words {
        return Err(MemoryError::DirtyBitmapTooSmall);
    }
    let tail = pages % 64;
    if tail != 0 && kvm_bitmap.last().is_some_and(|w| w >> tail != 0) {
        return Err(MemoryError::DirtyBitmapTooLarge);
    }
    Ok(())
}

/// ORs the 64 bits of `word` into `bits`, starting at bit `first`.
fn or_bits(bits: &mut [u64], first: usize, word: u64) {
    let (i, shift) = (first / 64, first % 64);
    if word == 0 {
        return;
    }
    bits[i] |= word << shift;
    if shift != 0 && word >> (64 - shift) != 0 {
        bits[i + 1] |= word >> (64 - shift);
    }
}

/// Whether guest `addr` lies in one of the sorted, disjoint `ranges`.
fn in_ranges(ranges: &[(u64, u64)], addr: u64) -> bool {
    let i = ranges.partition_point(|&(s, l)| s + l <= addr);
    ranges.get(i).is_some_and(|&(s, _)| s <= addr)
}

/// State of a guest memory region saved to file/buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMemoryRegionState {
    // This should have been named `base_guest_addr` since it's _guest_ addr, but for
    // backward compatibility we have to keep this name. At least this comment should help.
    /// Base GuestAddress.
    pub base_address: u64,
    /// Region size.
    pub size: usize,
    /// Region type
    pub region_type: GuestRegionType,
    /// Plugged/unplugged status of each slot
    pub plugged: Vec<bool>,
}

/// Describes guest memory regions and their snapshot file mappings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMemoryState {
    /// List of regions.
    pub regions: Vec<GuestMemoryRegionState>,
}

impl GuestMemoryState {
    /// Turns this [`GuestMemoryState`] into a description of guest memory regions as understood
    /// by the creation functions of [`GuestMemoryExtensions`]
    pub fn regions(&self) -> impl Iterator<Item = (GuestAddress, usize)> + '_ {
        self.regions
            .iter()
            .map(|region| (GuestAddress(region.base_address), region.size))
    }
}

impl GuestMemoryExtension for GuestMemoryMmap {
    /// Describes GuestMemoryMmap through a GuestMemoryState struct.
    fn describe(&self) -> GuestMemoryState {
        let mut guest_memory_state = GuestMemoryState::default();
        self.iter().for_each(|region| {
            guest_memory_state.regions.push(GuestMemoryRegionState {
                base_address: region.start_addr().0,
                size: u64_to_usize(region.len()),
                region_type: region.region_type,
                plugged: region.plugged.lock().unwrap().iter().by_vals().collect(),
            });
        });
        guest_memory_state
    }

    /// Mark memory range as dirty
    fn mark_dirty(&self, addr: GuestAddress, len: usize) {
        // ignore invalid ranges using .flatten()
        for slice in self.get_slices(addr, len).flatten() {
            slice.bitmap().mark_dirty(0, slice.len());
        }
    }

    /// Dumps all contents of GuestMemoryMmap to a writer.
    fn dump<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        scan_ranges: &[(u64, u64)],
    ) -> Result<(), MemoryError> {
        self.iter()
            .flat_map(|region| region.slots())
            .try_for_each(|(mem_slot, plugged)| {
                if !plugged {
                    let ilen = i64::try_from(mem_slot.slice.len()).unwrap();
                    writer.seek(SeekFrom::Current(ilen)).unwrap();
                } else if scan_ranges.is_empty() {
                    writer
                        .write_all_volatile(&mem_slot.slice)
                        .map_err(|e| MemoryError::WriteMemory(e.into()))?;
                } else {
                    let page_size = get_page_size().map_err(MemoryError::PageSize)?;
                    mem_slot.dump_skipping_zero_pages(writer, scan_ranges, page_size)?;
                }
                Ok(())
            })
    }

    fn dump_dirty(
        &self,
        file: &File,
        dirty_bitmap: &DirtyBitmap,
        zero_skip: bool,
        discarded: &[(u64, u64)],
        threads: usize,
    ) -> Result<DirtyDump, MemoryError> {
        let page_size = get_page_size().map_err(MemoryError::PageSize)?;
        let dumped = dump_dirty_slots(self, file, dirty_bitmap, zero_skip, discarded, threads);
        match dumped {
            Ok(_) => self.reset_dirty(),
            Err(_) => self.store_dirty_bitmap(dirty_bitmap, page_size),
        }
        dumped
    }

    /// Resets all the memory region bitmaps
    fn reset_dirty(&self) {
        self.iter().for_each(|region| {
            if let Some(bitmap) = (**region).bitmap() {
                bitmap.reset();
            }
        })
    }

    /// Stores the dirty bitmap inside into the internal bitmap
    fn store_dirty_bitmap(&self, dirty_bitmap: &DirtyBitmap, page_size: usize) {
        self.iter()
            .flat_map(|region| region.plugged_slots())
            .for_each(|mem_slot| {
                let kvm_bitmap = dirty_bitmap.get(&mem_slot.slot).unwrap();
                let firecracker_bitmap = mem_slot.slice.bitmap();

                for (i, v) in kvm_bitmap.iter().enumerate() {
                    for j in 0..64 {
                        let is_kvm_page_dirty = ((v >> j) & 1u64) != 0u64;

                        if is_kvm_page_dirty {
                            let page_offset = ((i * 64) + j) * page_size;

                            firecracker_bitmap.mark_dirty(page_offset, 1)
                        }
                    }
                }
            });
    }

    fn try_for_each_region_in_range<F>(
        &self,
        addr: GuestAddress,
        range_len: usize,
        mut f: F,
    ) -> Result<(), GuestMemoryError>
    where
        F: FnMut(&GuestRegionMmapExt, MemoryRegionAddress, usize) -> Result<(), GuestMemoryError>,
    {
        let mut cur = addr;
        let mut remaining = range_len;

        // iterate over all adjacent consecutive regions in range
        while let Some(region) = self.find_region(cur) {
            let start = region.to_region_addr(cur).unwrap();
            let len = std::cmp::min(
                // remaining bytes inside the region
                u64_to_usize(region.len() - start.raw_value()),
                // remaning bytes to discard
                remaining,
            );

            f(region, start, len)?;

            remaining -= len;
            if remaining == 0 {
                return Ok(());
            }

            cur = cur
                .checked_add(len as u64)
                .ok_or(GuestMemoryError::GuestAddressOverflow)?;
        }
        // if we exit the loop because we didn't find a region, return an error
        Err(GuestMemoryError::InvalidGuestAddress(cur))
    }

    fn discard_range(&self, addr: GuestAddress, range_len: usize) -> Result<(), GuestMemoryError> {
        self.try_for_each_region_in_range(addr, range_len, |region, start, len| {
            region.discard_range(start, len)
        })
    }

    fn discard_free_range(
        &self,
        addr: GuestAddress,
        range_len: usize,
    ) -> Result<(), GuestMemoryError> {
        self.try_for_each_region_in_range(addr, range_len, |region, start, len| {
            region.discard_range(start, len)?;
            region.record_discarded(start, len);
            Ok(())
        })
    }

    fn discarded_ranges(&self, snapshot_type: SnapshotType) -> Vec<(u64, u64)> {
        let page_size = host_page_size() as u64;
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for region in self.iter() {
            let discarded = region.discarded.lock().unwrap();
            let Some(bits) = discarded.as_ref().and_then(|d| match snapshot_type {
                SnapshotType::Full | SnapshotType::SparseFull => Some(&d.all),
                SnapshotType::Diff => d.pending.as_ref(),
            }) else {
                continue;
            };
            let base = region.start_addr().raw_value();
            for page in bits.iter_ones() {
                let addr = base + page as u64 * page_size;
                match ranges.last_mut() {
                    Some((s, l)) if *s + *l == addr => *l += page_size,
                    _ => ranges.push((addr, page_size)),
                }
            }
        }
        ranges
    }

    fn clear_pending_discards(&self) {
        for region in self.iter() {
            if let Some(d) = region.discarded.lock().unwrap().as_mut() {
                d.pending = None;
            }
        }
    }
}

fn create_memfd(
    mem_size: u64,
    hugetlb_size: Option<memfd::HugetlbSize>,
) -> Result<memfd::Memfd, MemoryError> {
    // Create a memfd.
    let opts = memfd::MemfdOptions::default()
        .hugetlb(hugetlb_size)
        .allow_sealing(true);
    let mem_file = opts.create("guest_mem").map_err(MemoryError::Memfd)?;

    // Resize to guest mem size.
    mem_file
        .as_file()
        .set_len(mem_size)
        .map_err(MemoryError::MemfdSetLen)?;

    // Add seals to prevent further resizing.
    let mut seals = memfd::SealsHashSet::new();
    seals.insert(memfd::FileSeal::SealShrink);
    seals.insert(memfd::FileSeal::SealGrow);
    mem_file.add_seals(&seals).map_err(MemoryError::Memfd)?;

    // Prevent further sealing changes.
    mem_file
        .add_seal(memfd::FileSeal::SealSeal)
        .map_err(MemoryError::Memfd)?;

    Ok(mem_file)
}

/// Test utilities
pub mod test_utils {
    use super::*;

    /// Converts a vec of GuestRegionMmap into a GuestMemoryMmap using GuestRegionMmapExt
    pub fn into_region_ext(regions: Vec<GuestRegionMmap>) -> GuestMemoryMmap {
        GuestMemoryMmap::from_regions(
            regions
                .into_iter()
                .zip(0u32..) // assign dummy slots
                .map(|(region, slot)| GuestRegionMmapExt::dram_from_mmap_region(region, slot))
                .collect(),
        )
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use std::collections::HashMap;
    use std::io::{Read, Seek, Write};
    use std::os::unix::fs::MetadataExt;

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::snapshot::Snapshot;
    use crate::test_utils::single_region_mem;
    use crate::utils::{get_page_size, mib_to_bytes};
    use crate::vstate::memory::test_utils::into_region_ext;

    #[test]
    fn test_advise_transparent_huge_pages_marks_guest_memory() {
        let regions = anonymous(
            std::iter::once((GuestAddress(0), mib_to_bytes(4))),
            false,
            HugePageConfig::None,
        )
        .unwrap();
        advise_transparent_huge_pages(&regions);
        // smaps lists VM_HUGEPAGE as the `hg` VmFlag of the advised mapping.
        let start = format!("{:x}-", regions[0].as_ptr() as usize);
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let entry = smaps
            .split_inclusive("VmFlags:")
            .zip(smaps.split("VmFlags:").skip(1))
            .find(|(head, _)| head.lines().any(|l| l.starts_with(&start)))
            .map(|(_, flags)| flags.lines().next().unwrap_or_default())
            .expect("advised region not in smaps");
        assert!(entry.split_whitespace().any(|f| f == "hg"), "VmFlags: {entry}");
    }

    fn region_state(
        base_address: u64,
        mib: usize,
        region_type: GuestRegionType,
        plugged: Vec<bool>,
    ) -> GuestMemoryRegionState {
        GuestMemoryRegionState {
            base_address,
            size: mib_to_bytes(mib),
            region_type,
            plugged,
        }
    }

    #[test]
    fn test_unlogged_ranges() {
        let mib = |n: u64| n << 20;
        let state = GuestMemoryState {
            regions: vec![
                region_state(0, 1024, GuestRegionType::Dram, vec![true]),
                region_state(mib(4096), 512, GuestRegionType::Hotpluggable, vec![true; 4]),
            ],
        };
        let holes = [
            // Trimmed to [2, 8) MiB.
            (mib(1), mib(9)),
            // Under 2 MiB once trimmed.
            (mib(19), mib(21)),
            // The tail of DRAM, then hotplug slot 0 whole and half of slot 1.
            (mib(1000), mib(1024 + 192)),
        ];
        let ranges = unlogged_ranges(&state, &holes);
        assert_eq!(
            ranges[0],
            vec![
                (mib_to_bytes(2), mib_to_bytes(6)),
                (mib_to_bytes(1000), mib_to_bytes(24))
            ]
        );
        assert_eq!(ranges[1], vec![(0, mib_to_bytes(128))]);
        assert_eq!(
            split_logged(mib_to_bytes(1024), &ranges[0]),
            vec![
                (0, mib_to_bytes(2), true),
                (mib_to_bytes(2), mib_to_bytes(6), false),
                (mib_to_bytes(8), mib_to_bytes(992), true),
                (mib_to_bytes(1000), mib_to_bytes(24), false),
            ]
        );

        // Past the cap the largest holes win: 2 MiB holes, then a 4 MiB one at the end.
        let mut holes: Vec<_> = (0..40).map(|i| (mib(4 * i), mib(4 * i + 2))).collect();
        holes.push((mib(500), mib(504)));
        let ranges = unlogged_ranges(&state, &holes);
        assert_eq!(ranges[0].len(), HOLE_SLOT_MAX);
        assert_eq!(
            ranges[0][..2],
            [(0, mib_to_bytes(2)), (mib_to_bytes(4), mib_to_bytes(2))]
        );
        assert_eq!(
            ranges[0].last(),
            Some(&(mib_to_bytes(500), mib_to_bytes(4)))
        );
        assert!(ranges[1].is_empty());
    }

    #[test]
    fn test_kvm_regions() {
        let page_size = get_page_size().unwrap();
        for track in [true, false] {
            let regions = anonymous(
                [(GuestAddress(0), page_size * 4)].into_iter(),
                track,
                HugePageConfig::None,
            )
            .unwrap();
            let host = regions[0].as_ptr() as u64;
            let region =
                GuestRegionMmapExt::dram_from_mmap_region(regions.into_iter().next().unwrap(), 7);
            // Without sub-slots a slot is one KVM slot, logged when tracked.
            assert_eq!(
                region.mem_slot(7).kvm_regions(),
                vec![kvm_userspace_memory_region {
                    flags: if track { KVM_MEM_LOG_DIRTY_PAGES } else { 0 },
                    slot: 7,
                    guest_phys_addr: 0,
                    memory_size: page_size as u64 * 4,
                    userspace_addr: host,
                }]
            );
        }

        let regions = anonymous(
            [(GuestAddress(0x4000_0000), page_size * 4)].into_iter(),
            true,
            HugePageConfig::None,
        )
        .unwrap();
        let host = regions[0].as_ptr() as u64;
        let mut region = GuestRegionMmapExt::hotpluggable_from_mmap_region(
            regions.into_iter().next().unwrap(),
            3,
            page_size * 2,
        );
        region.sub_slots = vec![KvmSubSlot {
            slot: 4,
            offset: page_size * 2,
            len: page_size * 2,
            logged: false,
            zero_base: true,
        }];
        assert_eq!(
            region.mem_slot(3).kvm_regions()[0].flags,
            KVM_MEM_LOG_DIRTY_PAGES
        );
        assert_eq!(
            region.mem_slot(4).kvm_regions(),
            vec![kvm_userspace_memory_region {
                flags: 0,
                slot: 4,
                guest_phys_addr: 0x4000_0000 + page_size as u64 * 2,
                memory_size: page_size as u64 * 2,
                userspace_addr: host + page_size as u64 * 2,
            }]
        );
    }

    #[test]
    fn test_dump_dirty_writes_zero_pages_of_untracked_memory() {
        let page_size = get_page_size().unwrap();
        let regions = anonymous(
            [(GuestAddress(0), page_size * 2)].into_iter(),
            false,
            HugePageConfig::None,
        )
        .unwrap();
        let guest_memory = into_region_ext(regions);
        guest_memory
            .write(&vec![0u8; page_size], GuestAddress(page_size as u64))
            .unwrap();
        // Untracked memory is unlogged without being a hole: a page changed to zeros is dumped.
        let bitmap = HashMap::from([(0, vec![0b10])]);
        let file = TempFile::new().unwrap().into_file();
        let dumped = guest_memory
            .dump_dirty(&file, &bitmap, true, &[], 1)
            .unwrap();
        assert_eq!(dumped.pages, vec![0b10]);
    }

    #[test]
    fn test_dump_dirty_skips_zero_pages_in_hole_sub_slots() {
        let page_size = get_page_size().unwrap();
        let regions = anonymous(
            [(GuestAddress(0), page_size * 4)].into_iter(),
            true,
            HugePageConfig::None,
        )
        .unwrap();
        let mut region =
            GuestRegionMmapExt::dram_from_mmap_region(regions.into_iter().next().unwrap(), 0);
        region.sub_slots = vec![
            KvmSubSlot {
                slot: 0,
                offset: 0,
                len: page_size * 2,
                logged: true,
                zero_base: false,
            },
            KvmSubSlot {
                slot: 1,
                offset: page_size * 2,
                len: page_size * 2,
                logged: false,
                zero_base: true,
            },
        ];
        let guest_memory = GuestMemoryMmap::from_regions(vec![region]).unwrap();
        let (zeros, ones) = (vec![0u8; page_size], vec![1u8; page_size]);
        let page = |i: usize| GuestAddress((i * page_size) as u64);

        for zero_skip in [true, false] {
            // Zeros written into logged page 0 and unlogged page 2, ones into page 3.
            guest_memory.write(&zeros, page(0)).unwrap();
            guest_memory.write(&zeros, page(2)).unwrap();
            guest_memory.write(&ones, page(3)).unwrap();
            let bitmap = HashMap::from([(0, vec![0b0101])]);
            let mut file = TempFile::new().unwrap().into_file();
            file.set_len(page_size as u64 * 4).unwrap();
            let dumped = guest_memory
                .dump_dirty(&file, &bitmap, zero_skip, &[], 1)
                .unwrap();
            assert_eq!(dumped.pages, vec![if zero_skip { 0b1001 } else { 0b1101 }]);

            let mut back = vec![0u8; page_size];
            file.seek(SeekFrom::Start(page_size as u64 * 3)).unwrap();
            file.read_exact(&mut back).unwrap();
            assert_eq!(back, ones);
        }
    }

    #[test]
    fn test_sparse_full_preserves_bytes_and_trailing_holes() {
        let ps = get_page_size().unwrap();
        let addr = GuestAddress(0x1_0000_0000);
        let regions = anonymous(
            [(GuestAddress(0), 4 * ps), (addr, 4 * ps)].into_iter(),
            false,
            HugePageConfig::None,
        )
        .unwrap();
        let memory = into_region_ext(regions);
        memory.write(&[7], GuestAddress(ps as u64 - 1)).unwrap();
        memory.write(&[9], addr).unwrap();

        let mut reference = TempFile::new().unwrap().into_file();
        memory.dump(&mut reference, &[]).unwrap();
        let mut sparse = TempFile::new().unwrap().into_file();
        sparse.set_len((8 * ps) as u64).unwrap();
        memory.dump_sparse(&mut sparse).unwrap();
        assert_eq!(sparse.stream_position().unwrap(), (8 * ps) as u64);
        assert_eq!(sparse.metadata().unwrap().blocks() * 512, (2 * ps) as u64);

        let read = |mut f: std::fs::File| {
            f.rewind().unwrap();
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes).unwrap();
            bytes
        };
        assert_eq!(read(sparse), read(reference));
    }

    /// How many pages of `[addr, addr + len)` are populated in the host mapping.
    fn resident_pages(mem: &GuestMemoryMmap, addr: GuestAddress, len: usize) -> usize {
        let host = mem.get_host_address(addr).unwrap();
        let mut vec = vec![0u8; len / get_page_size().unwrap()];
        // SAFETY: the range lies within the guest mapping and `vec` has a byte per page.
        assert_eq!(
            unsafe { libc::mincore(host.cast(), len, vec.as_mut_ptr()) },
            0
        );
        vec.iter().filter(|b| *b & 1 != 0).count()
    }

    #[test]
    fn test_idle_diff_reads_no_discarded_page() {
        let page_size = get_page_size().unwrap();
        let size = mib_to_bytes(1);
        let regions = anonymous(
            [(GuestAddress(0), size)].into_iter(),
            true,
            HugePageConfig::None,
        )
        .unwrap();
        let guest_memory = into_region_ext(regions);

        // The guest gives back all of its memory and writes nothing until the snapshot.
        guest_memory
            .write(&vec![1u8; size], GuestAddress(0))
            .unwrap();
        guest_memory
            .discard_free_range(GuestAddress(0), size)
            .unwrap();
        guest_memory.reset_dirty();
        let discarded = guest_memory.discarded_ranges(SnapshotType::Diff);
        assert_eq!(discarded, vec![(0, size as u64)]);

        let bitmap = HashMap::from([(0, vec![0u64; (size / page_size).div_ceil(64)])]);
        let diff = TempFile::new().unwrap().into_file();
        diff.set_len(size as u64).unwrap();
        let dumped = guest_memory
            .dump_dirty(&diff, &bitmap, false, &discarded, 1)
            .unwrap();
        assert!(dumped.pages.iter().all(|&w| w == 0));
        assert_eq!(diff.metadata().unwrap().blocks(), 0);
        // Reading a discarded page to check it is zero would fault it in.
        assert_eq!(resident_pages(&guest_memory, GuestAddress(0), size), 0);
    }

    #[test]
    fn test_dumps_leave_out_discarded_pages_still_zero() {
        let page_size = get_page_size().unwrap();
        let regions = anonymous(
            [(GuestAddress(0), page_size * 4)].into_iter(),
            true,
            HugePageConfig::None,
        )
        .unwrap();
        let guest_memory = into_region_ext(regions);
        let page = |i: usize| GuestAddress((i * page_size) as u64);
        let fill = |b: u8| vec![b; page_size];

        // Pages 1-3 are given back after being written: page 1 is left alone, page 2 is
        // written again, page 3 is written again with zeros.
        for i in 0..4 {
            guest_memory.write(&fill(1), page(i)).unwrap();
        }
        guest_memory
            .discard_free_range(page(1), page_size * 3)
            .unwrap();
        guest_memory.write(&fill(2), page(2)).unwrap();
        guest_memory.write(&fill(0), page(3)).unwrap();
        let discarded = guest_memory.discarded_ranges(SnapshotType::Diff);
        assert_eq!(discarded, vec![(page_size as u64, page_size as u64 * 3)]);

        let read = |file: &mut File, i: usize| {
            let mut back = vec![0u8; page_size];
            file.seek(SeekFrom::Start((i * page_size) as u64)).unwrap();
            file.read_exact(&mut back).unwrap();
            back
        };
        let want = [fill(1), fill(0), fill(2), fill(0)];

        // Pages 0, 2 and 3 have dirty bits. Page 1 is clean, so the diff leaves it as the
        // caller's hole without reading it, and it stays unpopulated.
        guest_memory.reset_dirty();
        let bitmap = HashMap::from([(0, vec![0b1101])]);
        let mut diff = TempFile::new().unwrap().into_file();
        diff.set_len(page_size as u64 * 4).unwrap();
        let dumped = guest_memory
            .dump_dirty(&diff, &bitmap, false, &discarded, 1)
            .unwrap();
        assert_eq!(dumped.pages, vec![0b0101]);
        assert_eq!(resident_pages(&guest_memory, page(1), page_size), 0);

        let mut full = TempFile::new().unwrap().into_file();
        full.set_len(page_size as u64 * 4).unwrap();
        guest_memory.dump(&mut full, &discarded).unwrap();
        assert_eq!(full.stream_position().unwrap(), page_size as u64 * 4);

        for file in [&mut full, &mut diff] {
            for (i, want) in want.iter().enumerate() {
                assert_eq!(&read(file, i), want, "page {i}");
            }
            // Pages 1 and 3 were never written, so the file holds no data for them.
            assert_eq!(file.metadata().unwrap().blocks() * 512, page_size as u64 * 2);
        }

        guest_memory.clear_pending_discards();
        assert!(guest_memory.discarded_ranges(SnapshotType::Diff).is_empty());
        assert_eq!(guest_memory.discarded_ranges(SnapshotType::Full), discarded);
    }

    #[test]
    fn test_anonymous() {
        for dirty_page_tracking in [true, false] {
            let region_size = 0x10000;
            let regions = vec![
                (GuestAddress(0x0), region_size),
                (GuestAddress(0x10000), region_size),
                (GuestAddress(0x20000), region_size),
                (GuestAddress(0x30000), region_size),
            ];

            let guest_memory = anonymous(
                regions.into_iter(),
                dirty_page_tracking,
                HugePageConfig::None,
            )
            .unwrap();
            guest_memory.iter().for_each(|region| {
                assert_eq!(region.bitmap().is_some(), dirty_page_tracking);
            });
        }
    }

    #[test]
    fn test_snapshot_file_success() {
        for dirty_page_tracking in [true, false] {
            let page_size = 0x1000;
            let mut file = TempFile::new().unwrap().into_file();
            file.set_len(page_size as u64).unwrap();
            file.write_all(&vec![0x42u8; page_size]).unwrap();

            let regions = vec![(GuestAddress(0), page_size)];
            let guest_regions =
                snapshot_file(file, regions.into_iter(), dirty_page_tracking).unwrap();
            assert_eq!(guest_regions.len(), 1);
            guest_regions.iter().for_each(|region| {
                assert_eq!(region.bitmap().is_some(), dirty_page_tracking);
            });
        }
    }

    #[test]
    fn test_snapshot_file_multiple_regions() {
        let page_size = 0x1000;
        let total_size = 3 * page_size;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(total_size as u64).unwrap();
        file.write_all(&vec![0x42u8; total_size]).unwrap();

        let regions = vec![
            (GuestAddress(0), page_size),
            (GuestAddress(0x10000), page_size),
            (GuestAddress(0x20000), page_size),
        ];
        let guest_regions = snapshot_file(file, regions.into_iter(), false).unwrap();
        assert_eq!(guest_regions.len(), 3);
    }

    #[test]
    fn test_snapshot_file_offset_too_large() {
        let page_size = 0x1000;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(page_size as u64).unwrap();
        file.write_all(&vec![0x42u8; page_size]).unwrap();

        let regions = vec![(GuestAddress(0), 2 * page_size)];
        let result = snapshot_file(file, regions.into_iter(), false);
        assert!(matches!(result.unwrap_err(), MemoryError::OffsetTooLarge));
    }

    #[test]
    fn test_mark_dirty() {
        let page_size = get_page_size().unwrap();
        let region_size = page_size * 3;

        let regions = vec![
            (GuestAddress(0), region_size),                      // pages 0-2
            (GuestAddress(region_size as u64), region_size),     // pages 3-5
            (GuestAddress(region_size as u64 * 2), region_size), // pages 6-8
        ];
        let guest_memory =
            into_region_ext(anonymous(regions.into_iter(), true, HugePageConfig::None).unwrap());

        let dirty_map = [
            // page 0: not dirty
            (0, page_size, false),
            // pages 1-2: dirty range in one region
            (page_size, page_size * 2, true),
            // page 3: not dirty
            (page_size * 3, page_size, false),
            // pages 4-7: dirty range across 2 regions,
            (page_size * 4, page_size * 4, true),
            // page 8: not dirty
            (page_size * 8, page_size, false),
        ];

        // Mark dirty memory
        for (addr, len, dirty) in &dirty_map {
            if *dirty {
                guest_memory.mark_dirty(GuestAddress(*addr as u64), *len);
            }
        }

        // Check that the dirty memory was set correctly
        for (addr, len, dirty) in &dirty_map {
            for slice in guest_memory
                .get_slices(GuestAddress(*addr as u64), *len)
                .flatten()
            {
                for i in 0..slice.len() {
                    assert_eq!(slice.bitmap().dirty_at(i), *dirty);
                }
            }
        }
    }

    fn check_serde<M: GuestMemoryExtension>(guest_memory: &M) {
        let original_state = guest_memory.describe();

        // Test direct bitcode serialization
        let serialized_data = bitcode::serialize(&original_state).unwrap();
        let restored_state: GuestMemoryState = bitcode::deserialize(&serialized_data).unwrap();
        assert_eq!(original_state, restored_state);

        // Test with Snapshot wrapper
        let snapshot_data = bitcode::serialize(&Snapshot::new(original_state.clone())).unwrap();
        let restored_snapshot = Snapshot::load_without_crc_check(&snapshot_data).unwrap();
        assert_eq!(original_state, restored_snapshot.data);
    }

    #[test]
    fn test_serde() {
        let page_size = get_page_size().unwrap();
        let region_size = page_size * 3;

        // Test with a single region
        let guest_memory = into_region_ext(
            anonymous(
                [(GuestAddress(0), region_size)].into_iter(),
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        check_serde(&guest_memory);

        // Test with some regions
        let regions = vec![
            (GuestAddress(0), region_size),                      // pages 0-2
            (GuestAddress(region_size as u64), region_size),     // pages 3-5
            (GuestAddress(region_size as u64 * 2), region_size), // pages 6-8
        ];
        let guest_memory =
            into_region_ext(anonymous(regions.into_iter(), true, HugePageConfig::None).unwrap());
        check_serde(&guest_memory);
    }

    #[test]
    fn test_describe() {
        let page_size: usize = get_page_size().unwrap();

        // Two regions of one page each, with a one page gap between them.
        let mem_regions = [
            (GuestAddress(0), page_size),
            (GuestAddress(page_size as u64 * 2), page_size),
        ];
        let guest_memory = into_region_ext(
            anonymous(mem_regions.into_iter(), true, HugePageConfig::None).unwrap(),
        );

        let expected_memory_state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: page_size,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: page_size as u64 * 2,
                    size: page_size,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
            ],
        };

        let actual_memory_state = guest_memory.describe();
        assert_eq!(expected_memory_state, actual_memory_state);

        // Two regions of three pages each, with a one page gap between them.
        let mem_regions = [
            (GuestAddress(0), page_size * 3),
            (GuestAddress(page_size as u64 * 4), page_size * 3),
        ];
        let guest_memory = into_region_ext(
            anonymous(mem_regions.into_iter(), true, HugePageConfig::None).unwrap(),
        );

        let expected_memory_state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: page_size * 3,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: page_size as u64 * 4,
                    size: page_size * 3,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
            ],
        };

        let actual_memory_state = guest_memory.describe();
        assert_eq!(expected_memory_state, actual_memory_state);
    }

    #[test]
    fn test_dump() {
        let page_size = get_page_size().unwrap();

        // Two regions of two pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 3);
        let region_size = page_size * 2;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory = into_region_ext(
            anonymous(mem_regions.into_iter(), true, HugePageConfig::None).unwrap(),
        );
        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(1));
        });

        // Fill the first region with 1s and the second with 2s.
        let first_region = vec![1u8; region_size];
        guest_memory.write(&first_region, region_1_address).unwrap();

        let second_region = vec![2u8; region_size];
        guest_memory
            .write(&second_region, region_2_address)
            .unwrap();

        let memory_state = guest_memory.describe();

        // dump the full memory.
        let mut memory_file = TempFile::new().unwrap().into_file();
        guest_memory.dump(&mut memory_file, &[]).unwrap();

        let restored_guest_memory =
            into_region_ext(snapshot_file(memory_file, memory_state.regions(), false).unwrap());

        // Check that the region contents are the same.
        let mut restored_region = vec![0u8; page_size * 2];
        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_1_address)
            .unwrap();
        assert_eq!(first_region, restored_region);

        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_2_address)
            .unwrap();
        assert_eq!(second_region, restored_region);
    }

    #[test]
    fn test_or_bits_spans_words() {
        let mut bits = vec![0u64; 3];
        or_bits(&mut bits, 0, 0b101);
        or_bits(&mut bits, 62, 0b1111);
        or_bits(&mut bits, 128, u64::MAX);
        assert_eq!(bits, vec![0b101 | (0b11 << 62), 0b11, u64::MAX]);
        // A word whose high bits are clear stays out of the next word, which may not exist.
        or_bits(&mut bits, 130, 1);
        assert_eq!(bits[2], u64::MAX);
    }

    #[test]
    fn test_check_dirty_bitmap_rejects_bits_past_the_slot() {
        check_dirty_bitmap(&[u64::MAX, 0b111], 67).unwrap();
        assert!(matches!(
            check_dirty_bitmap(&[0, 0b1000], 67),
            Err(MemoryError::DirtyBitmapTooLarge)
        ));
        assert!(matches!(
            check_dirty_bitmap(&[0], 67),
            Err(MemoryError::DirtyBitmapTooSmall)
        ));
        check_dirty_bitmap(&[u64::MAX], 64).unwrap();
    }

    #[test]
    fn test_dump_dirty_coalesces_runs_within_a_unit() {
        let ps = get_page_size().unwrap();
        let pages = DUMP_UNIT_WORDS * 64 * 2;
        let mem = into_region_ext(
            anonymous(
                [(GuestAddress(0), pages * ps)].into_iter(),
                true,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        mem.reset_dirty();
        let mut bitmap = vec![0u64; pages / 64];
        // Pages 0-1 and 3, then a run across the boundary of the first two units.
        bitmap[0] = 0b1011;
        bitmap[DUMP_UNIT_WORDS - 1] = u64::MAX;
        bitmap[DUMP_UNIT_WORDS] = u64::MAX;
        let file = TempFile::new().unwrap().into_file();
        for threads in [1, 2] {
            let dump = mem
                .dump_dirty(
                    &file,
                    &HashMap::from([(0, bitmap.clone())]),
                    false,
                    &[],
                    threads,
                )
                .unwrap();
            assert_eq!(dump.pages, bitmap);
            assert_eq!((dump.writes, dump.threads), (4, threads));
        }
    }

    #[test]
    fn test_failed_dump_dirty_keeps_dirty_pages() {
        let ps = get_page_size().unwrap();
        let pages = DUMP_UNIT_WORDS * 64 * 4;
        let mem = into_region_ext(
            anonymous(
                [(GuestAddress(0), pages * ps)].into_iter(),
                true,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        mem.reset_dirty();
        let mut bitmap = vec![0u64; pages / 64];
        for word in bitmap.iter_mut().step_by(DUMP_UNIT_WORDS / 2) {
            *word = 1;
        }
        let read_only = TempFile::new().unwrap();
        let file = File::open(read_only.as_path()).unwrap();
        let err = mem
            .dump_dirty(&file, &HashMap::from([(0, bitmap.clone())]), false, &[], 4)
            .unwrap_err();
        assert!(
            matches!(err, MemoryError::VolatileMemoryError(_)),
            "{err:?}"
        );
        // The pages the failed dump consumed are dirty for the next one.
        let region = mem.iter().next().unwrap();
        for page in 0..pages {
            let dirty = bitmap[page / 64] >> (page % 64) & 1 != 0;
            assert_eq!(region.bitmap().dirty_at(page * ps), dirty, "page {page}");
        }
    }

    /// The file and page set `dump_dirty` must produce, from a page-at-a-time model.
    fn dump_dirty_model(
        mem: &GuestMemoryMmap,
        bitmap: &DirtyBitmap,
        zero_skip: bool,
        discarded: &[(u64, u64)],
    ) -> (Vec<u8>, Vec<u64>) {
        let ps = get_page_size().unwrap();
        let (mut file, mut pages) = (Vec::new(), Vec::new());
        for (slot, _) in mem.iter().flat_map(|r| r.slots()) {
            let kvm = &bitmap[&slot.slot];
            for page in 0..slot.slice.len() / ps {
                let mut bytes = vec![0u8; ps];
                slot.slice
                    .subslice(page * ps, ps)
                    .unwrap()
                    .copy_to(&mut bytes);
                let zero = bytes.iter().all(|&b| b == 0);
                let addr = slot.guest_addr.raw_value() + (page * ps) as u64;
                let zero_base = slot
                    .sub_slots
                    .iter()
                    .any(|s| s.zero_base && (s.offset..s.offset + s.len).contains(&(page * ps)));
                let dirty = kvm[page / 64] >> (page % 64) & 1 != 0
                    || slot.slice.bitmap().dirty_at(page * ps);
                let write = dirty
                    && if in_ranges(discarded, addr) {
                        !zero
                    } else {
                        !(zero_skip && zero_base && zero)
                    };
                pages.push(write);
                file.extend(if write { bytes } else { vec![0u8; ps] });
            }
        }
        let mut words = vec![0u64; pages.len().div_ceil(64)];
        for (i, _) in pages.iter().enumerate().filter(|(_, w)| **w) {
            words[i / 64] |= 1 << (i % 64);
        }
        (file, words)
    }

    #[test]
    fn test_parallel_dump_dirty_matches_model() {
        let ps = get_page_size().unwrap();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // Slot sizes that are no multiple of 64 pages put later slots at unaligned file
        // pages, and the first slot spans several work units.
        let sizes = [DUMP_UNIT_WORDS * 64 * 2 + 64 * 40 + 13, 77, 600];
        let mut addr = 0;
        let mut layout = Vec::new();
        for pages in sizes {
            layout.push((GuestAddress(addr), pages * ps));
            addr += ((pages + 1) * ps) as u64;
        }
        let mut regions: Vec<_> = anonymous(layout.into_iter(), true, HugePageConfig::None)
            .unwrap()
            .into_iter()
            .zip(0u32..)
            .map(|(r, slot)| GuestRegionMmapExt::dram_from_mmap_region(r, slot * 2))
            .collect();
        // The last slot restores a snapshot whose upper part was a zero hole.
        regions[2].sub_slots = vec![
            KvmSubSlot {
                slot: 4,
                offset: 0,
                len: 200 * ps,
                logged: true,
                zero_base: false,
            },
            KvmSubSlot {
                slot: 5,
                offset: 200 * ps,
                len: 400 * ps,
                logged: false,
                zero_base: true,
            },
        ];
        let mem = GuestMemoryMmap::from_regions(regions).unwrap();
        let starts: Vec<u64> = mem.iter().map(|r| r.start_addr().raw_value()).collect();
        let page = |region: usize, i: usize| GuestAddress(starts[region] + (i * ps) as u64);

        for round in 0..4 {
            // Dense runs, sparse pages and zeroed pages, then a balloon discard of a range
            // the guest partly writes again.
            for (region, &pages) in sizes.iter().enumerate() {
                for i in 0..pages {
                    let r = rand();
                    if (i / 32) % 3 == 0 || r % 7 == 0 {
                        let fill = if r % 5 == 0 { 0 } else { r.to_le_bytes()[1] | 1 };
                        mem.write(&vec![fill; ps], page(region, i)).unwrap();
                    }
                }
            }
            mem.discard_free_range(page(0, 1000), 3000 * ps).unwrap();
            mem.reset_dirty();
            for i in (1000..4000).step_by(17) {
                mem.write(&vec![if i % 2 == 0 { 0 } else { 9 }; ps], page(0, i)).unwrap();
            }
            let discarded = mem.discarded_ranges(SnapshotType::Diff);
            // KVM logs a random set; Firecracker's bitmap holds the writes above plus a few.
            let mut bitmap = DirtyBitmap::new();
            for (slot, _) in mem.iter().flat_map(|r| r.slots()) {
                let pages = slot.slice.len() / ps;
                let mut words: Vec<u64> = (0..pages.div_ceil(64))
                    .map(|_| match rand() % 4 {
                        0 => 0,
                        1 => u64::MAX,
                        _ => rand() & rand(),
                    })
                    .collect();
                if !pages.is_multiple_of(64) {
                    *words.last_mut().unwrap() &= (1 << (pages % 64)) - 1;
                }
                bitmap.insert(slot.slot, words);
            }
            for i in (0..600).step_by(11) {
                mem.mark_dirty(page(2, i), ps);
            }
            let fc_dirty: Vec<(GuestAddress, usize)> = mem
                .iter()
                .enumerate()
                .flat_map(|(r, region)| {
                    (0..sizes[r])
                        .filter(|&i| region.bitmap().dirty_at(i * ps))
                        .map(move |i| (r, i))
                        .collect::<Vec<_>>()
                })
                .map(|(r, i)| (page(r, i), ps))
                .collect();

            let zero_skip = round % 2 == 0;
            let (want_file, want_pages) = dump_dirty_model(&mem, &bitmap, zero_skip, &discarded);
            let written = want_pages
                .iter()
                .map(|w| w.count_ones() as u64)
                .sum::<u64>();
            let mut writes = None;
            for threads in [1, 2, 3, 8] {
                for &(addr, len) in &fc_dirty {
                    mem.mark_dirty(addr, len);
                }
                let mut file = TempFile::new().unwrap().into_file();
                file.set_len(want_file.len() as u64).unwrap();
                let dump = mem
                    .dump_dirty(&file, &bitmap, zero_skip, &discarded, threads)
                    .unwrap();
                assert_eq!(dump.pages, want_pages, "round {round}, {threads} threads");
                assert_eq!(*writes.get_or_insert(dump.writes), dump.writes);
                let mut got = Vec::new();
                file.read_to_end(&mut got).unwrap();
                assert!(got == want_file, "round {round}, {threads} threads");
                // Pages not written stay holes.
                assert_eq!(file.metadata().unwrap().blocks() * 512, written * ps as u64);
            }
        }
    }

    #[test]
    fn test_dump_dirty() {
        let page_size = get_page_size().unwrap();

        // Two regions of two pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 3);
        let region_size = page_size * 2;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory = into_region_ext(
            anonymous(mem_regions.into_iter(), true, HugePageConfig::None).unwrap(),
        );
        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(1));
        });

        // Fill the first region with 1s and the second with 2s.
        let first_region = vec![1u8; region_size];
        guest_memory.write(&first_region, region_1_address).unwrap();

        let second_region = vec![2u8; region_size];
        guest_memory
            .write(&second_region, region_2_address)
            .unwrap();

        // Firecracker Dirty Bitmap after the writes:
        // First region pages: [dirty, dirty]
        // Second region pages: [dirty, dirty]

        let memory_state = guest_memory.describe();

        // KVM dirty bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [clean, dirty]
        let mut kvm_dirty_bitmap: DirtyBitmap = HashMap::new();
        kvm_dirty_bitmap.insert(0, vec![0b01]);
        kvm_dirty_bitmap.insert(1, vec![0b10]);

        let file = TempFile::new().unwrap().into_file();
        let dumped = guest_memory
            .dump_dirty(&file, &kvm_dirty_bitmap, false, &[], 1)
            .unwrap();
        // kvm ∪ firecracker bitmaps cover all 4 file pages on the first dump.
        assert_eq!(dumped.pages, vec![0b1111]);

        // We can restore from this because this is the first dirty dump.
        let restored_guest_memory =
            into_region_ext(snapshot_file(file, memory_state.regions(), false).unwrap());

        // Check that the region contents are the same.
        let mut restored_region = vec![0u8; region_size];
        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_1_address)
            .unwrap();
        assert_eq!(first_region, restored_region);

        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_2_address)
            .unwrap();
        assert_eq!(second_region, restored_region);

        // Dirty the memory and dump again
        let file = TempFile::new().unwrap();
        let mut reader = file.into_file();
        let zeros = vec![0u8; page_size];
        let ones = vec![1u8; page_size];
        let twos = vec![2u8; page_size];

        // Firecracker Dirty Bitmap:
        // First region pages: [clean, dirty]
        // Second region pages: [clean, clean]
        guest_memory
            .write(&twos, GuestAddress(page_size as u64))
            .unwrap();
        // KVM dirty bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [clean, dirty]
        kvm_dirty_bitmap.insert(0, vec![0b01]);
        kvm_dirty_bitmap.insert(1, vec![0b10]);

        let dumped = guest_memory
            .dump_dirty(&reader, &kvm_dirty_bitmap, false, &[], 1)
            .unwrap();
        // File pages 0 (kvm), 1 (firecracker), 3 (kvm) were written; page 2 is a hole.
        assert_eq!(dumped.pages, vec![0b1011]);

        // Check that only the dirty regions are dumped.
        let mut diff_file_content = Vec::new();
        let expected_file_contents = [
            ones.as_slice(),
            twos.as_slice(),
            zeros.as_slice(),
            twos.as_slice(),
        ]
        .concat();
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_to_end(&mut diff_file_content).unwrap();
        assert_eq!(expected_file_contents, diff_file_content);

        // Take a 3rd snapshot

        // Firecracker Dirty Bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [dirty, clean]
        guest_memory.write(&twos, region_1_address).unwrap();
        guest_memory.write(&ones, region_2_address).unwrap();
        // KVM dirty bitmap:
        // First region pages: [clean, clean]
        // Second region pages: [clean, clean]
        kvm_dirty_bitmap.insert(0, vec![0b00]);
        kvm_dirty_bitmap.insert(1, vec![0b00]);

        let file = TempFile::new().unwrap();
        let logical_size = page_size as u64 * 4;
        file.as_file().set_len(logical_size).unwrap();

        let mut reader = file.into_file();
        let dumped = guest_memory
            .dump_dirty(&reader, &kvm_dirty_bitmap, false, &[], 1)
            .unwrap();
        // Only the firecracker bitmap is dirty this round: file pages 0 and 2.
        assert_eq!(dumped.pages, vec![0b0101]);

        // Check that only the dirty regions are dumped.
        let mut diff_file_content = Vec::new();
        // The resulting file is a sparse file with holes.
        let expected_file_contents = [
            twos.as_slice(),
            zeros.as_slice(), // hole
            ones.as_slice(),
            zeros.as_slice(), // hole
        ]
        .concat();
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_to_end(&mut diff_file_content).unwrap();

        assert_eq!(expected_file_contents, diff_file_content);

        // Make sure that only 2 of the pages are written in the file and the
        // other two are holes.
        let metadata = reader.metadata().unwrap();
        let physical_size = metadata.blocks() * 512;
        assert_eq!(physical_size, 2 * page_size as u64);
        assert_ne!(physical_size, logical_size);

        // Test with bitmaps that are too large or too small
        kvm_dirty_bitmap.insert(0, vec![0b1, 0b01]);
        kvm_dirty_bitmap.insert(1, vec![0b10]);
        assert!(matches!(
            guest_memory.dump_dirty(&reader, &kvm_dirty_bitmap, false, &[], 1),
            Err(MemoryError::DirtyBitmapTooLarge)
        ));
        kvm_dirty_bitmap.insert(0, vec![0b01]);
        kvm_dirty_bitmap.insert(1, vec![0b110]);
        assert!(matches!(
            guest_memory.dump_dirty(&reader, &kvm_dirty_bitmap, false, &[], 1),
            Err(MemoryError::DirtyBitmapTooLarge)
        ));
        kvm_dirty_bitmap.insert(0, vec![]);
        kvm_dirty_bitmap.insert(1, vec![0b10]);
        assert!(matches!(
            guest_memory.dump_dirty(&reader, &kvm_dirty_bitmap, false, &[], 1),
            Err(MemoryError::DirtyBitmapTooSmall)
        ));
    }

    #[test]
    fn test_store_dirty_bitmap() {
        let page_size = get_page_size().unwrap();

        // Two regions of three pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 4);
        let region_size = page_size * 3;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory = into_region_ext(
            anonymous(mem_regions.into_iter(), true, HugePageConfig::None).unwrap(),
        );

        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(page_size));
            assert!(!r.bitmap().dirty_at(page_size * 2));
        });

        let mut dirty_bitmap: DirtyBitmap = HashMap::new();
        dirty_bitmap.insert(0, vec![0b101]);
        dirty_bitmap.insert(1, vec![0b101]);

        guest_memory.store_dirty_bitmap(&dirty_bitmap, page_size);

        // Assert that the bitmap now reports as being dirty maching the dirty bitmap
        guest_memory.iter().for_each(|r| {
            assert!(r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(page_size));
            assert!(r.bitmap().dirty_at(page_size * 2));
        });
    }

    #[test]
    fn test_create_memfd() {
        let size_bytes = mib_to_bytes(1) as u64;

        let memfd = create_memfd(size_bytes, None).unwrap();

        assert_eq!(memfd.as_file().metadata().unwrap().len(), size_bytes);
        memfd.as_file().set_len(0x69).unwrap_err();

        let mut seals = memfd::SealsHashSet::new();
        seals.insert(memfd::FileSeal::SealGrow);
        memfd.add_seals(&seals).unwrap_err();
    }

    /// This asserts that $lhs matches $rhs.
    macro_rules! assert_match {
        ($lhs:expr, $rhs:pat) => {{ assert!(matches!($lhs, $rhs)) }};
    }

    #[test]
    fn test_discard_range() {
        let page_size: usize = 0x1000;
        let mem = single_region_mem(2 * page_size);

        // Fill the memory with ones.
        let ones = vec![1u8; 2 * page_size];
        mem.write(&ones[..], GuestAddress(0)).unwrap();

        // Remove the first page.
        mem.discard_range(GuestAddress(0), page_size).unwrap();

        // Check that the first page is zeroed.
        let mut actual_page = vec![0u8; page_size];
        mem.read(actual_page.as_mut_slice(), GuestAddress(0))
            .unwrap();
        assert_eq!(vec![0u8; page_size], actual_page);
        // Check that the second page still contains ones.
        mem.read(actual_page.as_mut_slice(), GuestAddress(page_size as u64))
            .unwrap();
        assert_eq!(vec![1u8; page_size], actual_page);

        // Malformed range: the len is too big.
        assert_match!(
            mem.discard_range(GuestAddress(0), 0x10000).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Region not mapped.
        assert_match!(
            mem.discard_range(GuestAddress(0x10000), 0x10).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Unaligned address is rejected.
        assert_match!(
            mem.discard_range(GuestAddress(0x20), page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );
    }

    #[test]
    fn test_discard_range_on_file() {
        let page_size: usize = 0x1000;
        let mut memory_file = TempFile::new().unwrap().into_file();
        memory_file.set_len(2 * page_size as u64).unwrap();
        memory_file.write_all(&vec![2u8; 2 * page_size]).unwrap();
        let mem = into_region_ext(
            snapshot_file(
                memory_file,
                std::iter::once((GuestAddress(0), 2 * page_size)),
                false,
            )
            .unwrap(),
        );

        // Fill the memory with ones.
        let ones = vec![1u8; 2 * page_size];
        mem.write(&ones[..], GuestAddress(0)).unwrap();

        // Remove the first page.
        mem.discard_range(GuestAddress(0), page_size).unwrap();

        // Check that the first page is zeroed.
        let mut actual_page = vec![0u8; page_size];
        mem.read(actual_page.as_mut_slice(), GuestAddress(0))
            .unwrap();
        assert_eq!(vec![0u8; page_size], actual_page);
        // Check that the second page still contains ones.
        mem.read(actual_page.as_mut_slice(), GuestAddress(page_size as u64))
            .unwrap();
        assert_eq!(vec![1u8; page_size], actual_page);

        // An empty range inside the slot is a no-op, not a failed replacement.
        mem.discard_range(GuestAddress(page_size as u64), 0).unwrap();
        mem.read(actual_page.as_mut_slice(), GuestAddress(page_size as u64))
            .unwrap();
        assert_eq!(vec![1u8; page_size], actual_page);

        // Malformed range: the len is too big.
        assert_match!(
            mem.discard_range(GuestAddress(0), 0x10000).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Region not mapped.
        assert_match!(
            mem.discard_range(GuestAddress(0x10000), 0x10).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Unaligned address is rejected, so the file-backed branch never sees a failing mmap.
        assert_match!(
            mem.discard_range(GuestAddress(0x20), page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );
    }

    /// Verifies that `slots_intersecting_range` returns the correct slots for
    /// ranges at slot boundaries, interior to a slot, and spanning two slots.
    #[test]
    fn test_slots_intersecting_range() {
        let page_size = get_page_size().unwrap();
        let slot_size = 4 * page_size;
        let region_size = 2 * slot_size;
        let base = GuestAddress(0);
        let slot1_base = base.unchecked_add(slot_size as u64);

        let mmap_region = anonymous(
            std::iter::once((base, region_size)),
            false,
            HugePageConfig::None,
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();

        let region = GuestRegionMmapExt::hotpluggable_from_mmap_region(mmap_region, 0, slot_size);
        assert_eq!(region.slot_cnt(), 2);

        // (range_offset_in_pages, range_len_in_pages, expected_slot_addrs)
        let cases: &[(usize, usize, &[GuestAddress])] = &[
            // At slot 0 boundary
            (0, 1, &[base]),
            // Interior to slot 0
            (1, 1, &[base]),
            // Interior to slot 1
            (5, 1, &[slot1_base]),
            // Spanning slot 0 and slot 1
            (3, 2, &[base, slot1_base]),
            // Entire region
            (0, 8, &[base, slot1_base]),
            // Outside the region
            (8, 1, &[]),
            // Zero-length range
            (0, 0, &[]),
            // Zero-length range strictly inside slot 0
            (1, 0, &[]),
        ];

        for &(offset_pages, len_pages, expected) in cases {
            let from = base.unchecked_add((offset_pages * page_size) as u64);
            let len = len_pages * page_size;
            let found: Vec<_> = region.slots_intersecting_range(from, len).collect();
            let addrs: Vec<_> = found.iter().map(|(s, _)| s.guest_addr).collect();
            assert_eq!(
                addrs, expected,
                "offset={offset_pages} pages, len={len_pages} pages"
            );
        }
    }
}
