// Copyright 2026 Superserve AI. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Diff snapshot memory dump throughput by thread count. `FC_BENCH_DUMP_MIB` sets the guest
//! size (default 2048) and `FC_BENCH_DUMP_DIR` where the memory file goes (default the temp
//! directory); point it at the filesystem snapshots are written to.

use std::fs::OpenOptions;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use vmm::DirtyBitmap;
use vmm::vmm_config::machine_config::HugePageConfig;
use vmm::vstate::memory::test_utils::into_region_ext;
use vmm::vstate::memory::{GuestAddress, GuestMemoryExtension, anonymous};

const PAGE: usize = 4096;

pub fn bench_dump_dirty(c: &mut Criterion) {
    let mib: usize = std::env::var("FC_BENCH_DUMP_MIB").map_or(2048, |v| v.parse().unwrap());
    let dir = std::env::var("FC_BENCH_DUMP_DIR").unwrap_or_else(|_| "/tmp".into());
    let pages = mib << 8;
    let mem = into_region_ext(
        anonymous(
            [(GuestAddress(0), pages * PAGE)].into_iter(),
            false,
            HugePageConfig::None,
        )
        .unwrap(),
    );
    let patterns: [(&str, fn(usize) -> bool); 4] = [
        ("all", |_| true),
        ("runs16", |p| (p / 16) % 2 == 0),
        // A quarter of the pages, scattered: a hash of the page index.
        ("random25", |p| (p as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 62 == 0),
        // Nearly idle: what the bitmap scan alone costs.
        ("sparse", |p| p % 4096 == 0),
    ];
    let path = format!("{dir}/fc-bench-dirty-dump");
    let mut group = c.benchmark_group("dump_dirty");
    group.sample_size(10);
    for (name, dirty) in patterns {
        let mut words = vec![0u64; pages / 64];
        for p in (0..pages).filter(|&p| dirty(p)) {
            words[p / 64] |= 1 << (p % 64);
        }
        let bytes: u64 = words.iter().map(|w| u64::from(w.count_ones())).sum::<u64>() * 4096;
        let bitmap = DirtyBitmap::from([(0, words)]);
        group.throughput(Throughput::Bytes(bytes));
        for threads in [1, 2, 4, 8] {
            group.bench_with_input(BenchmarkId::new(name, threads), &threads, |b, &threads| {
                b.iter_batched(
                    || {
                        // A fresh sparse file each time, as a first diff of a restored VM.
                        let _ = std::fs::remove_file(&path);
                        let file = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create_new(true)
                            .open(&path)
                            .unwrap();
                        file.set_len((pages * PAGE) as u64).unwrap();
                        file
                    },
                    |file| mem.dump_dirty(&file, &bitmap, false, &[], threads).unwrap(),
                    criterion::BatchSize::PerIteration,
                )
            });
        }
    }
    group.finish();
    let _ = std::fs::remove_file(&path);
}

criterion_group!(dirty_dump_benches, bench_dump_dirty);
criterion_main!(dirty_dump_benches);
