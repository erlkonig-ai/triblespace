//! Paired microbenchmark of cache publication and reads (goal 3e2cab12).
//! Ignored by default; run in release, one thread:
//! `cargo test --release -p triblespace-net --lib riblt_cache_bench -- --ignored --nocapture --test-threads=1`.
//! It uses only API the base revision also has (plus a test shim there for
//! `lease`, `chunk_ids` and `chunk_copies`), so the same file measures both.
//!
//! Scope: one References component, 200,000 BLAKE3 keys, 100 publications
//! of k changed memberships each (k = 1 alternates removal and insertion;
//! k = 16 removes 8 and inserts 8). Cache API calls only: no decoding,
//! network, wire writes or scheduling. A read of n cells is sender frames
//! over [0, n) in runs of 64, then one receiver cell per index.
//! W1: one reader leases generation A for all 100 edits. W2: before each
//! edit the previous reader is released and the latest leased. After the
//! 100 edits both read 64 and then the full M on the latest. W3: 64 cells
//! after each edit. (The workloads of Knowledge 68b424c4, 26 Dec 2026.)
//! W4-/W4+: an initial full read of M, then 64 after each edit; W4+ reads
//! all M again at the end.
//! Wall: the 100 publications with their reads and lease changes, after
//! preparing M cells once. The 101 source trees are built before timing. Copies: chunk copies on this thread during wall. Reuse:
//! over the 100 publications, the new generation's chunks that are the same
//! mapping as a chunk of the latest generation just before the edit,
//! divided by all chunks of the new generations.

use std::time::Instant;

use triblespace_core::collection::CollectionHandle;
use triblespace_core::patch::{Blake3Merkle, Entry, IdentitySchema, PATCH};

use crate::exchange::Tree;
use crate::riblt_cache::Generation;
use crate::walk::WalkKind;

type Keys = PATCH<32, IdentitySchema, (), Blake3Merkle>;

fn key(number: u64) -> [u8; 32] {
    *blake3::hash(&number.to_le_bytes()).as_bytes()
}

#[derive(Clone, Copy, Debug)]
enum Workload {
    W1,
    W2,
    W3,
    W4 { final_read: bool },
}

fn read(generation: &Generation, n: usize) {
    let mut start = 0;
    while start < n {
        let frames = generation.frames(start, 64.min(n - start)).unwrap();
        start += frames.len() / crate::riblt_cache::CELL_FRAME_BYTES;
    }
    for index in 0..n {
        std::hint::black_box(generation.cell(index).unwrap());
    }
}

struct Row {
    wall_ms: f64,
    copies: usize,
    reused: usize,
    chunks: usize,
    retained: usize,
}

fn run(workload: Workload, m: usize, k: usize) -> Row {
    let collection = CollectionHandle::new([151; 32]);
    let mut keys = Keys::new();
    for number in 0..200_000 {
        keys.insert(&Entry::new(&key(number)));
    }
    let first = keys.clone();
    let (mut next_insert, mut next_remove) = (200_000u64, 0u64);
    let sources: Vec<Keys> = (0..100)
        .map(|edit| {
            for change in 0..k {
                let insert = if k == 1 {
                    edit % 2 == 1
                } else {
                    change % 2 == 1
                };
                if insert {
                    keys.insert(&Entry::new(&key(next_insert)));
                    next_insert += 1;
                } else {
                    keys.remove(&key(next_remove));
                    next_remove += 1;
                }
            }
            keys.clone()
        })
        .collect();
    let mut latest = Generation::advance(
        collection,
        WalkKind::References,
        Tree::References(first),
        None,
    )
    .unwrap();
    latest.cell(m - 1).unwrap();
    if let Workload::W4 { .. } = workload {
        read(&latest, m);
    }
    let mut pinned = match workload {
        Workload::W1 => Some(latest.clone().lease()),
        _ => None,
    };
    let (mut reused, mut chunks) = (0, 0);
    let copies = crate::riblt_store::chunk_copies();
    let started = Instant::now();
    for source in sources {
        if let Workload::W2 = workload {
            drop(pinned.take());
            pinned = Some(latest.clone().lease());
        }
        let before = latest.chunk_ids();
        latest = Generation::advance(
            collection,
            WalkKind::References,
            Tree::References(source),
            Some(&latest),
        )
        .unwrap();
        let after = latest.chunk_ids();
        reused += after.iter().filter(|id| before.contains(id)).count();
        chunks += after.len();
        if let Workload::W3 | Workload::W4 { .. } = workload {
            read(&latest, 64);
        }
    }
    match workload {
        Workload::W1 | Workload::W2 => {
            read(&latest, 64);
            read(&latest, m);
        }
        Workload::W4 { final_read: true } => read(&latest, m),
        _ => {}
    }
    let wall_ms = started.elapsed().as_secs_f64() * 1e3;
    let copies = crate::riblt_store::chunk_copies() - copies;
    let retained = latest.retained_bytes().unwrap()
        + pinned
            .as_ref()
            .map_or(0, |lease| lease.retained_bytes().unwrap());
    drop(pinned);
    Row {
        wall_ms,
        copies,
        reused,
        chunks,
        retained,
    }
}

#[test]
#[ignore = "benchmark: release, one thread, --ignored --nocapture"]
fn riblt_cache_bench_publication_and_reads() {
    let arm = std::env::var("RIBLT_BENCH_ARM").unwrap_or_else(|_| "unnamed".into());
    let cases: &[(&str, Workload, usize, usize)] = &[
        ("W1", Workload::W1, 65_536, 1),
        ("W1", Workload::W1, 65_536, 16),
        ("W1", Workload::W1, 262_144, 1),
        ("W1", Workload::W1, 262_144, 16),
        ("W2", Workload::W2, 65_536, 1),
        ("W2", Workload::W2, 65_536, 16),
        ("W2", Workload::W2, 262_144, 1),
        ("W2", Workload::W2, 262_144, 16),
        ("W3", Workload::W3, 1_024, 1),
        ("W4-", Workload::W4 { final_read: false }, 262_144, 1),
        ("W4+", Workload::W4 { final_read: true }, 262_144, 1),
    ];
    for &(name, workload, m, k) in cases {
        let row = run(workload, m, k);
        println!(
            "RIBLT_BENCH arm={arm} case={name} cells={m} k={k} wall_ms={:.3} copies={} reused_chunks={} new_chunks={} retained_bytes={}",
            row.wall_ms, row.copies, row.reused, row.chunks, row.retained
        );
    }
}
