use super::{Custody, CustodySnapshot};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::SigningKey;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::collection::{Collection, CollectionHandle, CollectionStoreExt};
use triblespace_core::prelude::entity;
use triblespace_net::peer::Peer;

pub(super) mod attrs {
    use triblespace_core::blob::encodings::UnknownBlob;
    use triblespace_core::prelude::{
        attributes,
        inlineencodings::{Handle, U256BE},
    };
    attributes! {
        "CA3837F4228AD819CF9F08B8FDFBD79D" as seq: U256BE;
        "89C8A0EDCC3F5CA8B53D66C1C316E70C" as pts_ns: U256BE;
        "2E3B19953E6F734142E37CDC211D285E" as keyframe: U256BE;
        "8E4662DA4BE13DC14EA568E8F7ADDC60" as sample: Handle<UnknownBlob>;
    }
}

struct Frame {
    seq: u64,
    pts: u64,
    key: u64,
    bytes: anybytes::Bytes,
}

pub(super) struct Sender {
    frames: VecDeque<Frame>,
    gate: PathBuf,
    start: Option<Instant>,
    collection: Collection<SimpleArchive>,
}

fn monotonic_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC is the clock Python uses on this Linux coordinator.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) },
        0
    );
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

impl Sender {
    pub(super) fn open(
        corpus: &Path,
        gate: PathBuf,
        snapshot: &CustodySnapshot,
        collection: CollectionHandle,
    ) -> Result<Self> {
        let table = std::fs::read_to_string(corpus.join("manifest.csv"))?;
        let mut frames = VecDeque::new();
        for line in table.lines().skip(1) {
            let columns: Vec<_> = line.trim_end().split(',').collect();
            ensure!(columns.len() == 7, "unexpected manifest schema");
            let seq: u64 = columns[0].parse()?;
            let pts: u64 = columns[1].parse()?;
            let key: u64 = columns[2].parse()?;
            let size: usize = columns[3].parse()?;
            let bytes = std::fs::read(corpus.join(format!("h264/{seq:06}.bin")))?;
            ensure!(
                key <= 1
                    && seq == frames.len() as u64
                    && pts == seq * 100_000_000
                    && bytes.len() == size
            );
            frames.push_back(Frame {
                seq,
                pts,
                key,
                bytes: anybytes::Bytes::from_source(bytes),
            });
        }
        ensure!(
            frames.len() == 120 && !gate.exists(),
            "corpus size or start gate invalid"
        );
        Ok(Self {
            frames,
            gate,
            start: None,
            collection: Collection::open(snapshot, collection)?,
        })
    }

    pub(super) fn poll(&mut self, peer: &mut Peer<Custody>, signer: &SigningKey) -> Result<()> {
        let Some(frame) = self.frames.front() else {
            return Ok(());
        };
        if self.start.is_none() && self.gate.exists() {
            self.start = Some(Instant::now());
        }
        if self
            .start
            .is_none_or(|start| start.elapsed() < Duration::from_nanos(frame.pts))
        {
            return Ok(());
        }
        let frame = self.frames.pop_front().unwrap();
        let before = monotonic_ns();
        let fragment = entity! {
            attrs::seq: frame.seq, attrs::pts_ns: frame.pts,
            attrs::keyframe: frame.key, attrs::sample: frame.bytes,
        };
        peer.store()
            .commit(self.collection, signer, fragment)
            .context("resident capture commit")?;
        let committed = monotonic_ns();
        peer.try_refresh()
            .context("publish serving snapshot after capture commit")?;
        eprintln!(
            "PUBLISHED {} {} {} {}",
            frame.seq,
            before,
            committed,
            monotonic_ns()
        );
        Ok(())
    }
}
