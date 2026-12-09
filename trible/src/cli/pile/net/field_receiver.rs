use std::io::Write;
use std::path::Path;
use std::time::Instant;

use anybytes::Bytes;
use anyhow::{Result, anyhow, ensure};
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::collection::{Collection, CollectionSnapshotExt, Cover};
use triblespace_core::inline::Inline;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::macros::{find, pattern, pattern_changes};
use triblespace_core::prelude::TribleSet;
use triblespace_core::repo::{BlobStoreGet, StoreChanges, StoreSnapshot};

use super::field_sender::attrs;
use super::{CollectionHandle, CustodySnapshot, SimpleArchive};

struct Expected {
    pts: u128,
    keyframe: u128,
    size: usize,
    digest: [u8; 32],
    delivered: bool,
}

type Row = (u128, u128, u128, Inline<Handle<UnknownBlob>>);

pub(super) struct Receiver {
    expected: Vec<Expected>,
    observed: Option<CustodySnapshot>,
    consumed: Option<Cover<SimpleArchive>>,
    mode: String,
    indexed: TribleSet,
    pending: Vec<Row>,
}

impl Receiver {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let mut expected = Vec::new();
        for line in std::fs::read_to_string(path)?.lines() {
            let columns: Vec<_> = line.split('\t').collect();
            ensure!(columns.len() == 5, "invalid fieldwork manifest row");
            ensure!(
                columns[0].parse::<usize>()? == expected.len(),
                "sequence mismatch"
            );
            expected.push(Expected {
                pts: columns[1].parse()?,
                keyframe: columns[2].parse()?,
                size: columns[3].parse()?,
                digest: hex::decode(columns[4])?
                    .try_into()
                    .map_err(|_| anyhow!("invalid BLAKE3 length"))?,
                delivered: false,
            });
        }
        ensure!(expected.len() == 120, "unexpected manifest size");
        println!("RECEIVER_READY");
        std::io::stdout().flush()?;
        let mode = std::env::var("FIELDWORK_QUERY_MODE").unwrap_or_else(|_| "member".into());
        ensure!(
            matches!(mode.as_str(), "member" | "admitted" | "whole"),
            "unknown query mode"
        );
        Ok(Self {
            expected,
            observed: None,
            consumed: None,
            mode,
            indexed: TribleSet::new(),
            pending: Vec::new(),
        })
    }

    pub(super) fn observe(
        &mut self,
        snapshot: CustodySnapshot,
        handle: CollectionHandle,
    ) -> Result<()> {
        if self
            .observed
            .as_ref()
            .is_some_and(|last| snapshot.changes_since(last) == StoreChanges::NONE)
        {
            return Ok(());
        }
        let start = Instant::now();
        let collection = Collection::<SimpleArchive>::open(&snapshot, handle)?;
        let realized = if self.mode == "whole" {
            Some(snapshot.collection(collection)?)
        } else {
            None
        };
        let support = match &realized {
            Some(view) => view.support()?.clone(),
            None => collection.admitted(&snapshot)?,
        };
        let consumed = self.consumed.get_or_insert_with(|| collection.cover([]));
        ensure!(
            consumed.difference(&support)?.members().next().is_none(),
            "nonmonotonic benchmark support"
        );
        let remaining = support.difference(consumed)?;
        let support_ns = start.elapsed().as_nanos();
        let mut finished = Vec::new();
        let mut delta = TribleSet::new();
        let mut rows: Vec<Row> = Vec::new();
        let mut query_ns = 0;
        let prep = Instant::now();
        for member in remaining.members() {
            let Ok(facts) = snapshot.get::<TribleSet, SimpleArchive>(member) else {
                continue;
            };
            if self.mode == "member" {
                let query = Instant::now();
                rows.extend(find!(
                    (seq: u128, pts: u128, key: u128, sample: Inline<Handle<UnknownBlob>>),
                    pattern!(&facts, [{ attrs::seq: ?seq, attrs::pts_ns: ?pts,
                                        attrs::keyframe: ?key, attrs::sample: ?sample }])
                ));
                query_ns += query.elapsed().as_nanos();
            } else {
                delta.union(facts);
            }
            finished.push(member);
        }
        if !delta.is_empty() {
            let full: TribleSet;
            let all = if let Some(view) = &realized {
                full = view.view()?;
                &full
            } else {
                self.indexed.union(delta.clone());
                &self.indexed
            };
            let query = Instant::now();
            rows.extend(find!(
                (seq: u128, pts: u128, key: u128, sample: Inline<Handle<UnknownBlob>>),
                pattern_changes!(all, &delta, [{ attrs::seq: ?seq, attrs::pts_ns: ?pts,
                                                 attrs::keyframe: ?key, attrs::sample: ?sample }])
            ));
            query_ns += query.elapsed().as_nanos();
        }
        let prep_ns = prep.elapsed().as_nanos() - query_ns;
        let rows_found = rows.len();
        self.pending.extend(rows);
        let verify = Instant::now();
        let mut retry = Vec::new();
        let mut verified = Vec::new();
        for (seq, pts, key, sample) in self.pending.drain(..) {
            let expected = self
                .expected
                .get_mut(usize::try_from(seq)?)
                .ok_or_else(|| anyhow!("unexpected frame sequence {seq}"))?;
            ensure!(
                pts == expected.pts && key == expected.keyframe && sample.raw == expected.digest,
                "frame {seq}: admitted observation differs from corpus"
            );
            if expected.delivered {
                continue;
            }
            let Ok(bytes) = snapshot.get::<Bytes, UnknownBlob>(sample) else {
                retry.push((seq, pts, key, sample));
                continue;
            };
            ensure!(
                bytes.len() == expected.size && *blake3::hash(&bytes).as_bytes() == expected.digest,
                "frame {seq}: resident payload validation failed"
            );
            expected.delivered = true;
            verified.push((seq, expected.digest));
        }
        self.pending = retry;
        let members = finished.len();
        *consumed = consumed.union(&collection.cover(finished))?;
        self.observed = Some(snapshot);
        let verify_ns = verify.elapsed().as_nanos();
        let total_ns = start.elapsed().as_nanos();
        for (seq, digest) in &verified {
            println!("ACK {seq} {}", hex::encode(digest));
        }
        if !verified.is_empty() {
            std::io::stdout().flush()?;
        }
        println!(
            "FIELD_QUERY {} {support_ns} {prep_ns} {query_ns} {verify_ns} {total_ns} {members} {rows_found} {}",
            self.mode,
            verified.len()
        );
        Ok(())
    }
}
