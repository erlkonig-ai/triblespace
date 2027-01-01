//! One source-bound, shared RIBLT prefix per collection component.
//!
//! A generation owns an immutable native PATCH and a grow-only cell prefix in
//! file-backed chunks ([`crate::riblt_store`]). Growth never changes or moves
//! an existing cell, and no configured budget caps it: exchanges bound it by
//! [`cell_bound`] and the wire's u32 index domain. It scatters the exact
//! immutable source into the new tail and keeps no second retained
//! symbol/mapping inventory.
//!
//! The cells follow the latest snapshot; they do not mirror every snapshot.
//! Publication scatters the native PATCH difference, removals included, into
//! the whole prepared prefix of its predecessor. When no exchange holds a
//! [`Lease`] on the predecessor, its cells move on and are updated in place:
//! no chunk is copied and no prepared tail is dropped. While an exchange does
//! hold one, the new generation shares the predecessor's chunks, and only a
//! chunk the difference writes into is copied (and one a transport view
//! still holds). A generation whose cells moved on prepares them again from
//! its own source if anyone reads it later, so a lease steers cost, never
//! correctness.
//!
//! Profile 1: exact 32-byte symbols; SipHash-2-4 over precisely those bytes (no
//! Rust Hash length prefix), with the same u64 used as checksum and mapping
//! seed. The 16-byte SipHash key is the first 16 bytes of BLAKE3 over the minted
//! profile domain, collection handle and one-byte WalkKind. Upstream d0737aee's
//! RandomMapping defines the index sequence, using IEEE754 binary64 sqrt/ceil.
//! Wire checksum/count/index scalars are big endian. The map is public and is
//! not an authentication claim; the exact native peer root/count proves closure.
//!
//! A prepared cell is stored as nothing but its canonical RIBLT_CELL wire
//! frame, framing included ([`CELL_FRAME_BYTES`]), so a contiguous run of
//! cells is sent as one immutable view of the mapped chunk
//! ([`Generation::frames`]) instead of being re-encoded cell by cell. That
//! removes only our own encoding and copies. noq may copy and coalesce small
//! chunks into its send buffer and can retain larger owned chunks as they
//! are (more than 1,452 bytes in noq 1.0.1: a whole 64-cell run of 3,648
//! bytes), which keeps the mapped chunk alive until noq releases it; copy on
//! write makes that longer lifetime sound, because a write into a chunk noq
//! still holds copies the chunk first. There is
//! no kernel zero-copy (sendfile): QUIC encrypts every packet in user space.

use std::hash::Hasher;
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use riblt::{CodedSymbol, HashKey, HashedSymbol, RandomMapping, Symbol};
use siphasher::sip::SipHasher24;
use triblespace_core::collection::CollectionHandle;
use zerocopy::byteorder::big_endian;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::exchange::Tree;
use crate::patch_repair::PatchSummary;
use crate::riblt_store::{Record, Records};
use crate::walk::WalkKind;

/// Minted with installed `trible genid`, 2026-10-12.
const PROFILE_DOMAIN: [u8; 16] = hex_literal::hex!("2D1743DA8080C9DBDAEB886FEE34089C");
pub(crate) const INITIAL_CELLS: usize = 1024;
/// The last cell index a RIBLT_CELL frame can carry (its index is a u32).
/// A structural limit of the wire format, not a tuning constant.
pub(crate) const MAX_INDEX: usize = u32::MAX as usize;
/// Additive headroom of [`cell_bound`], covering the high relative overhead
/// of peeling small differences.
pub(crate) const CELL_HEADROOM: usize = 65_536;

/// Cells an exchange may send or receive, from the two ROOT counts. The
/// difference d is at most `local + peer`, and peeling needs about 1.35 d
/// cells, so twice the sum plus [`CELL_HEADROOM`] is never reached by an
/// honest exchange. It is structural, derived from what both sides declared,
/// not a tuning knob; the u32 index domain still applies beyond it.
pub(crate) fn cell_bound(local: u64, peer: u64) -> usize {
    let bound = local
        .saturating_add(peer)
        .saturating_mul(2)
        .saturating_add(CELL_HEADROOM as u64);
    usize::try_from(bound)
        .unwrap_or(usize::MAX)
        .min(MAX_INDEX.saturating_add(1))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct KeySymbol(pub(crate) [u8; 32]);

impl Symbol for KeySymbol {
    type Checksum = u64;

    fn xor(&self, other: &Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] ^ other.0[i]))
    }

    fn hash(&self) -> u64 {
        self.keyed_hash(&[0; 16])
    }

    fn mapping_seed(&self) -> u64 {
        self.hash()
    }

    fn keyed_hash(&self, key: &HashKey) -> u64 {
        let mut hash = SipHasher24::new_with_key(key);
        hash.write(&self.0);
        hash.finish()
    }

    fn keyed_mapping_seed(&self, key: &HashKey) -> u64 {
        self.keyed_hash(key)
    }
}

pub(crate) type Cell = CodedSymbol<KeySymbol>;

/// Symbol, checksum and count, native endian: a residual row never leaves the
/// process, and zero bytes are the empty cell.
impl Record for Cell {
    const BYTES: usize = 48;

    fn load(bytes: &[u8]) -> Self {
        Self {
            symbol: KeySymbol(bytes[..32].try_into().unwrap()),
            hash: u64::from_ne_bytes(bytes[32..40].try_into().unwrap()),
            count: i64::from_ne_bytes(bytes[40..48].try_into().unwrap()),
        }
    }

    fn store(&self, bytes: &mut [u8]) {
        bytes[..32].copy_from_slice(&self.symbol.0);
        bytes[32..40].copy_from_slice(&self.hash.to_ne_bytes());
        bytes[40..48].copy_from_slice(&self.count.to_ne_bytes());
    }
}

/// One whole RIBLT_CELL frame as it sits in the cache and on the wire: the
/// stream header (kind, payload length), then the payload (index, symbol,
/// checksum, signed count). Big endian throughout; alignment 1, so a frame
/// can be read from any offset of a mapped chunk.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct CellFrameBytes {
    kind: u8,
    length: big_endian::U32,
    index: big_endian::U32,
    symbol: [u8; 32],
    hash: big_endian::U64,
    count: big_endian::I64,
}

/// RIBLT_CELL's payload: index:u32, symbol32, hash:u64, count:i64.
pub(crate) const CELL_PAYLOAD_BYTES: usize = 4 + 32 + 8 + 8;
/// One whole RIBLT_CELL frame on the wire: kind:u8, length:u32, payload.
pub(crate) const CELL_FRAME_BYTES: usize = size_of::<CellFrameBytes>();
const _: () = assert!(CELL_FRAME_BYTES == 1 + 4 + CELL_PAYLOAD_BYTES);

/// One cell at its index, stored as exactly the bytes its RIBLT_CELL frame
/// puts on the wire (big endian, framing included). All zero bytes load as
/// the empty cell at index 0; a published slot always carries its header.
#[derive(Clone, Debug)]
pub(crate) struct CellFrame {
    pub(crate) index: u32,
    pub(crate) cell: Cell,
}

impl CellFrame {
    /// Parse one canonical frame. `None` unless the header is exactly a
    /// RIBLT_CELL frame of [`CELL_PAYLOAD_BYTES`].
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        let frame = CellFrameBytes::ref_from_bytes(bytes).ok()?;
        if frame.kind != crate::walk_stream::FRAME_RIBLT_CELL
            || frame.length.get() != CELL_PAYLOAD_BYTES as u32
        {
            return None;
        }
        Some(Self::from_frame(frame))
    }

    fn from_frame(frame: &CellFrameBytes) -> Self {
        Self {
            index: frame.index.get(),
            cell: Cell {
                symbol: KeySymbol(frame.symbol),
                hash: frame.hash.get(),
                count: frame.count.get(),
            },
        }
    }
}

impl Record for CellFrame {
    const BYTES: usize = CELL_FRAME_BYTES;

    /// The header is not checked here: an all-zero slot is the empty cell
    /// at index 0, as [`Record`] requires. [`CellFrame::parse`] checks it.
    fn load(bytes: &[u8]) -> Self {
        Self::from_frame(CellFrameBytes::ref_from_bytes(bytes).expect("one whole cell frame"))
    }

    fn store(&self, bytes: &mut [u8]) {
        let frame = CellFrameBytes {
            kind: crate::walk_stream::FRAME_RIBLT_CELL,
            length: (CELL_PAYLOAD_BYTES as u32).into(),
            index: self.index.into(),
            symbol: self.cell.symbol.0,
            hash: self.cell.hash.into(),
            count: self.cell.count.into(),
        };
        bytes.copy_from_slice(frame.as_bytes());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CacheError {
    /// Beyond [`MAX_INDEX`].
    Exhausted,
    Poisoned,
    CountOverflow,
    /// A chunk file could not be reserved, e.g. on a full disk.
    Storage,
}

/// No peer owns this cache. Old generations survive only through their readers.
pub(crate) struct Generation {
    collection: CollectionHandle,
    kind: WalkKind,
    source: Tree,
    key: HashKey,
    cells: Mutex<Records<CellFrame>>,
    /// Live [`Lease`]s. Read only as a hint for what publication does with
    /// these cells.
    readers: AtomicUsize,
}

/// An exchange's claim on a generation while it reads cells from it. While
/// one is held, the next publication shares this generation's chunks instead
/// of moving them on, so the exchange keeps its prepared cells.
pub(crate) struct Lease(Arc<Generation>);

impl Deref for Lease {
    type Target = Generation;

    fn deref(&self) -> &Generation {
        &self.0
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.readers.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Generation {
    pub(crate) fn advance(
        collection: CollectionHandle,
        kind: WalkKind,
        source: Tree,
        previous: Option<&Arc<Self>>,
    ) -> Result<Arc<Self>, CacheError> {
        let previous = previous.filter(|old| old.collection == collection && old.kind == kind);
        let mut cells = Records::default();
        let mut domain = blake3::Hasher::new();
        domain.update(&PROFILE_DOMAIN);
        domain.update(&collection.raw);
        domain.update(&[kind.wire()]);
        let key: HashKey = domain.finalize().as_bytes()[..16].try_into().unwrap();
        if let Some(old) = previous {
            // Equality observes keys, which completely identify all three
            // components' values. Do not use this for arbitrary PATCH maps.
            let added = source.difference(&old.source);
            let removed = old.source.difference(&source);
            if added.summary().leaf_count() == 0 && removed.summary().leaf_count() == 0 {
                return Ok(old.clone());
            }
            let mut prepared = old.cells.lock().map_err(|_| CacheError::Poisoned)?;
            // A lease taken after this check finds the cells gone and
            // prepares them again from its own source: slower, still exact.
            cells = if old.readers.load(Ordering::Relaxed) == 0 {
                std::mem::take(&mut *prepared)
            } else {
                prepared.clone()
            };
            drop(prepared);
            scatter(&removed, &key, &mut cells, 0, -1)?;
            scatter(&added, &key, &mut cells, 0, 1)?;
        }
        Ok(Arc::new(Self {
            collection,
            kind,
            source,
            key,
            cells: Mutex::new(cells),
            readers: AtomicUsize::new(0),
        }))
    }

    /// Test-only: the identity of each chunk mapping holding this
    /// generation's prepared cells, in order.
    #[cfg(test)]
    pub(crate) fn chunk_ids(&self) -> Vec<usize> {
        self.cells.lock().unwrap().chunk_ids()
    }

    /// Claim this generation for an exchange until the lease is dropped.
    pub(crate) fn lease(self: Arc<Self>) -> Lease {
        self.readers.fetch_add(1, Ordering::Relaxed);
        Lease(self)
    }

    pub(crate) fn source(&self) -> &Tree {
        &self.source
    }

    pub(crate) fn summary(&self) -> PatchSummary {
        self.source.summary()
    }

    pub(crate) fn key(&self) -> HashKey {
        self.key
    }

    pub(crate) fn prepared(&self) -> Result<usize, CacheError> {
        Ok(self.cells.lock().map_err(|_| CacheError::Poisoned)?.len())
    }

    /// Mapped file bytes reserved for prepared cells, in whole chunks: not
    /// heap, and not wire size.
    pub(crate) fn retained_bytes(&self) -> Result<usize, CacheError> {
        Ok(self
            .cells
            .lock()
            .map_err(|_| CacheError::Poisoned)?
            .reserved_bytes())
    }

    /// Copy one compact cell. No lock crosses network IO or awaits; growth
    /// writes its new chunk files under the lock. Contending readers share
    /// growth, not full encoders or a permanent per-peer cache copy.
    pub(crate) fn cell(&self, index: usize) -> Result<Cell, CacheError> {
        let mut cells = self.cells.lock().map_err(|_| CacheError::Poisoned)?;
        self.prepare(&mut cells, index)?;
        Ok(cells.get(index).expect("prepared through index").cell)
    }

    /// The canonical wire frames of cells `[start, start + n)` as one
    /// immutable view of the mapped cache, for some `1 <= n <= max`: `n`
    /// stops at the prepared end and at a chunk boundary. The bytes are
    /// exactly what encoding each cell as a RIBLT_CELL frame writes, and they
    /// never change, whatever the cache or a newer generation does later.
    pub(crate) fn frames(&self, start: usize, max: usize) -> Result<anybytes::Bytes, CacheError> {
        assert!(max > 0, "a run of at least one cell");
        let mut cells = self.cells.lock().map_err(|_| CacheError::Poisoned)?;
        self.prepare(&mut cells, start)?;
        let chunk_end = (start / crate::riblt_store::CHUNK + 1) * crate::riblt_store::CHUNK;
        let count = max.min(cells.len() - start).min(chunk_end - start);
        Ok(cells.view(start, count))
    }

    /// Prepare the cells through `index`, in doubling steps.
    fn prepare(&self, cells: &mut Records<CellFrame>, index: usize) -> Result<(), CacheError> {
        if index > MAX_INDEX {
            return Err(CacheError::Exhausted);
        }
        if index < cells.len() {
            return Ok(());
        }
        let length = (index + 1)
            .next_power_of_two()
            .max(INITIAL_CELLS)
            .min(MAX_INDEX.saturating_add(1));
        let start = cells.len();
        // Failed growth must not publish a partial tail.
        let grown = cells
            .resize(length)
            .and_then(|()| {
                (start..length).try_for_each(|index| {
                    cells.set(
                        index,
                        &CellFrame {
                            index: index as u32,
                            cell: Cell::default(),
                        },
                    )
                })
            })
            .map_err(|_| CacheError::Storage)
            .and_then(|()| scatter(&self.source, &self.key, cells, start, 1));
        if grown.is_err() {
            cells.truncate(start);
        }
        grown
    }
}

/// Scatter only memberships in [offset, cells.len()). Restarting each mapping
/// makes old-generation growth exact after source removals as well.
fn scatter(
    source: &Tree,
    key: &HashKey,
    cells: &mut Records<CellFrame>,
    offset: usize,
    direction: i64,
) -> Result<(), CacheError> {
    let end = cells.len();
    if offset >= end {
        return Ok(());
    }
    // The first failure stops every later write; the caller discards the
    // partly scattered cells.
    let mut failed = None;
    source.for_each_key(|bytes| {
        if failed.is_some() {
            return;
        }
        let symbol = HashedSymbol::new_keyed(KeySymbol(bytes), key);
        let mut mapping = RandomMapping::new(symbol.mapping_seed);
        while mapping.last_index() < end {
            let index = mapping.last_index();
            if index >= offset {
                let mut frame = cells.get(index).expect("index below len");
                let cell = &mut frame.cell;
                let Some(count) = cell.count.checked_add(direction) else {
                    failed = Some(CacheError::CountOverflow);
                    return;
                };
                cell.symbol = cell.symbol.xor(&symbol.symbol);
                cell.hash ^= symbol.hash;
                cell.count = count;
                if cells.set(index, &frame).is_err() {
                    failed = Some(CacheError::Storage);
                    return;
                }
            }
            mapping.next_index();
        }
    });
    failed.map_or(Ok(()), Err)
}
