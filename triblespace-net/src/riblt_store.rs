//! File-backed, grow-only record arrays for the cached RIBLT state that grows
//! with a set difference: the sender's prepared cells, the receiver's residual
//! rows and its recovered-key windows. Their size follows the difference, not
//! a configured budget.
//!
//! Record `i` lives in chunk `i / CHUNK` at slot `i % CHUNK`. Growth maps one
//! more chunk and never moves a written record. Each chunk is an anybytes
//! [`Section::anonymous_allocated`]: its own temporary file without a name,
//! so a killed process leaves no file behind, closed once mapped, so no
//! descriptor stays open, and written in full before it is mapped, so a full
//! disk fails the reservation with an error instead of a SIGBUS on a later
//! store into a sparse hole. The pages are shared file pages: under memory
//! pressure the kernel writes them out and reclaims them, instead of keeping
//! them as anonymous heap.
//!
//! Records are encoded byte by byte, never by layout punning. Every slot at
//! or beyond `len` reads as zero bytes once it is published again.
//!
//! A chunk is shared, not frozen. The records and every holder of a chunk
//! keep one reference to it: [`Records::view`] hands out published records
//! as an immutable [`Bytes`] that owns the chunk, without copying, and a
//! clone of the records shares all of its chunks. A write into a chunk that
//! anyone else still holds first copies that one chunk (copy on write) and
//! leaves the other holders the original, so two owners diverge one touched
//! chunk at a time. A chunk held by nobody else is written in place. Records
//! that are never viewed or cloned (the receiver's residual rows) always are.

use std::io;
use std::marker::PhantomData;
use std::sync::Arc;

use anybytes::area::Section;
use anybytes::{ByteSource, Bytes};

/// Records per chunk: 912 KiB of 57-byte cell frames.
pub(crate) const CHUNK: usize = 1 << 14;

/// One chunk's map, behind the `Arc` its holders share.
struct Chunk(Section<'static, u8>);

// SAFETY: the bytes are the chunk's own mapping, valid for as long as the
// chunk lives, and a view keeps it alive through its `Arc`. They change only
// in `Records::slot_mut`, through `Arc::get_mut`, that is while no other
// `Arc` holds the chunk, and so while no view of it exists.
unsafe impl ByteSource for Chunk {
    type Owner = Self;

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn get_owner(self) -> Self {
        self
    }
}

/// A fixed-size value with an explicit byte encoding. All zero bytes must
/// decode to the value's empty state.
pub(crate) trait Record: Sized {
    const BYTES: usize;
    fn load(bytes: &[u8]) -> Self;
    fn store(&self, bytes: &mut [u8]);
}

pub(crate) struct Records<T> {
    chunks: Vec<Arc<Chunk>>,
    len: usize,
    _record: PhantomData<fn() -> T>,
}

impl<T: Record> Default for Records<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
            _record: PhantomData,
        }
    }
}

/// Shares every chunk; the first write into a shared chunk copies it.
impl<T: Record> Clone for Records<T> {
    fn clone(&self) -> Self {
        Self {
            chunks: self.chunks.clone(),
            len: self.len,
            _record: PhantomData,
        }
    }
}

impl<T: Record> Records<T> {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Mapped file bytes in whole chunks: neither heap nor wire size. A
    /// chunk shared with another holder is counted by each.
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.chunks.len() * CHUNK * T::BYTES
    }

    fn slot(&self, index: usize) -> &[u8] {
        let at = (index % CHUNK) * T::BYTES;
        &self.chunks[index / CHUNK].0[at..at + T::BYTES]
    }

    /// The only path to a writable slot: a chunk anyone else holds is
    /// copied first, and the copy replaces it here. A failed copy is a
    /// storage error and changes nothing.
    fn slot_mut(&mut self, index: usize) -> io::Result<&mut [u8]> {
        let chunk = &mut self.chunks[index / CHUNK];
        if Arc::get_mut(chunk).is_none() {
            *chunk = Arc::new(Chunk(copy(&chunk.0)?));
        }
        let section = &mut Arc::get_mut(chunk).expect("the only holder").0;
        let at = (index % CHUNK) * T::BYTES;
        Ok(&mut section[at..at + T::BYTES])
    }

    /// Records `[start, start + count)` as one immutable view over their
    /// mapped chunk, without copying. The range must be published and lie in
    /// one chunk. The view holds the chunk, so a later write into it copies
    /// the chunk first and the view keeps the bytes it was given.
    pub(crate) fn view(&self, start: usize, count: usize) -> Bytes {
        assert!(
            count > 0 && start + count <= self.len,
            "a view of unpublished records"
        );
        let index = start / CHUNK;
        assert_eq!(index, (start + count - 1) / CHUNK, "a view across chunks");
        let at = (start % CHUNK) * T::BYTES;
        Bytes::from_owning_source_arc(self.chunks[index].clone()).slice(at..at + count * T::BYTES)
    }

    pub(crate) fn get(&self, index: usize) -> Option<T> {
        (index < self.len).then(|| T::load(self.slot(index)))
    }

    /// Overwrite a published record. Panics at or beyond `len`; fails only
    /// when a shared chunk cannot be copied.
    pub(crate) fn set(&mut self, index: usize, value: &T) -> io::Result<()> {
        assert!(index < self.len, "record {index} is beyond {}", self.len);
        value.store(self.slot_mut(index)?);
        Ok(())
    }

    pub(crate) fn push(&mut self, value: &T) -> io::Result<()> {
        self.resize(self.len + 1)?;
        self.set(self.len - 1, value)
    }

    /// Grow to `len` records; the new ones are zero. All or nothing: on
    /// error the chunks this call mapped are dropped again, so a failed growth
    /// leaves no unpublished file reserved.
    pub(crate) fn resize(&mut self, len: usize) -> io::Result<()> {
        if len <= self.len {
            return Ok(());
        }
        // Slots truncated away inside the last mapped chunk may hold old
        // records; zero the ones this growth republishes.
        let reused = len.min(self.chunks.len() * CHUNK);
        for index in self.len..reused {
            self.slot_mut(index)?.fill(0);
        }
        let mapped = self.chunks.len();
        while self.chunks.len() * CHUNK < len {
            match chunk(CHUNK * T::BYTES) {
                Ok(chunk) => self.chunks.push(Arc::new(Chunk(chunk))),
                Err(error) => {
                    self.chunks.truncate(mapped);
                    return Err(error);
                }
            }
        }
        self.len = len;
        Ok(())
    }

    /// Unpublish the records from `len` on and drop the chunks that no
    /// longer hold any record. Nothing is written: [`Records::resize`]
    /// zeroes a slot when it publishes it again.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
        self.chunks.truncate(self.len.div_ceil(CHUNK));
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.iter_from(0)
    }

    pub(crate) fn iter_from(&self, start: usize) -> impl Iterator<Item = T> + '_ {
        (start..self.len).map(|index| T::load(self.slot(index)))
    }
}

#[cfg(test)]
thread_local! {
    static CHUNKS_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LIVE: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
}

/// Test-only: chunks created on this thread and not yet unmapped, less
/// those created elsewhere and unmapped here.
#[cfg(test)]
pub(crate) fn live_chunks() -> isize {
    LIVE.with(|cell| cell.get())
}

#[cfg(test)]
impl Drop for Chunk {
    fn drop(&mut self) {
        LIVE.with(|cell| cell.set(cell.get() - 1));
    }
}

/// Test-only: chunks copied by copy on write on this thread so far.
#[cfg(test)]
pub(crate) fn chunk_copies() -> usize {
    COPIES.with(|cell| cell.get())
}

/// Test-only: the identity of each chunk's mapping, in order, so a caller
/// can see which chunks two record arrays share.
#[cfg(test)]
impl<T: Record> Records<T> {
    pub(crate) fn chunk_ids(&self) -> Vec<usize> {
        self.chunks
            .iter()
            .map(|chunk| chunk.0.as_ptr() as usize)
            .collect()
    }
}

/// Test-only failure injection: on this thread, let `left` more chunk
/// allocations succeed and fail every later one, or (`None`) never fail.
#[cfg(test)]
pub(crate) fn fail_chunks_after(left: Option<usize>) {
    CHUNKS_LEFT.with(|cell| cell.set(left));
}

/// One zeroed chunk of `bytes`, its storage claimed before it is mapped.
fn chunk(bytes: usize) -> io::Result<Section<'static, u8>> {
    #[cfg(test)]
    if let Some(left) = CHUNKS_LEFT.with(|cell| cell.get()) {
        if left == 0 {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "injected"));
        }
        CHUNKS_LEFT.with(|cell| cell.set(Some(left - 1)));
    }
    let section = Section::anonymous_allocated(bytes)?;
    #[cfg(test)]
    LIVE.with(|cell| cell.set(cell.get() + 1));
    Ok(section)
}

/// A fresh chunk holding a copy of `contents`.
fn copy(contents: &[u8]) -> io::Result<Section<'static, u8>> {
    #[cfg(test)]
    COPIES.with(|cell| cell.set(cell.get() + 1));
    let mut section = chunk(contents.len())?;
    section.copy_from_slice(contents);
    Ok(section)
}
