//! Evidence crossing the asynchronous host / synchronous store boundary.
//!
//! The reverse direction publishes one latest immutable serving observation,
//! not a history of notifications. These messages are different: authenticated
//! evidence must be admitted even when a newer observation arrives.
//!
//! Collection repair admission is monotone. The host streams authenticated leaves to
//! the store side in bounded batches, where one refresh drain inserts all
//! available batches into the next immutable observation without a disk flush.
//! Explicit close (or an application-chosen flush) owns persistence.

use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::capability::CapabilityProof;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::collection::{CollectionHandle, CollectionRecord};

/// Authenticated, structurally canonical collection items returned by repair.
///
/// These values remain inert evidence until ordinary local derivation admits
/// them for an exact collection action.
pub(crate) enum NetEvent {
    /// One payload verified on the wire against the handle it was fetched by.
    Blob(Blob<UnknownBlob>),
    CollectionRecord(CollectionRecord),
    /// One native authorization proof. Named claims remain ordinary immutable
    /// dependencies and are fetched only when a consumer follows them.
    CapabilityProof(CapabilityProof),
    /// One keyed (v6) AUTH proof whose key and signature blobs were resident
    /// here when its grant walk let it land. The store verifies them again
    /// on insertion; the proof confers nothing until admission decides.
    KeyedProof(KeyedCapabilityProof),
    /// One signed keyed foundation claim, structurally checked against its walk
    /// key and collection. It is retained as received; whether it is
    /// admitted is decided by each reader against the store.
    KeyedFoundation(triblespace_core::collection::KeyedFoundation),
    /// A peer holds the blob in the collection. If it is resident at the
    /// next snapshot, it joins the collection's held set here too.
    Held {
        collection: CollectionHandle,
        handle: [u8; 32],
    },
}

impl NetEvent {
    fn admission_bytes(&self) -> usize {
        match self {
            Self::Blob(blob) => blob.bytes.len(),
            // One tag byte and the dense form; a MERGE's length follows its
            // arity.
            Self::CollectionRecord(record) => 1 + record.dense_len(),
            Self::CapabilityProof(proof) => proof.as_bytes().len(),
            Self::KeyedProof(proof) => proof.as_bytes().len(),
            Self::KeyedFoundation(_) => triblespace_core::collection::KEYED_FOUNDATION_BYTES_LEN,
            Self::Held { .. } => 64,
        }
    }
}

impl std::fmt::Debug for NetEvent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blob(blob) => formatter
                .debug_struct("Blob")
                .field("hash", &blob.get_handle().raw)
                .field("len", &blob.bytes.len())
                .finish(),
            Self::CollectionRecord(record) => formatter
                .debug_tuple("CollectionRecord")
                .field(record)
                .finish(),
            Self::CapabilityProof(proof) => formatter
                .debug_tuple("CapabilityProof")
                .field(proof)
                .finish(),
            Self::KeyedProof(proof) => formatter
                .debug_tuple("KeyedProof")
                .field(proof)
                .finish(),
            Self::KeyedFoundation(claim) => formatter
                .debug_tuple("KeyedFoundation")
                .field(claim)
                .finish(),
            Self::Held { collection, handle } => formatter
                .debug_struct("Held")
                .field("collection", collection)
                .field("handle", handle)
                .finish(),
        }
    }
}

/// Maximum number of independently authenticated items carried by one
/// host-to-store message.
pub(crate) const MAX_ADMISSION_BATCH_ITEMS: usize = 4_096;
/// Soft byte ceiling for one host-to-store message.
///
/// Blob values are indivisible at this boundary. One blob larger than this
/// ceiling is therefore carried alone; `Bytes` keeps the file-backed receive
/// mapping shared instead of copying it into the channel.
pub(crate) const MAX_ADMISSION_BATCH_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of batches buffered across the async/synchronous bridge and
/// consumed by one refresh drain.
pub(crate) const MAX_ADMISSION_BRIDGE_BATCHES: usize = 16;

/// One bounded unit of monotone store admission.
#[derive(Debug, Default)]
pub(crate) struct NetEventBatch {
    events: Vec<NetEvent>,
    bytes: usize,
}

impl NetEventBatch {
    pub(crate) fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.events.len()
    }

    pub(crate) fn into_events(self) -> impl Iterator<Item = NetEvent> {
        self.events.into_iter()
    }

    /// Append `event`, or return it unchanged when the nonempty batch has
    /// reached either bound. An indivisible oversized event is accepted only
    /// into an empty batch and immediately makes it ready to send.
    pub(crate) fn try_push(&mut self, event: NetEvent) -> Result<(), NetEvent> {
        let event_bytes = event.admission_bytes();
        let exceeds_count = self.events.len() >= MAX_ADMISSION_BATCH_ITEMS;
        let exceeds_bytes = self
            .bytes
            .checked_add(event_bytes)
            .is_none_or(|bytes| bytes > MAX_ADMISSION_BATCH_BYTES);
        if !self.events.is_empty() && (exceeds_count || exceeds_bytes) {
            return Err(event);
        }
        self.bytes = self.bytes.saturating_add(event_bytes);
        self.events.push(event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use triblespace_core::collection::{
        CollectionCommit, CollectionData, CollectionRecord, empty_metadata_handle,
    };

    use super::*;

    fn record(byte: u8) -> NetEvent {
        NetEvent::CollectionRecord(CollectionRecord::Commit(CollectionCommit::sign(
            &SigningKey::from_bytes(&[byte; 32]),
            triblespace_core::collection::CollectionHandle::new([0xA5; 32]),
            CollectionData::new([byte; 32]),
            empty_metadata_handle(),
        )))
    }

    #[test]
    fn admission_batches_enforce_count_and_byte_bounds() {
        let mut count_bounded = NetEventBatch::default();
        for byte in 0..MAX_ADMISSION_BATCH_ITEMS {
            count_bounded.try_push(record(byte as u8)).unwrap();
        }
        assert!(count_bounded.try_push(record(0xFF)).is_err());
    }

    #[test]
    fn record_batching_keeps_items_bounded() {
        let mut batch = NetEventBatch::default();
        batch.try_push(record(0x33)).unwrap();
        assert_eq!(batch.len(), 1);
    }
}
