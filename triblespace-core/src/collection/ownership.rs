//! Who produced a foundation: "you own what you signed".
//!
//! Ownership decides neither merging nor whether a foundation is derived. A
//! collection's carry merges every node the store holds, whoever signed the
//! foundations beneath it, into the host's own merges: join is
//! associative, commutative and idempotent, so whose tree covers a
//! foundation does not matter. A derived collection derives a foundation
//! when no admitted leaf for it is usable, whoever owns it. Ownership only
//! orders that work and scopes the per-write pass: `ensure` derives the
//! foundations its key owns, the key's own payloads are fetched while
//! another owner's are used only when here, and what the mapping cannot do
//! with another owner's foundation is not the key's failure. Those
//! decisions ask [`Author::owns`], and nothing else, so a later notion of ownership
//! (claims, transfer) replaces this function rather than a scatter of
//! signer comparisons.
//!
//! Ownership of a node is read from the coverage index's `owners` relation:
//! the signers of the believed COMMITs and DERIVEs that produced it. A node
//! two signers produced -- the same payload committed by both -- is owned by
//! both. A join records no owner: every join the index believes is the
//! host's.

use ed25519_dalek::VerifyingKey;

use crate::inline::Inline;

use super::coverage::{Coverage, CoverageSet};
use super::{CollectionData, CollectionHandle, SourceLocator};

/// The public identity of a writer. Raw keys and typed key handles are distinct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Author {
    Legacy(VerifyingKey),
    Keyed(crate::capability::keyed::Principal),
}

impl Author {
    /// Whether this author produced a believed foundation of the collection.
    pub fn owns(
        &self,
        coverage: &Coverage,
        collection: CollectionHandle,
        node: CollectionData,
    ) -> bool {
        match self {
            Self::Legacy(key) => owns(coverage, collection, node, key),
            Self::Keyed(key) => coverage.owned_by_key(collection, node, *key),
        }
    }

    /// The per-write derivation inputs from this source support. A leaf
    /// from any admitted producer covers the input, even if its output
    /// is cold. Target WRITE authority is checked separately.
    pub fn missing_leaves<'a>(
        self,
        coverage: &'a Coverage,
        source: CollectionHandle,
        target: CollectionHandle,
        support: &'a CoverageSet,
    ) -> impl Iterator<Item = (CollectionData, SourceLocator)> + 'a {
        support.iter_ordered().filter_map(move |raw| {
            let foundation = Inline::new(*raw);
            if !self.owns(coverage, source, foundation) {
                return None;
            }
            let locator = SourceLocator::of(*raw);
            (!coverage.has_leaf(target, locator)).then_some((foundation, locator))
        })
    }
}

/// Whether `key` owns `node` of `collection` in this coverage observation.
pub fn owns(
    coverage: &Coverage,
    collection: CollectionHandle,
    node: CollectionData,
    key: &VerifyingKey,
) -> bool {
    coverage.owned_by(collection, node, Inline::new(key.to_bytes()))
}
