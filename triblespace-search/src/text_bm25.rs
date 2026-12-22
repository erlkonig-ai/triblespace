//! BM25 as an attached collection: from one text attribute of a node to the
//! portable carrier.
//!
//! [`PortableBM25Blob`] already joins by document union and pointwise-maximum
//! term frequency, so the LSM maintenance folds it exactly. What was missing
//! was a way to *get* one from facts: this module is the mapping. Its argument
//! is the attribute whose values are [`UTF8String`] handles and the tokenizer
//! to cut them with; both live in the attached descriptor, so maintenance and
//! every reader act on the descriptor alone. Every host that holds a node and
//! its texts computes its attachment, so it is attached, never derived.
//!
//! A document is one text payload blob, keyed by its `Handle<UTF8String>`,
//! as the semantic HNSW index keys its documents on embedding handles. A
//! node's image is every distinct value it holds under the attribute, each
//! cut once by the tokenizer and counted with exact frequencies; an empty
//! text is still a document. Which entities name a text is not part of the
//! index: a reader ranks texts and joins each one to the entities holding it
//! under the attribute, at query time, over the source it reads.
//!
//! A text blob is whole by definition: its hash fixes its terms. So the same
//! text named by several nodes, entities or facts is one document with one
//! set of frequencies, the map is a homomorphism over source union,
//! `map(A ∪ B) = map(A) ⊔ map(B)`, and the whole-document premise of
//! [`crate::portable_bm25::PortableBM25View`] holds however a writer spreads
//! an entity's texts over commits: every cover of attachments answers like
//! the index of the union of what it reads.
//!
//! The mapping reads the node's rows in place and never decodes them into a
//! `TribleSet`: it needs only the values under one attribute. Rows under
//! other attributes are inert.
//!
//! A text handle that cannot be read is a missing dependency, never a
//! silently missing document. Exact gets through an acquiring reader may
//! obtain the text while its record and residency observation stay frozen.

use std::collections::BTreeSet;

use anybytes::View;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::encodings::utf8string::UTF8String;
use triblespace_core::blob::{Blob, TryFromBlob};
use triblespace_core::collection::records::{mapping_algorithm, KIND_COLLECTION_MAPPING};
use triblespace_core::collection::{
    AttachMapping, CollectionAttachment, CollectionData, CollectionOperationError,
};
use triblespace_core::id::{id_hex, ExclusiveId, Id};
use triblespace_core::inline::encodings::genid::GenId;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::{Inline, IntoInline, RawInline};
use triblespace_core::macros::{attributes, entity};
use triblespace_core::metadata::{self, MetaDescribe};
use triblespace_core::repo::{BlobStoreGet, BlobStoreMeta, StoreRead};
use triblespace_core::trible::{Fragment, A_START, TRIBLE_LEN, V_START};

use crate::portable_bm25::{PortableBM25Blob, PortableBM25Index};
use crate::tokens::{
    bigram_tokens, code_tokens, for_each_hash_token, for_each_ngram_token, BigramHash, NgramHash,
    WordHash,
};

/// Stable identity of the text-attribute-to-BM25 mapping, whose documents are
/// the attribute's text payloads keyed by handle. Minted with `trible genid`
/// on 2026-10-27; it replaces `221CC84DDF0A61477A26BCE6ABD879D1`
/// (2026-09-10), whose documents were the entities holding the texts, and
/// whose descriptors this mapping does not bind. The selected attribute and
/// the tokenizer are mapping-instance parameters.
pub const TEXT_ATTRIBUTE_TO_BM25: Id = id_hex!("97085CF14F12761AB804555FEE8F00E5");

attributes! {
    /// Which tokenizer one concrete BM25 mapping cuts its texts with, by name:
    /// `word`, `bigram`, `code` or `trigram`. Part of the mapping instance, so two
    /// tokenizers over one attribute are two collections.
    ///
    /// Anchor minted with `trible genid` on 2026-09-10.
    "CAD86B2DE38743BB054167A35A8E95FF" as bm25_tokenizer: Handle<UTF8String>;
}

/// How a text is cut into terms. Each variant names one function of
/// [`crate::tokens`] and the term hash space it produces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bm25Tokenizer {
    /// Unicode words, lowercased and hashed: [`hash_tokens`].
    Word,
    /// Adjacent word pairs: [`bigram_tokens`].
    Bigram,
    /// Identifiers split on case and punctuation, for source code: [`code_tokens`].
    Code,
    /// Character 3-grams inside lowercased alphanumeric runs:
    /// [`ngram_tokens`]`(text, 3)`. A substring prefilter: every text
    /// containing a literal holds each of that literal's trigrams, so the
    /// intersection of their postings (`docs_with_all`) is a superset of the
    /// texts containing it.
    ///
    /// Adding this variant leaves the mapping recipe, and so every existing
    /// `word`/`bigram`/`code` collection's descriptor, unchanged: the
    /// tokenizer name is a mapping-instance argument, and only a `trigram`
    /// mapping carries this name.
    Trigram,
}

impl Bm25Tokenizer {
    pub fn name(self) -> &'static str {
        match self {
            Self::Word => "word",
            Self::Bigram => "bigram",
            Self::Code => "code",
            Self::Trigram => "trigram",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "word" => Some(Self::Word),
            "bigram" => Some(Self::Bigram),
            "code" => Some(Self::Code),
            "trigram" => Some(Self::Trigram),
            _ => None,
        }
    }

    /// The tokenizer whose name has this content handle. A descriptor stores
    /// the name as `UTF8String` text, and a loaded descriptor carries no
    /// blobs, so the closed set of names is matched by handle.
    pub fn from_name_handle(handle: Inline<Handle<UTF8String>>) -> Option<Self> {
        [Self::Word, Self::Bigram, Self::Code, Self::Trigram]
            .into_iter()
            .find(|tokenizer| handle == tokenizer.name().to_inline())
    }

    /// Emit the raw 32-byte terms of `text` under this tokenizer into `out`.
    fn push_terms(self, text: &str, out: &mut Vec<RawInline>) {
        match self {
            Self::Word => for_each_hash_token(text, |t| out.push(t.raw)),
            Self::Bigram => out.extend(bigram_tokens(text).into_iter().map(|t| t.raw)),
            Self::Code => out.extend(code_tokens(text).into_iter().map(|t| t.raw)),
            Self::Trigram => for_each_ngram_token(text, 3, |t| out.push(t.raw)),
        }
    }
}

/// Map one text attribute to a portable BM25 attachment using the named tokenizer.
///
/// Pass this recipe to `store.attach(source, mapping)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextAttributeToBm25 {
    /// Attribute whose values name UTF-8 text blobs.
    pub attribute: Id,
    /// Tokenizer applied to each text.
    pub tokenizer: Bm25Tokenizer,
}

struct TextAttributeToBm25Recipe;

impl MetaDescribe for TextAttributeToBm25Recipe {
    fn describe() -> Fragment {
        let id = TEXT_ATTRIBUTE_TO_BM25;
        entity! { ExclusiveId::force_ref(&id) @
            metadata::name: "text-attribute-to-bm25-v2",
            metadata::description: "Canonical join-preserving projection from one selected Handle<UTF8String>-valued SimpleArchive attribute to a portable BM25 carrier: every distinct text handle a node holds under the attribute is one document keyed by that handle, including an empty text; each text is cut by the named tokenizer and term frequencies are exact counts. A text's hash fixes its terms, so carriers join as a plain document union. Readers join texts to the entities naming them at query time.",
            metadata::tag: metadata::KIND_COLLECTION_MAPPING_ALGORITHM,
        }
    }
}

fn mapping_fragment(argument: &TextAttributeToBm25) -> Fragment {
    let attribute: Inline<GenId> = argument.attribute.to_inline();
    entity! { _ @
        metadata::tag: KIND_COLLECTION_MAPPING,
        mapping_algorithm*: <TextAttributeToBm25Recipe as MetaDescribe>::describe(),
        metadata::attribute: attribute,
        bm25_tokenizer: argument.tokenizer.name(),
    }
}

fn fatal(message: impl Into<String>) -> CollectionOperationError {
    CollectionOperationError::Fatal(message.into())
}

/// Input cost for a text projection, measured before tokenizing. Uses metadata
/// when resident; otherwise an exact-byte read lets acquiring readers provide
/// a length without changing their frozen residency observation. Counts each
/// selected payload once and stops once the allowance is exceeded. Missing text
/// remains a dependency, never a zero-byte document. The ordinary text index
/// and Archive's payload index share this pricing.
pub fn text_input_bytes<R: BlobStoreMeta + BlobStoreGet>(
    source: &Blob<SimpleArchive>,
    attribute: Id,
    reader: &R,
    maximum: u64,
) -> Result<u64, CollectionOperationError> {
    let mut bytes = source.bytes.len() as u64;
    let mut seen = BTreeSet::new();
    for row in source.bytes.as_ref().chunks_exact(TRIBLE_LEN) {
        if bytes > maximum {
            break;
        }
        if row[A_START..V_START] != attribute[..] {
            continue;
        }
        let raw: RawInline = row[V_START..].try_into().expect("32-byte value");
        if !seen.insert(raw) {
            continue;
        }
        let handle = Inline::<Handle<UTF8String>>::new(raw);
        let length = match reader
            .metadata(handle)
            .map_err(|error| fatal(error.to_string()))?
        {
            Some(metadata) => metadata.length,
            None => match reader.get::<Blob<UTF8String>, _>(handle) {
                Ok(blob) => blob.bytes.len() as u64,
                Err(error) if triblespace_core::repo::is_missing_blob(&error) => {
                    return Err(CollectionOperationError::MissingDependency(Handle::<
                        UTF8String,
                    >::to_hash(
                        handle
                    )));
                }
                Err(error) => return Err(fatal(error.to_string())),
            },
        };
        bytes = bytes.saturating_add(length);
    }
    Ok(bytes)
}

impl CollectionAttachment for PortableBM25Blob {
    type Argument = TextAttributeToBm25;

    fn fragment(argument: &Self::Argument) -> Fragment {
        mapping_fragment(argument)
    }

    fn bind(
        _parent: &Fragment,
        target: &Fragment,
    ) -> Result<Self::Argument, CollectionOperationError> {
        let descriptor =
            triblespace_core::collection::descriptor::mapping_algorithm(target.facts())
                .map_err(|source| fatal(source.to_string()))?;
        if descriptor != Some(TEXT_ATTRIBUTE_TO_BM25) {
            return Err(fatal(format!(
                "BM25 mapping algorithm {:?} does not match {TEXT_ATTRIBUTE_TO_BM25:X}",
                descriptor.map(|id| format!("{id:X}")),
            )));
        }
        let attribute = triblespace_core::collection::descriptor::mapping_argument(
            target.facts(),
            metadata::attribute.id(),
        )
        .map_err(|source| fatal(source.to_string()))?
        .ok_or_else(|| fatal("BM25 mapping is missing its text attribute"))?;
        let attribute = Inline::<GenId>::new(attribute)
            .try_from_inline::<Id>()
            .map_err(|source| fatal(format!("invalid BM25 text attribute: {source:?}")))?;
        let tokenizer = triblespace_core::collection::descriptor::mapping_argument(
            target.facts(),
            bm25_tokenizer.id(),
        )
        .map_err(|source| fatal(source.to_string()))?
        .ok_or_else(|| fatal("BM25 mapping is missing its tokenizer"))?;
        let tokenizer = Bm25Tokenizer::from_name_handle(Inline::new(tokenizer))
            .ok_or_else(|| fatal("unknown BM25 tokenizer"))?;
        Ok(TextAttributeToBm25 {
            attribute,
            tokenizer,
        })
    }

    fn input_bytes<R: StoreRead>(
        argument: &Self::Argument,
        node: &Blob<SimpleArchive>,
        _siblings: &[CollectionData],
        reader: &R,
        maximum: u64,
    ) -> Result<u64, CollectionOperationError> {
        text_input_bytes(node, argument.attribute, reader, maximum)
    }

    fn map<R>(
        argument: &Self::Argument,
        source: &Blob<SimpleArchive>,
        _siblings: &[CollectionData],
        reader: &R,
    ) -> Result<Blob<Self>, CollectionOperationError>
    where
        R: StoreRead,
    {
        triblespace_core::collection::simplearchive_union::validate_element(source)
            .map_err(|source| fatal(source.to_string()))?;

        // Every distinct text handle under the attribute, read from the rows
        // in place: a canonical SimpleArchive is a sorted run of 64-byte rows
        // (entity, attribute, value). A set, because a text named by several
        // entities or facts is one document and counts its terms once.
        let texts: BTreeSet<RawInline> = source
            .bytes
            .as_ref()
            .chunks_exact(TRIBLE_LEN)
            .filter(|row| row[A_START..V_START] == argument.attribute[..])
            .map(|row| {
                row[V_START..]
                    .try_into()
                    .expect("a SimpleArchive row ends in a 32-byte value")
            })
            .collect();

        let mut documents: Vec<Inline<Handle<UTF8String>>> = Vec::with_capacity(texts.len());
        let mut counts: Vec<(Inline<Handle<UTF8String>>, RawInline, u32)> = Vec::new();
        let mut term_buf: Vec<RawInline> = Vec::new();
        for raw in texts {
            let document = Inline::<Handle<UTF8String>>::new(raw);
            // The logical dependency is this exact text, not a claim about
            // its frozen residency. A local reader stays passive; an
            // acquiring one can supply bytes without a newer view.
            let blob: Blob<UTF8String> = match reader.get(document) {
                Ok(blob) => blob,
                Err(error) if triblespace_core::repo::is_missing_blob(&error) => {
                    return Err(CollectionOperationError::MissingDependency(Handle::<
                        UTF8String,
                    >::to_hash(
                        document
                    )));
                }
                Err(error) => return Err(fatal(error.to_string())),
            };
            let text: View<str> = View::try_from_blob(blob).map_err(|source| {
                fatal(format!(
                    "text {} is not UTF-8: {source:?}",
                    raw.iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect::<String>()
                ))
            })?;
            term_buf.clear();
            argument.tokenizer.push_terms(&text, &mut term_buf);
            term_buf.sort_unstable();
            documents.push(document);
            let mut i = 0usize;
            while i < term_buf.len() {
                let term = term_buf[i];
                let mut freq = 1u32;
                i += 1;
                while i < term_buf.len() && term_buf[i] == term {
                    freq = freq
                        .checked_add(1)
                        .ok_or_else(|| fatal("term frequency overflows u32"))?;
                    i += 1;
                }
                counts.push((document, term, freq));
            }
        }

        let index = match argument.tokenizer {
            Bm25Tokenizer::Bigram => {
                PortableBM25Index::<Handle<UTF8String>, BigramHash>::from_exact_counts(
                    documents,
                    counts.into_iter().map(|(document, term, frequency)| {
                        (document, Inline::<BigramHash>::new(term), frequency)
                    }),
                )
                .map_err(|source| fatal(source.to_string()))?
                .bytes()
                .clone()
            }
            Bm25Tokenizer::Trigram => {
                PortableBM25Index::<Handle<UTF8String>, NgramHash>::from_exact_counts(
                    documents,
                    counts.into_iter().map(|(document, term, frequency)| {
                        (document, Inline::<NgramHash>::new(term), frequency)
                    }),
                )
                .map_err(|source| fatal(source.to_string()))?
                .bytes()
                .clone()
            }
            Bm25Tokenizer::Word | Bm25Tokenizer::Code => {
                PortableBM25Index::<Handle<UTF8String>, WordHash>::from_exact_counts(
                    documents,
                    counts.into_iter().map(|(document, term, frequency)| {
                        (document, Inline::<WordHash>::new(term), frequency)
                    }),
                )
                .map_err(|source| fatal(source.to_string()))?
                .bytes()
                .clone()
            }
        };
        Ok(Blob::new(index))
    }
}

impl AttachMapping for TextAttributeToBm25 {
    type Target = PortableBM25Blob;

    fn fragment(&self) -> Fragment {
        <PortableBM25Blob as CollectionAttachment>::fragment(self)
    }

    fn bind(parent: &Fragment, attached: &Fragment) -> Result<Self, CollectionOperationError> {
        <PortableBM25Blob as CollectionAttachment>::bind(parent, attached)
    }

    fn input_bytes<R: StoreRead>(
        &self,
        node: &Blob<SimpleArchive>,
        siblings: &[CollectionData],
        reader: &R,
        maximum: u64,
    ) -> Result<u64, CollectionOperationError> {
        <PortableBM25Blob as CollectionAttachment>::input_bytes(
            self, node, siblings, reader, maximum,
        )
    }

    fn map<R>(
        &self,
        node: &Blob<SimpleArchive>,
        siblings: &[CollectionData],
        reader: &R,
    ) -> Result<Blob<Self::Target>, CollectionOperationError>
    where
        R: StoreRead,
    {
        <PortableBM25Blob as CollectionAttachment>::map(self, node, siblings, reader)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::{hash_tokens, ngram_tokens};
    use triblespace_core::attribute::Attribute;
    use triblespace_core::blob::IntoBlob;
    use triblespace_core::collection::CollectionEncoding;
    use triblespace_core::repo::memoryrepo::MemoryRepo;
    use triblespace_core::repo::{BlobStorePut, SnapshotSource};
    use triblespace_core::trible::{Trible, TribleSet};

    type TextView = crate::portable_bm25::PortableBM25View<Handle<UTF8String>, WordHash>;

    fn text_facts(
        attribute: Id,
        rows: impl IntoIterator<Item = (u8, Inline<Handle<UTF8String>>)>,
    ) -> TribleSet {
        let mut facts = TribleSet::new();
        for (entity, text) in rows {
            let entity = Id::new([entity; 16]).unwrap();
            facts.insert(&Trible::force(&entity, &attribute, &text));
        }
        facts
    }

    #[test]
    fn input_cost_reads_exact_bytes_without_residency_metadata() {
        use triblespace_core::blob::BlobEncoding;
        use triblespace_core::inline::InlineEncoding;
        use triblespace_core::repo::memoryrepo::MemoryRepoSnapshot;
        use triblespace_core::repo::BlobMetadata;

        // The acquiring-reader contract: residency is frozen, but an exact
        // byte request can succeed. Pricing must not turn absence of metadata
        // into a refusal to ask for those bytes.
        struct Unadvertised(MemoryRepoSnapshot);
        impl BlobStoreMeta for Unadvertised {
            type MetaError = std::convert::Infallible;
            fn metadata<E>(
                &self,
                _: Inline<Handle<E>>,
            ) -> Result<Option<BlobMetadata>, Self::MetaError>
            where
                E: BlobEncoding + 'static,
                Handle<E>: InlineEncoding,
            {
                Ok(None)
            }
        }
        impl BlobStoreGet for Unadvertised {
            type GetError<E: std::error::Error + Send + Sync + 'static> =
                <MemoryRepoSnapshot as BlobStoreGet>::GetError<E>;
            fn get<T, E>(&self, handle: Inline<Handle<E>>) -> Result<T, Self::GetError<T::Error>>
            where
                E: BlobEncoding + 'static,
                T: TryFromBlob<E>,
                Handle<E>: InlineEncoding,
            {
                self.0.get(handle)
            }
        }
        let mut store = MemoryRepo::default();
        let text = "long payload ".repeat(1024);
        let handle = store.put::<UTF8String, _>(text.clone()).unwrap();
        let attribute = metadata::description.id();
        let source: Blob<SimpleArchive> =
            text_facts(attribute, [(1, handle), (2, handle)]).to_blob();
        let reader = Unadvertised(store.snapshot().unwrap());
        let expected = source.bytes.len() as u64 + text.len() as u64;
        assert_eq!(
            text_input_bytes(&source, attribute, &reader, u64::MAX).unwrap(),
            expected
        );
        assert!(text_input_bytes(&source, attribute, &reader, 1024).unwrap() > 1024);
        assert!(reader.metadata(handle).unwrap().is_none());
    }

    #[test]
    fn attached_through_a_store_the_descriptor_binds_and_maintains() {
        use ed25519_dalek::SigningKey;
        use futures::executor::block_on;
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionPolicy, CollectionSnapshotExt, CollectionStoreExt,
        };
        use triblespace_core::repo::BlobStoreGet;

        let authority = SigningKey::from_bytes(&[41; 32]);
        let root = authority.verifying_key();
        let policy =
            CollectionPolicy::new(AdmissionPolicy::direct(root), AdmissionPolicy::direct(root));
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-derived");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Bigram,
        };
        let mut store = MemoryRepo::for_host(root);
        let text = store
            .put::<UTF8String, _>(String::from("the quick brown fox"))
            .unwrap();
        let source = store.collection("bm25-texts", policy).unwrap();
        let target = store.attach(source, argument).unwrap();
        store
            .commit(
                source,
                &authority,
                Fragment::from(text_facts(attribute.id(), [(1, text)])),
            )
            .unwrap();

        // The descriptor alone carries the argument back.
        let snapshot = store.snapshot().unwrap();
        let descriptor: Blob<SimpleArchive> = snapshot.get(target.handle()).unwrap();
        let descriptor = Fragment::from(TribleSet::try_from_blob(descriptor).unwrap());
        assert_eq!(
            TextAttributeToBm25::bind(&Fragment::empty(), &descriptor).unwrap(),
            argument
        );
        drop(snapshot);

        // Maintenance attaches the one node, holding the one document.
        let snapshot =
            block_on(store.maintain_attached_with::<TextAttributeToBm25>(target, &authority))
                .unwrap();
        let attached = snapshot.attached(target).unwrap();
        assert!(attached.residual().is_empty());
        let members: Vec<_> = attached.cover().members().collect();
        assert_eq!(members.len(), 1);
        let member: Blob<PortableBM25Blob> = snapshot.get(members[0]).unwrap();
        let index =
            PortableBM25Index::<Handle<UTF8String>, BigramHash>::from_bytes(member.bytes.clone())
                .unwrap();
        assert_eq!(index.doc_count(), 1);
        assert_eq!(index.term_count(), 3);
    }

    #[test]
    fn tokenizer_names_round_trip_including_trigram() {
        for tokenizer in [
            Bm25Tokenizer::Word,
            Bm25Tokenizer::Bigram,
            Bm25Tokenizer::Code,
            Bm25Tokenizer::Trigram,
        ] {
            assert_eq!(Bm25Tokenizer::from_name(tokenizer.name()), Some(tokenizer));
            assert_eq!(
                Bm25Tokenizer::from_name_handle(tokenizer.name().to_inline()),
                Some(tokenizer)
            );
        }
        assert_eq!(Bm25Tokenizer::Trigram.name(), "trigram");
        assert_eq!(Bm25Tokenizer::from_name("ngram"), None);
    }

    /// Adding a tokenizer must not re-mint existing BM25 collections: a
    /// collection is the handle of its descriptor blob, which embeds the
    /// recipe's name and description and the mapping's arguments. These
    /// handles were computed from the descriptor at 327eb584, before the
    /// `trigram` variant existed.
    #[test]
    fn existing_tokenizer_descriptors_keep_their_identity() {
        use ed25519_dalek::SigningKey;
        use triblespace_core::collection::{AdmissionPolicy, CollectionPolicy, CollectionStoreExt};
        let authority = SigningKey::from_bytes(&[41; 32]);
        let root = authority.verifying_key();
        let policy =
            CollectionPolicy::new(AdmissionPolicy::direct(root), AdmissionPolicy::direct(root));
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-identity-pin");
        let mut store = MemoryRepo::for_host(root);
        let source = store.collection("bm25-identity-pin", policy).unwrap();
        let mut got = Vec::new();
        for tokenizer in [
            Bm25Tokenizer::Word,
            Bm25Tokenizer::Bigram,
            Bm25Tokenizer::Code,
        ] {
            let target = store
                .attach(
                    source,
                    TextAttributeToBm25 {
                        attribute: attribute.id(),
                        tokenizer,
                    },
                )
                .unwrap();
            let hex: String = target
                .handle()
                .raw
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            got.push(format!("{}={hex}", tokenizer.name()));
        }
        assert_eq!(
            got,
            [
                "word=8675D95C8FE54C952A91E5078060F536110AC084FF0D9A0DB4BE5073648ADF89",
                "bigram=90E23A5C4645944CE882C0F7C67BD4D632E7D06C711CE5CB99588FC27AF8EB8E",
                "code=21FBBCE907285ADD28454AA4CADDF6BC71359C812CBC7984B6258CEBEBC2BBF1",
            ]
        );
    }

    /// The trigram tokenizer through a store: maintenance maps a node's
    /// texts, the attached carrier is read as an `NgramHash` view, and the
    /// posting intersection is a superset of the texts containing a literal.
    #[test]
    fn trigram_attachment_answers_substring_candidates() {
        use ed25519_dalek::SigningKey;
        use futures::executor::block_on;
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionPolicy, CollectionSnapshotExt, CollectionStoreExt,
        };
        use triblespace_core::repo::BlobStoreGet;

        let authority = SigningKey::from_bytes(&[42; 32]);
        let root = authority.verifying_key();
        let policy =
            CollectionPolicy::new(AdmissionPolicy::direct(root), AdmissionPolicy::direct(root));
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-trigram");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Trigram,
        };
        let mut store = MemoryRepo::for_host(root);
        let texts: Vec<Inline<Handle<UTF8String>>> = [
            "Computer Science",
            "e-commerce",
            "Combinatorics",
            "telecom",
            "no match here",
        ]
        .into_iter()
        .map(|t| store.put::<UTF8String, _>(String::from(t)).unwrap())
        .collect();
        let source = store.collection("bm25-trigram-texts", policy).unwrap();
        let target = store.attach(source, argument).unwrap();
        store
            .commit(
                source,
                &authority,
                Fragment::from(text_facts(
                    attribute.id(),
                    texts.iter().enumerate().map(|(i, t)| (i as u8 + 1, *t)),
                )),
            )
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        let descriptor: Blob<SimpleArchive> = snapshot.get(target.handle()).unwrap();
        let descriptor = Fragment::from(TribleSet::try_from_blob(descriptor).unwrap());
        assert_eq!(
            PortableBM25Blob::bind(&Fragment::empty(), &descriptor).unwrap(),
            argument
        );
        drop(snapshot);

        let snapshot = block_on(store.maintain_attached(target, &authority)).unwrap();
        let attached = snapshot.attached(target).unwrap();
        assert!(attached.residual().is_empty());
        let view: crate::portable_bm25::PortableBM25View<Handle<UTF8String>, NgramHash> =
            attached.view().unwrap();
        let query = view.query().unwrap();
        assert_eq!(query.doc_count(), 5);
        let sorted = |mut v: Vec<RawInline>| {
            v.sort();
            v
        };
        let want = |idx: &[usize]| sorted(idx.iter().map(|&i| texts[i].raw).collect());
        let got = |lit: &str| {
            sorted(
                query
                    .docs_with_all(&ngram_tokens(lit, 3))
                    .unwrap()
                    .unwrap()
                    .into_iter()
                    .map(|d| d.raw)
                    .collect(),
            )
        };
        assert_eq!(got("com"), want(&[0, 1, 2, 3]));
        assert_eq!(got("comm"), want(&[1]));
        assert_eq!(got("Comb"), want(&[2]));
        assert_eq!(got("comx"), want(&[]));
        assert!(query.docs_with_all(&[]).unwrap().is_none());
        let rows: Vec<RawInline> = sorted(
            triblespace_core::find!(
                (d: Inline<Handle<UTF8String>>),
                query
                    .matches_all(d, &ngram_tokens("telecom", 3))
                    .unwrap()
                    .unwrap()
            )
            .map(|(d,)| d.raw)
            .collect(),
        );
        assert_eq!(rows, want(&[3]));
    }

    /// A node whose text is not here has no attachment: it is the reader's
    /// residual, named, not a shorter document. When the text arrives the
    /// next pass attaches it.
    #[test]
    fn a_node_whose_text_is_absent_stays_residual_until_the_text_arrives() {
        use ed25519_dalek::SigningKey;
        use futures::executor::block_on;
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionPolicy, CollectionSnapshotExt, CollectionStoreExt,
        };

        let authority = SigningKey::from_bytes(&[42; 32]);
        let root = authority.verifying_key();
        let policy =
            CollectionPolicy::new(AdmissionPolicy::direct(root), AdmissionPolicy::direct(root));
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-late-text");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Word,
        };
        let mut store = MemoryRepo::for_host(root);
        let source = store.collection("bm25-late", policy).unwrap();
        let target = store.attach(source, argument).unwrap();
        let text: Blob<UTF8String> = String::from("late arrival").to_blob();
        let handle = text.get_handle();
        let commit = store
            .commit(
                source,
                &authority,
                Fragment::from(text_facts(attribute.id(), [(1, handle)])),
            )
            .unwrap();

        let snapshot = block_on(store.maintain_attached(target, &authority)).unwrap();
        let attached = snapshot.attached(target).unwrap();
        assert!(attached.cover().is_empty());
        assert_eq!(
            attached
                .residual()
                .members()
                .map(|member| member.raw)
                .collect::<Vec<_>>(),
            vec![commit.data().raw]
        );

        store.put::<UTF8String, _>(text).unwrap();
        let later = block_on(store.maintain_attached(target, &authority)).unwrap();
        assert!(
            !attached.is_current(&later),
            "the text's arrival moves the read"
        );
        let attached = later.attached(target).unwrap();
        assert!(attached.residual().is_empty());
        assert_eq!(attached.cover().len(), 1);
    }

    /// A seeded splitmix64 stream, for reproducible random lattices.
    struct Stream(u64);

    impl Stream {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    const WORDS: [&str; 6] = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];

    /// Scores, per document, for one query, rounded to compare across two
    /// summation orders.
    fn scores(view: &TextView, query: &str) -> std::collections::BTreeMap<RawInline, i64> {
        view.query()
            .unwrap()
            .query_multi(&hash_tokens(query))
            .unwrap()
            .into_iter()
            .map(|(document, score)| (document.raw, (f64::from(score) * 1e4).round() as i64))
            .collect()
    }

    /// The cover-query equivalence law for BM25 attachments: over random
    /// commits and host merges (overlapping inputs included), with an
    /// attachments at random nodes and explicitly built residual images,
    /// the attached cover scores every query exactly as the index of the
    /// union of every foundation does.
    ///
    /// Entities recur across commits, so one entity's texts are split over
    /// members, and some texts recur too, so one document sits in several
    /// foundations: a text-keyed document is whole wherever it appears.
    #[test]
    fn attached_covers_answer_like_the_index_of_the_union() {
        use ed25519_dalek::SigningKey;
        use futures::executor::block_on;
        use triblespace_core::collection::{
            simplearchive_union, AdmissionPolicy, CollectionAttach, CollectionMerge,
            CollectionPolicy, CollectionRecord, CollectionSnapshotExt, CollectionStore,
            CollectionStoreExt, CoverageRead, TryFromCover,
        };
        use triblespace_core::repo::BlobStoreGet;

        let key = SigningKey::from_bytes(&[43; 32]);
        let host = key.verifying_key();
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-law");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Word,
        };
        let mut merges = 0;
        let mut overlapping_merges = 0;
        for seed in 0..24u64 {
            let mut random = Stream(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) + 3);
            let mut store = MemoryRepo::for_host(host);
            let policy =
                CollectionPolicy::new(AdmissionPolicy::direct(host), AdmissionPolicy::direct(host));
            let root = store
                .collection(&format!("bm25-law-{seed}"), policy)
                .unwrap();
            let target = store.attach(root, argument).unwrap();
            let mut union = TribleSet::new();
            for index in 0..8 + random.below(8) {
                let mut rows = Vec::new();
                for row in 0..1 + random.below(3) {
                    let words: Vec<&str> = (0..1 + random.below(4))
                        .map(|_| WORDS[random.below(WORDS.len() as u64) as usize])
                        .collect();
                    // Real distinct foundations, while entity IDs overlap.
                    // Every first text names its node; a later one may
                    // repeat a text another commit holds.
                    let text = if row == 0 || random.below(2) == 0 {
                        format!("{} node{index}", words.join(" "))
                    } else {
                        words.join(" ")
                    };
                    let text = store.put::<UTF8String, _>(text).unwrap();
                    rows.push((1 + random.below(5) as u8, text));
                }
                let facts = text_facts(attribute.id(), rows);
                union += facts.clone();
                store.commit(root, &key, Fragment::from(facts)).unwrap();
            }
            if random.below(2) == 0 {
                block_on(store.maintain(root, &key)).unwrap();
            }
            // Host merges over random, possibly overlapping, nodes.
            let nodes = |store: &mut MemoryRepo| {
                let snapshot = store.snapshot().unwrap();
                let coverage =
                    CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()])).unwrap();
                let mut seen = BTreeSet::new();
                let mut pending: Vec<CollectionData> = coverage.frontier(root.handle()).collect();
                while let Some(node) = pending.pop() {
                    if seen.insert(node) {
                        for inputs in coverage.producers(root.handle(), node) {
                            pending.extend(inputs.iter());
                        }
                    }
                }
                seen.into_iter().collect::<Vec<_>>()
            };
            // Keep no-extra-merge seeds and explicitly exercise overlapping support.
            let merge_count = if seed % 3 == 0 {
                0
            } else {
                2 + random.below(3)
            };
            let mut previous: Option<(CollectionData, CollectionData)> = None;
            for _ in 0..merge_count {
                let lattice = nodes(&mut store);
                assert!(lattice.len() >= 8, "seed {seed}");
                let mut picked = Vec::new();
                if let Some((result, input)) = previous {
                    assert!(result != input);
                    assert!(lattice.contains(&result) && lattice.contains(&input));
                    picked.extend([result, input]);
                    overlapping_merges += 1;
                }
                let mut remaining: Vec<_> = lattice
                    .into_iter()
                    .filter(|node| !picked.contains(node))
                    .collect();
                let needed = 8 - picked.len();
                for index in 0..needed {
                    let choice = index + random.below((remaining.len() - index) as u64) as usize;
                    remaining.swap(index, choice);
                }
                picked.extend_from_slice(&remaining[..needed]);
                assert_eq!(picked.iter().copied().collect::<BTreeSet<_>>().len(), 8);
                let snapshot = store.snapshot().unwrap();
                let blobs: Vec<Blob<SimpleArchive>> = picked
                    .iter()
                    .map(|node| {
                        snapshot
                            .get(Handle::<SimpleArchive>::from_hash(*node))
                            .unwrap()
                    })
                    .collect();
                drop(snapshot);
                let joined = blobs.iter().skip(1).fold(blobs[0].clone(), |joined, blob| {
                    simplearchive_union::join(&joined, blob).unwrap()
                });
                let result = store.put::<SimpleArchive, _>(joined).unwrap();
                store
                    .insert(CollectionRecord::Merge(
                        CollectionMerge::sign(
                            &key,
                            root.handle(),
                            picked.iter().copied(),
                            Handle::<SimpleArchive>::to_hash(result),
                        )
                        .unwrap(),
                    ))
                    .unwrap();
                merges += 1;
                let result = Handle::<SimpleArchive>::to_hash(result);
                let input = *picked.iter().find(|&&input| input != result).unwrap();
                previous = Some((result, input));
            }
            // An attachment at random nodes.
            for node in nodes(&mut store) {
                if random.below(2) == 0 {
                    continue;
                }
                let snapshot = store.snapshot().unwrap();
                let bytes: Blob<SimpleArchive> = snapshot
                    .get(Handle::<SimpleArchive>::from_hash(node))
                    .unwrap();
                let image = PortableBM25Blob::map(&argument, &bytes, &[], &snapshot).unwrap();
                drop(snapshot);
                let attachment = store.put::<PortableBM25Blob, _>(image).unwrap();
                store
                    .insert(CollectionRecord::Attach(CollectionAttach::sign(
                        &key,
                        target.handle(),
                        node,
                        Handle::<PortableBM25Blob>::to_hash(attachment),
                    )))
                    .unwrap();
            }

            let snapshot = store.snapshot().unwrap();
            let attached = snapshot.attached(target).unwrap();
            let mut members: Vec<_> = attached.cover().members().collect();
            let residual: Vec<_> = attached.residual().members().collect();
            drop(attached);
            for foundation in residual {
                let bytes: Blob<SimpleArchive> = snapshot.get(foundation).unwrap();
                let image = PortableBM25Blob::map(&argument, &bytes, &[], &snapshot).unwrap();
                members.push(store.put::<PortableBM25Blob, _>(image).unwrap());
            }
            let expected =
                PortableBM25Blob::map(&argument, &union.to_blob(), &[], &snapshot).unwrap();
            let expected = store.put::<PortableBM25Blob, _>(expected).unwrap();
            let snapshot = store.snapshot().unwrap();
            let descriptor: Blob<SimpleArchive> = snapshot.get(target.handle()).unwrap();
            let descriptor = Fragment::from(TribleSet::try_from_blob(descriptor).unwrap());
            let through_cover: TextView =
                TryFromCover::try_from_cover(&target.cover(members), &descriptor, &snapshot)
                    .unwrap();
            let through_union: TextView =
                TryFromCover::try_from_cover(&target.cover([expected]), &descriptor, &snapshot)
                    .unwrap();
            assert_eq!(
                through_cover.query().unwrap().doc_count(),
                through_union.query().unwrap().doc_count(),
                "seed {seed}"
            );
            for word in WORDS {
                assert_eq!(
                    scores(&through_cover, word),
                    scores(&through_union, word),
                    "seed {seed}, query {word}"
                );
            }
            assert_eq!(
                scores(&through_cover, "alpha delta foxtrot"),
                scores(&through_union, "alpha delta foxtrot"),
                "seed {seed}"
            );
        }
        assert!(merges > 0);
        assert!(overlapping_merges > 0);
    }

    /// The named case: one document present in two nodes, each attached by
    /// an ATTACH, read back through the attached cover the store selects. The
    /// cover counts the document once, so its document frequency is not
    /// summed, and the scores are the union's. Leaving one node unattached
    /// names a gap; publishing its image makes a fresh stored read complete.
    #[test]
    fn a_document_present_in_two_nodes_is_counted_once() {
        use ed25519_dalek::SigningKey;
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionAttach, CollectionPolicy, CollectionRecord,
            CollectionSnapshotExt, CollectionStore, CollectionStoreExt, TryFromCover,
        };
        use triblespace_core::repo::BlobStoreGet;

        let key = SigningKey::from_bytes(&[44; 32]);
        let host = key.verifying_key();
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-twice");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Word,
        };
        let mut store = MemoryRepo::for_host(host);
        let policy =
            CollectionPolicy::new(AdmissionPolicy::direct(host), AdmissionPolicy::direct(host));
        let root = store.collection("bm25-twice", policy).unwrap();
        let target = store.attach(root, argument).unwrap();
        let shared = store
            .put::<UTF8String, _>(String::from("needle hay"))
            .unwrap();
        let other = store.put::<UTF8String, _>(String::from("hay")).unwrap();
        // A text of its own on the right, so the two nodes' images differ.
        let third = store
            .put::<UTF8String, _>(String::from("hay stack"))
            .unwrap();
        let left = text_facts(attribute.id(), [(1, shared), (2, other)]);
        let right = text_facts(attribute.id(), [(1, shared), (3, other), (4, third)]);
        let mut union = left.clone();
        union += right.clone();
        let mut nodes = Vec::new();
        for facts in [&left, &right] {
            nodes.push(
                store
                    .commit(root, &key, Fragment::from(facts.clone()))
                    .unwrap()
                    .data(),
            );
        }
        let attach = |store: &mut MemoryRepo, node: CollectionData| {
            let snapshot = store.snapshot().unwrap();
            let bytes: Blob<SimpleArchive> = snapshot
                .get(Handle::<SimpleArchive>::from_hash(node))
                .unwrap();
            let image = PortableBM25Blob::map(&argument, &bytes, &[], &snapshot).unwrap();
            drop(snapshot);
            let attachment = store.put::<PortableBM25Blob, _>(image).unwrap();
            store
                .insert(CollectionRecord::Attach(CollectionAttach::sign(
                    &key,
                    target.handle(),
                    node,
                    Handle::<PortableBM25Blob>::to_hash(attachment),
                )))
                .unwrap();
        };
        attach(&mut store, nodes[0]);

        // The expected answer: the index of the union, as one member.
        let snapshot = store.snapshot().unwrap();
        let expected = PortableBM25Blob::map(&argument, &union.to_blob(), &[], &snapshot).unwrap();
        drop(snapshot);
        let expected = store.put::<PortableBM25Blob, _>(expected).unwrap();
        let snapshot = store.snapshot().unwrap();
        let descriptor: Blob<SimpleArchive> = snapshot.get(target.handle()).unwrap();
        let descriptor = Fragment::from(TribleSet::try_from_blob(descriptor).unwrap());
        let through_union: TextView =
            TryFromCover::try_from_cover(&target.cover([expected]), &descriptor, &snapshot)
                .unwrap();

        // One node attached; a stored read names the other as pending.
        let attached = snapshot.attached(target).unwrap();
        assert_eq!(attached.cover().len(), 1);
        assert_eq!(attached.residual().len(), 1);
        drop(snapshot);

        // Both attached: the cover the store selects holds both nodes.
        attach(&mut store, nodes[1]);
        let snapshot = store.snapshot().unwrap();
        let attached = snapshot.attached(target).unwrap();
        assert_eq!(attached.cover().len(), 2);
        assert!(attached.residual().is_empty());
        let through_cover: TextView = attached.view().unwrap();

        // Three texts, whichever entities name them, in either node.
        assert_eq!(through_cover.query().unwrap().doc_count(), 3);
        for query in ["needle", "hay", "needle hay"] {
            assert_eq!(
                scores(&through_cover, query),
                scores(&through_union, query),
                "{query}"
            );
        }
    }

    /// A residual node whose text is not here is named unread, not read as
    /// a shorter document. Arrival alone builds nothing; explicit bounded
    /// upkeep persists an image before a fresh read includes it.
    #[test]
    fn a_residual_node_whose_text_arrives_waits_for_durable_upkeep() {
        use ed25519_dalek::SigningKey;
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionPolicy, CollectionSnapshotExt, CollectionStoreExt,
        };

        let key = SigningKey::from_bytes(&[45; 32]);
        let host = key.verifying_key();
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-read-late");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Word,
        };
        let mut store = MemoryRepo::for_host(host);
        let policy =
            CollectionPolicy::new(AdmissionPolicy::direct(host), AdmissionPolicy::direct(host));
        let root = store.collection("bm25-read-late", policy).unwrap();
        let target = store.attach(root, argument).unwrap();
        let text: Blob<UTF8String> = String::from("late arrival").to_blob();
        let commit = store
            .commit(
                root,
                &key,
                Fragment::from(text_facts(attribute.id(), [(1, text.get_handle())])),
            )
            .unwrap();
        let before = store.snapshot().unwrap();
        let attached = before.attached(target).unwrap();
        assert_eq!(
            attached
                .residual()
                .members()
                .map(|member| member.raw)
                .collect::<Vec<_>>(),
            vec![commit.data().raw]
        );
        let view = attached.view::<TextView>().unwrap();
        assert_eq!(view.query().unwrap().doc_count(), 0);

        let (pending, _) = futures::executor::block_on(store.ensure_attached_limited(
            target,
            &key,
            triblespace_core::budget::Budget::SourceBytes(0),
        ))
        .unwrap();
        assert_eq!(pending.attached(target).unwrap().residual().len(), 1);
        store.put::<UTF8String, _>(text).unwrap();
        let arrived = store.snapshot().unwrap().attached(target).unwrap();
        assert_eq!(
            arrived.residual().len(),
            1,
            "arrival does not build an index"
        );
        let view = arrived.view::<TextView>().unwrap();
        assert_eq!(view.query().unwrap().doc_count(), 0);
        let (_, progress) = futures::executor::block_on(store.ensure_attached_limited(
            target,
            &key,
            triblespace_core::budget::Budget::SourceBytes(0),
        ))
        .unwrap();
        assert!(progress.is_complete());
        let after = store.snapshot().unwrap();
        assert!(
            !attached.is_current(&after),
            "publication changes the selected cover"
        );
        let complete = after.attached(target).unwrap();
        assert!(complete.residual().is_empty());
        let view = complete.view::<TextView>().unwrap();
        assert_eq!(view.query().unwrap().doc_count(), 1);
    }

    /// A key that is not the store's host is refused before anything is
    /// mapped or fetched: with a text that is not here, the old order ran
    /// the mapping, asked for the text, and returned success with nothing
    /// attached.
    #[test]
    fn a_key_that_is_not_the_host_is_refused_before_mapping() {
        use ed25519_dalek::SigningKey;
        use futures::executor::block_on;
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionPolicy, CollectionRealizationError, CollectionStoreExt,
        };

        let host_key = SigningKey::from_bytes(&[46; 32]);
        let other = SigningKey::from_bytes(&[47; 32]);
        let host = host_key.verifying_key();
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-not-host");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Word,
        };
        let mut store = MemoryRepo::for_host(host);
        let policy =
            CollectionPolicy::new(AdmissionPolicy::direct(host), AdmissionPolicy::direct(host));
        let root = store.collection("bm25-not-host", policy).unwrap();
        let target = store.attach(root, argument).unwrap();
        let absent: Inline<Handle<UTF8String>> = Inline::new([9u8; 32]);
        store
            .commit(
                root,
                &host_key,
                Fragment::from(text_facts(attribute.id(), [(1, absent)])),
            )
            .unwrap();
        assert!(matches!(
            block_on(store.ensure_attached(target, &other)),
            Err(CollectionRealizationError::HostMismatch { .. })
        ));
        // With nothing left to attach, a pass needs no host.
        let empty = store
            .collection(
                "bm25-not-host-empty",
                CollectionPolicy::new(AdmissionPolicy::direct(host), AdmissionPolicy::direct(host)),
            )
            .unwrap();
        let empty_target = store.attach(empty, argument).unwrap();
        assert!(block_on(store.ensure_attached(empty_target, &other)).is_ok());
    }

    #[test]
    fn mapping_is_a_join_homomorphism_over_source_union() {
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-homomorphism");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Word,
        };
        let mut store = MemoryRepo::default();
        let apples = store
            .put::<UTF8String, _>(String::from("apples and pears, apples"))
            .unwrap();
        let pears = store
            .put::<UTF8String, _>(String::from("pears only"))
            .unwrap();
        let empty = store.put::<UTF8String, _>(String::from("")).unwrap();
        let snapshot = store.snapshot().unwrap();

        let left = text_facts(attribute.id(), [(1, apples), (2, pears)]);
        let right = text_facts(attribute.id(), [(2, apples), (3, empty)]);
        let mut union = left.clone();
        union += right.clone();

        let mapped_left =
            PortableBM25Blob::map(&argument, &left.to_blob(), &[], &snapshot).unwrap();
        let mapped_right =
            PortableBM25Blob::map(&argument, &right.to_blob(), &[], &snapshot).unwrap();
        let mapped_union =
            PortableBM25Blob::map(&argument, &union.to_blob(), &[], &snapshot).unwrap();
        let descriptor = PortableBM25Blob::fragment(&argument);
        let joined =
            PortableBM25Blob::join_members(&descriptor, &mapped_left, &mapped_right, &snapshot)
                .unwrap();
        assert_eq!(mapped_union.bytes.as_ref(), joined.bytes.as_ref());

        // Three texts, whichever entities name them: entity 2 holds two of
        // them and is no document of its own.
        let index = PortableBM25Index::<Handle<UTF8String>, WordHash>::from_bytes(
            mapped_union.bytes.clone(),
        )
        .unwrap();
        assert_eq!(index.doc_count(), 3);
        let documents: BTreeSet<_> = index.document_keys().collect();
        assert_eq!(documents, BTreeSet::from([apples, pears, empty]));
        let apple_terms = hash_tokens("apples");
        assert_eq!(index.term_frequency(&apples, &apple_terms[0]).unwrap(), 2);
        let pear_terms = hash_tokens("pears");
        assert_eq!(index.term_frequency(&apples, &pear_terms[0]).unwrap(), 1);
        assert_eq!(index.term_frequency(&pears, &pear_terms[0]).unwrap(), 1);
    }

    #[test]
    fn a_missing_text_is_a_missing_dependency() {
        let attribute = Attribute::<Handle<UTF8String>>::named("bm25-missing");
        let argument = TextAttributeToBm25 {
            attribute: attribute.id(),
            tokenizer: Bm25Tokenizer::Word,
        };
        let mut store = MemoryRepo::default();
        let snapshot = store.snapshot().unwrap();
        let absent: Inline<Handle<UTF8String>> = Inline::new([7u8; 32]);
        let facts = text_facts(attribute.id(), [(1, absent)]);
        assert!(matches!(
            PortableBM25Blob::map(&argument, &facts.to_blob(), &[], &snapshot),
            Err(CollectionOperationError::MissingDependency(_))
        ));
    }
}
