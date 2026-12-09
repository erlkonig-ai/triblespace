use anybytes::Bytes;
use futures::{FutureExt, StreamExt};
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{BlobStoreList, BlobStorePut, SnapshotSource};
use triblespace_net::peer::Peer;

#[tokio::test]
async fn subscribers_get_the_latest_frozen_store_snapshot_until_shutdown() {
    let mut peer = Peer::local(MemoryRepo::default());
    let mut early = std::pin::pin!(peer.subscribe_snapshots());
    assert!(early.next().now_or_never().is_none());
    let first = peer
        .put::<UnknownBlob, _>(Bytes::from_source(b"first".to_vec()))
        .unwrap();
    let retained_peer_reader = peer.snapshot().unwrap();
    let frozen: <MemoryRepo as SnapshotSource>::Snapshot =
        early.next().now_or_never().unwrap().unwrap();
    assert!(frozen.contains_blob(first).unwrap());

    let mut late = std::pin::pin!(peer.subscribe_snapshots());
    assert!(
        late.next()
            .now_or_never()
            .unwrap()
            .unwrap()
            .contains_blob(first)
            .unwrap()
    );
    let mut unpolled = std::pin::pin!(peer.subscribe_snapshots());
    for contents in [b"second".as_slice(), b"third"] {
        peer.put::<UnknownBlob, _>(Bytes::from_source(contents.to_vec()))
            .unwrap();
        peer.snapshot().unwrap();
    }
    for newest in [
        early.next().now_or_never(),
        late.next().now_or_never(),
        unpolled.next().now_or_never(),
    ] {
        assert_eq!(newest.unwrap().unwrap().blobs().count(), 3);
    }
    assert_eq!(frozen.blobs().count(), 1);
    assert!(early.next().now_or_never().is_none());

    // Shutdown wins over an unread publication, even while another reader
    // retains the peer's internal latest-snapshot sender.
    peer.snapshot().unwrap();
    peer.shutdown_and_join().unwrap();
    assert!(early.next().now_or_never().unwrap().is_none());
    assert!(early.next().now_or_never().unwrap().is_none());
    let mut closed = std::pin::pin!(peer.subscribe_snapshots());
    assert!(closed.next().now_or_never().unwrap().is_none());
    assert!(frozen.contains_blob(first).unwrap());
    assert!(retained_peer_reader.contains_blob(first).unwrap());
}
