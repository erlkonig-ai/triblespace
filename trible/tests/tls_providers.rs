//! With triblespace-net's aws-lc-rs provider linked beside the ring one
//! (object_store's reqwest and iroh's preset still pull ring), rustls can no
//! longer choose a process-wide default from its crate features: any
//! `ClientConfig::builder()` without an explicit provider panics. These tests
//! check that the TLS clients trible builds at runtime do not take that path.

use std::net::SocketAddr;

/// The hazard is real in this binary: with both providers linked and none
/// installed, rustls's feature-based default is gone. If this ever passes
/// silently (one provider dropped), the checks below stop meaning anything.
#[test]
fn rustls_has_no_crate_feature_default() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let picked = std::panic::catch_unwind(|| {
        let _ = rustls::ClientConfig::builder();
    });
    assert!(
        picked.is_err(),
        "ClientConfig::builder() found a crate-feature provider; \
         only one rustls provider is linked into trible"
    );
}

/// `trible store blob` reaches S3 through object_store's reqwest client,
/// which is built eagerly when the store is parsed. Building it must not
/// panic.
#[test]
fn object_store_s3_client_builds() {
    let url = url::Url::parse("s3://kx-test-bucket/some/key").unwrap();
    let (_store, path) = object_store::parse_url(&url).expect("s3 store builds");
    assert_eq!(path.as_ref(), "some/key");
}

/// The production sync endpoint, relays and system CA roots included, binds
/// with the transport's explicit provider. Binding does not wait for relays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_sync_endpoint_binds() {
    let identity = iroh_base::MlDsa44SecretKey::from_seed(&[21; 32]).unwrap();
    let config = triblespace_net::host::PeerConfig {
        daemon: None,
        provider_publication_budget: Some(0),
        bind: Some("127.0.0.1:0".parse::<SocketAddr>().unwrap()),
        handle_directory: None,
        relays: Vec::new(),
    };
    let harness = triblespace_net::transport::iroh::bind(identity, &config)
        .await
        .expect("production endpoint binds");
    use triblespace_net::transport::Transport as _;
    harness.transport.shutdown().await;
}
