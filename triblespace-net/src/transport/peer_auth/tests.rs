//! Application-peer authentication: frames alone, then real iroh endpoints
//! over loopback and through a local relay. Routing keys are independent
//! fixture keys, never derived from the principal's secret.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh_base::{EndpointAddr, SecretKey, TransportAddr};
use triblespace_core::signing::{SignatureCheckError, Signer};

use super::*;

const FRAMED: &[u8] = b"/triblespace/peer-auth-test/framed/0";
const LEGACY: &[u8] = b"/triblespace/peer-auth-test/legacy/0";
const BOTH: Alpns<'static> = Alpns {
    framed: FRAMED,
    legacy: Some(LEGACY),
};
const DEADLINE: Duration = Duration::from_secs(20);

fn ml_dsa(seed: u8) -> LocalPrincipal {
    LocalPrincipal::new(Signer::ml_dsa_44_from_seed(&[seed; 32]).unwrap())
}

fn ed25519(seed: u8) -> LocalPrincipal {
    LocalPrincipal::new(Signer::Ed25519(SigningKey::from_bytes(&[seed; 32])))
}

const EXPORTER_A: [u8; EXPORTER_LEN] = [0xA5; EXPORTER_LEN];
const EXPORTER_B: [u8; EXPORTER_LEN] = [0x5A; EXPORTER_LEN];

// ---- frames -------------------------------------------------------------

#[test]
fn frames_of_both_schemes_verify_to_their_principal() {
    for local in [ml_dsa(1), ed25519(2)] {
        let frame = encode_frame(&local, Role::Dialer, FRAMED, &EXPORTER_A).unwrap();
        let key = verify_frame(&frame, Role::Dialer, FRAMED, &EXPORTER_A).unwrap();
        assert_eq!(key.get_handle(), local.principal());
        assert_eq!(key.bytes.as_ref(), local.key().bytes.as_ref());
    }
}

#[test]
fn ed25519_principal_is_the_handle_of_its_key_blob() {
    let key = SigningKey::from_bytes(&[2; 32]);
    assert_eq!(
        ed25519_principal(key.verifying_key().as_bytes()),
        ed25519(2).principal()
    );
}

#[test]
fn a_frame_signed_for_the_other_role_is_refused() {
    let frame = encode_frame(&ml_dsa(1), Role::Listener, FRAMED, &EXPORTER_A).unwrap();
    assert!(matches!(
        verify_frame(&frame, Role::Dialer, FRAMED, &EXPORTER_A),
        Err(PeerAuthError::WrongRole)
    ));
}

#[test]
fn a_frame_signed_for_another_alpn_is_refused() {
    let frame = encode_frame(&ml_dsa(1), Role::Dialer, LEGACY, &EXPORTER_A).unwrap();
    assert!(matches!(
        verify_frame(&frame, Role::Dialer, FRAMED, &EXPORTER_A),
        Err(PeerAuthError::WrongAlpn)
    ));
}

#[test]
fn a_frame_from_another_session_is_refused() {
    for local in [ml_dsa(1), ed25519(2)] {
        let frame = encode_frame(&local, Role::Dialer, FRAMED, &EXPORTER_A).unwrap();
        assert!(matches!(
            verify_frame(&frame, Role::Dialer, FRAMED, &EXPORTER_B),
            Err(PeerAuthError::Signature(SignatureCheckError::InvalidSignature))
        ));
    }
}

/// Splice `key`'s blob into `frame` in place of the one it carries.
fn with_key(frame: &[u8], alpn_len: usize, key: &Blob<SigningPublicKey>) -> Vec<u8> {
    let head = 16 + 1 + 1 + alpn_len;
    let old_len = u32::from_be_bytes(frame[head..head + 4].try_into().unwrap()) as usize;
    let mut out = frame[..head].to_vec();
    out.extend_from_slice(&(key.bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(key.bytes.as_ref());
    out.extend_from_slice(&frame[head + 4 + old_len..]);
    out
}

#[test]
fn a_different_key_under_a_valid_signature_is_refused() {
    let honest = encode_frame(&ml_dsa(1), Role::Dialer, FRAMED, &EXPORTER_A).unwrap();
    // The signature is by key 1; the frame now claims key 3.
    let claimed = with_key(&honest, FRAMED.len(), ml_dsa(3).key());
    assert!(matches!(
        verify_frame(&claimed, Role::Dialer, FRAMED, &EXPORTER_A),
        Err(PeerAuthError::Signature(SignatureCheckError::InvalidSignature))
    ));
    // Claiming an Ed25519 key with an ML-DSA signature fails on its length.
    let claimed = with_key(&honest, FRAMED.len(), ed25519(4).key());
    assert!(matches!(
        verify_frame(&claimed, Role::Dialer, FRAMED, &EXPORTER_A),
        Err(PeerAuthError::Signature(SignatureCheckError::InvalidSignature))
    ));
}

#[test]
fn malformed_frames_are_refused() {
    let frame = encode_frame(&ml_dsa(1), Role::Dialer, FRAMED, &EXPORTER_A).unwrap();
    let verify = |f: &[u8]| verify_frame(f, Role::Dialer, FRAMED, &EXPORTER_A);

    let mut unknown = frame.clone();
    unknown[0] ^= 1;
    assert!(matches!(verify(&unknown), Err(PeerAuthError::UnknownFormat)));

    for cut in [0, 10, 20, frame.len() - 1] {
        assert!(
            matches!(verify(&frame[..cut]), Err(PeerAuthError::Malformed(_))),
            "cut at {cut}"
        );
    }

    let mut trailing = frame.clone();
    trailing.push(0);
    assert!(matches!(verify(&trailing), Err(PeerAuthError::Malformed(_))));

    let head = 16 + 2 + FRAMED.len();
    let mut huge = frame.clone();
    huge[head..head + 4].copy_from_slice(&(MAX_KEY_LEN as u32 + 1).to_be_bytes());
    assert!(matches!(verify(&huge), Err(PeerAuthError::Malformed(_))));
}

// ---- endpoints ----------------------------------------------------------

/// A production-provider endpoint (hybrid key exchange) with the fixture
/// routing key `routing`, on one loopback socket, with no relay and no
/// address lookup.
async fn direct(routing: u8, alpns: &[&[u8]]) -> iroh::Endpoint {
    iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .crypto_provider(super::super::iroh::transport_crypto_provider())
        .secret_key(SecretKey::from_bytes(&[routing; 32]))
        .relay_mode(iroh::RelayMode::Disabled)
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .clear_address_lookup()
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .alpns(alpns.iter().map(|a| a.to_vec()).collect())
        .bind()
        .await
        .unwrap()
}

/// An endpoint as deployed peers before this change build it: the N0
/// preset's ring provider, speaking only the legacy ALPN.
async fn old_direct(routing: u8) -> iroh::Endpoint {
    iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(SecretKey::from_bytes(&[routing; 32]))
        .relay_mode(iroh::RelayMode::Disabled)
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .clear_address_lookup()
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .alpns(vec![LEGACY.to_vec()])
        .bind()
        .await
        .unwrap()
}

fn addr_of(ep: &iroh::Endpoint) -> EndpointAddr {
    EndpointAddr::from_parts(ep.id(), ep.bound_sockets().into_iter().map(TransportAddr::Ip))
}

async fn accept(ep: &iroh::Endpoint) -> iroh::endpoint::Connection {
    let incoming = tokio::time::timeout(DEADLINE, ep.accept())
        .await
        .expect("accept within the deadline")
        .expect("endpoint open");
    incoming.await.expect("handshake completes on the listener")
}

/// Dial `listener` as `dialer_principal` expecting `expected`, while the
/// listener authenticates as `listener_principal`. Returns both results.
async fn exchange(
    dialer: &iroh::Endpoint,
    dialer_principal: LocalPrincipal,
    listener: &iroh::Endpoint,
    listener_principal: LocalPrincipal,
    addr: EndpointAddr,
    alpns: Alpns<'static>,
    expected: Option<Principal>,
) -> (
    anyhow::Result<(iroh::endpoint::Connection, Authenticated)>,
    Result<Authenticated, PeerAuthError>,
) {
    let accepting = listener.clone();
    let accepted = tokio::spawn(async move {
        let conn = accept(&accepting).await;
        let result = authenticate(&conn, &listener_principal, Role::Listener, BOTH, None).await;
        (conn, result)
    });
    let dialled = tokio::time::timeout(
        DEADLINE,
        dial(dialer, addr, &dialer_principal, alpns, expected),
    )
    .await
    .expect("dial within the deadline");
    let (_conn, accepted) = tokio::time::timeout(DEADLINE, accepted)
        .await
        .expect("listener finishes within the deadline")
        .unwrap();
    (dialled, accepted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_authenticate_each_others_principal_directly() {
    // ML-DSA-44 to ML-DSA-44, then an ML-DSA-44 dialer to an Ed25519 author.
    for (n, listener_principal) in [(0u8, ml_dsa(21)), (1, ed25519(22))] {
        let dialer = direct(31 + 2 * n, &[FRAMED]).await;
        let listener = direct(32 + 2 * n, &[FRAMED, LEGACY]).await;
        let dialer_principal = ml_dsa(20);
        let (want_dialer, want_listener) = (dialer_principal.principal(), listener_principal.principal());
        let (dialled, accepted) = exchange(
            &dialer,
            dialer_principal,
            &listener,
            listener_principal,
            addr_of(&listener),
            BOTH,
            Some(want_listener),
        )
        .await;
        let (conn, dialled) = dialled.expect("the dialer authenticates the listener");
        let accepted = accepted.expect("the listener authenticates the dialer");
        assert_eq!(dialled.principal, want_listener);
        assert_eq!(accepted.principal, want_dialer);
        assert!(matches!(dialled.evidence, Evidence::Frame { .. }));
        assert!(matches!(accepted.evidence, Evidence::Frame { .. }));
        // The locator stays the TLS-authenticated routing key, beside the principal.
        assert_eq!(dialled.locator, listener.id());
        assert_eq!(accepted.locator, dialer.id());
        assert_ne!(dialled.locator.as_bytes(), &dialled.principal.raw);
        assert_eq!(dialled.alpn, FRAMED);
        // The connection still carries application streams afterwards.
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(b"sync").await.unwrap();
        conn.close(0u32.into(), b"done");
        dialer.close().await;
        listener.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_authenticate_each_other_through_a_relay() {
    let (relay_map, relay_url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    // Relay-only endpoints: no IP transport, so the relay is the only path.
    let relayed = |routing: u8, alpns: Vec<Vec<u8>>| {
        let relay_map = relay_map.clone();
        async move {
            iroh::Endpoint::builder(iroh::endpoint::presets::N0)
                .crypto_provider(super::super::iroh::transport_crypto_provider())
                .secret_key(SecretKey::from_bytes(&[routing; 32]))
                .relay_mode(iroh::RelayMode::Custom(relay_map))
                .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
                .clear_address_lookup()
                .clear_ip_transports()
                .alpns(alpns)
                .bind()
                .await
                .unwrap()
        }
    };
    let dialer = relayed(41, vec![FRAMED.to_vec()]).await;
    let listener = relayed(42, vec![FRAMED.to_vec(), LEGACY.to_vec()]).await;
    tokio::time::timeout(DEADLINE, listener.online())
        .await
        .expect("listener reaches its relay");
    let (dialer_principal, listener_principal) = (ml_dsa(23), ml_dsa(24));
    let (want_dialer, want_listener) = (dialer_principal.principal(), listener_principal.principal());
    let addr = EndpointAddr::new(listener.id()).with_relay_url(relay_url);
    let (dialled, accepted) = exchange(
        &dialer,
        dialer_principal,
        &listener,
        listener_principal,
        addr,
        BOTH,
        Some(want_listener),
    )
    .await;
    let (conn, dialled) = dialled.expect("the dialer authenticates the listener via the relay");
    let accepted = accepted.expect("the listener authenticates the dialer via the relay");
    assert_eq!(dialled.principal, want_listener);
    assert_eq!(accepted.principal, want_dialer);
    let selected: Vec<_> = conn.paths().iter().filter(|p| p.is_selected()).map(|p| p.is_ip()).collect();
    assert_eq!(selected, [false], "the selected path is the relay");
    conn.close(0u32.into(), b"done");
    dialer.close().await;
    listener.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_other_than_the_expected_principal_is_refused() {
    let dialer = direct(51, &[FRAMED]).await;
    let listener = direct(52, &[FRAMED, LEGACY]).await;
    // The dialer wants principal 26; whoever answers at this locator is 27.
    let expected = ml_dsa(26).principal();
    let (dialled, _accepted) = exchange(
        &dialer,
        ml_dsa(25),
        &listener,
        ml_dsa(27),
        addr_of(&listener),
        BOTH,
        Some(expected),
    )
    .await;
    let error = dialled.expect_err("the wrong principal is refused");
    match error.downcast_ref::<PeerAuthError>() {
        Some(PeerAuthError::UnexpectedPrincipal {
            expected: e,
            authenticated,
        }) => {
            assert_eq!(*e, expected);
            assert_eq!(*authenticated, ml_dsa(27).principal());
        }
        other => panic!("expected UnexpectedPrincipal, got {other:?} ({error})"),
    }
    dialer.close().await;
    listener.close().await;
}

/// A valid frame captured from one connection and replayed on another, for
/// the same claimed principal, is refused: the second session's exporter
/// differs, so the signature does not cover it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_replayed_on_another_connection_is_refused() {
    let listener = direct(61, &[FRAMED, LEGACY]).await;
    let victim = direct(62, &[FRAMED]).await;
    let attacker = direct(63, &[FRAMED]).await;
    let listener_principal = ml_dsa(29);

    let accepting = listener.clone();
    let accepted = tokio::spawn(async move {
        let first = accept(&accepting).await;
        let second = accept(&accepting).await;
        let result = authenticate(&second, &listener_principal, Role::Listener, BOTH, None).await;
        (first, second, result)
    });

    // Session A: the victim's honest frame, bound to A's exporter.
    let a = victim.connect(addr_of(&listener), FRAMED).await.unwrap();
    let captured = encode_frame(&ml_dsa(28), Role::Dialer, FRAMED, &exporter(&a).unwrap()).unwrap();
    assert!(
        verify_frame(&captured, Role::Dialer, FRAMED, &exporter(&a).unwrap()).is_ok(),
        "the captured frame is valid on its own session"
    );

    // Session B: the attacker presents it verbatim.
    let b = attacker.connect(addr_of(&listener), FRAMED).await.unwrap();
    assert_ne!(exporter(&a).unwrap(), exporter(&b).unwrap());
    let (mut send, _recv) = b.open_bi().await.unwrap();
    send.write_all(&captured).await.unwrap();
    send.finish().unwrap();

    let (_first, _second, result) = tokio::time::timeout(DEADLINE, accepted)
        .await
        .expect("listener finishes within the deadline")
        .unwrap();
    assert!(
        matches!(
            result,
            Err(PeerAuthError::Signature(SignatureCheckError::InvalidSignature))
        ),
        "got {result:?}"
    );
    a.close(0u32.into(), b"done");
    listener.close().await;
    victim.close().await;
    attacker.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_peer_is_met_on_tls_alone_in_both_directions() {
    // New dialer, old listener: the legacy ALPN is chosen.
    let new = direct(71, &[FRAMED, LEGACY]).await;
    let old = old_direct(72).await;
    let old_principal = ed25519_principal(old.id().as_bytes());
    for expected in [None, Some(old_principal)] {
        let accepting = old.clone();
        let accepted = tokio::spawn(async move { accept(&accepting).await });
        let (conn, authenticated) = tokio::time::timeout(
            DEADLINE,
            dial(&new, addr_of(&old), &ml_dsa(30), BOTH, expected),
        )
        .await
        .unwrap()
        .expect("an old peer is met on the legacy ALPN");
        let _held = accepted.await.unwrap();
        assert_eq!(authenticated.alpn, LEGACY);
        assert_eq!(authenticated.principal, old_principal);
        assert_eq!(authenticated.locator, old.id());
        assert!(matches!(
            authenticated.evidence,
            Evidence::LegacyTls { raw } if raw == *old.id().as_bytes()
        ));
        conn.close(0u32.into(), b"done");
    }

    // Old dialer, new listener: the listener sees the legacy ALPN.
    let accepting = new.clone();
    let principal = ml_dsa(31);
    let accepted = tokio::spawn(async move {
        let conn = accept(&accepting).await;
        authenticate(&conn, &principal, Role::Listener, BOTH, None).await
    });
    let conn = old.connect(addr_of(&new), LEGACY).await.unwrap();
    let authenticated = tokio::time::timeout(DEADLINE, accepted)
        .await
        .unwrap()
        .unwrap()
        .expect("the new listener meets an old dialer on TLS alone");
    assert_eq!(authenticated.principal, ed25519_principal(old.id().as_bytes()));
    assert!(matches!(authenticated.evidence, Evidence::LegacyTls { .. }));
    conn.close(0u32.into(), b"done");
    new.close().await;
    old.close().await;
}

/// A dial that requires a post-quantum principal never accepts the legacy
/// fallback: an old peer at that locator can only authenticate as its own
/// Ed25519 key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_post_quantum_principal_is_not_satisfied_by_the_legacy_fallback() {
    let new = direct(81, &[FRAMED, LEGACY]).await;
    let old = old_direct(82).await;
    let required = ml_dsa(32).principal();
    let accepting = old.clone();
    let accepted = tokio::spawn(async move { accept(&accepting).await });
    let result = tokio::time::timeout(
        DEADLINE,
        dial(&new, addr_of(&old), &ml_dsa(33), BOTH, Some(required)),
    )
    .await
    .unwrap();
    let _held = accepted.await.unwrap();
    let error = result.expect_err("the legacy fallback cannot stand in for a PQ principal");
    assert!(
        matches!(
            error.downcast_ref::<PeerAuthError>(),
            Some(PeerAuthError::UnexpectedPrincipal { .. })
        ),
        "got {error}"
    );
    new.close().await;
    old.close().await;
}
