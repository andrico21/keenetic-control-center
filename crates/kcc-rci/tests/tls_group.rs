//! The provider kcc installs negotiates the post-quantum hybrid group with a peer that offers
//! it and a classical group with a peer that does not.

#![expect(
    clippy::missing_errors_doc,
    reason = "test functions propagate fixture errors"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test assertions report regressions"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "test assertions report regressions"
)]
#![expect(
    clippy::tests_outside_test_module,
    reason = "this file is an integration-test crate"
)]

extern crate alloc;

use alloc::sync::Arc;
use core::error::Error;
use std::io;

use kcc_rci::crypto;
use rustls::{
    ClientConfig, NamedGroup, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// The group a client built from the process default provider negotiates over loopback with
/// a server that supports only `server_groups`.
async fn negotiated(server_groups: Vec<&'static dyn SupportedKxGroup>) -> TestResult<NamedGroup> {
    crypto::install_default()?;
    let installed = CryptoProvider::get_default().ok_or("no process default provider")?;
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(["router.test".to_owned()])?;
    let server_provider = CryptoProvider {
        kx_groups: server_groups,
        ..aws_lc_rs::default_provider()
    };
    let server = ServerConfig::builder_with_provider(Arc::new(server_provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )?;
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone())?;
    let client = ClientConfig::builder_with_provider(Arc::clone(installed))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let serving = tokio::spawn(async move {
        let (stream, _peer) = listener.accept().await?;
        drop(acceptor.accept(stream).await?);
        Ok::<(), io::Error>(())
    });
    let stream = TcpStream::connect(address).await?;
    let tls = TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("router.test")?, stream)
        .await?;
    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name)
        .ok_or("the handshake negotiated no key-exchange group")?;
    serving.await??;
    Ok(group)
}

#[tokio::test]
async fn a_server_that_offers_the_hybrid_group_gets_it() -> TestResult {
    let group = negotiated(vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
    ])
    .await?;
    assert_eq!(group, NamedGroup::X25519MLKEM768);
    Ok(())
}

#[tokio::test]
async fn a_server_with_only_x25519_gets_x25519() -> TestResult {
    let group = negotiated(vec![aws_lc_rs::kx_group::X25519]).await?;
    assert_eq!(group, NamedGroup::X25519);
    Ok(())
}

#[tokio::test]
async fn a_server_with_only_secp256r1_gets_secp256r1() -> TestResult {
    let group = negotiated(vec![aws_lc_rs::kx_group::SECP256R1]).await?;
    assert_eq!(group, NamedGroup::secp256r1);
    Ok(())
}

#[tokio::test]
async fn a_server_with_only_secp384r1_gets_secp384r1() -> TestResult {
    let group = negotiated(vec![aws_lc_rs::kx_group::SECP384R1]).await?;
    assert_eq!(group, NamedGroup::secp384r1);
    Ok(())
}

#[test]
fn the_process_default_offers_the_hybrid_group_first() -> TestResult {
    crypto::install_default()?;
    let installed = CryptoProvider::get_default().ok_or("no process default provider")?;
    assert_eq!(
        installed.kx_groups.first().map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    Ok(())
}
