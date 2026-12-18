//! The key exchange `kcc serve` negotiates on its TLS listeners, read from the client side
//! of real handshakes with clients that offer one group only.

extern crate alloc;

use alloc::sync::Arc;
use core::time::Duration;
use std::net::TcpStream;

use kcc_rci::crypto;
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore,
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::ServerName,
};

use crate::{TestResult, fixture::Fixture};

/// Longest wait for one handshake.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The group negotiated with the listener on `port` by a client that offers `offered` only.
fn negotiated(
    fixture: &Fixture,
    port: u16,
    offered: &'static dyn SupportedKxGroup,
) -> TestResult<NamedGroup> {
    let mut roots = RootCertStore::empty();
    roots.add(fixture.server_certificate().clone())?;
    let provider = CryptoProvider {
        kx_groups: vec![offered],
        ..crypto::provider()
    };
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut connection =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost")?)?;
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    while connection.is_handshaking() {
        let _io = connection.complete_io(&mut stream)?;
    }
    connection
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name)
        .ok_or_else(|| "the handshake negotiated no key-exchange group".into())
}

/// The Web UI and MCP listener (main) and the dedicated MCP listener take the hybrid
/// group from a client that offers it and X25519 from a client that does not.
#[test]
fn the_tls_listeners_negotiate_the_hybrid_group_and_fall_back_to_x25519() -> TestResult {
    let fixture = Fixture::new()?;
    let ([main, dedicated], mut server) =
        fixture.serve("[mcp.dedicated]\nenabled = true\nport = DEDICATED\n")?;
    let _line = server.until(&format!("listening on 127.0.0.1:{dedicated}"))?;
    for (listener, port) in [("main", main), ("dedicated", dedicated)] {
        assert_eq!(
            negotiated(&fixture, port, aws_lc_rs::kx_group::X25519MLKEM768)?,
            NamedGroup::X25519MLKEM768,
            "the {listener} listener, client offering the hybrid group"
        );
        assert_eq!(
            negotiated(&fixture, port, aws_lc_rs::kx_group::X25519)?,
            NamedGroup::X25519,
            "the {listener} listener, client offering X25519 only"
        );
    }
    Ok(())
}
