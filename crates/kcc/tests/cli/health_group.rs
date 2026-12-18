//! `kcc healthcheck` offers the post-quantum hybrid key exchange: against a server that
//! speaks only that group, over TLS, it succeeds.

extern crate alloc;

use alloc::sync::Arc;
use core::{error::Error, time::Duration};
use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    thread,
};

use kcc_rci::crypto;
use rcgen::{CertificateParams, KeyPair};
use rustls::{
    NamedGroup, ServerConfig, ServerConnection, StreamOwned,
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};

use super::support::{Env, TestResult};

/// Longest wait for the healthcheck's request on an accepted connection.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Accepts one connection, completes the handshake, answers `200` and reports the group.
fn serve_once(
    listener: &TcpListener,
    config: Arc<ServerConfig>,
) -> Result<NamedGroup, Box<dyn Error + Send + Sync>> {
    let (stream, _peer) = listener.accept()?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut tls = StreamOwned::new(ServerConnection::new(config)?, stream);
    let mut request = [0_u8; 1024];
    let _read = tls.read(&mut request)?;
    let group = tls
        .conn
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name)
        .ok_or("the handshake negotiated no key-exchange group")?;
    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    tls.conn.send_close_notify();
    tls.flush()?;
    Ok(group)
}

#[test]
fn healthcheck_negotiates_the_hybrid_group_with_a_server_that_requires_it() -> TestResult {
    let env = Env::new("")?;
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    let cert_file = env.write("server-cert.pem", &cert.pem())?;
    let key_file = env.write("server-key.pem", &key.serialize_pem())?;

    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..crypto::provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let serving = thread::spawn(move || serve_once(&listener, Arc::new(config)));

    env.write_config(&format!(
        "[server]\nlisten_addr = \"127.0.0.1\"\nlisten_port = {}\ntls_cert_path = {:?}\ntls_key_path = {:?}\n",
        address.port(),
        cert_file.display().to_string(),
        key_file.display().to_string(),
    ))?;
    let run = env.kcc(&["healthcheck"])?;
    // Frees the accept when the healthcheck never connected.
    drop(TcpStream::connect(address));
    let served = serving
        .join()
        .map_err(|_panic| "the server thread panicked")?;

    assert_eq!(run.code, 0_i32, "{run:?}");
    assert_eq!(
        served.map_err(|error| error.to_string()),
        Ok(NamedGroup::X25519MLKEM768)
    );
    Ok(())
}
