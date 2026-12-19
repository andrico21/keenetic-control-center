//! Config-file routers authenticate with the scheme their `auth` key selects, and stored
//! profiles keep their on-disk form.

use core::{error::Error, net::SocketAddr, sync::atomic::Ordering};
use std::{fs, path::Path};

use kcc_app::{
    persist::StateStore,
    registry::{RegistryError, RouterRegistry, RoutersDocument},
    settings::{Config, OutboundConfig},
};
use kcc_rci::{AuthError, RciError, RciPath};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD,
    auth_fixture::{self, Counts, Ndw4Header, Options as Fixture, Protocol},
};
use serde_json::json;
use tempfile::TempDir;

/// A `routers.json` exactly as the registry wrote it before profiles carried an auth mode.
const STORED_ROUTERS: &str = r#"{
  "routers": [
    {
      "id": "lab",
      "login": "admin",
      "password_file": "/var/lib/kcc/credentials/lab.sealed",
      "read_login": null,
      "read_password_file": null,
      "tags": [],
      "test_device": false,
      "tls": "verify",
      "url": "http://203.0.113.10/"
    },
    {
      "id": "office",
      "login": "admin",
      "password_file": "/etc/kcc/office.pw",
      "read_login": "monitor",
      "read_password_file": "/etc/kcc/office-read.pw",
      "tags": [
        "branch"
      ],
      "test_device": true,
      "tls": {
        "pin_sha256": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
      },
      "url": "https://198.51.100.7/"
    }
  ],
  "schema": 1
}
"#;

/// Builds a registry holding one config-defined router whose entry ends with `auth_lines`.
fn registry(
    directory: &Path,
    address: SocketAddr,
    auth_lines: &str,
) -> Result<RouterRegistry, Box<dyn Error>> {
    let config = Config::from_toml_str(&format!(
        "[outbound]\nallow_loopback = true\n\n[[routers]]\nname = \"router\"\nurl = \"http://{address}\"\n{auth_lines}"
    ))?;
    Ok(RouterRegistry::new(
        StateStore::open(&directory.join("state"))?,
        &config.routers,
        &config.outbound,
    )?)
}

/// Writes the fixture password and returns the `[[routers]]` lines of a password profile.
fn password_lines(directory: &Path, auth: &str) -> Result<String, Box<dyn Error>> {
    let path = kcc_testkit::write_secret_file(directory, "password", DEFAULT_PASSWORD)?;
    Ok(format!(
        "login = \"{DEFAULT_LOGIN}\"\npassword_file = {:?}\nauth = \"{auth}\"\n",
        path.display().to_string()
    ))
}

/// Sends one read through the registry's shared client for the config router.
// NOT cancel-safe: the first request may run a login exchange against the fixture.
async fn read_once(registry: &RouterRegistry) -> Result<(), Box<dyn Error>> {
    let path = RciPath::from_segments(["show", "version"])?;
    drop(registry.client("router").await?.get(&path, &()).await?);
    Ok(())
}

/// Number of fixture requests counted by `counter`.
fn count(counts: &Counts, counter: fn(&Counts) -> &core::sync::atomic::AtomicUsize) -> usize {
    counter(counts).load(Ordering::SeqCst)
}

/// `auth = "token"` with `token_file` sends the token header and never logs in.
// NOT cancel-safe: owns the fixture through one resource request.
#[tokio::test]
async fn token_profile_sends_the_token_header() -> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let mut fixture = Fixture::default();
    fixture.protocol = Protocol::Token;
    let (address, handle, counts) = auth_fixture::spawn(fixture).await?;
    let token = kcc_testkit::write_secret_file(
        directory.path(),
        "token",
        &format!("{}\n", ["fixture", "token"].join("-")),
    )?;
    let lines = format!(
        "auth = \"token\"\ntoken_file = {:?}\n",
        token.display().to_string()
    );

    read_once(&registry(directory.path(), address, &lines)?).await?;

    assert_eq!(
        count(&counts, |seen| &seen.token_requests),
        1,
        "token requests"
    );
    assert_eq!(count(&counts, |seen| &seen.auth_get), 0, "auth probes");
    handle.shutdown().await?;
    Ok(())
}

/// `auth = "digest"` signs the request with HTTP Digest instead of a cookie login.
// NOT cancel-safe: owns the fixture through one resource request.
#[tokio::test]
async fn digest_profile_signs_with_digest() -> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let mut fixture = Fixture::default();
    fixture.protocol = Protocol::DigestSha256;
    let (address, handle, counts) = auth_fixture::spawn(fixture).await?;
    let lines = password_lines(directory.path(), "digest")?;

    read_once(&registry(directory.path(), address, &lines)?).await?;

    assert_eq!(
        count(&counts, |seen| &seen.digest_requests),
        1,
        "digest requests"
    );
    assert_eq!(count(&counts, |seen| &seen.auth_get), 0, "auth probes");
    handle.shutdown().await?;
    Ok(())
}

/// `auth = "ndw2"` logs in with ndw2 although the router also advertises ndw4.
// NOT cancel-safe: owns the fixture through a login and one resource request.
#[tokio::test]
async fn ndw2_profile_skips_advertised_ndw4() -> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let (address, handle, counts) = auth_fixture::spawn(Fixture::default()).await?;
    let lines = password_lines(directory.path(), "ndw2")?;

    read_once(&registry(directory.path(), address, &lines)?).await?;

    assert_eq!(count(&counts, |seen| &seen.ndw2_posts), 1, "ndw2 logins");
    assert_eq!(count(&counts, |seen| &seen.phase_two), 0, "ndw4 phases");
    handle.shutdown().await?;
    Ok(())
}

/// A KeeneticOS 5.2.2 router offers ndw2 and an ndw4 without a realm: `auth = "auto"` and
/// `auth = "ndw4"` run the ndw4 exchange, and `auth = "ndw2"` signs in with ndw2.
// NOT cancel-safe: owns one fixture per mode through a login and one resource request.
#[tokio::test]
async fn a_52_router_signs_in_under_every_password_mode() -> Result<(), Box<dyn Error>> {
    for (auth, ndw2_logins, ndw4_logins) in [("auto", 0, 1), ("ndw2", 1, 0), ("ndw4", 0, 1)] {
        let directory = TempDir::new()?;
        let mut fixture = Fixture::default();
        fixture.ndw4_header = Ndw4Header::Keenetic52;
        let (address, handle, counts) = auth_fixture::spawn(fixture).await?;
        let lines = password_lines(directory.path(), auth)?;

        read_once(&registry(directory.path(), address, &lines)?).await?;

        assert_eq!(
            count(&counts, |seen| &seen.ndw2_posts),
            ndw2_logins,
            "{auth}"
        );
        assert_eq!(
            count(&counts, |seen| &seen.phase_three),
            ndw4_logins,
            "{auth}"
        );
        handle.shutdown().await?;
    }
    Ok(())
}

/// A-14: `[outbound] argon2_max_iterations` reaches the sign-in: at the default a router
/// asking for 17 iterations is refused before any proof, and with 17 configured it signs in.
// NOT cancel-safe: owns one fixture per setting through a login.
#[tokio::test]
async fn argon2_iteration_cap_comes_from_the_config() -> Result<(), Box<dyn Error>> {
    for (setting, accepted) in [("", false), ("argon2_max_iterations = 17\n", true)] {
        let directory = TempDir::new()?;
        let mut fixture = Fixture::default();
        fixture.iterations = json!(17_u32);
        let (address, handle, counts) = auth_fixture::spawn(fixture).await?;
        let lines = password_lines(directory.path(), "ndw4")?;
        let config = Config::from_toml_str(&format!(
            "[outbound]\nallow_loopback = true\n{setting}\n[[routers]]\nname = \"router\"\nurl = \"http://{address}\"\n{lines}"
        ))?;
        let registry = RouterRegistry::new(
            StateStore::open(&directory.path().join("state"))?,
            &config.routers,
            &config.outbound,
        )?;

        let result = read_once(&registry).await;

        if accepted {
            assert!(result.is_ok(), "{setting:?}: {result:?}");
            assert_eq!(count(&counts, |seen| &seen.phase_three), 1, "logins");
        } else {
            let refused = result.as_ref().err().and_then(|error| {
                error
                    .downcast_ref::<RegistryError>()
                    .map(|found| {
                        matches!(
                            found,
                            RegistryError::Rci(RciError::Auth(AuthError::CostTooHigh))
                        )
                    })
                    .or_else(|| {
                        error
                            .downcast_ref::<RciError>()
                            .map(|rci| matches!(rci, RciError::Auth(AuthError::CostTooHigh)))
                    })
            });
            assert_eq!(refused, Some(true), "{result:?}");
            assert_eq!(count(&counts, |seen| &seen.phase_two), 0, "proofs");
        }
        handle.shutdown().await?;
    }
    Ok(())
}

/// A stored `routers.json` loads into the registry and is written back byte for byte.
#[test]
fn stored_routers_round_trip_byte_identical() -> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let state = directory.path().join("state");
    let store = StateStore::open(&state)?;
    fs::write(state.join("routers.json"), STORED_ROUTERS)?;
    let registry = RouterRegistry::new(store.clone(), &[], &OutboundConfig::default())?;
    assert_eq!(registry.list()?.len(), 2, "loaded profiles");

    store.update::<RoutersDocument, _, _>(|_document| ())?;

    assert_eq!(
        fs::read_to_string(state.join("routers.json"))?,
        STORED_ROUTERS
    );
    Ok(())
}

/// A stored token file under a password auth mode is refused, naming `token_file`.
#[test]
fn token_file_with_ndw4_names_the_field() -> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let state = directory.path().join("state");
    let store = StateStore::open(&state)?;
    let stored = STORED_ROUTERS.replace(
        "\"password_file\": \"/var/lib/kcc/credentials/lab.sealed\",",
        "\"auth\": \"ndw4\",\n      \"token_file\": \"/etc/kcc/lab.token\",",
    );
    fs::write(state.join("routers.json"), stored)?;

    let result = RouterRegistry::new(store, &[], &OutboundConfig::default());

    let reason = match result {
        Err(RegistryError::InvalidProfile { reason }) => reason,
        Err(other) => return Err(format!("unexpected error: {other}").into()),
        Ok(_registry) => return Err("token_file with auth = ndw4 was accepted".into()),
    };
    assert!(reason.starts_with("token_file"), "reason: {reason}");
    Ok(())
}

/// With an ndw4 header that names no endpoint, `auth = "auto"` passes over to ndw2 and signs in,
/// while `auth = "ndw4"` is refused without a single ndw2 password POST.
// NOT cancel-safe: owns one fixture per mode through a login attempt.
#[tokio::test]
async fn an_ndw4_profile_never_falls_back_to_ndw2() -> Result<(), Box<dyn Error>> {
    for (auth, ndw2_logins, signs_in) in [("auto", 1, true), ("ndw4", 0, false), ("ndw2", 1, true)]
    {
        let directory = TempDir::new()?;
        let mut fixture = Fixture::default();
        fixture.ndw4_header = Ndw4Header::Unusable;
        let (address, handle, counts) = auth_fixture::spawn(fixture).await?;
        let lines = password_lines(directory.path(), auth)?;

        let result = read_once(&registry(directory.path(), address, &lines)?).await;

        assert_eq!(result.is_ok(), signs_in, "{auth}: {result:?}");
        assert_eq!(
            count(&counts, |seen| &seen.ndw2_posts),
            ndw2_logins,
            "{auth}"
        );
        handle.shutdown().await?;
    }
    Ok(())
}
