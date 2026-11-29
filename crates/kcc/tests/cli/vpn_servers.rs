//! The VPN server status through the process-level CLI surface on the answers a real
//! router gives.

use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, model::Profile};
use serde_json::{Value, json};

use super::support::{Env, TestResult, router};

/// The real-shape `show rc sstp-server` fixture.
const SSTP: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-sstp-server.json");

/// Todo 22: `--json vpn-server status` keeps every previous key and gains the new ones.
///
/// New: `configured`, `lcp` and `config` per server, `wireguard_configured` and
/// `ipsec_configured`; a secret planted in the SSTP node reaches neither stdout nor stderr.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_keeps_its_keys_gains_the_new_ones_and_prints_no_planted_secret() -> TestResult {
    let secret = ["PLANTED", "PW"].join("-");
    let mut node = serde_json::from_str::<Value>(SSTP)?
        .get("sstp-server")
        .cloned()
        .ok_or("sstp node")?;
    if let Some(range) = node
        .pointer_mut("/pool-range")
        .and_then(Value::as_object_mut)
    {
        drop(range.insert("password".to_owned(), json!(secret)));
    }
    let (address, handle) = FakeRouter::builder(Profile::default())
        .rc_fixture("/sstp-server", node)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;

    let run = env.kcc(&["--json", "vpn-server", "status"])?;
    handle.shutdown().await?;

    assert_eq!(run.code, 0_i32, "{run:?}");
    let document: Value = serde_json::from_str(&run.stdout)?;
    for key in [
        "/vpn",
        "/sstp",
        "/openconnect",
        "/wireguard_interfaces",
        "/ipsec_virtual_ip",
        "/services",
        "/sstp/interface",
        "/sstp/pool-range",
        "/sstp/dns-servers",
        "/sstp/mtu",
        "/sstp/mru",
        "/sstp/multi-login",
    ] {
        assert!(document.pointer(key).is_some(), "{key} kept: {document}");
    }
    assert_eq!(document.pointer("/sstp/configured"), Some(&json!(true)));
    assert_eq!(document.pointer("/vpn/configured"), Some(&json!(false)));
    assert_eq!(document.pointer("/sstp/lcp/echo/count"), Some(&json!(3_u8)));
    assert_eq!(
        document.pointer("/sstp/config/pool-size"),
        Some(&json!("10"))
    );
    assert_eq!(
        document.pointer("/sstp/config/users/1/name"),
        Some(&json!("user-2"))
    );
    assert_eq!(
        document.pointer("/wireguard_configured"),
        Some(&json!(false))
    );
    assert_eq!(document.pointer("/ipsec_configured"), Some(&json!(false)));
    assert!(!run.stdout.contains(&secret), "stdout");
    assert!(!run.stderr.contains(&secret), "stderr");
    Ok(())
}

/// Todo 22: `--json vpn-server status` lists a user whose name looks like a secret name.
///
/// The name is a key of the router's `users` map and must reach the document with the
/// user's plain members; a `password` inside the entry reaches neither stdout nor stderr.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn users_with_secret_looking_names_are_listed() -> TestResult {
    let secret = ["PLANTED", "MEMBER"].join("-");
    let names = [
        "secretary",
        "bob-key",
        "upskill",
        "pin",
        "token",
        "key",
        "community",
    ];
    let mut node = serde_json::from_str::<Value>(SSTP)?
        .get("sstp-server")
        .cloned()
        .ok_or("sstp node")?;
    if let Some(users) = node
        .pointer_mut("/config/users")
        .and_then(Value::as_object_mut)
    {
        for name in names {
            drop(users.insert(
                name.to_owned(),
                json!({"access": true, "address": "198.51.100.20", "password": secret}),
            ));
        }
    }
    let (address, handle) = FakeRouter::builder(Profile::default())
        .rc_fixture("/sstp-server", node)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;

    let run = env.kcc(&["--json", "vpn-server", "status"])?;
    handle.shutdown().await?;

    assert_eq!(run.code, 0_i32, "{run:?}");
    let document: Value = serde_json::from_str(&run.stdout)?;
    let rows = document
        .pointer("/sstp/config/users")
        .and_then(Value::as_array)
        .ok_or("users")?;
    for name in names {
        assert!(
            rows.contains(&json!({"name": name, "access": true, "address": "198.51.100.20"})),
            "{name} listed: {rows:?}"
        );
    }
    assert!(!run.stdout.contains(&secret), "stdout");
    assert!(!run.stderr.contains(&secret), "stderr");
    Ok(())
}
