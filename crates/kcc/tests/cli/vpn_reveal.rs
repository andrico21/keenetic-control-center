//! WireGuard private and preshared keys on the CLI (todo 40): printed to a principal holding
//! `RevealSecrets` on the router, `<redacted>` or `Set` for any other.

use core::hash::{BuildHasher as _, Hasher as _};
use std::hash::RandomState;

use kcc_app::permissions::Permission;
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, model::Profile};
use serde_json::{Value, json};

use super::{
    permission_gates::add_role,
    support::{Env, Run, TestResult, router},
};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// A WireGuard-shaped key: 43 random Base64 characters and the padding.
fn random_key() -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut key: String = (0_u8..43)
        .filter_map(|round| {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u8(round);
            let [byte, ..] = hasher.finish().to_le_bytes();
            ALPHABET.chars().nth(usize::from(byte & 0x3f))
        })
        .collect();
    key.push('=');
    key
}

/// The keys planted in `Wireguard0` and the one planted in `Wireguard1`.
struct Planted {
    /// The private key of `Wireguard0`.
    private: String,
    /// The preshared key of its peer.
    preshared: String,
    /// The public key of its peer.
    peer: String,
    /// The private key of `Wireguard1`, which no command about `Wireguard0` prints.
    elsewhere: String,
}

impl Planted {
    /// Fresh random keys.
    fn new() -> Self {
        Self {
            private: random_key(),
            preshared: random_key(),
            peer: random_key(),
            elsewhere: random_key(),
        }
    }

    /// The private and preshared keys.
    fn secrets(&self) -> [&str; 3] {
        [&self.private, &self.preshared, &self.elsewhere]
    }

    /// A fake router answering the real shapes with the keys planted; `twice` lists the
    /// peer of `Wireguard0` a second time with that preshared key.
    fn router(&self, twice: Option<&str>) -> TestResult<FakeRouter> {
        let mut shown: Value = serde_json::from_str(INTERFACES)?;
        let whole: Value = serde_json::from_str(RC_INTERFACES)?;
        let mut configured = whole.get("interface").cloned().ok_or("interface node")?;
        for (answer, member) in [(&mut shown, "public-key"), (&mut configured, "key")] {
            let peer = answer
                .pointer_mut("/Wireguard0/wireguard/peer/0")
                .and_then(Value::as_object_mut)
                .ok_or("a peer")?;
            drop(peer.insert(member.to_owned(), json!(self.peer)));
        }
        for (pointer, key) in [
            ("/Wireguard0/wireguard", &self.private),
            ("/Wireguard1/wireguard", &self.elsewhere),
        ] {
            for answer in [&mut shown, &mut configured] {
                let members = answer
                    .pointer_mut(pointer)
                    .and_then(Value::as_object_mut)
                    .ok_or("a tunnel")?;
                drop(members.insert("private-key".to_owned(), json!(key)));
                drop(members.insert("psk".to_owned(), json!(key)));
            }
        }
        let peer = configured
            .pointer_mut("/Wireguard0/wireguard/peer/0")
            .and_then(Value::as_object_mut)
            .ok_or("a configured peer")?;
        drop(peer.insert("preshared-key".to_owned(), json!(self.preshared)));
        if let Some(again) = twice {
            let rows = configured
                .pointer_mut("/Wireguard0/wireguard/peer")
                .and_then(Value::as_array_mut)
                .ok_or("the peer rows")?;
            let mut second = rows.first().cloned().ok_or("a first row")?;
            if let Some(row) = second.as_object_mut() {
                drop(row.insert("preshared-key".to_owned(), json!(again)));
            }
            rows.push(second);
        }
        Ok(FakeRouter::builder(Profile::default())
            .show_fixture("interface", shown)
            .rc_fixture("/interface", configured)
            .build()?)
    }
}

/// What a command printed, by name.
struct Printed {
    /// `vpn list`.
    vpn: Run,
    /// `vpn list` with `--json`.
    vpn_json: Run,
    /// `interfaces list` with `--json`.
    list_json: Run,
    /// `interfaces show Wireguard0`.
    show: Run,
    /// `interfaces show Wireguard0` with `--json`.
    show_json: Run,
}

impl Printed {
    /// Every run.
    const fn all(&self) -> [&Run; 5] {
        [
            &self.vpn,
            &self.vpn_json,
            &self.list_json,
            &self.show,
            &self.show_json,
        ]
    }
}

/// Runs the commands that print WireGuard keys against `fake` as the principal `role`
/// (`None`: the default administrator).
async fn printed(fake: FakeRouter, role: Option<(&str, &[Permission])>) -> TestResult<Printed> {
    let (address, handle) = fake.serve(([127, 0, 0, 1], 0).into()).await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    let header = match role {
        Some((name, permissions)) => {
            add_role(&env, name, permissions)?;
            format!("[cli]\nrole = {name:?}\n")
        }
        None => String::new(),
    };
    env.write_config(&format!("{header}{}", router("lab-1", address, &password)))?;
    let runs = Printed {
        vpn: env.kcc(&["vpn", "list"])?,
        vpn_json: env.kcc(&["--json", "vpn", "list"])?,
        list_json: env.kcc(&["--json", "interfaces", "list"])?,
        show: env.kcc(&["interfaces", "show", "Wireguard0"])?,
        show_json: env.kcc(&["--json", "interfaces", "show", "Wireguard0"])?,
    };
    handle.shutdown().await?;
    Ok(runs)
}

/// `key` as one segment of a JSON pointer.
fn segment(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The JSON of `run`.
fn document(run: &Run) -> TestResult<Value> {
    assert_eq!(run.code, 0_i32, "{run:?}");
    Ok(serde_json::from_str(&run.stdout)?)
}

/// The connection `id` of the `vpn list` document.
fn tunnel<'list>(list: &'list Value, id: &str) -> TestResult<&'list Value> {
    list.as_array()
        .into_iter()
        .flatten()
        .find(|client| client.get("id") == Some(&json!(id)))
        .ok_or_else(|| format!("no {id}").into())
}

/// Todo 40: a role without `RevealSecrets` prints no private or preshared key.
///
/// A reader and a role that may also write and save run the VPN list and the interface reads
/// as text and with `--json`: neither stream carries a planted key, `vpn list` keeps the
/// presence markers and `interfaces` reads `<redacted>` for the private key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roles_without_reveal_secrets_print_no_key() -> TestResult {
    for (name, permissions) in [
        ("reader", &[Permission::Read][..]),
        (
            "changer",
            &[Permission::Read, Permission::Write, Permission::Save],
        ),
    ] {
        let planted = Planted::new();
        let runs = printed(planted.router(None)?, Some((name, permissions))).await?;
        for run in runs.all() {
            assert_eq!(run.code, 0_i32, "{name}: {run:?}");
            for secret in planted.secrets() {
                assert!(!run.stdout.contains(secret), "{name}: stdout");
                assert!(!run.stderr.contains(secret), "{name}: stderr");
            }
        }
        let list = document(&runs.vpn_json)?;
        let wireguard = tunnel(&list, "Wireguard0")?;
        assert_eq!(
            wireguard.pointer("/wireguard/private-key"),
            Some(&json!({"present": true})),
            "{name}: {wireguard}"
        );
        let shown = document(&runs.show_json)?;
        assert_eq!(
            shown.pointer("/wireguard/private-key"),
            Some(&json!("<redacted>")),
            "{name}: {shown}"
        );
    }
    Ok(())
}

/// Todo 40: the default administrator prints the keys exactly where designed.
///
/// `vpn list` and `interfaces show` print the private key and the peer's preshared key, as
/// text and with `--json`, in place of the markers; another secret-named member stays
/// `<redacted>`, and no command about `Wireguard0` prints the key of `Wireguard1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_administrator_prints_the_keys_where_designed() -> TestResult {
    let planted = Planted::new();
    let runs = printed(planted.router(None)?, None).await?;

    for run in [&runs.vpn, &runs.vpn_json, &runs.show, &runs.show_json] {
        for key in [&planted.private, &planted.preshared] {
            assert!(run.stdout.contains(key.as_str()), "stdout: {}", run.stdout);
        }
        assert!(!run.stderr.contains(&planted.private), "stderr");
    }
    let list = document(&runs.vpn_json)?;
    let wireguard = tunnel(&list, "Wireguard0")?;
    assert_eq!(
        wireguard.pointer("/wireguard/private-key"),
        Some(&json!(planted.private)),
        "{wireguard}"
    );
    assert_eq!(
        wireguard.pointer(&format!(
            "/wireguard/peers/{}/preshared-key",
            segment(&planted.peer)
        )),
        Some(&json!(planted.preshared)),
        "{wireguard}"
    );
    for run in [&runs.list_json, &runs.show_json] {
        let read = document(run)?;
        let shown = read.get("Wireguard0").unwrap_or(&read);
        for (pointer, expected) in [
            ("/wireguard/private-key", json!(planted.private)),
            ("/wireguard/peer/0/preshared-key", json!(planted.preshared)),
            ("/wireguard/psk", json!("<redacted>")),
        ] {
            assert_eq!(
                shown.pointer(pointer),
                Some(&expected),
                "{pointer}: {shown}"
            );
        }
    }
    assert!(
        !runs.show.stdout.contains(&planted.elsewhere),
        "the key of another connection"
    );
    Ok(())
}

/// Todo 40: a peer the router lists twice prints no preshared key, even to the administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_listed_twice_prints_no_preshared_key() -> TestResult {
    let planted = Planted::new();
    let again = random_key();
    let runs = printed(planted.router(Some(&again))?, None).await?;
    for run in runs.all() {
        for key in [&planted.preshared, &again] {
            assert!(!run.stdout.contains(key.as_str()), "{}", run.stdout);
        }
    }
    let list = document(&runs.vpn_json)?;
    assert_eq!(
        tunnel(&list, "Wireguard0")?.pointer(&format!(
            "/wireguard/peers/{}/preshared-key",
            segment(&planted.peer)
        )),
        Some(&json!({"present": true})),
        "{list}"
    );
    assert!(
        runs.vpn.stdout.contains(&planted.private),
        "its private key"
    );
    Ok(())
}
