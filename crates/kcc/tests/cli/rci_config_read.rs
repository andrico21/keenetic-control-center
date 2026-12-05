//! `kcc rci get show rc <path>` and `show sc <path>` read a configuration subtree as a read.

extern crate alloc;

use alloc::collections::BTreeSet;
use core::net::SocketAddr;

use kcc_app::permissions::Permission;
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle, model::Profile};
use serde_json::{Value, json};

use super::{
    permission_gates::add_role,
    rci_read_class::{get, get_data},
    support::{Env, TestResult, router},
};

/// The dummy secrets planted in the router's configuration answer, built at run time.
pub(super) fn plants() -> [String; 3] {
    [("Kk", 1_u8), ("Pp", 2), ("Nn", 3)].map(|(pair, index)| format!("{}{index}", pair.repeat(16)))
}

/// A router whose `show rc interface` answer holds the `plants` (a private key, a preshared
/// key and an `ns3` password).
pub(super) async fn serve(plants: &[String; 3]) -> TestResult<(SocketAddr, Handle)> {
    let [private, preshared, ns3] = plants;
    let faults = FaultInjection::default()
        .rc_override(
            "/interface/Wireguard0",
            json!({"wireguard": {
                "private-key": private,
                "peer": {"host-1": {"preshared-key": preshared}}}}),
        )
        .rc_override(
            "/interface/PPPoE0",
            json!({"authentication": {"password": {"ns3": ns3}}}),
        );
    Ok(FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?)
}

/// A CLI that acts as a role holding `permissions` against the router at `address`.
pub(super) fn env_for(address: SocketAddr, permissions: &[Permission]) -> TestResult<Env> {
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&format!(
        "[cli]\nrole = \"reader\"\n{}",
        router("lab-1", address, &password)
    ))?;
    add_role(&env, "reader", permissions)?;
    Ok(env)
}

/// What the router saw: the method and path of every request.
fn seen(handle: &Handle) -> BTreeSet<String> {
    handle
        .request_log()
        .iter()
        .map(|request| format!("{} {}", request.method(), request.path()))
        .collect()
}

/// The requests of a session that only reads `show version`: the baseline of "nothing else".
async fn baseline() -> TestResult<BTreeSet<String>> {
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let run = get(&env, "show version", &json!({}))?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    let log = seen(&handle);
    handle.shutdown().await?;
    Ok(log)
}

/// A configuration read is validated as a read and sent as one root `show` item, nothing more.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configuration_subtree_is_read_as_a_read() -> TestResult {
    let allowed = baseline().await?;
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    for command in ["show rc interface", "show rc ip http", "show sc system"] {
        let run = get(&env, command, &json!({}))?;
        assert_eq!(run.code, 0_i32, "{command}: {run:?}");
        let answer: Value = serde_json::from_str(&run.stdout)?;
        let verb = command.split(' ').nth(1).unwrap_or_default();
        let top = command.split(' ').nth(2).unwrap_or_default();
        assert!(
            answer
                .pointer(&format!("/show/{verb}"))
                .is_some_and(|tree| tree.get(top).is_some()),
            "{command}: {answer}"
        );
    }
    let log = seen(&handle);
    let extra = log.difference(&allowed).collect::<Vec<_>>();
    assert!(
        extra.iter().all(|entry| ***entry == *"POST /rci/"),
        "requests beyond the root read: {extra:?}"
    );
    assert!(
        handle
            .request_log()
            .iter()
            .all(|request| request.commands().next().is_none()),
        "no parser line was sent"
    );
    handle.shutdown().await?;
    Ok(())
}

/// An action, a show, a `no` form, an unknown word and an instance that fails its type are
/// refused before anything is sent.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_action_or_a_malformed_path_is_refused_unsent() -> TestResult {
    let allowed = baseline().await?;
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    for (command, body) in [
        ("show rc tools ping", json!({})),
        ("show rc erase", json!({})),
        ("show rc system reboot", json!({})),
        ("show rc components list", json!({})),
        ("show rc no ip http", json!({})),
        ("show rc ip nonesuch", json!({})),
        ("show rc", json!({})),
        ("show rc interface", json!({"name": "bad name!"})),
        ("show rc interface", json!({"no": true})),
        ("show rc ip http port", json!({"port": 8080_u16})),
    ] {
        let run = get(&env, command, &body)?;
        assert_eq!(run.code, 4_i32, "{command} {body}: {run:?}");
        assert!(run.stdout.is_empty(), "{command}: {run:?}");
    }
    let log = seen(&handle);
    assert!(
        log.is_subset(&allowed),
        "something was sent: {:?}",
        log.difference(&allowed).collect::<Vec<_>>()
    );
    handle.shutdown().await?;
    Ok(())
}

/// A hostile body, a router-only action and a key that is no command word are refused unsent.
///
/// A router-only configuration name beside manual settings is read.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_body_or_a_router_only_action_is_refused_unsent() -> TestResult {
    let allowed = baseline().await?;
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let many = Value::Object(
        (0..5_000_usize)
            .map(|index| (format!("k{index}"), json!({})))
            .collect(),
    );
    let many_file = format!("@{}", env.write("many.json", &many.to_string())?.display());
    for (command, body) in [
        ("show rc easyconfig pppoe start", json!({}).to_string()),
        ("show rc mws update check", json!({}).to_string()),
        ("show rc ussd", json!({}).to_string()),
        ("show rc ip", json!({"http port": {}}).to_string()),
        ("show rc ip http", many_file),
    ] {
        let run = get_data(&env, command, &body)?;
        assert_eq!(run.code, 4_i32, "{command}: {run:?}");
        assert!(run.stdout.is_empty(), "{command}: {run:?}");
    }
    let key = json!({"show": {"rc": {"ip http": {}}}});
    let posted = env.kcc(&["rci", "post", "--data", &key.to_string()])?;
    assert_eq!(posted.code, 4_i32, "{posted:?}");
    let log = seen(&handle);
    assert!(
        log.is_subset(&allowed),
        "something was sent: {:?}",
        log.difference(&allowed).collect::<Vec<_>>()
    );
    let read = get(&env, "show rc dns-proxy route", &json!({}))?;
    assert_eq!(read.code, 0_i32, "{read:?}");
    handle.shutdown().await?;
    Ok(())
}

/// A subtree given as the nested body of `rci get` is read like the same subtree named by
/// the path, as one root read.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nested_body_through_get_reads_like_the_path_form() -> TestResult {
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let nested = get(&env, "show rc ip", &json!({"http": {}}))?;
    assert_eq!(nested.code, 0_i32, "{nested:?}");
    let by_path = get(&env, "show rc ip http", &json!({}))?;
    assert_eq!(by_path.code, 0_i32, "{by_path:?}");
    let answer: Value = serde_json::from_str(&nested.stdout)?;
    let expected: Value = serde_json::from_str(&by_path.stdout)?;
    assert!(answer.pointer("/show/rc/ip/http").is_some(), "{answer}");
    assert_eq!(
        answer.pointer("/show/rc/ip/http"),
        expected.pointer("/show/rc/ip/http")
    );
    handle.shutdown().await?;
    Ok(())
}

/// A body that mixes a configuration read with a change keeps the change's class: a role that
/// only reads is refused it, and nothing is sent.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_mixed_with_a_change_keeps_the_class_of_the_change() -> TestResult {
    let allowed = baseline().await?;
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let body = json!({"show": {"rc": {"ip": {"http": {}}}}, "system": {"reboot": {}}});
    let run = env.kcc(&["--yes", "rci", "post", "--data", &body.to_string()])?;
    assert_ne!(run.code, 0_i32, "{run:?}");
    assert!(run.stdout.is_empty(), "{run:?}");
    let log = seen(&handle);
    assert!(
        log.is_subset(&allowed),
        "something was sent: {:?}",
        log.difference(&allowed).collect::<Vec<_>>()
    );
    handle.shutdown().await?;
    Ok(())
}

/// A body of only `show.rc` reads goes through the read batch for a role that only reads.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_body_of_show_rc_is_a_read_batch() -> TestResult {
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let body = json!({"show": {"rc": {"ip": {"http": {}}}}});
    let run = env.kcc(&["rci", "post", "--data", &body.to_string()])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    handle.shutdown().await?;
    Ok(())
}

/// The planted secrets are masked for a role without `RevealSecrets` and shown for one with it.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_is_masked_unless_the_role_reveals() -> TestResult {
    let plants = plants();
    let (address, handle) = serve(&plants).await?;
    let masked = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let revealing = env_for(
        address,
        &[
            Permission::Read,
            Permission::RawRci,
            Permission::RevealSecrets,
        ],
    )?;
    let hidden = get(&masked, "show rc interface", &json!({}))?;
    assert_eq!(hidden.code, 0_i32, "{hidden:?}");
    assert!(hidden.stdout.contains("<redacted>"), "{}", hidden.stdout);
    let shown = get(&revealing, "show rc interface", &json!({}))?;
    assert_eq!(shown.code, 0_i32, "{shown:?}");
    for plant in &plants {
        assert!(!hidden.stdout.contains(plant.as_str()), "leaks {plant}");
        assert!(shown.stdout.contains(plant.as_str()), "hides {plant}");
    }
    handle.shutdown().await?;
    Ok(())
}
