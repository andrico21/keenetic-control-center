//! `kcc rci get` reaches the router only for a command the catalog classes as a read.

use core::net::SocketAddr;

use kcc_app::{audit::read_entries, permissions::Permission};
use kcc_catalog::{Catalog, HttpMethod, Risk};
use kcc_rci::version::{FirmwareVersion, Stage};
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, Handle, model::Profile};
use serde_json::{Value, json};

use super::{
    permission_gates::add_role,
    support::{Env, Run, TestResult, router},
};

/// A fake router on loopback.
pub(super) async fn serve() -> TestResult<(SocketAddr, Handle)> {
    Ok(FakeRouter::builder(Profile::default())
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?)
}

/// A CLI environment that acts as `role` against the router at `address`.
fn env_for(address: SocketAddr, role: &str) -> TestResult<Env> {
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&format!(
        "[cli]\nrole = {role:?}\n{}",
        router("lab-1", address, &password)
    ))?;
    Ok(env)
}

/// A CLI environment whose role holds raw RCI and read, and nothing else.
pub(super) fn raw_reader_env(address: SocketAddr) -> TestResult<Env> {
    let env = env_for(address, "raw")?;
    add_role(&env, "raw", &[Permission::Read, Permission::RawRci])?;
    Ok(env)
}

/// A router behind a CLI that acts as `role`.
async fn lab(role: &str) -> TestResult<(Env, Handle)> {
    let (address, handle) = serve().await?;
    Ok((env_for(address, role)?, handle))
}

/// A router behind a CLI whose role holds raw RCI and read, and nothing else.
async fn raw_reader() -> TestResult<(Env, Handle)> {
    let (address, handle) = serve().await?;
    Ok((raw_reader_env(address)?, handle))
}

/// The command catalog the lab router's model sees.
pub(super) fn catalog() -> TestResult<Catalog> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::new(5, 1, Stage::Release, 0, 0),
        Some("KN-1811"),
    )?)
}

/// The class a GET of `path` with `value` validates to, if it validates at all.
pub(super) fn class_of(catalog: &Catalog, path: &str, value: &Value) -> Option<Risk> {
    catalog
        .validate(path, HttpMethod::Get, value)
        .ok()
        .map(|request| request.risk)
}

/// Runs `kcc rci get` of the catalog path `command` with the query `value`.
pub(super) fn get(env: &Env, command: &str, value: &Value) -> TestResult<Run> {
    get_data(env, command, &value.to_string())
}

/// Runs `kcc rci get <command> --data <data>`; `data` is JSON text or `@<file>`. Windows
/// refuses a command line over 32,767 characters, so a large body goes through a file.
pub(super) fn get_data(env: &Env, command: &str, data: &str) -> TestResult<Run> {
    let mut args = vec!["rci", "get"];
    args.extend(command.split(' '));
    args.extend(["--data", data]);
    env.kcc(&args)
}

/// Whether the router saw a request of any method for the endpoint of `command`.
fn reached(handle: &Handle, command: &str) -> bool {
    let endpoint = format!("/rci/{}", command.replace(' ', "/"));
    handle
        .request_log()
        .iter()
        .any(|request| request.path() == endpoint)
}

/// The audit entries that record a refusal.
pub(super) fn refusals(env: &Env) -> TestResult<usize> {
    Ok(read_entries(&env.state_dir())?
        .iter()
        .filter(|entry| entry.action == "cli.refused" && entry.outcome == "forbidden")
        .count())
}

/// A role that holds raw RCI and read is refused a GET of every class above a read: the
/// command is never sent, and each refusal is audited.
///
/// Raw changes go through `post`, which confirms, backs up and audits; a GET of a path that
/// is not a `show` can run the command, so no class and no kind is let through.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_reader_is_refused_every_class_above_read() -> TestResult {
    let samples = [
        ("erase", json!({})),
        ("system configuration factory-reset", json!({})),
        ("opkg disk", json!({"disk": "x"})),
        ("user password plain", json!({})),
        ("ip http port", json!({})),
        ("service ssh", json!({})),
        ("tools ping", json!({"host": "192.0.2.1"})),
        ("components list", json!({})),
    ];
    let catalog = catalog()?;
    let (env, handle) = raw_reader().await?;
    let mut classes = Vec::new();
    for (command, value) in &samples {
        let class = class_of(&catalog, command, value);
        assert!(
            class.is_some_and(|risk| risk > Risk::Read),
            "{command}: a GET validates above a read, so only the class gate can refuse it"
        );
        classes.extend(class);
        let run = get(&env, command, value)?;
        assert_eq!(run.code, 10_i32, "{command}: {run:?}");
        assert!(run.stdout.is_empty(), "{command}: {run:?}");
        assert!(!reached(&handle, command), "{command} reached the router");
    }
    for class in [Risk::Write, Risk::Management, Risk::Destructive] {
        assert!(classes.contains(&class), "no sample is classed {class:?}");
    }
    assert_eq!(refusals(&env)?, samples.len(), "every refusal is audited");
    handle.shutdown().await?;
    Ok(())
}

/// A nested leaf under a setting is refused by the class of the whole request, whatever
/// the parent's own class is.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_reader_is_refused_a_nested_form_under_a_setting() -> TestResult {
    let catalog = catalog()?;
    let (env, handle) = raw_reader().await?;
    let value = json!({"power-cycle": {}});
    assert!(
        class_of(&catalog, "interface", &value).is_some_and(|risk| risk > Risk::Read),
        "the nested form validates above a read"
    );
    let run = get(&env, "interface", &value)?;
    assert_eq!(run.code, 10_i32, "{run:?}");
    assert!(
        !reached(&handle, "interface"),
        "the command reached the router"
    );
    assert_eq!(refusals(&env)?, 1, "the refusal is audited");
    handle.shutdown().await?;
    Ok(())
}

/// The gate takes nothing from a read: shows still answer for that role.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_reader_still_reads_a_show() -> TestResult {
    let catalog = catalog()?;
    let (env, handle) = raw_reader().await?;
    for command in ["show version", "show clock date", "show interface"] {
        assert_eq!(
            class_of(&catalog, command, &json!({})),
            Some(Risk::Read),
            "{command}"
        );
        let run = get(&env, command, &json!({}))?;
        assert_eq!(run.code, 0_i32, "{command}: {run:?}");
        assert!(!run.stdout.is_empty(), "{command}: {run:?}");
    }
    assert_eq!(refusals(&env)?, 0, "nothing was refused");
    handle.shutdown().await?;
    Ok(())
}

/// An administrator is held to the same rule: a command above a read goes through `post`,
/// which stays open to the role that holds what the change needs, and never through a GET.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_changes_through_post_and_never_through_get() -> TestResult {
    let (env, handle) = lab("admin").await?;
    let value = json!({"country": "DE"});
    let refused = get(&env, "system country", &value)?;
    assert_eq!(refused.code, 10_i32, "{refused:?}");
    assert!(
        !reached(&handle, "system country"),
        "the GET reached the router"
    );
    let posted = env.kcc(&[
        "--json",
        "--yes",
        "rci",
        "post",
        "system",
        "country",
        "--data",
        &value.to_string(),
    ])?;
    assert_eq!(posted.code, 0_i32, "{posted:?}");
    let document: Value = serde_json::from_str(&posted.stdout)?;
    assert_eq!(
        document.pointer("/items/0/ok"),
        Some(&Value::Bool(true)),
        "the change went through the workflow: {document}"
    );
    handle.shutdown().await?;
    Ok(())
}

/// No command spelled `show` is classed above a read.
///
/// `kcc show` does not gate on the class, and `kcc rci get` chooses its transport by the first
/// word: both rest on the catalog refusing the GET of an action that is not a background one.
/// A `show` classed above a read would let a role that only reads send it through `kcc show`.
#[test]
fn no_show_command_is_classed_above_a_read() -> TestResult {
    let catalog = catalog()?;
    let above = catalog
        .commands()
        .filter(|command| command.path.starts_with("show "))
        .filter(|command| {
            class_of(&catalog, &command.path, &json!({})).is_some_and(|risk| risk > Risk::Read)
        })
        .map(|command| command.path.clone())
        .collect::<Vec<_>>();
    assert!(above.is_empty(), "shows classed above a read: {above:?}");
    assert!(
        class_of(&catalog, "show nvox try-dial-ext", &json!({})).is_none(),
        "an action spelled as a show has no GET"
    );
    Ok(())
}
