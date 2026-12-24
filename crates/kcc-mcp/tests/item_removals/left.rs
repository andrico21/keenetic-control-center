//! Todo 49: a custom DNS filter profile, one allowed address of a WireGuard peer, a mesh
//! member and a stored backup are removed through MCP.

use kcc_app::permissions::{Permission, Role};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};

use super::lab::{Lab, TestResult, admin};

/// A WireGuard-shaped key made at run time.
fn key() -> String {
    format!("{}B=", "A".repeat(42))
}

/// A lab holding two filter profiles, a peer with two allowed addresses and two mesh members.
async fn holding(allow_destructive: bool) -> TestResult<Lab> {
    let fake = FakeRouter::builder(Profile::default()).build()?;
    let lab =
        Lab::start_with_destructive(vec![("lab-1", fake)], admin(), allow_destructive).await?;
    let peer = key();
    for line in [
        "dns-proxy filter profile kids".to_owned(),
        "dns-proxy filter profile guests".to_owned(),
        "interface Wireguard7".to_owned(),
        format!("interface Wireguard7 wireguard peer {peer}"),
        format!("interface Wireguard7 wireguard peer {peer} allow-ips 192.0.2.0 255.255.255.0"),
        "mws acquire member-49-a".to_owned(),
        "mws acquire member-49-b".to_owned(),
    ] {
        assert!(lab.router("lab-1")?.configure(&line), "{line}");
    }
    Ok(lab)
}

/// The `no` lines the router received.
fn removals(lab: &Lab) -> TestResult<Vec<String>> {
    Ok(lab
        .router("lab-1")?
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| line.starts_with("no ") && !line.contains("fail-safe timer"))
        .collect())
}

/// The removals: tool, arguments for the listed item, the same for an unlisted one.
fn calls() -> [(&'static str, Value, Value); 3] {
    let peer = key();
    let allowed = |address: &str| {
        json!({"host":"lab-1","op":"wireguard_allowed_ip","name":"Wireguard7",
            "public_key":peer,"value":address,"mask":"255.255.255.0","remove":true,
            "confirm":true})
    };
    let member = |id: &str| json!({"host":"lab-1","op":"member_remove","member":id,"confirm":true});
    [
        (
            "kcc_dns_write",
            json!({"host":"lab-1","op":"filter_profile","name":"kids","remove":true}),
            json!({"host":"lab-1","op":"filter_profile","name":"work","remove":true}),
        ),
        (
            "kcc_vpn_clients_write",
            allowed("192.0.2.0"),
            allowed("203.0.113.0"),
        ),
        (
            "kcc_mesh_write",
            member("member-49-a"),
            member("member-49-z"),
        ),
    ]
}

/// Todo 49: each removal sends one `no` line; an unlisted item is `validation_failed` and
/// sends nothing.
#[tokio::test]
async fn profiles_allowed_addresses_and_mesh_members_are_removed() -> TestResult {
    let lab = holding(true).await?;

    for (tool, _, unlisted) in calls() {
        let reply = lab.call(tool, unlisted.clone(), false).await?;
        assert_eq!(
            reply.error(),
            Some("validation_failed"),
            "{unlisted}: {reply:?}"
        );
    }
    assert!(removals(&lab)?.is_empty(), "nothing sent");
    for (tool, listed, _) in calls() {
        let reply = lab.call(tool, listed.clone(), false).await?;
        assert_eq!(reply.error(), None, "{listed}: {reply:?}");
    }

    assert_eq!(removals(&lab)?.len(), 3, "{:?}", removals(&lab)?);
    lab.stop().await
}

/// Todo 49: a `filter_profile` removal naming a `client` but no `preset` or `profile` is
/// `invalid_arguments` and does not remove the custom profile of that `name`.
#[tokio::test]
async fn a_client_filter_removal_never_removes_the_profile() -> TestResult {
    let lab = holding(true).await?;

    let reply = lab
        .call(
            "kcc_dns_write",
            json!({"host":"lab-1","op":"filter_profile","name":"kids","remove":true,
                "client":"02:00:00:00:49:01","confirm":true}),
            false,
        )
        .await?;

    assert_eq!(reply.error(), Some("invalid_arguments"), "{reply:?}");
    assert!(removals(&lab)?.is_empty(), "{:?}", removals(&lab)?);
    lab.stop().await
}

/// Todo 49: removing a mesh member needs `confirm` and the server's destructive switch.
#[tokio::test]
#[expect(
    clippy::significant_drop_tightening,
    reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
)]
async fn a_member_removal_needs_confirm_and_the_destructive_switch() -> TestResult {
    let lab = holding(true).await?;
    let off = holding(false).await?;
    let unconfirmed = json!({"host":"lab-1","op":"member_remove","member":"member-49-a"});
    let confirmed =
        json!({"host":"lab-1","op":"member_remove","member":"member-49-a","confirm":true});

    let asked = lab.call("kcc_mesh_write", unconfirmed, false).await?;
    let disabled = off.call("kcc_mesh_write", confirmed, false).await?;

    assert_eq!(asked.error(), Some("confirm_required"), "{asked:?}");
    assert!(disabled.error().is_some(), "{disabled:?}");
    assert!(removals(&lab)?.is_empty() && removals(&off)?.is_empty());
    off.stop().await?;
    lab.stop().await
}

/// Todo 49: a stored backup is deleted by its name with `confirm`; an unknown name is
/// `invalid_arguments`, and nothing is deleted without confirmation or the server switch.
#[tokio::test]
async fn a_backup_is_deleted_by_its_name() -> TestResult {
    let lab = holding(true).await?;
    let made = lab
        .call("kcc_backup_create", json!({"host":"lab-1"}), false)
        .await?;
    let name = made
        .value()?
        .get("name")
        .and_then(Value::as_str)
        .ok_or("a backup name")?
        .to_owned();
    let delete =
        |named: &str, confirm: bool| json!({"host":"lab-1","name":named,"confirm":confirm});
    let listed = async || -> TestResult<usize> {
        let reply = lab
            .call("kcc_backup_list", json!({"host":"lab-1"}), false)
            .await?;
        Ok(reply
            .value()?
            .get("backups")
            .and_then(Value::as_array)
            .map_or(0, Vec::len))
    };

    let unconfirmed = lab
        .call("kcc_backup_delete", delete(&name, false), false)
        .await?;
    let unknown = lab
        .call("kcc_backup_delete", delete("absent", true), false)
        .await?;
    assert_eq!(
        unconfirmed.error(),
        Some("confirm_required"),
        "{unconfirmed:?}"
    );
    assert_eq!(unknown.error(), Some("invalid_arguments"), "{unknown:?}");
    assert_eq!(listed().await?, 1);

    let deleted = lab
        .call("kcc_backup_delete", delete(&name, true), false)
        .await?;

    assert_eq!(deleted.error(), None, "{deleted:?}");
    assert_eq!(listed().await?, 0);
    lab.stop().await
}

/// Todo 49: a role that may write but not destroy cannot delete a stored backup.
#[tokio::test]
async fn a_backup_is_not_deleted_without_the_destructive_permission() -> TestResult {
    let fake = FakeRouter::builder(Profile::default()).build()?;
    let writer = Role::new(
        "writer".to_owned(),
        [Permission::Read, Permission::Write],
        vec!["*".to_owned()],
    );
    let lab = Lab::start(vec![("lab-1", fake)], writer).await?;
    let made = lab
        .call("kcc_backup_create", json!({"host":"lab-1"}), false)
        .await?;
    let name = made.value()?.get("name").cloned().ok_or("a backup name")?;

    let refused = lab
        .call(
            "kcc_backup_delete",
            json!({"host":"lab-1","name":name,"confirm":true}),
            false,
        )
        .await?;
    let listed = lab
        .call("kcc_backup_list", json!({"host":"lab-1"}), false)
        .await?;

    assert!(refused.error().is_some(), "{refused:?}");
    assert_eq!(
        listed
            .value()?
            .get("backups")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    lab.stop().await
}
