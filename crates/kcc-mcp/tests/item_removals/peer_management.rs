//! A WireGuard peer removal on a router whose management path kcc cannot tell is a management
//! change: without `confirm` it is `confirm_required` and sends no write.

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use crate::lab::{Lab, TestResult, admin};

/// The parser lines the router of `lab` was sent, reads excluded.
fn written(lab: &Lab) -> TestResult<Vec<String>> {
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
        .filter(|line| !line.starts_with("show "))
        .collect())
}

/// Todo 36 (MD8): `kcc_vpn_clients_write` removing a peer of a tunnel kcc cannot place needs
/// `confirm: true`.
///
/// Without it the answer is `confirm_required` and no write is sent (the topology was read to
/// classify the change); once confirmed the peer is removed.
#[tokio::test]
async fn a_peer_removal_that_may_cut_the_management_path_needs_confirm() -> TestResult {
    let key = format!("{}{}=", "A".repeat(42), 'B');
    let fake = FakeRouter::builder(Profile::default()).build()?;
    let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
    for line in [
        "interface Wireguard7".to_owned(),
        format!("interface Wireguard7 wireguard peer {key}"),
    ] {
        assert!(lab.router("lab-1")?.configure(&line), "{line}");
    }
    let call = |confirm: bool| json!({"host":"lab-1","op":"wireguard_peer","name":"Wireguard7","public_key":key,"remove":true,"confirm":confirm});

    let refused = lab
        .call("kcc_vpn_clients_write", call(false), false)
        .await?;

    assert_eq!(refused.error(), Some("confirm_required"), "{refused:?}");
    assert_eq!(
        written(&lab)?,
        Vec::<String>::new(),
        "no write after the refusal"
    );
    assert!(lab.router("lab-1")?.running_config_text().contains(&key));
    let removed = lab.call("kcc_vpn_clients_write", call(true), false).await?;
    assert_eq!(removed.error(), None, "{removed:?}");
    assert!(!lab.router("lab-1")?.running_config_text().contains(&key));
    lab.stop().await
}
