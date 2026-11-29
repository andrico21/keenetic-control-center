//! Unit tests of the firewall page's read-back.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use alloc::sync::Arc;
use core::{error::Error, str::FromStr as _};

use kcc_catalog::Catalog;
use kcc_domain::{
    RouterCtx,
    firewall::{lists::Firewall, read},
};
use kcc_rci::{
    RciClient, RciClientOptions, RouterUrl, auth::Credentials, outbound::OutboundPolicy,
};
use kcc_testkit::{DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection, model::Profile};
use secrecy::SecretString;

use super::Expect;

/// Rule A's words.
const RULE_A: &str = "permit tcp 192.0.2.10 255.255.255.255 198.51.100.20 255.255.255.255";

/// Rule B's words.
const RULE_B: &str = "permit udp 192.0.2.11 255.255.255.255 198.51.100.21 255.255.255.255";

/// `line` split into words.
fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

/// The firewall of a router whose running configuration is `text`.
async fn firewall(text: &str) -> Result<Firewall, Box<dyn Error>> {
    let faults = FaultInjection::default().config_answers_text("running-config.txt", text);
    let (address, handle) = FakeRouter::builder(Profile::default())
        .faults(faults)
        .reached_directly()
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let client = RciClient::connect_with(
        RouterUrl::from_str(&format!("http://{address}"))?,
        Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        ),
        RciClientOptions::default().with_outbound(OutboundPolicy::default().with_loopback(true)),
    )
    .await?;
    let catalog = Catalog::for_router(&client.detect().await?)?;
    let read = read::firewall(&RouterCtx::new(Arc::new(client), catalog)).await;
    handle.shutdown().await?;
    Ok(read?)
}

/// Todo 23 D23r-1: a disabled state or a description read back at a rule's position
/// counts only on that same rule: another rule standing there with it does not verify the
/// change.
#[tokio::test]
async fn a_property_counts_only_on_the_rule_it_was_set_on() -> Result<(), Box<dyn Error>> {
    let shown = firewall(&format!(
        "access-list acl-1\n {RULE_B}\n permit disable\n permit description Rule-9\n {RULE_A}\n!\n"
    ))
    .await?;
    let switched = |rule: &str| Expect::Disabled {
        list: "acl-1".to_owned(),
        index: 0,
        words: words(rule),
        disabled: true,
    };
    let described = |rule: &str| Expect::Property {
        list: "acl-1".to_owned(),
        index: 0,
        words: words(rule),
        keyword: "description",
        value: Some("Rule-9".to_owned()),
    };
    assert!(!switched(RULE_A).holds(&shown));
    assert!(!described(RULE_A).holds(&shown));
    assert!(switched(RULE_B).holds(&shown));
    assert!(described(RULE_B).holds(&shown));
    Ok(())
}
