//! Unit tests of the port forwarding rule parser: the forms the router stores, each a rule the
//! NAT domain can name.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use core::error::Error;

use kcc_domain::nat::model::{ConfiguredRule, ForwardTarget};
use serde_json::json;

use super::Forward;

/// The rule of a configured line's words.
fn rule(words: &[&str]) -> Result<Option<Forward>, Box<dyn Error>> {
    let configured: ConfiguredRule = serde_json::from_value(json!({ "command": words }))?;
    Ok(Forward::from_rule(&configured))
}

#[test]
fn stored_forms_parse_into_domain_rules() -> Result<(), Box<dyn Error>> {
    let single = rule(&["tcp", "ISP", "8443", "192.0.2.44", "443"])?.ok_or("single port")?;
    let domain = single.domain_rule().ok_or("a domain rule")?;
    assert_eq!(domain.port, Some(8443), "port");
    assert_eq!(domain.to_port, Some(443), "target port");
    assert_eq!(
        domain.target,
        ForwardTarget::Address("192.0.2.44".to_owned()),
        "target"
    );
    let range = rule(&["udp", "ISP", "5000", "through", "5010", "192.0.2.45"])?.ok_or("range")?;
    assert_eq!(range.ports(), Some((5000, Some(5010))), "range");
    let host = rule(&["ISP", "02:00:00:00:10:01"])?.ok_or("whole host")?;
    assert_eq!(host.ports(), None, "every port");
    assert!(
        matches!(
            host.domain_rule().map(|found| found.target),
            Some(ForwardTarget::Host(_))
        ),
        "a MAC address is a registered host"
    );
    Ok(())
}

/// Todo 36: a rule from an address and mask and a rule to an interface are domain rules too, so
/// each can be removed; only a line of an unknown shape is not a rule.
#[test]
fn every_stored_form_is_a_domain_rule() -> Result<(), Box<dyn Error>> {
    let network = rule(&["tcp", "203.0.113.0", "255.255.255.0", "80", "192.0.2.44"])?
        .ok_or("address and mask")?;
    assert_eq!(
        network.incoming(),
        "203.0.113.0 255.255.255.0",
        "incoming network"
    );
    let domain = network.domain_rule().ok_or("a network rule")?;
    assert_eq!(
        domain.network,
        Some(("203.0.113.0".to_owned(), "255.255.255.0".to_owned())),
        "the network, not an interface"
    );
    assert!(domain.interface.is_empty(), "no interface named");
    let to_interface = rule(&["tcp", "ISP", "80", "Wireguard0"])?.ok_or("to an interface")?;
    assert_eq!(
        to_interface.domain_rule().map(|found| found.target),
        Some(ForwardTarget::Interface("Wireguard0".to_owned())),
        "interface target"
    );
    assert!(
        rule(&["tcp", "ISP", "80", "192.0.2.44", "443", "extra"])?.is_none(),
        "an unknown tail"
    );
    Ok(())
}

/// Todo 33: the named members of a 5.1.10 row are the same rule as the words of its line,
/// shown with the router's note and whether it is switched off.
#[test]
fn named_members_are_the_rule_of_their_words() -> Result<(), Box<dyn Error>> {
    let named: ConfiguredRule = serde_json::from_value(json!({
        "protocol": "tcp", "interface": "ISP", "port": "8443", "to-address": "192.0.2.44",
        "to-port": "443", "comment": "text-1", "disable": true, "index": "0"
    }))?;

    let forward = Forward::from_rule(&named).ok_or("a named row")?;

    assert_eq!(
        Some(&forward),
        rule(&["tcp", "ISP", "8443", "192.0.2.44", "443"])?.as_ref(),
        "the comment and the switch are not part of the key"
    );
    assert_eq!(forward.comment(), Some("text-1"));
    assert!(forward.disabled());
    let network: ConfiguredRule = serde_json::from_value(json!({
        "address": "203.0.113.0", "mask": "255.255.255.0", "to-interface": "ISP"
    }))?;
    let listed = Forward::from_rule(&network).ok_or("an address and mask")?;
    assert_eq!(listed.incoming(), "203.0.113.0 255.255.255.0");
    assert_eq!(listed.target(), "ISP");
    assert!(listed.domain_rule().is_some(), "removable too");
    Ok(())
}
