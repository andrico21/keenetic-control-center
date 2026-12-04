//! The sweep of todo 36 (NAT-1): over a matrix of forward forms, a removal never takes a
//! second row.
//!
//! Every form is given to the router, then removed one by one: a removal either removes its own
//! row alone or is refused as ambiguous with nothing sent.

use kcc_app::workflow::ChangeSet;
use kcc_domain::{
    DomainError,
    nat::model::{ForwardTarget, PortForward, Protocol},
};
use kcc_testkit::model::Firmware;

use super::{
    nat_collateral::{listed_words, remove},
    removals,
};
use crate::support::{Fixture, TestResult};

/// One form of the matrix: a protocol (or none), an incoming interface or network, the port
/// shape, and a target.
fn form(
    protocol: Option<Protocol>,
    network: bool,
    ports: (Option<u16>, Option<u16>, Option<u16>),
    target: ForwardTarget,
) -> PortForward {
    let mut rule = PortForward::to_address(Protocol::Tcp, "ISP", 0, "");
    rule.protocol = protocol;
    if network {
        rule.interface = String::new();
        rule.network = Some(("203.0.113.0".to_owned(), "255.255.255.0".to_owned()));
    }
    (rule.port, rule.end_port, rule.to_port) = ports;
    rule.target = target;
    rule
}

/// The 72 forms the grammar has.
///
/// Three protocols (one of them none), an interface or a network, four port shapes (none, one
/// port, one port translated, a range) and three kinds of target.
fn forms() -> Vec<PortForward> {
    let ports = [
        (None, None, None),
        (Some(8080), None, None),
        (Some(8080), None, Some(80)),
        (Some(8080), Some(8090), None),
    ];
    let targets = [
        ForwardTarget::Address("192.0.2.5".to_owned()),
        ForwardTarget::Host("02:00:00:00:36:01".to_owned()),
        ForwardTarget::Interface("Bridge0".to_owned()),
    ];
    let mut forms = Vec::new();
    for protocol in [Some(Protocol::Tcp), Some(Protocol::Udp), None] {
        for network in [false, true] {
            for shape in ports {
                for target in &targets {
                    forms.push(form(protocol, network, shape, target.clone()));
                }
            }
        }
    }
    forms
}

/// The configuration line that gives the router the forward `rule`.
fn configured(rule: &PortForward) -> String {
    let mut words = vec!["ip static".to_owned()];
    words.extend(rule.protocol.map(|protocol| protocol.name().to_owned()));
    match &rule.network {
        Some((address, mask)) => words.extend([address.clone(), mask.clone()]),
        None => words.push(rule.interface.clone()),
    }
    words.extend(rule.port.map(|port| port.to_string()));
    if let Some(end) = rule.end_port {
        words.extend(["through".to_owned(), end.to_string()]);
    }
    words.push(match &rule.target {
        ForwardTarget::Address(text)
        | ForwardTarget::Host(text)
        | ForwardTarget::Interface(text) => text.clone(),
        _ => String::new(),
    });
    words.extend(rule.to_port.map(|port| port.to_string()));
    words.join(" ")
}

/// The row `line` (`no ip static <words>`) names, as the router lists it.
fn named_row(line: &str) -> TestResult<String> {
    Ok(line
        .strip_prefix("no ip static ")
        .ok_or("a removal line of the port forwards")?
        .to_owned())
}

/// What one removal of the matrix left: refused with nothing sent and every row kept, or the
/// named row alone gone.
///
/// Returns whether it was refused.
async fn removed_alone_or_refused(
    fixture: &Fixture,
    changes: &mut ChangeSet,
    rule: &PortForward,
) -> TestResult<bool> {
    let before = listed_words(fixture).await?;
    let sent = removals(fixture);
    let outcome = remove(fixture, changes, rule).await?;
    let after = listed_words(fixture).await?;
    let now = removals(fixture);
    match outcome {
        Err(DomainError::ItemAmbiguous) => {
            assert_eq!(now, sent, "a refusal sends nothing");
            assert_eq!(after, before, "a refusal removes nothing");
            Ok(true)
        }
        Ok(()) => {
            let line = now.last().ok_or("the removal line")?;
            let named = named_row(line)?;
            let mut expected = before.clone();
            let position = expected
                .iter()
                .position(|words| *words == named)
                .ok_or("the row the line names was listed")?;
            drop(expected.remove(position));
            assert_eq!(after, expected, "{line}: the named row alone is gone");
            Ok(false)
        }
        Err(other) => Err(other.into()),
    }
}

/// Gives the router every form of the matrix on `firmware`, then removes them one by one.
///
/// A removal either removes its own row alone or is refused with nothing sent; a refused one is
/// removed alone once its longer sibling is gone, and the router ends empty.
async fn sweep(firmware: Firmware) -> TestResult {
    let fixture = Fixture::spawn(firmware).await?;
    let forms = forms();
    for rule in &forms {
        let line = configured(rule);
        assert!(fixture.handle().configure(&line), "{line}");
    }
    assert_eq!(
        listed_words(&fixture).await?.len(),
        forms.len(),
        "{firmware:?}: every form is configured"
    );
    let mut changes = fixture.changes().await?;

    let mut refused = Vec::new();
    for rule in &forms {
        if removed_alone_or_refused(&fixture, &mut changes, rule).await? {
            refused.push(rule);
        }
    }
    assert!(
        !refused.is_empty(),
        "the matrix holds forms that extend others"
    );
    for rule in refused {
        assert!(
            !removed_alone_or_refused(&fixture, &mut changes, rule).await?,
            "{firmware:?}: a form is refused with no sibling left"
        );
    }

    assert_eq!(
        listed_words(&fixture).await?,
        Vec::<String>::new(),
        "{firmware:?}: the router ends empty"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 36 (NAT-1): no removal of the matrix removes a second row, on KN-1811 with 4.3.9.
#[tokio::test]
async fn every_form_is_removed_alone_or_refused_on_4_3() -> TestResult {
    sweep(Firmware::V4_3).await
}

/// Todo 36 (NAT-1): no removal of the matrix removes a second row, on KN-1811 with 5.1.
#[tokio::test]
async fn every_form_is_removed_alone_or_refused_on_5_1() -> TestResult {
    sweep(Firmware::V5_1).await
}
