//! Port forwards to an interface, and from an address and mask.

use kcc_domain::nat::{
    change,
    model::{ForwardTarget, PortForward, Protocol},
    read,
};

use super::removals;
use crate::support::{Fixture, PROFILES, TestResult};

/// The forwards of the tests, each in a form the router keeps and a line that adds it.
fn forwards() -> [(PortForward, &'static str, &'static str); 3] {
    let mut to_interface = PortForward::to_address(Protocol::Tcp, "Bridge0", 0, "");
    to_interface.protocol = None;
    to_interface.port = None;
    to_interface.target = ForwardTarget::Interface("ISP".to_owned());
    let mut from_network = PortForward::to_address(Protocol::Tcp, "", 0, "");
    from_network.protocol = None;
    from_network.port = None;
    from_network.network = Some(("203.0.113.0".to_owned(), "255.255.255.0".to_owned()));
    from_network.target = ForwardTarget::Interface("ISP".to_owned());
    let mut tcp = PortForward::to_address(Protocol::Tcp, "ISP", 8080, "");
    tcp.target = ForwardTarget::Interface("Bridge0".to_owned());
    [
        (
            to_interface,
            "ip static Bridge0 ISP",
            "no ip static Bridge0 ISP",
        ),
        (
            from_network,
            "ip static 203.0.113.0 255.255.255.0 ISP",
            "no ip static 203.0.113.0 255.255.255.0 ISP",
        ),
        (
            tcp,
            "ip static tcp ISP 8080 Bridge0",
            "no ip static tcp ISP 8080 Bridge0",
        ),
    ]
}

/// Todo 36: a forward to an interface, one from an address and mask and one to an interface
/// on a port are each removed by the line of their whole row and verified.
#[tokio::test]
async fn a_forward_to_an_interface_or_from_a_network_is_removed() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for (_rule, held, _sent) in forwards() {
            assert!(fixture.handle().configure(held), "{held}");
        }
        assert_eq!(read::running_forwards(fixture.context()).await?.len(), 3);
        let mut changes = fixture.changes().await?;

        for (rule, _held, sent) in forwards() {
            let plan = change::plan_remove_forward(fixture.context(), &rule)?;
            drop(change::apply(&mut changes, fixture.context(), &plan).await?);
            assert!(removals(&fixture).iter().any(|line| line == sent), "{sent}");
        }

        assert_eq!(read::running_forwards(fixture.context()).await?.len(), 0);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
