//! Which listed network a Wi-Fi network addition can have built.

use kcc_rci::ObjectName;
use secrecy::SecretString;

use super::{NetworkEncryption, NetworkSpec};
use crate::wifi::networks::Network;

/// The addition of `network-5`, named `ssid-5`, on `Bridge0`, with WPA3.
fn addition() -> NetworkSpec {
    let [id, segment] = ["network-5", "Bridge0"].map(|word| ObjectName::try_from(word.to_owned()));
    NetworkSpec::new(
        id.expect("a valid id"),
        "ssid-5".to_owned(),
        SecretString::from("planted-password".to_owned()),
        segment.expect("a valid segment"),
        NetworkEncryption::Wpa3,
    )
}

/// The network `network-5` as the router lists it, with the values the addition sets.
fn built() -> Network {
    Network {
        id: "network-5".to_owned(),
        ssid: Some("ssid-5".to_owned()),
        encryption: Some("wpa3".to_owned()),
        segment: Some("Bridge0".to_owned()),
        ..Network::default()
    }
}

/// A network that holds the values the addition set, or lists none of them, can be the one it
/// built: a line the router refused leaves its value unlisted.
#[test]
fn a_network_that_holds_or_lacks_what_the_addition_set_can_be_the_one_it_built() {
    let spec = addition();
    let bare = Network {
        id: "network-5".to_owned(),
        ..Network::default()
    };

    assert!(spec.describes(&built()));
    assert!(spec.describes(&bare));
}

/// A network that holds another name, segment or security than the addition set is not the one
/// it built, and the name and segment are compared exactly.
#[test]
fn a_network_that_holds_another_name_segment_or_security_is_not_the_one_it_built() {
    let spec = addition();

    for other in [
        Network {
            ssid: Some("SSID-5".to_owned()),
            ..built()
        },
        Network {
            ssid: Some("ssid-5 ".to_owned()),
            ..built()
        },
        Network {
            segment: Some("bridge0".to_owned()),
            ..built()
        },
        Network {
            segment: Some("Bridge1".to_owned()),
            ..built()
        },
        Network {
            encryption: Some("wpa2".to_owned()),
            ..built()
        },
    ] {
        assert!(!spec.describes(&other), "{other:?}");
    }
}

/// The security is compared without regard to letter case, as the catalog matches a keyword,
/// and whether the network is enabled is not compared: the enabling may have run.
#[test]
fn the_security_is_compared_in_any_case_and_the_enabled_state_is_not_compared() {
    let spec = addition();

    for same in [
        Network {
            encryption: Some("WPA3".to_owned()),
            ..built()
        },
        Network {
            enabled: Some(true),
            ..built()
        },
        Network {
            enabled: Some(false),
            ..built()
        },
    ] {
        assert!(spec.describes(&same), "{same:?}");
    }
}
