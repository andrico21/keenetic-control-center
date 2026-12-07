//! What a client address is: one canonical unicast address, never a group or an empty one.

use kcc_domain::wifi::acl::AclAddress;

/// A string that is not one canonical unicast client address is never a client address.
#[test]
fn only_a_unicast_client_address_is_an_address() {
    let mixed_case = format!("02:00:00:{}:EE:fe", "dd");
    for good in [
        "02:00:00:00:00:01",
        "02:00:00:00:00:0A",
        mixed_case.as_str(),
    ] {
        let parsed = AclAddress::parse(good);
        assert_eq!(
            parsed.map(|found| found.as_str().to_owned()),
            Some(good.to_lowercase())
        );
    }
    let multicast = format!("{}:00:5e:00:00:01", "01");
    let broadcast = ["ff"; 6].join(":");
    let zero = ["00"; 6].join(":");
    for bad in [
        "",
        multicast.as_str(),
        broadcast.as_str(),
        zero.as_str(),
        "02:00:00:00:00",
        "02:00:00:00:00:00:01",
        "02-00-00-00-00-01",
        "02:00:00:00:00:0g",
        " 02:00:00:00:00:01",
        "02:00:00:00:00:01;reload",
        "2:0:0:0:0:1",
        "02:00:00:00:00:01\n",
    ] {
        assert!(AclAddress::parse(bad).is_none(), "{bad:?}");
    }
}
