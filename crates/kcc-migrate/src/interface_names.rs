//! Keenetic interface-name classification used by migration safety checks.

use alloc::collections::BTreeSet;

use serde_json::Value;

/// The switch families whose VLAN interfaces a configuration creates.
const SWITCHES: [&str; 3] = ["GigabitEthernet", "FastEthernet", "Ethernet"];

/// Reads the names of the answer of `show interface`, as `(hardware, other)`; `None` when it
/// is not a list of entries.
///
/// A name is hardware only when it is the `id` of an entry that is of a hardware kind and
/// whose `id` has the shape of that kind. The other names are the `id` of every other entry
/// and each entry's `interface-name`: an operator can give an interface any alias, so these
/// never say the target has hardware; they only tell which interface a bridge member is.
/// The key an entry is listed under is never a name: a switch port is listed under the
/// number printed on its case.
pub(crate) fn listed(answer: &Value) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    let (mut hardware, mut other) = (BTreeSet::new(), BTreeSet::new());
    for entry in answer.as_object()?.values() {
        let text = |member: &str| entry.get(member).and_then(Value::as_str);
        if let Some(id) = text("id") {
            let set = if text("type").is_some_and(|kind| is_hardware_entry(kind, id)) {
                &mut hardware
            } else {
                &mut other
            };
            let _inserted: bool = set.insert(id.to_owned());
        }
        if let Some(alias) = text("interface-name") {
            let _inserted: bool = other.insert(alias.to_owned());
        }
    }
    Some((hardware, other))
}

/// Whether an interface of kind `kind` called `id` is router hardware: a switch port
/// (`Port`), a base port (the kind is its family), a switch VLAN or a radio, with an `id` of
/// that kind's shape.
fn is_hardware_entry(kind: &str, id: &str) -> bool {
    match kind {
        "Port" => switch_port(id),
        "Vlan" => vlan_switch(id).is_some(),
        "WifiMaster" => is_radio(id),
        "WifiStation" => is_station(id),
        family => SWITCHES.contains(&family) && id.strip_prefix(family).is_some_and(digits),
    }
}

/// Recognizes `<switch><group>/<port>`, such as `GigabitEthernet0/4`.
fn switch_port(name: &str) -> bool {
    SWITCHES
        .iter()
        .find_map(|family| name.strip_prefix(family))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(group, port)| digits(group) && digits(port))
}

/// Whether `part` is a non-empty run of decimal digits.
fn digits(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
}

/// Recognizes source interface names that denote router hardware.
///
/// A switch VLAN is created by the configuration and is never hardware of its own.
pub(crate) fn is_physical(name: &str) -> bool {
    vlan_switch(name).is_none()
        && (name == "ISP"
            || name.starts_with("FastEthernet")
            || name.starts_with("Usb")
            || name.starts_with("Ethernet")
            || physical_gigabit_ethernet(name)
            || physical_wifi(name))
}

/// Recognizes the names of router hardware a configuration line can be bound to.
///
/// Those are the switch ports, switch VLANs and base ports (`GigabitEthernet...`), the
/// older `FastEthernet...` and `Ethernet...` ports, the radios (`WifiMaster<n>`) and the
/// stations of a radio (`WifiMaster<n>/WifiStation<m>`), which a target either lists or lacks.
/// The Wi-Fi networks that hang on a radio (`WifiMaster<n>/AccessPoint<m>`) are not hardware
/// of their own: they follow the radio's mapping. A switch VLAN is bound to its switch, not to
/// itself: see [`vlan_switch`].
pub(crate) fn is_hardware(name: &str) -> bool {
    bound_gigabit_ethernet(name)
        || name.starts_with("FastEthernet")
        || name.starts_with("Ethernet")
        || is_radio(name)
        || is_station(name)
}

/// The switch a VLAN interface hangs on: `GigabitEthernet0` for `GigabitEthernet0/Vlan10`.
///
/// A VLAN is created by the configuration, so a target that does not list it yet can still
/// get it; the hardware it needs is its switch. `None` for any other name, a switch port
/// included.
pub(crate) fn vlan_switch(name: &str) -> Option<&str> {
    let (switch, vlan) = name.split_once('/')?;
    let group = SWITCHES
        .iter()
        .find_map(|family| switch.strip_prefix(family))?;
    (digits(group) && vlan.strip_prefix("Vlan").is_some_and(digits)).then_some(switch)
}

/// Recognizes `GigabitEthernet<group>`, `GigabitEthernet<group>/<port>` and
/// `GigabitEthernet<group>/Vlan<id>`.
fn bound_gigabit_ethernet(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("GigabitEthernet") else {
        return false;
    };
    let mut parts = suffix.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(group), None, None) => digits(group),
        (Some(group), Some(port), None) => {
            digits(group) && (digits(port) || port.strip_prefix("Vlan").is_some_and(digits))
        }
        (Some(_) | None, Some(_) | None, Some(_) | None) => false,
    }
}

/// Recognizes the name of a station of a radio, `WifiMaster<n>/WifiStation<m>`.
pub(crate) fn is_station(name: &str) -> bool {
    name.split_once('/').is_some_and(|(radio, station)| {
        is_radio(radio) && station.strip_prefix("WifiStation").is_some_and(digits)
    })
}

/// Recognizes a Wi-Fi radio name, `WifiMaster<n>`.
pub(crate) fn is_radio(name: &str) -> bool {
    name.strip_prefix("WifiMaster").is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Recognizes a base Gigabit Ethernet port while excluding logical suffixes.
fn physical_gigabit_ethernet(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("GigabitEthernet") else {
        return false;
    };
    let mut parts = suffix.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(group), Some(port), None)
            if group.chars().all(|character| character.is_ascii_digit())
                && port.chars().all(|character| character.is_ascii_digit())
    )
}

/// Recognizes Wi-Fi radio and access-point hardware names.
fn physical_wifi(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("WifiMaster") else {
        return false;
    };
    let mut parts = suffix.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(radio), None, None) => radio.chars().all(|character| character.is_ascii_digit()),
        (Some(radio), Some(point), None) => {
            radio.chars().all(|character| character.is_ascii_digit())
                && (point.strip_prefix("AccessPoint").is_some_and(|number| {
                    number.chars().all(|character| character.is_ascii_digit())
                }) || point.strip_prefix("WifiStation").is_some_and(digits))
        }
        (Some(_) | None, Some(_) | None, Some(_) | None) => false,
    }
}

#[cfg(test)]
#[expect(clippy::missing_panics_doc, reason = "test contracts")]
mod tests {
    use super::{is_hardware, is_physical, vlan_switch};

    /// Names are classified by their documented shapes.
    ///
    /// The hardware prefixes, a base `GigabitEthernet<group>/<port>` port, a `WifiMaster<n>`
    /// radio and its `AccessPoint<m>` are physical; other names, non-numeric parts and extra
    /// path segments are logical.
    #[test]
    fn names_follow_the_documented_shapes() {
        for (name, physical) in [
            ("ISP", true),
            ("FastEthernet0/1", true),
            ("Usb0", true),
            ("Ethernet0", true),
            ("GigabitEthernet0/4", true),
            ("WifiMaster1", true),
            ("WifiMaster0/AccessPoint1", true),
            ("WifiMaster1/WifiStation0", true),
            ("ISP0", false),
            ("Bridge0", false),
            ("GigabitEthernet1", false),
            ("GigabitEthernet0/Vlan2", false),
            ("FastEthernet0/Vlan2", false),
            ("Ethernet0/Vlan2", false),
            ("GigabitEthernet0/4/1", false),
            ("WifiMasterA", false),
            ("WifiMaster0/AccessPointA", false),
            ("WifiMaster0/AccessPoint0/1", false),
            ("WifiMaster0/WifiStationA", false),
            ("WifiMaster0/WifiStation0/1", false),
        ] {
            assert_eq!(is_physical(name), physical, "{name}");
        }
    }

    /// Hardware names are the switch ports, VLANs, base ports and radios, and no other name.
    #[test]
    fn hardware_names_are_ports_vlans_base_ports_and_radios() {
        for (name, hardware) in [
            ("GigabitEthernet0/4", true),
            ("GigabitEthernet0/Vlan2", true),
            ("FastEthernet0/Vlan2", true),
            ("GigabitEthernet1", true),
            ("FastEthernet0/1", true),
            ("Ethernet0", true),
            ("WifiMaster0", true),
            ("WifiMaster1/WifiStation0", true),
            ("WifiMaster1/WifiStation", false),
            ("WifiMaster1/WifiStationA", false),
            ("WifiMaster1/WifiStation0/1", false),
            ("GigabitEthernet", false),
            ("GigabitEthernet0/", false),
            ("GigabitEthernet0/VlanA", false),
            ("GigabitEthernet0/4/1", false),
            ("WifiMaster0/AccessPoint1", false),
            ("WifiMasterA", false),
            ("Bridge0", false),
            ("ISP", false),
            ("Usb0", false),
        ] {
            assert_eq!(is_hardware(name), hardware, "{name}");
        }
    }

    /// A VLAN names the switch it hangs on, and no other name does.
    #[test]
    fn a_vlan_names_the_switch_it_hangs_on() {
        for (name, switch) in [
            ("GigabitEthernet0/Vlan10", Some("GigabitEthernet0")),
            ("GigabitEthernet1/Vlan2", Some("GigabitEthernet1")),
            ("FastEthernet0/Vlan2", Some("FastEthernet0")),
            ("Ethernet0/Vlan2", Some("Ethernet0")),
            ("GigabitEthernet0/4", None),
            ("GigabitEthernet0", None),
            ("GigabitEthernet/Vlan2", None),
            ("GigabitEthernet0/Vlan", None),
            ("GigabitEthernet0/VlanA", None),
            ("GigabitEthernet0/Vlan2/1", None),
            ("WifiMaster0/Vlan2", None),
            ("Bridge0/Vlan2", None),
            ("Vlan2", None),
        ] {
            assert_eq!(vlan_switch(name), switch, "{name}");
        }
    }
}
