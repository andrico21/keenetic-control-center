//! Deterministic synthetic show data shared by every model profile.

use serde_json::{Map, Value, json};

mod dyndns;
mod monitor;

use crate::model::Model;

/// Adds all generated domain fixtures to a model seed.
pub(super) fn enrich(show: &mut Value, model: Model) {
    let Some(root) = show.as_object_mut() else {
        return;
    };
    enrich_interfaces(root, model);
    let fixtures = [
        ("ip/hotspot", hotspot()),
        ("ip/dhcp/bindings", leases()),
        ("ip/arp", neighbours()),
        ("associations", associations()),
        ("interface/stat", interface_stats()),
        (
            "ip/policy",
            json!({"Policy0":{"description":"Default fixture policy","mark":"ffffaa0","table4":42_u8,"table6":42_u8,"route4":{"route":[]},"route6":{"route6":[]}}}),
        ),
        (
            "ipv6/route",
            json!({"route6":[{"destination":"2001:db8:1::/48","gateway":"2001:db8::1","interface":"ISP","metric":10_u8}]}),
        ),
        ("ip/nat", nat_rows()),
        (
            "internet/status",
            json!({"enabled":true,"reliable":true,"internet":true,"gateway-accessible":true,"dns-accessible":true,"host-accessible":true,"captive-accessible":false}),
        ),
        (
            "dns-proxy",
            json!({"proxy-status":[{"proxy-name":"System","proxy-config":"proxy-config-0","proxy-stat":"proxy-stat-0","proxy-tls":{},"proxy-tls-filters":{"server-tls":[]},"proxy-https":{},"proxy-https-filters":{"server-https":[]}}]}),
        ),
        (
            "media",
            json!({"Media0":{"bus":"usb","ejectable":true,"removable":true,"state":"ACTIVE","manufacturer":"fixture-vendor","product":"fixture-storage","serial":"0000000000","size":"8000000000","initialize-supported":["default","ext4","ntfs"],"partition":{"Partition1":{"id":"Partition1","label":"fixture-media","uuid":"0f1e2d3c-4b5a-4978-8796-a5b4c3d2e1f0","fstype":"ext4","state":"MOUNTED","total":"8000000000","free":"6000000000","check-supported":true,"format-supported":["ext4"],"used-by":[]}}}}),
        ),
        ("printers", json!({})),
        (
            "usb",
            json!({"device":{"Usb0":{"DEVICE":"/devices/platform/usb/1-1","DEVPATH":"/devices/platform/usb/1-1/1-1:1.0","port":"1","power-control":"yes","subsystem":"storage","usb-version":"2.00"}}}),
        ),
        (
            "schedule",
            json!({"Schedule0":{"action":[{"type":"start","time":"07:00","dow":"Mon","left":3600_u32,"next":true},{"type":"stop","time":"22:00","dow":"Mon","left":57600_u32}]}}),
        ),
        (
            "ndns",
            json!({"name":"router","domain":"fixture.invalid","booked":"router","updated":true,"access":"cloud","address":"203.0.113.11","ttp":{"direct":false,"interface":"ISP"}}),
        ),
        (
            "mws/member",
            json!([{"cid":"Extender0","known-host":"fixture-extender","mac":"02:00:00:00:20:01","model":"model-1","hw_id":"model-1","mode":"extender","ip":"192.0.2.20","fw":"5.1.10","associations":2_u32,"internet-available":true,"cloud-agent-state":"ACTIVE"}]),
        ),
        ("mws/associations", json!({})),
        ("upnp/redirect", json!({})),
        ("dyndns/updaters", dyndns::updaters()),
        ("interface/channels", monitor::channels()),
        ("interface/wps/status", monitor::wps_status()),
        (
            "interface/channel-utilization/rrd",
            monitor::radio_series(4),
        ),
        ("interface/spectrum/rrd", monitor::radio_series(3)),
        ("ip/hotspot/rrd", monitor::client_series()),
        ("ip/hotspot/summary", monitor::ranking()),
        ("ip/hotspot/chart", monitor::ranking()),
    ];
    for (key, value) in fixtures {
        drop(root.insert(key.to_owned(), value));
    }
}

/// Adds radios and access points while retaining seeded interfaces.
fn enrich_interfaces(root: &mut Map<String, Value>, model: Model) {
    let Some(interfaces) = root.get_mut("interface").and_then(Value::as_object_mut) else {
        return;
    };
    let next = interfaces.len();
    let entries = [
        ("WifiMaster0", radio("WifiMaster0", next, "2.4", 1_u8)),
        (
            "WifiMaster1",
            radio("WifiMaster1", next.saturating_add(1), "5", 36_u8),
        ),
        (
            "WifiMaster1/AccessPoint0",
            access_point("WifiMaster1/AccessPoint0", next.saturating_add(2), "ssid-5"),
        ),
        (
            "WifiMaster0/AccessPoint1",
            access_point(
                "WifiMaster0/AccessPoint1",
                next.saturating_add(3),
                "ssid-guest",
            ),
        ),
        (
            "WifiMaster0/WifiStation0",
            station("WifiMaster0/WifiStation0", next.saturating_add(4)),
        ),
        (
            "WifiMaster1/WifiStation0",
            station("WifiMaster1/WifiStation0", next.saturating_add(5)),
        ),
    ];
    for (name, value) in entries {
        drop(interfaces.insert(name.to_owned(), value));
    }
    let address = match model {
        Model::Kn1811 => "203.0.113.11",
        Model::Kn1010 => "203.0.113.12",
        Model::Kn3810 => "203.0.113.13",
        Model::Nc3013 => "203.0.113.14",
    };
    if let Some(wan) = interfaces.get_mut("ISP").and_then(Value::as_object_mut) {
        drop(wan.insert("address".to_owned(), Value::String(address.to_owned())));
    }
}

/// Builds one radio interface.
fn radio(id: &str, index: usize, band: &str, channel: u8) -> Value {
    json!({"id":id,"index":index,"interface-name":id,"type":"WifiMaster","description":"Fixture radio","traits":["Wireless"],"link":"up","state":"up","mtu":1500_u16,"admin-only":false,"band":band,"channel":channel})
}

/// Builds one access-point interface.
fn access_point(id: &str, index: usize, ssid: &str) -> Value {
    json!({"id":id,"index":index,"interface-name":id,"type":"AccessPoint","description":"Fixture Wi-Fi","traits":["Wireless"],"link":"up","state":"up","mtu":1500_u16,"admin-only":false,"ssid":ssid})
}

/// Builds one station interface as the capture lists an unconfigured one: down and not
/// connected.
fn station(id: &str, index: usize) -> Value {
    json!({"id":id,"index":index,"interface-name":id,"type":"WifiStation","description":"Fixture station","traits":["Wireless"],"link":"down","state":"down","connected":"no","mtu":1500_u16,"admin-only":false})
}

/// One fixture client.
struct Host {
    /// Last byte of the MAC address; the IPv4 address ends in 20 more.
    suffix: u8,
    /// The name it is registered under, or the DHCP host name it sends.
    name: &'static str,
    /// The interface it is seen on.
    interface: &'static str,
    /// Whether it is a registered host.
    registered: bool,
    /// Its access decision.
    access: &'static str,
    /// Received and sent bytes.
    traffic: (u32, u32),
    /// The signal of a wireless client.
    rssi: Option<i8>,
}

/// Builds one fixture client.
const fn client(
    suffix: u8,
    name: &'static str,
    interface: &'static str,
    (registered, access): (bool, &'static str),
    traffic: (u32, u32),
    rssi: Option<i8>,
) -> Host {
    Host {
        suffix,
        name,
        interface,
        registered,
        access,
        traffic,
        rssi,
    }
}

/// The six fixture clients, wired and wireless.
const CLIENTS: [Host; 6] = [
    client(
        1,
        "wired-registered",
        "Bridge0",
        (true, "permit"),
        (12000, 8000),
        None,
    ),
    client(
        2,
        "wired-unregistered",
        "Bridge0",
        (false, "permit"),
        (3000, 2000),
        None,
    ),
    client(
        3,
        "phone-registered",
        "WifiMaster0/AccessPoint0",
        (true, "permit"),
        (45000, 21000),
        Some(-42),
    ),
    client(
        4,
        "tablet-unregistered",
        "WifiMaster0/AccessPoint1",
        (false, "deny"),
        (9000, 4000),
        Some(-58),
    ),
    client(
        5,
        "laptop-registered",
        "WifiMaster1/AccessPoint0",
        (true, "permit"),
        (98000, 76000),
        Some(-37),
    ),
    client(
        6,
        "guest-unregistered",
        "WifiMaster1/AccessPoint0",
        (false, "permit"),
        (7000, 5000),
        Some(-66),
    ),
];

/// The MAC address and IPv4 address of `client`.
fn identity(client: &Host) -> (String, String) {
    (
        format!("02:00:00:00:10:{:02x}", client.suffix),
        format!("192.0.2.{}", client.suffix.saturating_add(20)),
    )
}

/// Builds the six connected clients in the router's `{"host":[...]}` shape: registered
/// clients carry their name, the others only a DHCP host name.
fn hotspot() -> Value {
    let hosts = CLIENTS.each_ref().map(|client| {
        let (mac, ip) = identity(client);
        let (rx, tx) = client.traffic;
        let name = client.name;
        let mut row = json!({
            "mac":mac,"via":mac,"ip":ip,"ip6":[],"hostname":name,
            "name":if client.registered { name } else { "" },
            "interface":{"id":client.interface,"name":"Home","description":"Fixture segment"},
            "registered":client.registered,"access":client.access,"policy":"Policy0",
            "schedule":if client.registered { "Schedule0" } else { "" },
            "priority":6_u8,"active":true,"rxbytes":rx,"txbytes":tx,"uptime":600_u16,
            "link":"up","mws-backhaul":false,
            "traffic-shape":{"rx":0_u8,"tx":0_u8,"mode":"mac","schedule":""}
        });
        if let (Some(signal), Some(fields)) = (client.rssi, row.as_object_mut()) {
            drop(fields.insert("rssi".to_owned(), json!(signal)));
            drop(fields.insert("ap".to_owned(), json!(client.interface)));
        }
        row
    });
    json!({"host":hosts})
}

/// Builds the clients' DHCP leases in the router's `{"lease":[...]}` shape; the last
/// never expires.
fn leases() -> Value {
    let rows = CLIENTS.each_ref().map(|client| {
        let (mac, ip) = identity(client);
        let mut row =
            json!({"ip":ip,"mac":mac,"via":mac,"hostname":client.name,"expires":3600_u16});
        if let Some(fields) = row.as_object_mut() {
            if client.registered {
                drop(fields.insert("name".to_owned(), json!(client.name)));
            }
            if client.suffix == 6 {
                drop(fields.insert("expires".to_owned(), json!("infinity")));
            }
        }
        row
    });
    json!({"lease":rows})
}

/// Builds the clients' ARP rows, named as the router names them.
fn neighbours() -> Value {
    Value::Array(
        CLIENTS
            .iter()
            .map(|client| {
                let (mac, ip) = identity(client);
                json!({"ip":ip,"mac":mac,"name":client.name,"interface":"Bridge0","state":"REACHABLE"})
            })
            .collect(),
    )
}

/// Builds wireless association rows in the `{"station": [...]}` envelope and with the
/// field names of a captured KN-1811 5.1.10 answer.
fn associations() -> Value {
    json!({"station": [
        {"mac":"02:00:00:00:10:03","ap":"WifiMaster0/AccessPoint0","authenticated":true,"psm":false,"rssi":-42_i8,"rxrate":144_u16,"txrate":144_u16,"rxbytes":450_000_u64,"txbytes":210_000_u64,"uptime":3600_u32,"ht":20_u8,"mode":"11n","gi":800_u16,"mcs":7_u8,"txss":2_u8,"ebf":false,"pmf":false,"security":"wpa2-psk"},
        {"mac":"02:00:00:00:10:04","ap":"WifiMaster0/AccessPoint1","authenticated":true,"psm":true,"rssi":-58_i8,"rxrate":72_u16,"txrate":65_u16,"rxbytes":90_000_u64,"txbytes":40_000_u64,"uptime":600_u32,"ht":20_u8,"mode":"11n","gi":800_u16,"mcs":4_u8,"txss":1_u8,"ebf":false,"pmf":false,"security":"wpa2-psk"},
        {"mac":"02:00:00:00:10:05","ap":"WifiMaster1/AccessPoint0","authenticated":true,"psm":false,"rssi":-37_i8,"rxrate":866_u16,"txrate":780_u16,"rxbytes":980_000_u64,"txbytes":760_000_u64,"uptime":7200_u32,"ht":80_u8,"mode":"11n","gi":400_u16,"mcs":9_u8,"txss":2_u8,"ebf":true,"pmf":true,"security":"wpa3-psk"},
        {"mac":"02:00:00:00:10:06","ap":"WifiMaster1/AccessPoint0","authenticated":true,"psm":false,"rssi":-66_i8,"rxrate":173_u16,"txrate":130_u16,"rxbytes":70_000_u64,"txbytes":50_000_u64,"uptime":60_u32,"ht":40_u8,"mode":"11n","gi":800_u16,"mcs":5_u8,"txss":1_u8,"ebf":false,"pmf":true,"security":"wpa3-psk"}
    ]})
}

/// Builds interface counters keyed by interface id.
fn interface_stats() -> Value {
    json!({
        "ISP":{"id":"ISP","rxbytes":123_456_789_u64,"txbytes":98_765_432_u64,"rxpackets":120_000_u64,"txpackets":98_000_u64},
        "Bridge0":{"id":"Bridge0","rxbytes":76_543_210_u64,"txbytes":45_678_901_u64,"rxpackets":76_000_u64,"txpackets":45_000_u64},
        "WifiMaster0":{"id":"WifiMaster0","rxbytes":23_456_789_u64,"txbytes":12_345_678_u64},
        "WifiMaster1":{"id":"WifiMaster1","rxbytes":34_567_890_u64,"txbytes":23_456_789_u64}
    })
}

/// Builds a large synthetic NAT table in the captured row shape: outbound connections
/// whose reply goes to the translated address `198.51.100.200`.
fn nat_rows() -> Value {
    Value::Array(
        (0_u16..450_u16)
            .map(|index| {
                let source = format!(
                    "192.0.2.{}",
                    index
                        .checked_rem(200)
                        .unwrap_or_default()
                        .saturating_add(20)
                );
                let sport = 10000_u16.saturating_add(index);
                let dport = 20000_u16.saturating_add(index);
                json!({
                    "protocol":if index.is_multiple_of(2) {"tcp"} else {"udp"},
                    "src":source,"sport":sport,"dst":"203.0.113.200","dport":dport,
                    "src-out":"203.0.113.200","sport-out":dport,
                    "dst-out":"198.51.100.200","dport-out":30000_u16.saturating_add(index),
                    "bytes":u64::from(index).saturating_mul(700),"packets":u64::from(index),
                    "bytes-out":u64::from(index).saturating_mul(1000),"packets-out":u64::from(index)
                })
            })
            .collect(),
    )
}
