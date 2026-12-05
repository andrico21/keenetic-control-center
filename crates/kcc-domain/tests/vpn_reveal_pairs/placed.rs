//! Where each planted key of [`Planted`] must be in a revealed read of the connections.
//!
//! A key is checked at the member that belongs to its own connection and peer, and its text
//! is counted in the whole document: once where it belongs, never anywhere else, and not at
//! all for a connection the read was not about. The keys of the status answer are never
//! counted in.

use serde_json::{Value, json};

use crate::planted::{Connection, Planted};

/// `key` as one segment of a JSON pointer.
fn segment(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The connections of a VPN clients read, as an object keyed by their ids.
fn by_id(clients: &Value) -> Value {
    Value::Object(
        clients
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|client| Some((client.get("id")?.as_str()?.to_owned(), client.clone())))
            .collect(),
    )
}

/// What a read of the connection `shown` lists: the pointer of each key and the key.
type Places = fn(&Connection) -> [(String, &str); 3];

/// Checks the keys of `planted` in `document`.
///
/// Each connection listed in `shown` has its keys at the pointers of `places`, and each of
/// those keys is in the text of `document` once; no key of another connection and no private
/// key of a status answer is in it at all.
///
/// # Panics
///
/// Panics when a key is missing, misplaced or shown twice.
fn check(document: &Value, planted: &Planted, shown: &[usize], places: Places) {
    let text = document.to_string();
    for (index, connection) in planted.connections.iter().enumerate() {
        let listed = shown.contains(&index);
        for (pointer, key) in places(connection) {
            assert!(
                !listed || document.pointer(&pointer).and_then(Value::as_str) == Some(key),
                "the key at {pointer} is not the connection's own"
            );
            assert_eq!(
                text.matches(key).count(),
                usize::from(listed),
                "copies of a key of {} (at {pointer})",
                connection.name
            );
        }
        assert_eq!(
            text.matches(connection.status_private.as_str()).count(),
            0_usize,
            "the status answer's private key of {} is shown",
            connection.name
        );
    }
}

/// The pointers of a connection's keys in a VPN clients read keyed by id.
fn in_clients(connection: &Connection) -> [(String, &str); 3] {
    let base = format!("/{}/wireguard", connection.name);
    let [first, second] = &connection.peers;
    [
        (format!("{base}/private-key"), &connection.private),
        (
            format!("{base}/peers/{}/preshared-key", segment(&first.public)),
            &first.preshared,
        ),
        (
            format!("{base}/peers/{}/preshared-key", segment(&second.public)),
            &second.preshared,
        ),
    ]
}

/// The pointers of a connection's keys in an interface list keyed by name; the peer rows are
/// in the order they were planted, and each row names its peer.
fn in_interfaces(connection: &Connection) -> [(String, &str); 3] {
    let base = format!("/{}/wireguard", connection.name);
    let [first, second] = &connection.peers;
    [
        (format!("{base}/private-key"), &connection.private),
        (format!("{base}/peer/0/preshared-key"), &first.preshared),
        (format!("{base}/peer/1/preshared-key"), &second.preshared),
    ]
}

/// Checks a VPN clients read (an array of connections) that is about the connections
/// `shown`.
pub(crate) fn assert_clients(clients: &Value, planted: &Planted, shown: &[usize]) {
    check(&by_id(clients), planted, shown, in_clients);
}

/// Checks an interface list that is about the connections `shown`, and that each peer row
/// still names the peer whose preshared key it holds.
///
/// # Panics
///
/// Panics when a key is missing, misplaced or shown twice, or a row names another peer.
pub(crate) fn assert_interfaces(list: &Value, planted: &Planted, shown: &[usize]) {
    check(list, planted, shown, in_interfaces);
    for connection in shown
        .iter()
        .filter_map(|index| planted.connections.get(*index))
    {
        for (row, peer) in connection.peers.iter().enumerate() {
            let pointer = format!("/{}/wireguard/peer/{row}/public-key", connection.name);
            assert_eq!(
                list.pointer(&pointer),
                Some(&json!(peer.public)),
                "row {row} of {} names another peer",
                connection.name
            );
        }
    }
}

/// Checks the read of the one interface `planted.connections[index]` (an interface object).
pub(crate) fn assert_interface(one: &Value, planted: &Planted, index: usize) {
    let name = planted
        .connections
        .get(index)
        .map_or_default(|connection| connection.name);
    assert_interfaces(&json!({ name: one }), planted, &[index]);
}
