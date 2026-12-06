//! Two WireGuard connections with two peers each, planted in the real-shape answers of a
//! KN-1811 on 5.1.10 with keys made at run time.
//!
//! The suites of the four front ends that reveal WireGuard keys include this file to check
//! that every key ends up under its own connection and its own peer. The four public keys
//! share their first 38 characters, and each connection's rows are planted in the REVERSE of
//! the order of their public keys (the later key first), so a lookup by prefix or by position
//! finds the wrong peer where a lookup by public key does not. Every private and preshared
//! key is different. A connection's private key is
//! planted in the configuration answer and another in the status answer, which a read must
//! never show.

use core::hash::{BuildHasher as _, Hasher as _};
use std::hash::RandomState;

use serde_json::{Map, Value, json};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// The Base64 alphabet.
const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `count` random characters of the Base64 alphabet.
fn random_text(count: u8) -> String {
    (0..count)
        .filter_map(|round| {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u8(round);
            let [byte, ..] = hasher.finish().to_le_bytes();
            ALPHABET.chars().nth(usize::from(byte & 0x3f))
        })
        .collect()
}

/// A WireGuard-shaped key: 43 random Base64 characters and the padding.
fn random_key() -> String {
    format!("{}=", random_text(43))
}

/// One peer of a connection.
pub(crate) struct Peer {
    /// Its public key.
    pub public: String,
    /// Its preshared key.
    pub preshared: String,
}

impl Peer {
    /// A peer whose public key is `prefix`, the letter of `number` and random characters.
    fn new(prefix: &str, number: u8) -> Self {
        let letter = char::from(b'A'.saturating_add(number));
        Self {
            public: format!("{prefix}{letter}{}=", random_text(4)),
            preshared: random_key(),
        }
    }
}

/// One WireGuard connection.
pub(crate) struct Connection {
    /// The interface name.
    pub name: &'static str,
    /// The private key of the configuration answer.
    pub private: String,
    /// The private key of the status answer, which no read shows.
    pub status_private: String,
    /// Its two peers, in the order of their rows.
    pub peers: [Peer; 2],
}

impl Connection {
    /// A connection `name` whose peers are numbered from `first`; the row of the later
    /// public key comes first, so the rows are not in the order of the sorted keys.
    fn new(name: &'static str, prefix: &str, first: u8) -> Self {
        Self {
            name,
            private: random_key(),
            status_private: random_key(),
            peers: [
                Peer::new(prefix, first.saturating_add(1)),
                Peer::new(prefix, first),
            ],
        }
    }
}

/// The two planted connections.
pub(crate) struct Planted {
    /// `Wireguard0` and `Wireguard1`.
    pub connections: [Connection; 2],
}

/// The members of the object at `pointer` in `answer`.
///
/// # Errors
///
/// Returns the pointer when `answer` holds no object there.
fn members<'answer>(
    answer: &'answer mut Value,
    pointer: &str,
) -> Result<&'answer mut Map<String, Value>, String> {
    answer
        .pointer_mut(pointer)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| format!("no object at {pointer}"))
}

/// Makes the `peer` rows of the connection at `base` two copies of its first row, naming
/// the peers by `member` and, when a preshared key is given, setting it.
///
/// # Errors
///
/// Returns the pointer of the rows the answer lacks.
fn rows(
    answer: &mut Value,
    base: &str,
    member: &str,
    peers: [(&str, Option<&str>); 2],
) -> Result<(), String> {
    let pointer = format!("{base}/peer");
    let rows = answer
        .pointer_mut(&pointer)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| format!("no rows at {pointer}"))?;
    let template = rows
        .first()
        .cloned()
        .ok_or_else(|| format!("no first row at {pointer}"))?;
    rows.clear();
    for (public, preshared) in peers {
        let mut row = template.clone();
        let object = row
            .as_object_mut()
            .ok_or_else(|| format!("a row at {pointer} is not an object"))?;
        drop(object.insert(member.to_owned(), json!(public)));
        if let Some(key) = preshared {
            drop(object.insert("preshared-key".to_owned(), json!(key)));
        }
        rows.push(row);
    }
    Ok(())
}

impl Planted {
    /// Fresh random keys.
    pub(crate) fn new() -> Self {
        let prefix = random_text(38);
        Self {
            connections: [
                Connection::new("Wireguard0", &prefix, 0),
                Connection::new("Wireguard1", &prefix, 2),
            ],
        }
    }

    /// The `show interface` answer and the `interface` configuration node of a router with
    /// the connections planted.
    ///
    /// # Errors
    ///
    /// Returns the pointer the committed real-shape fixtures lack.
    pub(crate) fn answers(&self) -> Result<(Value, Value), String> {
        let mut shown: Value =
            serde_json::from_str(INTERFACES).map_err(|error| error.to_string())?;
        let whole: Value =
            serde_json::from_str(RC_INTERFACES).map_err(|error| error.to_string())?;
        let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
        for connection in &self.connections {
            let base = format!("/{}/wireguard", connection.name);
            let [first, second] = &connection.peers;
            drop(
                members(&mut shown, &base)?
                    .insert("private-key".to_owned(), json!(connection.status_private)),
            );
            drop(
                members(&mut configured, &base)?
                    .insert("private-key".to_owned(), json!(connection.private)),
            );
            rows(
                &mut shown,
                &base,
                "public-key",
                [(&first.public, None), (&second.public, None)],
            )?;
            rows(
                &mut configured,
                &base,
                "key",
                [
                    (&first.public, Some(&first.preshared)),
                    (&second.public, Some(&second.preshared)),
                ],
            )?;
        }
        Ok((shown, configured))
    }
}
