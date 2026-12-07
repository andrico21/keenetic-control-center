//! The pieces of the generated strings and the fixed-seed generator that picks them.

use serde_json::{Value, json};

use super::super::agreement_tests::{hex, pem, token};
use crate::anonymize::{fold::fold, is_synthetic};

/// The next value of a fixed-seed generator (`SplitMix64`).
pub(super) fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let first = (*state ^ (*state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let second = (first ^ (first >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    second ^ (second >> 31)
}

/// The names a run learns, built at run time.
pub(super) struct Planted {
    /// A host name of seven or more characters: replaced anywhere.
    host: String,
    /// A host name of four characters: replaced as a whole word.
    short: String,
    /// An SSID.
    ssid: String,
    /// A user name.
    user: String,
    /// A secret.
    secret: String,
    /// A serial.
    serial: String,
}

impl Planted {
    /// The planted names.
    pub(super) fn new() -> Self {
        Self {
            host: format!("planted-host-{}", 41_u8),
            short: "qzvx".to_owned(),
            ssid: format!("planted-ssid-{}", 42_u8),
            user: format!("planted-user-{}", 43_u8),
            secret: format!("planted-secret-{}", 44_u8),
            serial: format!("planted-serial-{}", 45_u8),
        }
    }

    /// An answer that teaches a run every name.
    pub(super) fn answer(&self) -> Value {
        json!({
            "hostname": self.host, "name": self.short, "ssid": self.ssid,
            "user": {self.user.clone(): {"tag": ["cli"]}},
            "password": self.secret, "serial": self.serial,
        })
    }

    /// Every name.
    fn texts(&self) -> [&str; 6] {
        [
            &self.host,
            &self.short,
            &self.ssid,
            &self.user,
            &self.secret,
            &self.serial,
        ]
    }
}

/// The syntax pieces of a generated string.
///
/// They are URL parts, query parameters with credential and ordinary names, placeholders,
/// markers and quoting characters. None can spell an address or a MAC, not even next to an
/// alias number: those are rewritten once to a documentation address, which a second pass
/// would map again.
fn syntax() -> Vec<String> {
    [
        "https://",
        "http://",
        "://",
        "ftp://",
        "ssh://",
        "@",
        "/",
        "?",
        "&",
        "#",
        "=",
        "==",
        " ",
        "\n",
        "\"",
        "'",
        "<",
        ">",
        "`",
        "\\",
        "%",
        "-----",
        "-----BEGIN KEY-----",
        "-----END KEY-----",
        "ns3 ",
        "<redacted>",
        "user",
        "user:pw",
        "dyn.example",
        "[::1]",
        "{",
        "}",
        "$",
        "${",
        "{}",
        "{x}",
        "${x}",
        "$x",
        "{{x}}",
        "{a b}",
        "$$",
        "{x}y",
        "password",
        "pass",
        "pwd",
        "key",
        "token",
        "secret",
        "apikey",
        "api_key",
        "username",
        "hostname",
        "myip",
        "offline",
        "-",
        "_",
        ".",
        "password=",
        "token=",
        "key={k}",
        "pass=${p}",
        "pwd=$p",
        "token=<redacted>",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The pieces a generated string is made of.
///
/// They are the syntax, the secret shapes, the shapes that used to be rewritten into another
/// one (a token in a placeholder, a token that swallows the slash before an `@`, a run glued
/// to an address) and the learned names.
pub(super) fn pieces(planted: &Planted) -> Vec<String> {
    let mut found = syntax();
    found.extend([
        token(32),
        token(40),
        hex(32),
        format!("{}=", token(43)),
        token(31),
        pem(),
        format!("password={{{}}}", token(40)),
        format!("password=${}", token(40)),
        format!("key={{{}}}&", hex(32)),
        "https://github.com/user/repo/blob/".to_owned(),
        hex(40),
        "/README@v1".to_owned(),
        format!("{}==password=a", token(30)),
        format!("Zq7{}{}.1.2.3", "k".repeat(26), 10_u8),
        format!("https://example.org/api/v1/{}@host", token(35)),
        format!("https://pkg.example/path/{}/file@1.2.3", hex(40)),
    ]);
    for text in planted.texts() {
        found.extend([
            text.to_owned(),
            format!("password={{{text}}}"),
            format!("token=${text}"),
            format!("{}{text}", token(26)),
            format!("{text}{}", token(26)),
        ]);
    }
    found
}

/// The names a hostile run learns: the ones the rules cannot replace in every spelling.
///
/// They are percent- and plus-encodable names, a short one with punctuation, a name that is the
/// prefix of text an alias makes, names spelled like an alias, names that only start like one, a name that is a substring of an alias or of the marker and an
/// address.
pub(super) struct Hostile {
    /// Host names, in the order they are learned.
    hosts: Vec<String>,
    /// An address outside the kept ranges.
    address: String,
}

impl Hostile {
    /// The hostile names.
    pub(super) fn new() -> Self {
        let hosts = vec![
            format!("labrador-gw{}x", 7_u8),
            format!("labrador gw{}x", 7_u8),
            format!("x={}&z", "y"),
            format!("{}://h", "https"),
            "$pw12".to_owned(),
            format!("host-{}", 7_u8),
            format!("user-{}", 3_u8),
            format!("ssid-{}", 5_u8),
            format!("schedule-{}", 2_u8),
            format!("{0}-{0}", "0".repeat(4)),
            "host-printer".to_owned(),
            "ost-12".to_owned(),
            "redacted".to_owned(),
            format!("user-{}a", 3_u8),
        ];
        Self {
            hosts,
            address: format!("{}.0.0.1", 10_u8),
        }
    }

    /// An answer that teaches a run every name.
    pub(super) fn answer(&self) -> Value {
        let rows: Vec<Value> = self
            .hosts
            .iter()
            .map(|name| json!({"hostname": name}))
            .collect();
        json!({"rows": rows, "note": self.address})
    }

    /// The pieces of a generated string: the syntax, the marker and each name in the spellings
    /// the rules do not replace (as is, encoded, glued to a letter, a scheme, an `@` or the
    /// marker, and after a character that case folding turns into two), and the address glued.
    pub(super) fn pieces(&self) -> Vec<String> {
        let mut found = syntax();
        let address = &self.address;
        found.extend([
            address.clone(),
            format!("0{address}"),
            format!("{address}:0{address}"),
            format!("a{address}b"),
        ]);
        for name in &self.hosts {
            found.extend([
                name.clone(),
                name.to_uppercase(),
                encoded(name, "%20"),
                encoded(name, "+"),
                format!("{name}x"),
                format!("x{name}"),
                format!("https://{name}"),
                format!("{name}@host"),
                format!("<redacted>{name}"),
                format!("\u{130}{name}"),
            ]);
        }
        found
    }

    /// Every name a text must not hold: the hosts, folded, that are six or more characters and
    /// have no shape of an alias (the self-check lists no other).
    pub(super) fn listed(&self) -> Vec<String> {
        self.hosts
            .iter()
            .filter(|name| name.chars().count() >= 6 && !is_synthetic(name))
            .map(|name| fold(name))
            .collect()
    }
}

/// `name` with every character other than an ASCII letter or digit percent-encoded, a space as
/// `space`.
fn encoded(name: &str, space: &str) -> String {
    name.chars()
        .map(|character| match character {
            ' ' => space.to_owned(),
            other if other.is_ascii_alphanumeric() => other.to_string(),
            other => format!("%{:02X}", u32::from(other)),
        })
        .collect()
}
