//! The pieces of the generated strings and the fixed-seed generator that picks them.

use serde_json::{Value, json};

use super::super::agreement_tests::{hex, pem, token};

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
