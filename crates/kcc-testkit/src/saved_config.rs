//! A router's saved configuration as its file download ships it.
//!
//! `GET /ci/startup-config.txt` on a KN-1811 on firmware 5.1.10 answers CRLF line endings
//! and six leading `! $$$ ` header lines in the order [`HEADER_ORDER`]. Its `Md5 checksum`
//! is the MD5 of the exact bytes after those lines: every CRLF kept, the final one too.
//! [`real_shape`] builds such a file from commands, so no test or fake needs a committed
//! copy whose digest could drift (the repository stores text with LF only).

use core::{fmt::Write as _, mem};
use std::{fs, io};

use kcc_config::config_text::{ConfigHeader, ParseError, parse, print};
use md5::{Digest as _, Md5};

use crate::capture::replay::committed_directory;

/// The header fields of a router's file, in the order it writes them.
pub const HEADER_ORDER: [&str; 6] = [
    "Agent",
    "Last change",
    "Md5 checksum",
    "Model",
    "Username",
    "Version",
];

/// Lowercase hex MD5 of `bytes`, as the `Md5 checksum` field spells it.
#[inline]
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in Md5::digest(bytes) {
        let _result = write!(hex, "{byte:02x}");
    }
    hex
}

/// `text` with every line ending written as CRLF.
#[inline]
#[must_use]
pub fn crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// The header of a synthetic router file: the agent, last-change time and user a router
/// reports, `model` and `version` as given.
#[inline]
#[must_use]
pub fn header(model: &str, version: &str) -> ConfigHeader {
    let text = format!(
        "! $$$ Agent: http/rci\n! $$$ Last change: Sat, 1 Jan 2000 00:00:00 GMT\n\
         ! $$$ Model: {model}\n! $$$ Username: admin\n! $$$ Version: {version}\n"
    );
    parse(&text).map_or_default(|ast| ast.header)
}

/// The file a router sends for the canonical `commands` (LF text without a header).
///
/// CRLF endings, the fields of `header` in [`HEADER_ORDER`] (its own `md5` is ignored) and
/// the checksum computed over the exact body bytes.
#[inline]
#[must_use]
pub fn real_shape(header: &ConfigHeader, commands: &str) -> String {
    let body = crlf(commands);
    let checksum = digest(body.as_bytes());
    let values = [
        header.agent.as_deref(),
        header.last_change.as_deref(),
        Some(checksum.as_str()),
        header.model.as_deref(),
        header.username.as_deref(),
        header.version.as_deref(),
    ];
    let mut text = String::with_capacity(body.len().saturating_add(256));
    for (name, value) in HEADER_ORDER.into_iter().zip(values) {
        if let Some(found) = value {
            let _result = write!(text, "! $$$ {name}: {found}\r\n");
        }
    }
    text.push_str(&body);
    text
}

/// The file a router sends for the configuration in `text`, whatever its endings and
/// header: its commands printed canonically under its own header fields.
///
/// # Errors
///
/// Returns the parse error when `text` is not a configuration.
#[inline]
pub fn reseal(text: &str) -> Result<String, ParseError> {
    let mut ast = parse(text)?;
    let header = mem::take(&mut ast.header);
    Ok(real_shape(&header, &print(&ast)))
}

/// `text` split after its leading `! $$$ ` header lines: the header, and the bytes the
/// `Md5 checksum` of a router's file covers.
#[inline]
#[must_use]
pub fn split(text: &str) -> (&str, &str) {
    let mut start = 0_usize;
    for line in text.split_inclusive('\n') {
        if !line.trim_start().starts_with("! $$$ ") {
            break;
        }
        start = start.saturating_add(line.len());
    }
    text.split_at_checked(start).unwrap_or_default()
}

/// The file a real KN-1811 on 5.1.10 sends, made from the committed real-shape running
/// configuration.
///
/// Its commands and header values, a router's endings and field order, and a checksum
/// computed here.
///
/// # Errors
///
/// Returns why the committed configuration cannot be read or parsed.
#[inline]
pub fn committed() -> io::Result<String> {
    let text = fs::read_to_string(committed_directory().join("running-config.txt"))?;
    reseal(&text).map_err(io::Error::other)
}

/// The `Md5 checksum` value the header of `text` states.
#[inline]
#[must_use]
pub fn stated(text: &str) -> Option<&str> {
    split(text)
        .0
        .lines()
        .find_map(|line| line.strip_prefix("! $$$ Md5 checksum: "))
}

/// `text` stating `checksum` instead of the digest it carries; its bytes are not touched.
#[inline]
#[must_use]
pub fn with_checksum(text: &str, checksum: &str) -> String {
    stated(text).map_or_else(
        || text.to_owned(),
        |stated| text.replacen(stated, checksum, 1),
    )
}

/// The bytes after the leading `! $$$ ` header lines of `text`.
#[inline]
#[must_use]
pub fn body_of(text: &str) -> &str {
    split(text).1
}

#[cfg(test)]
mod tests {
    use core::error::Error;

    use super::{HEADER_ORDER, body_of, crlf, digest, header, real_shape, reseal};

    /// The router's own spelling: six CRLF header lines in its order, then a CRLF body
    /// whose MD5 is the `Md5 checksum` field.
    #[test]
    #[expect(
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )]
    fn the_shape_is_the_one_a_router_sends() {
        let text = real_shape(
            &header("KN-1811", "5.1.10"),
            "system\n description lab\n!\n",
        );
        let lines: Vec<&str> = text.split("\r\n").collect();
        for (line, name) in lines.iter().zip(HEADER_ORDER) {
            assert!(line.starts_with(&format!("! $$$ {name}: ")), "{name}");
        }
        assert_eq!(
            lines.last().copied(),
            Some(""),
            "ends with the final CRLF, no bare LF: {text:?}"
        );
        assert_eq!(text.matches('\n').count(), text.matches("\r\n").count());
        let body = body_of(&text);
        assert_eq!(body, "system\r\n description lab\r\n!\r\n");
        assert!(
            text.contains(&format!("Md5 checksum: {}", digest(body.as_bytes()))),
            "the digest covers the exact body bytes"
        );
    }

    /// Re-sealing prints the commands canonically and keeps the header values.
    #[test]
    #[expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )]
    #[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
    fn resealing_a_file_with_other_endings_gives_the_router_shape() -> Result<(), Box<dyn Error>> {
        let lf = "! $$$ Model: KN-1811\n! $$$ Version: 5.1.10\nsystem\n  description lab\n!\n";
        let sealed = reseal(lf)?;
        assert_eq!(body_of(&sealed), crlf("system\n description lab\n!\n"));
        assert!(sealed.starts_with("! $$$ Md5 checksum: "), "{sealed:?}");
        Ok(())
    }
}
