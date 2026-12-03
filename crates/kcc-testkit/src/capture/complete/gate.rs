//! The live safety contract of the crawl: the router must be a test device.
//!
//! The kcc configuration named by `KCC_LIVE_TARGET_CONFIG` must hold a `[[routers]]` entry
//! for the URL with `test_device = true`; this is checked before the router is contacted.
//! The serial allow-list is checked right after, by [`super::super::verify_serial`], before
//! any `help` query. The scan reads the common `[[routers]]` layout line by line and refuses
//! everything it cannot read, so an unusual file fails closed.

use core::{error::Error, fmt};
use std::path::PathBuf;

/// Why the crawl refuses a router.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Refusal {
    /// The configuration has no readable `[[routers]]` entry for the URL.
    ProfileMissing,
    /// The router's entry does not say `test_device = true`.
    NotTestDevice,
}

impl fmt::Display for Refusal {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProfileMissing => {
                "the router URL has no router profile in KCC_LIVE_TARGET_CONFIG"
            }
            Self::NotTestDevice => "the router profile is not marked test_device = true",
        })
    }
}

impl Error for Refusal {}

/// The live contract of the repository's `AGENTS.md`, as the crawl reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Live {
    /// `KCC_LIVE_URL`.
    pub url: String,
    /// `KCC_LIVE_LOGIN`, or the testkit's default login when it is unset.
    pub login: String,
    /// `KCC_LIVE_PASSWORD_FILE`.
    pub password_file: PathBuf,
    /// `KCC_LIVE_TARGET_CONFIG`: the kcc configuration whose profile must be a test device.
    pub config: PathBuf,
    /// `KCC_LIVE_ALLOW_SERIAL`: the router serials the crawl may talk to.
    pub allow_serial: Vec<String>,
}

/// A variable of the live contract that is not set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Missing(pub &'static str);

impl fmt::Display for Missing {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is not set: the crawl runs only under the live contract",
            self.0
        )
    }
}

impl Error for Missing {}

impl Live {
    /// Reads the live variables through `lookup` (the process environment, or flags over it).
    ///
    /// # Errors
    ///
    /// [`Missing`] names the first variable that is not set.
    #[inline]
    pub fn from_lookup<F>(lookup: F) -> Result<Self, Missing>
    where
        F: Fn(&str) -> Option<String>,
    {
        let need = |name: &'static str| {
            lookup(name)
                .filter(|value| !value.is_empty())
                .ok_or(Missing(name))
        };
        Ok(Self {
            url: need("KCC_LIVE_URL")?,
            login: lookup("KCC_LIVE_LOGIN")
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| crate::DEFAULT_LOGIN.to_owned()),
            password_file: PathBuf::from(need("KCC_LIVE_PASSWORD_FILE")?),
            config: PathBuf::from(need("KCC_LIVE_TARGET_CONFIG")?),
            allow_serial: need("KCC_LIVE_ALLOW_SERIAL")?
                .split(',')
                .map(str::trim)
                .filter(|serial| !serial.is_empty())
                .map(str::to_owned)
                .collect(),
        })
    }
}

/// One `[[routers]]` table as far as the scan reads it.
#[derive(Default)]
struct Entry {
    /// The `url` member, without quotes or a trailing slash.
    url: Option<String>,
    /// The `test_device` member is the literal `true`.
    test_device: bool,
}

/// The text of a single-line TOML string value, without its quotes.
fn quoted(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = trimmed
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return Some(inner);
        }
    }
    None
}

/// Reads every `[[routers]]` table of `config`.
fn entries(config: &str) -> Vec<Entry> {
    let mut found = Vec::<Entry>::new();
    let mut inside = false;
    for raw in config.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            inside = line == "[[routers]]";
            if inside {
                found.push(Entry::default());
            }
        } else if inside
            && !line.starts_with('#')
            && let Some((key, value)) = line.split_once('=')
            && let Some(entry) = found.last_mut()
        {
            match key.trim() {
                "url" => entry.url = quoted(value).map(|url| url.trim_end_matches('/').to_owned()),
                "test_device" => {
                    entry.test_device = value
                        .split('#')
                        .next()
                        .is_some_and(|flag| flag.trim() == "true");
                }
                _ => {}
            }
        } else {
            // Any other line (a blank line, a comment, a key outside a router table) holds
            // nothing the contract reads.
        }
    }
    found
}

/// Admits `url` when `config` holds a router entry for it marked `test_device = true`.
///
/// # Errors
///
/// [`Refusal::ProfileMissing`] when no entry names the URL, [`Refusal::NotTestDevice`] when
/// the entry does not carry `test_device = true`.
#[inline]
pub fn admit(config: &str, url: &str) -> Result<(), Refusal> {
    let wanted = url.trim_end_matches('/');
    let entry = entries(config)
        .into_iter()
        .find(|entry| entry.url.as_deref() == Some(wanted))
        .ok_or(Refusal::ProfileMissing)?;
    if entry.test_device {
        Ok(())
    } else {
        Err(Refusal::NotTestDevice)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::{Live, Missing, Refusal, admit};

    const URL: &str = "http://192.0.2.1";

    /// Todo 43: only a router entry marked `test_device = true` admits the crawl.
    #[test]
    fn only_a_marked_test_device_is_admitted() {
        let marked = format!(
            "[outbound]\nallowed_networks = [\"192.0.2.0/24\"]\n\n[[routers]]\nname = \"lab\"\nurl = \"{URL}/\"\ntest_device = true\n"
        );
        assert_eq!(admit(&marked, URL), Ok(()));
        let unmarked = marked.replace("test_device = true", "test_device = false");
        assert_eq!(admit(&unmarked, URL), Err(Refusal::NotTestDevice));
        let absent = marked.replace("test_device = true\n", "");
        assert_eq!(admit(&absent, URL), Err(Refusal::NotTestDevice));
        assert_eq!(
            admit(&marked, "http://192.0.2.2"),
            Err(Refusal::ProfileMissing)
        );
        assert_eq!(admit("", URL), Err(Refusal::ProfileMissing));
    }

    /// Todo 43: the flag of another router's entry, a comment and a key outside the table do
    /// not admit.
    #[test]
    fn another_entrys_flag_a_comment_or_a_stray_key_does_not_admit() {
        let text = format!(
            "test_device = true\n[[routers]]\nurl = \"{URL}\"\n# test_device = true\n[[routers]]\nurl = \"http://192.0.2.9\"\ntest_device = true\n"
        );
        assert_eq!(admit(&text, URL), Err(Refusal::NotTestDevice));
    }

    /// Todo 43: the crawl needs every variable of the live contract and names the first
    /// one that is missing.
    #[test]
    fn the_live_contract_needs_every_variable() {
        let full = |name: &str| {
            Some(
                match name {
                    "KCC_LIVE_URL" => "http://192.0.2.1",
                    "KCC_LIVE_PASSWORD_FILE" => "/run/router.pw",
                    "KCC_LIVE_TARGET_CONFIG" => "/run/kcc.toml",
                    "KCC_LIVE_ALLOW_SERIAL" => "S0000000000001, S0000000000002",
                    _ => return None,
                }
                .to_owned(),
            )
        };
        let contract = Live::from_lookup(full).ok();
        assert_eq!(
            contract.as_ref().map(|found| found.allow_serial.as_slice()),
            Some(["S0000000000001".to_owned(), "S0000000000002".to_owned()].as_slice())
        );
        assert_eq!(
            contract.map(|found| found.login),
            Some(crate::DEFAULT_LOGIN.to_owned())
        );
        for gone in [
            "KCC_LIVE_URL",
            "KCC_LIVE_PASSWORD_FILE",
            "KCC_LIVE_TARGET_CONFIG",
            "KCC_LIVE_ALLOW_SERIAL",
        ] {
            let without = |name: &str| if name == gone { None } else { full(name) };
            assert_eq!(Live::from_lookup(without), Err(Missing(gone)), "{gone}");
        }
    }
}
