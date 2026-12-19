//! Which JSON member names hold a credential and which hold an identity, beyond the exact
//! names of the anonymizer's own lists.
//!
//! A member is judged by its name alone, case ignored and `-` and `_` taken as the same.
//! The name of a credential ends with `password`, `secret`, `token`, `passphrase`, `psk` or
//! `key` (`api-key`, `apikey`, `authtoken`), or its last word is `pin`, `pwd` or `pass`
//! (`pin`, `self-pin`). The name of an identity has `login`, `username`, `identity` or
//! `email` as its last word, or is `number` (a phone number; a numeric value is never
//! changed). A name that merely contains such a word (`keepalive`, `key-id`, `keyword`)
//! is neither.
//!
//! An object key that is exactly a name the router uses as the key of a name-keyed map (a
//! proxy or a user that another answer lists as a plain key) is that name's alias, as
//! everywhere else, unless a key of the firmware is spelled like it; the fidelity check reads
//! the same names. A name of the alias shape that is also a key of the firmware is an error:
//! the self-check lists no name of that shape, so it could not refuse the key left in the file.

use super::{AnonymizeError, Anonymizer, Context, is_synthetic, settle};

/// How a credential's name ends, with `-` removed: the glued spellings (`apikey`,
/// `authtoken`) are credentials too.
const CREDENTIAL_ENDINGS: [&str; 6] = ["password", "secret", "token", "passphrase", "psk", "key"];

/// Last words that are a credential on their own: a PIN or a short password.
const CREDENTIAL_WORDS: [&str; 3] = ["pin", "pwd", "pass"];

/// Names that end like a credential and are not one: the IPsec `rekey` group of timers.
const NOT_CREDENTIALS: [&str; 1] = ["rekey"];

/// Last words of a name that identifies an account or a person.
const IDENTITY_WORDS: [&str; 4] = ["login", "username", "identity", "email"];

/// Members whose strings are the router's own row and file ids (a stable 32-digit hex text
/// that kcc addresses a row by), not a secret: the token shape leaves them as they are.
const PUBLISHED_IDS: [&str; 2] = ["index", "checksum"];

/// The context a member named `name` (lowercase, `-` for `_`) has by these rules: a
/// secret, or an identity read like a user name; `None` for any other name.
pub(super) fn context(name: &str) -> Option<Context> {
    let last = name.rsplit('-').next().unwrap_or(name);
    let glued: String = name.chars().filter(|character| *character != '-').collect();
    let credential = CREDENTIAL_WORDS.contains(&last)
        || CREDENTIAL_ENDINGS
            .iter()
            .any(|ending| glued.ends_with(ending));
    if credential && !NOT_CREDENTIALS.contains(&glued.as_str()) {
        Some(Context::Secret)
    } else if IDENTITY_WORDS.contains(&last) || glued == "number" {
        Some(Context::User)
    } else {
        None
    }
}

/// Whether a value learned as `context` is a name that an object key can be.
const fn names_keys(context: Context) -> bool {
    match context {
        Context::Plain | Context::Host | Context::Ssid | Context::User | Context::Schedule => true,
        Context::Secret | Context::Serial => false,
    }
}

/// The object key `key` outside a name-keyed map.
///
/// It is the alias of the name it is exactly when the router uses that name as the key of a
/// name-keyed map and no key of the firmware is spelled like it, else its settled shape-rule
/// rewrite. A learned value inside a longer key, a key that is only a name some value taught (a
/// client named like a firmware field), and a key of the firmware that is also a name are
/// never rewritten, so the self-check refuses them instead (it skips only a short generic name
/// in a key that is exactly a word of the command language). When that name has the shape of an
/// alias the self-check cannot see it, so the key is an error.
///
/// # Errors
///
/// [`AnonymizeError::AddressSpaceExhausted`] when the documentation ranges run out;
/// [`AnonymizeError::NotSettled`] when the key keeps changing;
/// [`AnonymizeError::AliasShapedName`] for a learned name of the alias shape that is also a key
/// of the firmware. The keys of the firmware are known from the second pass of a run on, so the
/// learning pass never fails on one and learns every name.
pub(super) fn key(anonymizer: &mut Anonymizer, key: &str) -> Result<String, AnonymizeError> {
    let firmware = anonymizer.firmware.contains(key);
    let alias = anonymizer
        .learned
        .get(key)
        .filter(|(_, context)| names_keys(*context) && anonymizer.keyed.contains(key) && !firmware)
        .map(|(alias, _)| alias.clone());
    if let Some(replacement) = alias {
        return Ok(replacement);
    }
    if firmware && anonymizer.learned.contains_key(key) && is_synthetic(key) {
        return Err(AnonymizeError::AliasShapedName);
    }
    settle::key(anonymizer, key)
}

/// Whether the strings under the member `key` are published ids, left whole by the token
/// shape.
pub(crate) fn is_published_id(key: &str) -> bool {
    PUBLISHED_IDS.contains(&key.to_ascii_lowercase().replace('_', "-").as_str())
}

#[cfg(test)]
mod key_tests;

#[cfg(test)]
mod tests {
    //! The name rules: the names that are credentials or identities, and the near misses.

    use super::{Context, context, is_published_id};

    /// The credential and identity names are found, whatever their separators or case.
    ///
    /// # Panics
    ///
    /// Panics when a name is not classified as expected.
    #[test]
    fn credential_and_identity_names_are_classified() {
        for name in [
            "pin",
            "pwd",
            "pass",
            "apikey",
            "api-key",
            "auth-token",
            "authtoken",
            "access-key",
            "client-secret",
            "wifi-password",
            "self-pin",
            "obfs-key",
            "x-psk",
        ] {
            assert_eq!(
                context(name),
                Some(Context::Secret),
                "{name} is a credential"
            );
        }
        for name in [
            "login",
            "username",
            "identity",
            "email",
            "number",
            "xauth-identity",
            "sip-username",
        ] {
            assert_eq!(context(name), Some(Context::User), "{name} is an identity");
        }
    }

    /// Names that only contain such a word, the IPsec `rekey` group and ordinary members
    /// are neither.
    ///
    /// # Panics
    ///
    /// Panics when a near miss is classified.
    #[test]
    fn near_misses_are_plain() {
        for name in [
            "key-id",
            "keepalive",
            "keyword",
            "rekey",
            "passive",
            "ping",
            "pinned",
            "bypass",
            "port-number",
            "numbers",
            "logins",
            "identities",
            "index",
            "name",
            "interface",
        ] {
            assert_eq!(context(name), None, "{name} is plain");
        }
    }

    /// The published ids are the row `index` and the `checksum`, in any case.
    ///
    /// # Panics
    ///
    /// Panics when the set differs.
    #[test]
    fn published_ids_are_index_and_checksum() {
        assert!(is_published_id("index") && is_published_id("Checksum"));
        assert!(!is_published_id("hash") && !is_published_id("indexes"));
    }
}
