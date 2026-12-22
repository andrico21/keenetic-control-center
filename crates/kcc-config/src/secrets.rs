//! Secret-path registry and structural redaction.

use crate::config_text::{Ast, Node, Token};

/// Literal used in place of every registered secret.
pub(crate) const REDACTED: &str = "<redacted>";

/// Returns a deep copy with every registered command secret and every `ns3` payload
/// replaced; an `ns3` token keeps its kind, so the copy still shows which values the
/// router stores encoded.
#[must_use]
#[inline]
pub fn redact(ast: &Ast) -> Ast {
    let mut redacted = ast.clone();
    redact_nodes(&mut redacted.nodes, &mut Vec::new());
    redacted
}

/// Traverses the tree while retaining each command's full path.
fn redact_nodes(nodes: &mut [Node], ancestors: &mut Vec<Token>) {
    for node in nodes {
        let previous_len = ancestors.len();
        ancestors.extend(node.tokens.iter().cloned());
        if node.children.is_empty() {
            let mut path = ancestors.clone();
            redact_path(&mut path);
            let own_length = node.tokens.len();
            let path_length = path.len();
            node.tokens = path
                .into_iter()
                .skip(path_length.saturating_sub(own_length))
                .collect();
        } else {
            mask_ns3(&mut node.tokens);
            redact_nodes(&mut node.children, ancestors);
        }
        ancestors.truncate(previous_len);
    }
}

/// Applies the registry to one flattened token path and replaces every `ns3` payload.
pub(crate) fn redact_path(tokens: &mut [Token]) {
    let words = expanded_words(tokens);
    for secret_index in secret_word_indexes(&words) {
        replace_expanded_word(tokens, secret_index);
    }
    mask_ns3(tokens);
}

/// Replaces the payload of every `ns3` token of `tokens`.
fn mask_ns3(tokens: &mut [Token]) {
    for token in tokens {
        if let Token::Ns3(blob) = token {
            REDACTED.clone_into(blob);
        }
    }
}

/// The CLI words of `tokens`, for matching a command path: an ordinary word as itself, a
/// typed `ns3` token as the two words `ns3` and its payload.
#[must_use]
#[inline]
pub fn expanded_words(tokens: &[Token]) -> Vec<&str> {
    let mut words = Vec::new();
    for token in tokens {
        match token {
            Token::Word(word) => words.push(word.as_str()),
            Token::Ns3(blob) => {
                words.push("ns3");
                words.push(blob.as_str());
            }
        }
    }
    words
}

/// The zero-based position of `header-protection-key` among the words after `wireguard asc`.
const ASC_KEY_POSITION: usize = 16;

/// Finds the secret arguments' indexes in the expanded command path.
fn secret_word_indexes(words: &[&str]) -> Vec<usize> {
    let (offset, command) = match words {
        ["interface", _, command @ ..] => (2, command),
        _ => (0, words),
    };
    match command {
        ["authentication", "wpa-psk" | "password", rest @ ..]
        | ["wireguard", "obfs-key" | "private-key", rest @ ..]
        | [
            "wireguard",
            "peer",
            _,
            "obfs-key" | "preshared-key",
            rest @ ..,
        ]
        | [
            "wireguard",
            "peer",
            _,
            _,
            "obfs-key" | "preshared-key",
            rest @ ..,
        ]
        | ["openvpn" | "wireguard", "import", rest @ ..]
        | ["iapp", "key", rest @ ..]
        | [
            "system",
            "backup",
            "password",
            "set" | "validate",
            rest @ ..,
        ]
        | ["peer", rest @ ..]
        | ["tunnel", "destination", rest @ ..]
        | ["ipsec", "preshared-key", rest @ ..]
        | ["crypto", "ike", "key", _, rest @ ..]
        | [
            "crypto",
            "ipsec",
            "profile",
            _,
            "preshared-key" | "xauth-password",
            rest @ ..,
        ]
        | ["wpa-eap", "radius", "secret", rest @ ..]
        | ["snmp", "community", rest @ ..]
        | ["web-api" | "kabinet", "password", rest @ ..]
        | ["ip", "http", "proxy", _, "password", rest @ ..]
        | [
            "user",
            _,
            "password",
            "md5" | "nt" | "plain" | "validate",
            rest @ ..,
        ]
        | [
            "chilli",
            "radiussecret" | "uamsecret" | "macpasswd",
            rest @ ..,
        ]
        | ["chilli", "login", _, "username", _, "password", rest @ ..]
        | ["nvox", "dect", "base", "pin", rest @ ..]
        | ["nvox", "sip", _, "password", rest @ ..]
        | ["dyndns", "profile", _, "password", rest @ ..]
        | ["nextdns", "authtoken", rest @ ..]
        | ["sim", "pin", rest @ ..]
        | ["wps", "peer", _, rest @ ..]
        | ["mws", "wlan", _, "wpa", "psk", rest @ ..]
        | [
            "mws",
            "wlan",
            _,
            "wpa",
            "eap",
            "radius",
            "secret",
            rest @ ..,
        ]
        | ["mws", "wlan", _, "wep", "key", _, "default", rest @ ..]
        | ["mws", "wlan", _, "wep", "key", _, rest @ ..]
        | ["mws", "wlan", _, "ft", "iapp", "key", rest @ ..] => {
            secret_after_kind(argument_index(offset, command, rest), rest)
                .into_iter()
                .collect()
        }
        ["nextdns", "authenticate", _, rest @ ..] => {
            let password = secret_after_kind(argument_index(offset, command, rest), rest);
            password
                .into_iter()
                .flat_map(|index| [index, index.saturating_add(1)])
                .filter(|index| *index < words.len())
                .collect()
        }
        _ => positional_secret_index(offset, command)
            .into_iter()
            .collect(),
    }
}

/// The secret word of a command that holds it at a fixed place and not after a keyword.
fn positional_secret_index(offset: usize, command: &[&str]) -> Option<usize> {
    match command {
        // The `WireGuard` ASC values are positional: `jc` to `i5` are sixteen words and the header
        // protection key is the seventeenth.
        ["wireguard", "asc", rest @ ..] if rest.len() > ASC_KEY_POSITION => {
            Some(offset.saturating_add(2).saturating_add(ASC_KEY_POSITION))
        }
        // The third word of a `copy` is the password of a backup archive; the catalog's two
        // `Filename` arguments are all a plain copy has.
        ["copy", _, _, _password, ..] => Some(offset.saturating_add(3)),
        // The access modes of a booking are words with letters outside the hexadecimal
        // digits; a transfer code is hexadecimal.
        ["ndns", "book-name", _, _, code, ..]
            if !code.is_empty() && code.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Some(offset.saturating_add(4))
        }
        _ => None,
    }
}

/// Computes the first argument index after a matched command prefix.
const fn argument_index(offset: usize, command: &[&str], rest: &[&str]) -> usize {
    offset.saturating_add(command.len().saturating_sub(rest.len()))
}

/// Accounts for an optional `ns3` kind marker before a password payload.
fn secret_after_kind(prefix_length: usize, rest: &[&str]) -> Option<usize> {
    match rest {
        ["ns3", _secret, ..] => Some(prefix_length.saturating_add(1)),
        [_secret, ..] => Some(prefix_length),
        [] => None,
    }
}

/// Replaces an expanded word while preserving typed NS3 structure.
fn replace_expanded_word(tokens: &mut [Token], target: usize) {
    let mut expanded_index = 0;
    for token in tokens {
        match token {
            Token::Word(word) => {
                if expanded_index == target {
                    REDACTED.clone_into(word);
                    return;
                }
                expanded_index = expanded_index.saturating_add(1);
            }
            Token::Ns3(blob) => {
                if expanded_index.saturating_add(1) == target {
                    REDACTED.clone_into(blob);
                    return;
                }
                expanded_index = expanded_index.saturating_add(2);
            }
        }
    }
}

#[cfg(test)]
#[path = "secrets_tests.rs"]
mod tests;
