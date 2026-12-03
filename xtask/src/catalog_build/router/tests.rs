//! Hermetic tests of the router merge: which nodes become commands, how they are spelled and typed.

use core::error::Error;

use serde_json::json;

use super::{
    fixtures::{arg, merged, root, tree, word, write_tree},
    hint::is_secret_name,
};
use crate::catalog_build::{CommandKind, provenance::Source};

/// Todo 43: a hint that starts at its own words and an executable keyword line are commands; keyword alternatives, namespaces, the `no` subtree and RCI-layer nodes are not.
#[test]
fn router_only_commands_are_added_and_keyword_alternatives_are_not() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let commands = merged(directory.path(), &tree_path, None)?;
    let added = commands
        .values()
        .filter(|command| command.provenance.source == Source::Router)
        .map(|command| command.path.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        added,
        [
            "interface beamforming",
            "interface secret-key",
            "ip policy rate-limit",
            "ipv6 subnet",
            "ipv6 subnet debug",
            "ipv6 subnet mode",
            "nvox dect",
        ],
        "a hint that starts at its own words and an executable bare keyword line are commands; \
         `slaac`, the namespaces, the `no` subtree and an RCI-layer node (`whoami`) are not"
    );
    Ok(())
}

/// Todo 43: a command inside a context spells its own words, with the context command above it.
#[test]
fn a_command_inside_a_context_spells_only_its_own_words() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let commands = merged(directory.path(), &tree_path, None)?;
    let spelled = |path: &str| {
        let value = serde_json::to_value(commands.get(path)?).ok()?;
        value.get("synopsis").cloned()
    };
    assert_eq!(
        spelled("ipv6 subnet"),
        Some(json!({"node": "Sequence", "value": [word("ipv6"), word("subnet"), arg("name")]})),
        "a command with no context above spells its whole path"
    );
    let mode = spelled("ipv6 subnet mode").ok_or("mode has a synopsis")?;
    assert_eq!(
        mode.pointer("/value/0"),
        Some(&word("mode")),
        "context `ipv6 subnet` is not repeated"
    );
    assert_eq!(
        spelled("interface beamforming"),
        Some(
            json!({"node": "Sequence", "value": [word("beamforming"), arg("mac"), {"node": "Optional", "value": arg("timeout")}]})
        ),
        "the manual's `interface` command is the context"
    );
    assert_eq!(
        spelled("ipv6 subnet debug"),
        Some(word("debug")),
        "a bare keyword command inside a context spells its word"
    );
    Ok(())
}

/// Todo 43: argument types come from the manuals' agreement or the secret vocabulary, else the generator's fallback.
#[test]
fn argument_types_come_from_the_manuals_or_the_secret_vocabulary() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let commands = merged(directory.path(), &tree_path, None)?;
    let kinds = |path: &str| {
        let value = serde_json::to_value(commands.get(path)?).ok()?;
        value.get("arguments").cloned()
    };
    assert_eq!(
        kinds("interface beamforming"),
        Some(json!({"mac": {"type": "MacAddress"}, "timeout": {"type": "String"}})),
        "`mac` is typed like the manual types it; `timeout` has no manual evidence and takes the \
         generator's free-text fallback"
    );
    assert_eq!(
        kinds("ip policy rate-limit"),
        Some(json!({"interface": {"type": "Interface"}}))
    );
    assert_eq!(
        kinds("interface secret-key"),
        Some(json!({"shared-key": {"type": "Password"}, "public-key": {"type": "String"}})),
        "a key is a secret; the public key is not"
    );
    Ok(())
}

/// A placeholder named like a credential is a secret in every spelling the router uses; a
/// public key and ordinary names are not.
#[test]
fn credential_spellings_are_secret_names() {
    for name in [
        "pwd",
        "pass",
        "user-pwd",
        "apikey",
        "api_key",
        "cert",
        "hash",
        "otp",
        "puk",
        "auth-token",
        "auth-method",
        "signature",
        "pin",
    ] {
        assert!(is_secret_name(name), "{name}");
    }
    for name in [
        "public-key",
        "passive",
        "tag",
        "method",
        "number",
        "ipui",
        "serial",
    ] {
        assert!(!is_secret_name(name), "{name}");
    }
}

/// Todo 43: a router-only command claims no `no` form, no setting and no model but the crawled one.
#[test]
fn router_commands_never_claim_what_was_not_established() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let commands = merged(directory.path(), &tree_path, None)?;
    let router = commands
        .values()
        .filter(|command| command.provenance.source == Source::Router)
        .collect::<Vec<_>>();
    assert!(!router.is_empty(), "fixture has router commands");
    for command in router {
        assert!(!command.prefix_no, "{}: no form is not known", command.path);
        assert!(
            command.provenance.prefix_no_unknown,
            "{}: unknown is recorded",
            command.path
        );
        assert!(
            !command.change_settings,
            "{}: no setting is claimed",
            command.path
        );
        assert!(
            matches!(command.kind, CommandKind::Show | CommandKind::Action),
            "{}: a router command is a read or an action, never a setting",
            command.path
        );
        assert!(
            command.models.len() == 1 && command.models.contains("KN-1811"),
            "{}: seen on the crawled model only",
            command.path
        );
    }
    Ok(())
}
