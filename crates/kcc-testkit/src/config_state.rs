//! Independent running and startup CLI configuration state.

use alloc::{borrow::Cow, collections::BTreeSet};

use kcc_config::config_text::{Ast, ConfigHeader, Node, ParseError, Token, parse, print};
use serde_json::{Value, json};

use crate::{cli_engine, projection, saved_config};

/// What the configuration reads show of account passwords.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum UserPasswords {
    /// The hashes, as KeeneticOS 5.1 shows them.
    #[default]
    Reported,
    /// Nothing, as KeeneticOS 5.2.2.
    Hidden,
}

/// Mutable CLI configuration state owned by one fake-router instance.
#[derive(Clone, Debug)]
pub(crate) struct ConfigState {
    /// Current unsaved configuration.
    running: Ast,
    /// Persisted boot configuration.
    startup: Ast,
    /// Hardware model header value.
    model: String,
    /// Firmware title header value.
    version: String,
    /// Last-changing user reported by the simulator.
    username: String,
    /// Last-changing agent reported by the simulator.
    agent: String,
    /// What reads show of account passwords.
    user_passwords: UserPasswords,
    /// The removed custom DNS filter profiles the profile list still holds; `None` when a
    /// removal leaves nothing behind.
    profile_residue: Option<BTreeSet<String>>,
}

impl ConfigState {
    /// Builds both stores from one profile seed.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] when the embedded seed is malformed.
    pub(crate) fn new(seed: &str, model: &str, version: &str) -> Result<Self, ParseError> {
        let ast = parse(seed)?;
        Ok(Self {
            running: ast.clone(),
            startup: ast,
            model: model.to_owned(),
            version: version.to_owned(),
            username: "admin".to_owned(),
            agent: "http/rci".to_owned(),
            user_passwords: UserPasswords::default(),
            profile_residue: None,
        })
    }

    /// Answers every later read with `shown` of the account passwords.
    pub(crate) const fn show_user_passwords(&mut self, shown: UserPasswords) {
        self.user_passwords = shown;
    }

    /// With `residue`, keeps every custom DNS filter profile removed from now on in the
    /// profile list.
    pub(crate) fn keep_removed_filter_profiles(&mut self, residue: Option<BTreeSet<String>>) {
        self.profile_residue = residue;
    }

    /// Adds seed membership to both stores so text and show-rc describe the same topology.
    pub(crate) fn seed_membership(&mut self, settings: &Value) {
        if let Some(interfaces) = settings.get("interface").and_then(Value::as_object) {
            for (bridge, fields) in interfaces {
                for keyword in ["include", "inherit"] {
                    for member in fields
                        .get(keyword)
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        if let Some(name) = member.get("interface").and_then(Value::as_str) {
                            let line = format!("interface {bridge} {keyword} {name}");
                            let _: bool = cli_engine::engine::apply(&mut self.running, &line);
                            let _: bool = cli_engine::engine::apply(&mut self.startup, &line);
                        }
                    }
                }
            }
        }
    }

    /// Canonical running configuration with router headers.
    pub(crate) fn running_text(&self) -> String {
        render(&self.shown(&self.running), &self.model, &self.version)
    }

    /// Canonical startup configuration with router headers.
    pub(crate) fn startup_text(&self) -> String {
        render(&self.shown(&self.startup), &self.model, &self.version)
    }

    /// Whether running differs structurally from startup.
    pub(crate) fn unsaved(&self) -> bool {
        self.running != self.startup
    }

    /// Checksum of the running configuration body.
    pub(crate) fn running_checksum(&self) -> String {
        body_checksum(&body(&self.running))
    }

    /// Last-change response fields.
    pub(crate) fn last_change(&self, fail_safe: &Value) -> Value {
        json!({
            "agent": self.agent,
            "user": self.username,
            "checksum": self.running_checksum(),
            "unsaved": self.unsaved(),
            "fail-safe": fail_safe,
        })
    }

    /// Copies running configuration into startup configuration.
    pub(crate) fn save(&mut self) {
        self.startup = self.running.clone();
    }

    /// Restores running configuration from startup configuration.
    pub(crate) fn reboot(&mut self) {
        self.running = self.startup.clone();
    }

    /// Replaces startup configuration with uploaded text.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] when the uploaded configuration is malformed.
    pub(crate) fn upload(&mut self, text: &str) -> Result<(), ParseError> {
        self.startup = parse(text)?;
        Ok(())
    }

    /// Applies one supported full-path CLI line to running configuration, and to startup
    /// too for `system country`, which the router persists at once.
    pub(crate) fn apply(&mut self, line: &str) -> Value {
        if cli_engine::engine::apply(&mut self.running, line) {
            let words: Vec<&str> = line.split_whitespace().collect();
            if words
                .strip_prefix(&["no"])
                .unwrap_or(&words)
                .starts_with(&["system", "country"])
            {
                let _: bool = cli_engine::engine::apply(&mut self.startup, line);
            }
            if let (Some(residue), ["no", "dns-proxy", "filter", "profile", name]) =
                (&mut self.profile_residue, words.as_slice())
            {
                let _: bool = residue.insert((*name).to_owned());
            }
            message("saved.")
        } else {
            unknown(line)
        }
    }

    /// Removes every configured static route in one command family.
    pub(crate) fn clear_static_routes(&mut self, family: &[&str]) {
        self.running.nodes.retain(|node| {
            let words: Vec<&str> = node
                .tokens
                .iter()
                .filter_map(|token| {
                    let Token::Word(word) = token else {
                        return None;
                    };
                    Some(word.as_str())
                })
                .collect();
            !words.starts_with(family)
        });
    }

    /// Projects mutable running or startup configuration into a secret-safe JSON tree.
    pub(crate) fn projection(&self, startup: bool) -> Value {
        let mut tree = projection::configuration(&self.shown(if startup {
            &self.startup
        } else {
            &self.running
        }));
        for name in self.profile_residue.iter().flatten() {
            projection::list_filter_profile(&mut tree, name);
        }
        tree
    }

    /// `ast` as a read answers it: without its account password lines when the router
    /// hides them.
    fn shown<'ast>(&self, ast: &'ast Ast) -> Cow<'ast, Ast> {
        if self.user_passwords == UserPasswords::Reported {
            return Cow::Borrowed(ast);
        }
        let mut shown = ast.clone();
        drop_user_passwords(&mut shown.nodes);
        Cow::Owned(shown)
    }

    /// Projects one ordinary show answer from running configuration and an optional fixture.
    pub(crate) fn show(&self, path: &str, fixture: Option<&Value>) -> Option<Value> {
        projection::show(&self.running, path, fixture)
    }

    /// Checks whether running configuration contains a named interface context.
    pub(crate) fn has_interface(&self, name: &str) -> bool {
        self.running.nodes.iter().any(|node| {
            matches!(
                node.tokens.as_slice(),
                [Token::Word(command), Token::Word(interface)]
                    if command == "interface" && interface == name
            )
        })
    }
}

/// Prints only the command body, without seed metadata.
fn body(ast: &Ast) -> String {
    let mut commands = ast.clone();
    commands.header = ConfigHeader::default();
    print(&commands)
}

/// Removes `user <name> password ..` lines, nested under the account or written flat.
fn drop_user_passwords(nodes: &mut Vec<Node>) {
    let word = |node: &Node, at: usize, wanted: &str| matches!(node.tokens.get(at), Some(Token::Word(found)) if found == wanted);
    nodes.retain(|node| !(word(node, 0, "user") && word(node, 2, "password")));
    for node in nodes.iter_mut().filter(|node| word(node, 0, "user")) {
        node.children.retain(|child| !word(child, 0, "password"));
    }
}

/// Lowercase MD5 of a configuration body.
fn body_checksum(text: &str) -> String {
    saved_config::digest(text.as_bytes())
}

/// The file a router sends for `ast`.
///
/// CRLF endings, the header lines in the router's order and a checksum over the exact body
/// bytes, recomputed at every read so a simulated change is always in step with it.
fn render(ast: &Ast, model: &str, version: &str) -> String {
    saved_config::real_shape(&saved_config::header(model, version), &body(ast))
}

/// Successful parser status.
fn message(text: &str) -> Value {
    json!({"status":[{"status":"message","code":"0","ident":"Command::Base","message":text}]})
}

/// Exact missing-command status expected from the firmware parser.
pub(crate) fn unknown(line: &str) -> Value {
    json!({"status":[{
        "status":"error",
        "code":"7405600",
        "ident":"Command::Base",
        "message":format!("no such command: {line}"),
    }]})
}
