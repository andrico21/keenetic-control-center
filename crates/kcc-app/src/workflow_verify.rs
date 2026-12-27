//! Read-back of applied changes: fresh router reads compared without secret material.

use core::str::from_utf8;

use kcc_config::config_text::{Node, Token, parse};
use kcc_rci::{ConfigKind, RciBody, RciClient, RciError, RciPath};
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};
use zeroize::Zeroize as _;

use super::{
    PresencePredicate, VerificationSpec, WorkflowError,
    credential::{self, Baseline, Proof},
    fail_safe, listing,
    rows::{contains, contains_any, holds, holds_secret, keyed_apart},
};

/// Executes one read-back expectation; a replaced credential is compared with `baseline`.
/// The answer says whether it was read back or, for an account password, is not reported.
///
/// # Errors
/// [`WorkflowError`] when the read fails or the expectation does not hold.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads router state.
pub(super) async fn verify(
    client: &RciClient,
    spec: &VerificationSpec,
    baseline: &Baseline,
) -> Result<Proof, WorkflowError> {
    let satisfied = match spec.predicate {
        Some(PresencePredicate::ConfigAccountPassword) => {
            return credential::account_password(client, spec, baseline).await;
        }
        Some(
            PresencePredicate::ConfigCommand
            | PresencePredicate::ConfigCommandAbsent
            | PresencePredicate::ConfigSecret
            | PresencePredicate::ConfigSecretReplaced,
        ) => {
            return configuration(client, spec, baseline)
                .await
                .map(|()| Proof::ReadBack);
        }
        None => Readback::fetch(client, spec).await?.field() == Some(&spec.expected),
        Some(PresencePredicate::Absent) => Readback::fetch(client, spec).await?.field_absent(),
        Some(PresencePredicate::AbsentOr) => {
            let readback = Readback::fetch(client, spec).await?;
            readback.field_absent() || readback.field() == Some(&spec.expected)
        }
        Some(PresencePredicate::Contains) => Readback::fetch(client, spec)
            .await?
            .rows()
            .is_some_and(|rows| rows.iter().any(|row| contains(row, &spec.expected))),
        Some(PresencePredicate::ContainsAny) => Readback::fetch(client, spec)
            .await?
            .rows()
            .is_some_and(|rows| rows.iter().any(|row| contains_any(row, &spec.expected))),
        Some(PresencePredicate::Holds) => Readback::fetch(client, spec)
            .await?
            .rows()
            .is_some_and(|rows| rows.iter().any(|row| holds(row, &spec.expected))),
        Some(PresencePredicate::HoldsSecret { member }) => Readback::fetch(client, spec)
            .await?
            .rows()
            .is_some_and(|rows| {
                rows.iter()
                    .any(|row| holds_secret(row, &spec.expected, member))
            }),
        Some(PresencePredicate::Lacks) => Readback::fetch(client, spec)
            .await?
            .collection()
            .is_some_and(|rows| {
                rows.iter()
                    .all(|row| keyed_apart(row, &spec.expected, &spec.key))
            }),
        Some(PresencePredicate::Excludes) => Readback::fetch(client, spec)
            .await?
            .rows()
            .is_some_and(|rows| !rows.iter().any(|row| contains(row, &spec.expected))),
        Some(PresencePredicate::Present) => Readback::fetch(client, spec)
            .await?
            .field()
            .is_some_and(|value| !value.is_null()),
        Some(PresencePredicate::NonEmpty) => Readback::fetch(client, spec)
            .await?
            .text()
            .is_some_and(|text| !text.is_empty()),
        Some(timer @ (PresencePredicate::FailSafeArmed | PresencePredicate::FailSafeDisarmed)) => {
            Readback::fetch(client, spec)
                .await?
                .field()
                .and_then(fail_safe::armed)
                == Some(timer == PresencePredicate::FailSafeArmed)
        }
        Some(PresencePredicate::LengthRange { minimum, maximum }) => Readback::fetch(client, spec)
            .await?
            .text()
            .is_some_and(|text| (minimum..=maximum).contains(&text.len())),
        Some(PresencePredicate::MarkerOrLengthRange { minimum, maximum }) => {
            let readback = Readback::fetch(client, spec).await?;
            readback.field() == Some(&Value::Bool(true))
                || readback
                    .text()
                    .is_some_and(|text| (minimum..=maximum).contains(&text.len()))
        }
    };
    if !satisfied {
        return Err(unmet(spec));
    }
    Ok(Proof::ReadBack)
}

/// The failure of `spec`, naming its pointer, or its resource when it has none.
fn unmet(spec: &VerificationSpec) -> WorkflowError {
    WorkflowError::VerificationFailed {
        field: if spec.field.is_empty() {
            spec.path.join("/")
        } else {
            spec.field.clone()
        },
    }
}

/// One fresh read of a verification's resource.
struct Readback<'spec> {
    /// The expectation the read serves.
    spec: &'spec VerificationSpec,
    /// Whether the resource is a `show rc` configuration subtree.
    configuration: bool,
    /// The decoded router answer.
    actual: Value,
}

impl<'spec> Readback<'spec> {
    /// Reads the resource named by `spec.path`.
    ///
    /// # Errors
    /// [`WorkflowError`] when the path is invalid, the read fails, or the answer has an
    /// unexpected kind.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, only reads router state.
    async fn fetch(
        client: &RciClient,
        spec: &'spec VerificationSpec,
    ) -> Result<Self, WorkflowError> {
        if let Some(actual) = listing::read(client, spec).await? {
            return Ok(Self {
                spec,
                configuration: false,
                actual,
            });
        }
        let path = RciPath::from_segments(&spec.path).map_err(|_error| RciError::Validation)?;
        let configuration = spec.path.starts_with(&["show".to_owned(), "rc".to_owned()]);
        let actual = if configuration {
            configuration_read(client, spec).await?
        } else {
            let RciBody::Json(response) = client.show(&path, &()).await? else {
                return Err(WorkflowError::VerificationFailed {
                    field: spec.field.clone(),
                });
            };
            response.value
        };
        Ok(Self {
            spec,
            configuration,
            actual,
        })
    }

    /// The configuration subtree, or the whole answer of an ordinary read.
    fn selected(&self) -> Option<&Value> {
        if self.configuration {
            self.spec
                .path
                .iter()
                .skip(2)
                .try_fold(&self.actual, |parent, segment| parent.get(segment))
        } else {
            Some(&self.actual)
        }
    }

    /// The expected field, inside the named collection row when the spec names one.
    fn field(&self) -> Option<&Value> {
        let row = match &self.spec.row {
            Some((key, expected)) => self
                .selected()
                .and_then(Value::as_array)
                .and_then(|rows| rows.iter().find(|row| row.get(key) == Some(expected))),
            None => self.selected(),
        }?;
        row.pointer(&self.spec.field)
    }

    /// The expected field as a collection.
    fn rows(&self) -> Option<&Vec<Value>> {
        self.field().and_then(Value::as_array)
    }

    /// The rows of the expected collection; none when the collection is missing from the
    /// configuration object the router returned.
    fn collection(&self) -> Option<&[Value]> {
        if let Some(rows) = self.rows() {
            return Some(rows);
        }
        let missing = if self.spec.field.is_empty() {
            self.selected_absent() || self.selected_empty()
        } else {
            self.field_absent()
        };
        missing.then_some(&[])
    }

    /// The whole answer is an empty object, what the router gives for a list with no row.
    fn selected_empty(&self) -> bool {
        self.selected()
            .and_then(Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
    }

    /// The selected configuration subtree is missing from its parent, an object the router
    /// did return.
    fn selected_absent(&self) -> bool {
        let Some((_, parents)) = self.spec.path.get(2..).and_then(<[String]>::split_last) else {
            return false;
        };
        self.configuration
            && self.selected().is_none()
            && parents
                .iter()
                .try_fold(&self.actual, |parent, segment| parent.get(segment))
                .is_some_and(Value::is_object)
    }

    /// The expected field as a string.
    fn text(&self) -> Option<&str> {
        self.field().and_then(Value::as_str)
    }

    /// The field is missing from objects the router did return.
    ///
    /// Following its pointer from the selected value, every member met is an object up to one
    /// that lacks the next, so a parent the router left out with its last row counts as
    /// missing too. A member that is not an object, or an index an array lacks, never shows
    /// the field absent.
    fn field_absent(&self) -> bool {
        let Some(mut at) = self.selected() else {
            return false;
        };
        for name in members(&self.spec.field) {
            at = match at {
                Value::Object(members) => match members.get(&name) {
                    Some(member) => member,
                    None => return true,
                },
                Value::Array(items) => {
                    match name
                        .parse::<usize>()
                        .ok()
                        .and_then(|index| items.get(index))
                    {
                        Some(item) => item,
                        None => return false,
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => return false,
            };
        }
        false
    }
}

/// Reads the part of the configuration `spec` points into.
///
/// That is the subtree its path names below `show rc`, or else the one its pointer starts
/// in. A router answers `show rc` naming no member with an empty object (KeeneticOS 5.2.2),
/// which would show every entry absent, so an expectation that names no subtree fails. The
/// answer holds that subtree's first node, empty when the router answers it "not found".
///
/// # Errors
/// [`WorkflowError`] when the expectation names no subtree, the read fails, or the answer
/// neither holds the node nor refuses it.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads router state.
async fn configuration_read(
    client: &RciClient,
    spec: &VerificationSpec,
) -> Result<Value, WorkflowError> {
    let mut nodes: Vec<String> = spec.path.iter().skip(2).cloned().collect();
    if nodes.is_empty() {
        nodes.extend(members(&spec.field).next());
    }
    let top = nodes.first().cloned().ok_or_else(|| unmet(spec))?;
    let tree = nodes
        .into_iter()
        .rev()
        .fold(json!({}), |child, node| json!({node: child}));
    match client.show_rc(tree).await {
        Ok(answer) => {
            let answered = answer.configuration_tree();
            answered
                .get(&top)
                .is_some()
                .then(|| answered.clone())
                .ok_or_else(|| unmet(spec))
        }
        Err(error) if error.is_not_configured() => Ok(json!({top: {}})),
        Err(error) => Err(error.into()),
    }
}

/// The member names a JSON pointer walks through, unescaped.
fn members(pointer: &str) -> impl Iterator<Item = String> {
    pointer
        .split('/')
        .skip(1)
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
}

/// Compares a non-secret command, or a credential's presence or replacement, against a
/// fresh canonical running configuration.
///
/// # Errors
/// [`WorkflowError`] when the configuration cannot be read or decoded, or the expectation
/// does not hold.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only downloads and decodes router state.
async fn configuration(
    client: &RciClient,
    spec: &VerificationSpec,
    baseline: &Baseline,
) -> Result<(), WorkflowError> {
    let bytes = client.download_config(ConfigKind::Running).await?;
    let text =
        from_utf8(bytes.expose_secret()).map_err(|_error| WorkflowError::UndecodableConfig)?;
    if spec.predicate == Some(PresencePredicate::ConfigSecret) {
        return credential::present(text, spec);
    }
    if spec.predicate == Some(PresencePredicate::ConfigSecretReplaced) {
        return credential::replaced(text, spec, baseline);
    }
    let expected = spec
        .expected
        .as_array()
        .ok_or_else(|| WorkflowError::VerificationFailed {
            field: spec.field.clone(),
        })?;
    let mut ast = parse(text).map_err(|_error| WorkflowError::UndecodableConfig)?;
    let present = command_present(&ast.nodes, expected);
    wipe_tokens(&mut ast.nodes);
    let wanted = spec.predicate == Some(PresencePredicate::ConfigCommand);
    if present != wanted {
        return Err(WorkflowError::VerificationFailed {
            field: spec.field.clone(),
        });
    }
    Ok(())
}

/// Matches context tokens by borrowing the parsed tree without copying credentials.
fn command_present(nodes: &[Node], expected: &[Value]) -> bool {
    nodes.iter().any(|node| {
        let length = node.tokens.len().min(expected.len());
        let prefix_matches = node.tokens.iter().zip(expected).all(|(token, word)| {
            matches!(token, Token::Word(actual_word) if word.as_str() == Some(actual_word.as_str()))
        });
        prefix_matches
            && (expected.len() <= node.tokens.len()
                || expected
                    .get(length..)
                    .is_some_and(|remaining| command_present(&node.children, remaining)))
    })
}

/// Erases parsed configuration tokens before their ordinary string allocations are dropped.
fn wipe_tokens(nodes: &mut [Node]) {
    for node in nodes {
        for token in &mut node.tokens {
            match token {
                Token::Word(word) | Token::Ns3(word) => word.zeroize(),
                _ => {}
            }
        }
        wipe_tokens(&mut node.children);
    }
}
