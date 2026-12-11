//! The line that sets a credential: validated by the catalog as a secret, sent through a template
//! so the credential never enters the line's text, and read back by its replacement.

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand, VerificationSpec},
};
use secrecy::{ExposeSecret as _, SecretString};

use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    nvox::{arg::Arg, line, spec::Spec},
};

/// The line that sets the credential of `spec` below `head`: its plan, read back by the
/// credential's replacement, and its words without the credential.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a credential that is empty, over 256 bytes or holds a
/// control character, and [`DomainError::InvalidCliToken`] when it cannot be one CLI word.
pub(in crate::nvox) fn secret_line(
    router: &RouterCtx,
    spec: &Spec,
    head: &[String],
    secret: &SecretString,
) -> Result<(ChangeOp, Vec<String>)> {
    let name = spec
        .values()
        .find_map(|arg| match arg {
            Arg::Secret { name } => Some(*name),
            Arg::Number {
                name: _,
                min: _,
                max: _,
            }
            | Arg::Token { name: _, max: _ }
            | Arg::Text { name: _, max: _ }
            | Arg::Word { name: _ }
            | Arg::Literal(_) => None,
        })
        .ok_or_else(|| line::invalid("value"))?;
    let validated = router
        .catalog
        .validate_secret(
            &spec.path(),
            name,
            SecretString::from(secret.expose_secret().to_owned()),
        )
        .map_err(|issues| DomainError::Validation { issues })?;
    let words: Vec<String> = head
        .iter()
        .cloned()
        .chain(spec.words.iter().map(|word| (*word).to_owned()))
        .collect();
    let risk = validated.risk;
    let persists = validated.persists_immediately;
    let command = CliCommand::from_template(validated, &format!("{} {{/{name}}}", words.join(" ")))
        .map_err(|_error| DomainError::InvalidCliToken)?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        vec![VerificationSpec::replaced(words.join(" "))],
        risk,
        Permission::Write,
        persists,
    );
    operation.push(command);
    Ok((operation, words))
}
