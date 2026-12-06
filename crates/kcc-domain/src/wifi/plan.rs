//! Wi-Fi plan validation and protected CLI rendering.

use alloc::vec;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, PresencePredicate, VerificationSpec},
};
use kcc_catalog::Risk;
use kcc_rci::ObjectName;
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, planning::validate, pointer, verification,
};

/// Validates one Wi-Fi plan with optional selected-interface read-back.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
pub(super) fn plan(
    router: &RouterCtx,
    name: &ObjectName,
    path: &str,
    body: &Value,
    expected: Option<(&str, Value)>,
) -> Result<ChangeOp> {
    plan_with_risk(router, name, path, body, expected, Risk::Write)
}

/// Validates one Wi-Fi plan with an already-classified risk.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
pub(super) fn plan_with_risk(
    router: &RouterCtx,
    name: &ObjectName,
    path: &str,
    body: &Value,
    expected: Option<(&str, Value)>,
    risk: Risk,
) -> Result<ChangeOp> {
    let validated = validate(router, path, body)?;
    let verify = expected.map_or_else(Vec::new, |(field, value)| {
        let escaped_name = pointer::escape(name.as_str());
        vec![VerificationSpec::new(
            vec!["show".to_owned(), "interface".to_owned()],
            format!("/{escaped_name}/{field}"),
            value,
        )]
    });
    Ok(ChangeOp::new(
        vec![validated],
        verify,
        risk,
        Permission::Write,
        false,
    ))
}

/// Validates one secret Wi-Fi argument and verifies only its protected representation: it
/// is present, and it differs from the one stored before the write.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
pub(super) fn plan_secret(
    router: &RouterCtx,
    name: &ObjectName,
    path: &str,
    argument: &str,
    secret: SecretString,
) -> Result<ChangeOp> {
    let validated = router
        .catalog
        .validate_secret(path, argument, secret)
        .map_err(|issues| DomainError::Validation { issues })?;
    let escaped_name = pointer::escape(name.as_str());
    Ok(ChangeOp::new(
        vec![validated],
        vec![
            VerificationSpec::presence(
                vec!["show".to_owned(), "interface".to_owned()],
                format!("/{escaped_name}/authentication/wpa-psk/ns3"),
                PresencePredicate::MarkerOrLengthRange {
                    minimum: 24,
                    maximum: 256,
                },
            ),
            VerificationSpec::replaced(format!("interface {name} authentication wpa-psk")),
        ],
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// The plan of the one planned command `command`, a write that carries no read-back of its
/// own: [`change_request`] gives it the one of its line.
pub(super) fn bound(command: ValidatedCli) -> ChangeOp {
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        Risk::Write,
        Permission::Write,
        false,
    );
    operation.push(command);
    operation
}

/// Converts a Wi-Fi plan into a protected parser request.
///
/// A plan that carries its commands (a radio option, a network) sends them as planned, with
/// the read-backs it holds or, where it holds none, the running-configuration check of each
/// line.
///
/// # Errors
///
/// Returns an error when the plan holds no request, the request is not one this module
/// renders, a field it needs is missing, or its read-back cannot be built
/// ([`DomainError::InvalidResponse`]), when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the rendered line does not bind to its
/// request ([`DomainError::Workflow`]).
pub(super) fn change_request(name: &ObjectName, operation: &ChangeOp) -> Result<CliChangeRequest> {
    if let Some(first) = operation.commands.first() {
        return verification::complete(CliChangeRequest::new(
            operation.commands.clone(),
            operation.verify.clone(),
            operation.permission,
            json!({"operation": first.validated().path, "name": name.as_str()}),
        ));
    }
    let validated = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    if validated.path == "interface authentication wpa-psk" {
        let command = ValidatedCli::from_template(
            validated.clone(),
            &format!("interface {name} authentication wpa-psk {{/psk}}"),
        )
        .map_err(|_error| DomainError::InvalidResponse)?;
        return Ok(CliChangeRequest::new(
            vec![command],
            operation.verify.clone(),
            operation.permission,
            json!({"operation": validated.path, "interface": name.as_str()}),
        ));
    }
    let line = render_line(name, &validated.path, validated.value())?;
    verification::complete(CliChangeRequest::new(
        vec![ValidatedCli::new(line, validated.clone())?],
        operation.verify.clone(),
        operation.permission,
        json!({"operation": validated.path, "interface": name.as_str()}),
    ))
}

/// Renders the closed non-secret Wi-Fi command set.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when a reply or a plan does not have the
/// expected shape ([`DomainError::InvalidResponse`]).
fn render_line(name: &ObjectName, path: &str, value: &Value) -> Result<String> {
    let negative = value.get("no") == Some(&Value::Bool(true));
    let suffix = match path {
        "interface ssid" => format!("ssid {}", quoted(value, "ssid")?),
        "interface encryption enable" => "encryption enable".to_owned(),
        "interface encryption wpa2" => "encryption wpa2".to_owned(),
        "interface encryption wpa3" => "encryption wpa3".to_owned(),
        "interface hide-ssid" => "hide-ssid".to_owned(),
        "interface up" => "up".to_owned(),
        "interface down" => "down".to_owned(),
        "interface schedule" => format!("schedule {}", string(value, "schedule")?),
        "interface channel" => format!("channel {}", string(value, "channel")?),
        "interface channel width" => format!("channel width {}", string(value, "width")?),
        "interface power" => format!("power {}", integer(value, "power")?),
        "interface country-code" => format!("country-code {}", quoted(value, "code")?),
        "interface band-steering" => "band-steering".to_owned(),
        _ => return Err(DomainError::InvalidResponse),
    };
    Ok(if negative {
        format!("no interface {name} {suffix}")
    } else {
        format!("interface {name} {suffix}")
    })
}

/// Extracts a string field.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
fn string<'value>(value: &'value Value, field: &str) -> Result<&'value str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or(DomainError::InvalidResponse)
}

/// Quotes a string field for the CLI parser.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]).
fn quoted(value: &Value, field: &str) -> Result<String> {
    cli_token::quoted(string(value, field)?)
}

/// Extracts an integer field.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
fn integer(value: &Value, field: &str) -> Result<i64> {
    value
        .get(field)
        .and_then(Value::as_i64)
        .ok_or(DomainError::InvalidResponse)
}
