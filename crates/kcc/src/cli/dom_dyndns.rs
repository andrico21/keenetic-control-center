//! Dynamic DNS commands.

use kcc_app::workflow::WorkflowError;
use kcc_domain::dyndns::{
    self,
    add::AddError,
    create::ProfileSpec,
    plan,
    setting::{Field, Setting},
    values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
};
use kcc_i18n::keys;
use secrecy::SecretString;

use super::{
    args_dom_dyndns::{CreateArguments, DyndnsCommand},
    change::{Gate, applied},
    context::Ctx,
    dom_net::new_secret,
    domains::Session,
    exit::{Exit, Failure, Outcome},
};

/// A value that is not valid for `field`, before anything is sent.
fn invalid(field: &str) -> Failure {
    Failure::message(
        Exit::Validation,
        keys::CLI_DYNDNS_INVALID,
        &[("field", field)],
    )
}

/// The profile `text`.
///
/// # Errors
///
/// Returns a validation failure for text that is not a profile name.
fn profile(text: &str) -> Outcome<ProfileName> {
    ProfileName::parse(text).ok_or_else(|| invalid("name"))
}

/// The update interval the parts give, when any is given.
///
/// # Errors
///
/// Returns a validation failure for parts that are not an interval within its ranges.
fn interval(parts: [Option<u32>; 4]) -> Outcome<Option<Interval>> {
    if parts.iter().all(Option::is_none) {
        return Ok(None);
    }
    let [days, hours, minutes, seconds] = parts.map(|part| part.unwrap_or(0));
    Interval::new(days, hours, minutes, seconds)
        .map(Some)
        .ok_or_else(|| invalid("update interval"))
}

/// The failure of a profile addition: the error that stopped it, under its exit code, and
/// what it left on the router.
fn add_failure(name: &str, error: AddError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", name)]),
        None => failure,
    }
}

/// The value of an option, or its absence when the option is cleared.
///
/// # Errors
///
/// Returns a validation failure when a value is given and the option is cleared, or neither.
fn given(value: Option<&String>, clear: bool, field: &str) -> Outcome<Option<String>> {
    match (value, clear) {
        (Some(text), false) => Ok(Some(text.clone())),
        (None, true) => Ok(None),
        (Some(_), true) | (None, false) => Err(Failure::message(
            Exit::Validation,
            keys::CLI_DYNDNS_MISSING,
            &[("field", field)],
        )),
    }
}

/// The setting `command` makes of the option `field`, or `None` for a clearing.
///
/// # Errors
///
/// Returns a validation failure for a value the option does not accept.
fn setting(field: Field, value: Option<String>) -> Outcome<Option<Setting>> {
    let Some(text) = value else {
        return Ok(None);
    };
    Ok(Some(match field {
        Field::Service => Setting::Service(text),
        Field::Domain => {
            Setting::Domain(DomainName::parse(&text).ok_or_else(|| invalid("domain"))?)
        }
        Field::Username => {
            Setting::Username(AccountName::parse(&text).ok_or_else(|| invalid("username"))?)
        }
        Field::Url => Setting::Url(UpdateUrl::parse(&text).ok_or_else(|| invalid("url"))?),
        Field::Password | Field::SendAddress | Field::UpdateInterval | _ => {
            return Err(invalid("option"));
        }
    }))
}

/// Plans the change of one option: `Some` sets it, `None` clears it.
///
/// # Errors
///
/// Returns the planning or change failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
async fn change(
    session: &Session<'_>,
    name: &ProfileName,
    field: Field,
    new: Option<Setting>,
) -> Outcome {
    let router = session.router();
    let operation = match new {
        Some(set) => plan::plan_set(router, name, &set).await?,
        None => plan::plan_clear(router, name, field).await?,
    };
    session
        .cli(&operation, dyndns::change_request(&operation))
        .await
}

/// Creates the profile `name` from the arguments of `kcc dyndns create`.
///
/// # Errors
///
/// Returns the planning or change failure with its exit code, saying what an addition that
/// failed left on the router.
// NOT cancel-safe: changes may apply before cancellation.
async fn create(session: &Session<'_>, spec: ProfileSpec) -> Outcome {
    let router = session.router();
    let name = spec.name.as_str().to_owned();
    let operation = dyndns::plan_create(router, &spec).await?;
    session
        .change(Gate::of(&operation), async |changes, context| {
            let result = dyndns::apply_create(changes, context, &spec)
                .await
                .map_err(|error| add_failure(&name, error))?;
            Ok(applied(result.unsaved))
        })
        .await
}

/// The profile the arguments of `kcc dyndns create` describe, its password read on the
/// terminal, the file or the environment when asked for.
///
/// # Errors
///
/// Returns a validation failure for a value that is not valid, and the password read's failure.
fn create_spec(ctx: &Ctx, arguments: CreateArguments) -> Outcome<ProfileSpec> {
    let CreateArguments {
        name,
        service,
        domain,
        username,
        password,
        url,
        send_address,
        days,
        hours,
        minutes,
        seconds,
    } = arguments;
    let profile_name = profile(&name)?;
    let domain_name = DomainName::parse(&domain).ok_or_else(|| invalid("domain"))?;
    let mut spec = ProfileSpec::new(profile_name, service, domain_name);
    if let Some(user) = username.as_deref() {
        let account = AccountName::parse(user).ok_or_else(|| invalid("username"))?;
        let secret: Option<SecretString> = if password {
            Some(new_secret(ctx, &name)?)
        } else {
            None
        };
        spec = spec.with_account(account, secret);
    }
    if let Some(text) = url.as_deref() {
        spec = spec.with_url(UpdateUrl::parse(text).ok_or_else(|| invalid("url"))?);
    }
    if send_address {
        spec = spec.with_send_address();
    }
    if let Some(found) = interval([days, hours, minutes, seconds])? {
        spec = spec.with_update_interval(found);
    }
    Ok(spec)
}

/// Runs a `dyndns` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn dyndns(ctx: &Ctx, command: DyndnsCommand) -> Outcome {
    let session = Session::open(ctx, command.permission()).await?;
    let router = session.router();
    match command {
        DyndnsCommand::Profiles => session.show(&dyndns::read::profiles(router).await?),
        DyndnsCommand::State => session.show(&dyndns::read::state(router).await?),
        DyndnsCommand::Updaters => session.show(&dyndns::read::updaters(router).await?),
        DyndnsCommand::Create(arguments) => {
            let spec = create_spec(ctx, arguments)?;
            create(&session, spec).await
        }
        DyndnsCommand::Remove { name } => {
            let operation = plan::plan_remove(router, &profile(&name)?).await?;
            session
                .cli(&operation, dyndns::change_request(&operation))
                .await
        }
        DyndnsCommand::Service { name, value, clear } => {
            let new = setting(Field::Service, given(value.as_ref(), clear, "service")?)?;
            change(&session, &profile(&name)?, Field::Service, new).await
        }
        DyndnsCommand::Domain { name, value, clear } => {
            let new = setting(Field::Domain, given(value.as_ref(), clear, "domain")?)?;
            change(&session, &profile(&name)?, Field::Domain, new).await
        }
        DyndnsCommand::Username { name, value, clear } => {
            let new = setting(Field::Username, given(value.as_ref(), clear, "username")?)?;
            change(&session, &profile(&name)?, Field::Username, new).await
        }
        DyndnsCommand::Url { name, value, clear } => {
            let new = setting(Field::Url, given(value.as_ref(), clear, "url")?)?;
            change(&session, &profile(&name)?, Field::Url, new).await
        }
        DyndnsCommand::Password { name, clear } => {
            let new = if clear {
                None
            } else {
                Some(Setting::Password(new_secret(ctx, &name)?))
            };
            change(&session, &profile(&name)?, Field::Password, new).await
        }
        DyndnsCommand::SendAddress { name, state } => {
            let new = state.enabled().then_some(Setting::SendAddress);
            change(&session, &profile(&name)?, Field::SendAddress, new).await
        }
        DyndnsCommand::UpdateInterval {
            name,
            days,
            hours,
            minutes,
            seconds,
            clear,
        } => {
            let found = interval([days, hours, minutes, seconds])?;
            let new = match (found, clear) {
                (Some(set), false) => Some(Setting::UpdateInterval(set)),
                (None, true) => None,
                (Some(_), true) | (None, false) => {
                    return Err(Failure::message(
                        Exit::Validation,
                        keys::CLI_DYNDNS_MISSING,
                        &[("field", "update interval")],
                    ));
                }
            };
            change(&session, &profile(&name)?, Field::UpdateInterval, new).await
        }
    }
}
