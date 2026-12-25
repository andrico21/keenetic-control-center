//! Indicators: which control each LED shows, and the maps of buttons and handlers.
//!
//! Both maps belong to the hardware: another model has other LEDs, buttons and handlers, so
//! migration never carries them over unasked.
//!
//! Evidence (run-9 capture of a KN-1811 on 5.1.10): `show led bindings` answers
//! `{binding: [{led, index, active_control, default_control, user_configurable}]}`,
//! `show led controls` `{control: {<name>: {index, owner, short_description,
//! user_configurable}}}`, `show button bindings` `{binding: [{button, action, index,
//! active_handler, default_handler, protected}]}` and `show button handlers` `{handler:
//! {<name>: {protected, short_description, switch_related}}}`. Catalog: `system led <led>
//! indicate <control>`, `system led power shutdown <all|back|front>` and `system button
//! <button> on <action> do <handler>`, each with a `no` form.

use kcc_app::permissions::Permission;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) mod names;

use self::names::{exact, listed};
use super::setting::{self, without, words};
use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token, decode, lenient, read_show};

/// One LED and the control it shows.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct LedBinding {
    /// The LED's name.
    pub led: String,
    /// The control the LED shows now.
    pub active_control: Option<String>,
    /// The control the LED shows by default.
    pub default_control: Option<String>,
    /// Whether the router lets the user change the LED.
    pub user_configurable: Option<bool>,
}

/// One control an LED can show.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Control {
    /// The control's name.
    pub name: String,
    /// The router's own description.
    pub short_description: Option<String>,
    /// Whether the router lets the user pick the control.
    pub user_configurable: Option<bool>,
}

/// One button press and the handler it runs.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ButtonBinding {
    /// The button's name.
    pub button: String,
    /// The press: `click`, `double-click` or `hold`.
    pub action: String,
    /// The handler the press runs now.
    pub active_handler: Option<String>,
    /// The handler the press runs by default.
    pub default_handler: Option<String>,
    /// Whether the router protects the binding.
    pub protected: Option<bool>,
}

/// One handler a button press can run.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Handler {
    /// The handler's name.
    pub name: String,
    /// The router's own description.
    pub short_description: Option<String>,
    /// Whether the router protects the handler.
    pub protected: Option<bool>,
}

/// The LED and button maps of the router.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Indicators {
    /// The LEDs and their controls.
    pub leds: Vec<LedBinding>,
    /// The controls an LED can show.
    pub controls: Vec<Control>,
    /// The button presses and their handlers.
    pub buttons: Vec<ButtonBinding>,
    /// The handlers a press can run.
    pub handlers: Vec<Handler>,
    /// The indicator power modes the hardware supports.
    pub power_modes: Vec<String>,
    /// The indicator power mode the running configuration holds (`system led power
    /// shutdown <mode>`), in the router's word; `None` when it holds none or could not be
    /// read.
    pub power: Option<String>,
    /// Whether the power mode's read failed, so `power` says nothing about the router.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub power_read_failed: bool,
}

/// How much of the indicators the front panel switches off.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum PowerShutdown {
    /// Every indicator.
    All,
    /// The back panel's.
    Back,
    /// The front panel's.
    Front,
}

impl PowerShutdown {
    /// Every mode.
    pub const ALL: [Self; 3] = [Self::All, Self::Back, Self::Front];

    /// The router's word for the mode.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Back => "back",
            Self::Front => "front",
        }
    }

    /// The mode the router's `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.word() == word)
    }
}

/// Reads the LED and button maps and the configured indicator power mode.
///
/// A failed [`power`] read does not take the maps with it: `power_read_failed` says it.
///
/// # Errors
///
/// As [`maps`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Indicators> {
    let mut indicators = maps(router).await?;
    match power(router).await {
        Ok(mode) => indicators.power = mode,
        Err(error) => {
            tracing::warn!(
                router = router.client.log_id(),
                error = %error,
                "indicator power mode read failed"
            );
            indicators.power_read_failed = true;
        }
    }
    Ok(indicators)
}

/// Reads the indicator power mode the running configuration holds, in the router's word.
///
/// `show led` does not report the power mode, and the captured `show rc system led` of a
/// router without one is `{}`, so the mode is read from the line the write itself is proven
/// by: `system led power shutdown <mode>` in the running configuration.
///
/// # Errors
///
/// Returns an error when the running configuration cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn power(router: &RouterCtx) -> Result<Option<String>> {
    let lines = setting::running_lines(router).await?;
    Ok(
        setting::starting(&lines, &["system", "led", "power", "shutdown"])
            .find_map(|line| line.get(4).cloned()),
    )
}

/// Reads the LED and button maps and the hardware's power modes; the power mode in effect is
/// [`power`]'s and stays unset.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`],
/// [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn maps(router: &RouterCtx) -> Result<Indicators> {
    let log = router.client.log_id();
    let leds: Value = read_show(&router.client, &["show", "led", "bindings"]).await?;
    let controls: Value = read_show(&router.client, &["show", "led", "controls"]).await?;
    let buttons: Value = read_show(&router.client, &["show", "button", "bindings"]).await?;
    let handlers: Value = read_show(&router.client, &["show", "button", "handlers"]).await?;
    let member =
        |answer: &Value, name: &str| answer.get(name).cloned().unwrap_or_else(|| json!({}));
    Ok(Indicators {
        leds: decode::value(
            log,
            "show led bindings",
            &lenient::rows(&member(&leds, "binding")),
        )?,
        controls: decode::value(
            log,
            "show led controls",
            &lenient::keyed_rows(&member(&controls, "control"), "name"),
        )?,
        buttons: decode::value(
            log,
            "show button bindings",
            &lenient::rows(&member(&buttons, "binding")),
        )?,
        handlers: decode::value(
            log,
            "show button handlers",
            &lenient::keyed_rows(&member(&handlers, "handler"), "name"),
        )?,
        power_modes: match controls.get("shutdown") {
            Some(listed) => decode::value(log, "show led controls", listed)?,
            None => Vec::new(),
        },
        power: None,
        power_read_failed: false,
    })
}

/// Plans showing `control` on `led`, with the read-back of every other LED setting.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one word and
/// [`DomainError::Validation`] when the catalog refuses the line (a LED or control it does
/// not list) or the router lists the name under another letter case.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_led(router: &RouterCtx, led: &str, control: &str) -> Result<ChangeOp> {
    cli_token::validate(led)?;
    cli_token::validate(control)?;
    let operation = setting::plan(
        router,
        &format!("system led {led} indicate {control}"),
        Permission::Write,
    )?;
    let maps = listed(router).await?;
    exact(maps.leds.iter().map(|row| row.led.as_str()), led, "name")?;
    exact(
        maps.controls.iter().map(|row| row.name.as_str()),
        control,
        "value",
    )?;
    let own = words(&["system", "led", led, "indicate"]);
    setting::beside(router, operation, (&["system", "led"], &own)).await
}

/// Plans returning `led` to its default control (`no system led <led> indicate`), leaving
/// every other LED and the power mode as they are.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the LED has no control of its own configured
/// (nothing is sent), and the read's or the catalog's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_led_reset(router: &RouterCtx, led: &str) -> Result<ChangeOp> {
    cli_token::validate(led)?;
    let lines = setting::running_lines(router).await?;
    let own = words(&["system", "led", led, "indicate"]);
    if setting::starting(&lines, &["system", "led", led, "indicate"])
        .next()
        .is_none()
    {
        return Err(DomainError::ItemAbsent);
    }
    let operation = setting::plan(router, &format!("no {}", own.join(" ")), Permission::Write)?;
    let kept = setting::neighbours(&lines, &["system", "led"], &own);
    Ok(without(operation, &own, &kept))
}

/// Plans the indicator power mode (`system led power shutdown <mode>`), with the read-back of
/// every LED setting.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_power(router: &RouterCtx, mode: PowerShutdown) -> Result<ChangeOp> {
    let own = words(&["system", "led", "power", "shutdown"]);
    setting::plan_beside(
        router,
        &format!("system led power shutdown {}", mode.word()),
        (&["system", "led"], &own),
    )
    .await
}

/// Plans the return of the indicator power mode to the router's default.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when no power mode is configured (nothing is sent),
/// and the read's or the catalog's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_power_reset(router: &RouterCtx) -> Result<ChangeOp> {
    let lines = setting::running_lines(router).await?;
    let own = words(&["system", "led", "power", "shutdown"]);
    if setting::starting(&lines, &["system", "led", "power", "shutdown"])
        .next()
        .is_none()
    {
        return Err(DomainError::ItemAbsent);
    }
    let operation = setting::plan(router, &format!("no {}", own.join(" ")), Permission::Write)?;
    let kept = setting::neighbours(&lines, &["system", "led"], &own);
    Ok(without(operation, &own, &kept))
}
