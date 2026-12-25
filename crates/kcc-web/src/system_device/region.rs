//! What the device page shows: the indicator power mode, the LEDs, the buttons and the USB
//! settings of the router, each row with Edit and Reset where the role may change it.

use askama::Template;
use kcc_domain::{
    DomainError, RouterCtx,
    system::{indicators, usb},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::item::Item;
use crate::{
    page::{Localize as _, Shell},
    page_kit::{
        context::fragment_shell,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::with_query,
    },
};

/// One row of a table of the region.
#[derive(Debug, Clone)]
pub(crate) struct Line {
    /// The localized cells.
    cells: Vec<String>,
    /// The Edit dialog's address, when the role may change the row.
    edit: Option<String>,
    /// The Reset confirmation's address, when something of the row's own is configured and
    /// the role may change it.
    reset: Option<String>,
}

/// One table of the region.
#[derive(Debug, Clone)]
pub(crate) struct Table {
    /// The element id of the heading.
    id: &'static str,
    /// The localized heading.
    title: String,
    /// The localized column headings.
    headers: Vec<String>,
    /// The rows.
    lines: Vec<Line>,
    /// What an empty table says.
    empty: String,
    /// Why the table's read failed: the page then says so instead of what the router lacks.
    problem: Option<ReadProblem>,
}

/// The region.
#[derive(Template)]
#[template(path = "partials/system_device_region.html")]
pub(crate) struct Region {
    /// Locale carrier.
    shell: Shell,
    /// The localized indicator power mode the configuration holds, if any.
    power: Option<String>,
    /// Why the power mode's read failed: the panel then says so instead of a value.
    power_problem: Option<ReadProblem>,
    /// The indicator power mode row's Edit, when the role may change it.
    power_edit: Option<String>,
    /// The indicator power mode row's Reset, when a mode is configured and the role may
    /// change it.
    power_reset: Option<String>,
    /// The tables.
    tables: Vec<Table>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

/// What `read` answered, or nothing and why it failed.
fn or_problem<T>(read: Result<T, DomainError>) -> (T, Option<ReadProblem>)
where
    T: Default,
{
    match read {
        Ok(found) => (found, None),
        Err(error) => (T::default(), Some(domain_problem(&error))),
    }
}

/// The localized name of the indicator power mode the router calls `mode`, or `mode` itself.
fn power_label(locale: Locale, mode: &str) -> String {
    let key = match mode {
        "all" => keys::WEB_SYSTEM_DEVICE_POWER_ALL,
        "back" => keys::WEB_SYSTEM_DEVICE_POWER_BACK,
        "front" => keys::WEB_SYSTEM_DEVICE_POWER_FRONT,
        other => return other.to_owned(),
    };
    tr(locale, key, None)
}

/// The address of the dialog or confirmation of `item`'s row `name` / `action`.
fn url(router: &str, item: Item, tail: &str, name: &str, action: &str) -> String {
    with_query(
        &format!("/ui/r/{router}/system/device/{}{tail}", item.slug()),
        &[("name", name), ("action", action)],
    )
}

impl Region {
    /// Reads the maps of the router of `domain` and builds the region for `router` in
    /// `locale`, with Edit and Reset where `controls` allow.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        locale: Locale,
        router: &str,
        controls: &Controls,
    ) -> Self {
        let (maps, maps_problem) = or_problem(indicators::maps(domain).await);
        let (shutdown, shutdown_problem) = or_problem(indicators::power(domain).await);
        let (usb_options, usb_problem) = or_problem(usb::read(domain).await);
        let say = |key: MessageKey| tr(locale, key, None);
        let none = || say(keys::WEB_SYSTEM_DEVICE_NONE);
        let cell = |value: Option<&String>| {
            value
                .cloned()
                .unwrap_or_else(|| say(keys::WEB_KIT_NOT_REPORTED))
        };
        let may = |operation: &str| controls.allows(operation);
        let leds = Table {
            id: "device-leds",
            title: say(keys::WEB_SYSTEM_DEVICE_LEDS),
            headers: vec![
                say(keys::WEB_SYSTEM_DEVICE_LED_COL),
                say(keys::WEB_SYSTEM_DEVICE_SHOWS_COL),
                say(keys::WEB_SYSTEM_DEVICE_DEFAULT_COL),
            ],
            lines: maps
                .leds
                .iter()
                .filter(|row| row.user_configurable == Some(true))
                .map(|row| Line {
                    cells: vec![
                        row.led.clone(),
                        cell(row.active_control.as_ref()),
                        cell(row.default_control.as_ref()),
                    ],
                    edit: may("led").then(|| url(router, Item::Led, "", &row.led, "")),
                    reset: (may("led") && row.active_control != row.default_control)
                        .then(|| url(router, Item::Led, "/reset", &row.led, "")),
                })
                .collect(),
            empty: none(),
            problem: maps_problem.clone(),
        };
        let buttons = Table {
            id: "device-buttons",
            title: say(keys::WEB_SYSTEM_DEVICE_BUTTONS),
            headers: vec![
                say(keys::WEB_SYSTEM_DEVICE_BUTTON_COL),
                say(keys::WEB_SYSTEM_DEVICE_PRESS_COL),
                say(keys::WEB_SYSTEM_DEVICE_HANDLER_COL),
                say(keys::WEB_SYSTEM_DEVICE_DEFAULT_COL),
            ],
            lines: maps
                .buttons
                .iter()
                .map(|row| {
                    let changeable = may("button") && row.protected != Some(true);
                    Line {
                        cells: vec![
                            row.button.clone(),
                            row.action.clone(),
                            cell(row.active_handler.as_ref()),
                            cell(row.default_handler.as_ref()),
                        ],
                        edit: changeable
                            .then(|| url(router, Item::Button, "", &row.button, &row.action)),
                        reset: (changeable && row.active_handler != row.default_handler)
                            .then(|| url(router, Item::Button, "/reset", &row.button, &row.action)),
                    }
                })
                .collect(),
            empty: none(),
            problem: maps_problem.clone(),
        };
        let usb_table = Table {
            id: "device-usb",
            title: say(keys::WEB_SYSTEM_DEVICE_USB),
            headers: vec![
                say(keys::WEB_SYSTEM_DEVICE_USB_COL),
                say(keys::WEB_SYSTEM_DEVICE_USB_VALUE_COL),
            ],
            lines: usb_options
                .settings
                .iter()
                .map(|row| Line {
                    cells: vec![row.name.clone(), cell(row.value.as_ref())],
                    edit: may("usb_mode").then(|| url(router, Item::Usb, "", &row.name, "")),
                    reset: may("usb_mode").then(|| url(router, Item::Usb, "/reset", &row.name, "")),
                })
                .collect(),
            empty: none(),
            problem: usb_problem,
        };
        let power = shutdown.map(|mode| power_label(locale, &mode));
        Self {
            shell: fragment_shell(locale),
            power_reset: (may("led_power") && power.is_some())
                .then(|| url(router, Item::Power, "/reset", "", "")),
            power,
            power_problem: shutdown_problem.or(maps_problem),
            power_edit: may("led_power").then(|| url(router, Item::Power, "", "", "")),
            tables: vec![leds, buttons, usb_table],
            oob: false,
        }
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
