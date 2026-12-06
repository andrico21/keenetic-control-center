//! The things the device page changes: what each form asks for, the dialog that asks it and
//! how the domain plans the change and its removal.

use kcc_domain::{
    ChangeOp, DomainDescriptor, Result as DomainResult, RouterCtx,
    system::{
        self, buttons,
        indicators::{self, PowerShutdown},
        usb,
    },
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use crate::page_kit::{
    action::Operation,
    form::{Choice, FormDialog, Input},
    request::Params,
    submit::Invalid,
};

/// A thing of the device page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Item {
    /// The indicator power mode.
    Power,
    /// What a LED shows.
    Led,
    /// What a button press runs.
    Button,
    /// One of the router's USB settings.
    Usb,
}

/// What a submitted form of an item asks for.
#[derive(Debug, Clone)]
pub(super) enum Chosen {
    /// The indicator power mode.
    Power(PowerShutdown),
    /// A control for a LED.
    Led {
        /// The LED.
        led: String,
        /// The control.
        control: String,
    },
    /// A handler for a press of a button.
    Button {
        /// The button.
        button: String,
        /// The press.
        action: String,
        /// The handler.
        handler: String,
    },
    /// A value for a USB setting.
    Usb {
        /// The router's name of the setting.
        name: String,
        /// Whether the value is on (`1`).
        on: bool,
    },
}

impl Item {
    /// The item named by the route segment `slug`.
    pub(super) fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "power" => Some(Self::Power),
            "led" => Some(Self::Led),
            "button" => Some(Self::Button),
            "usb" => Some(Self::Usb),
            _ => None,
        }
    }

    /// The route segment.
    pub(super) const fn slug(self) -> &'static str {
        match self {
            Self::Power => "power",
            Self::Led => "led",
            Self::Button => "button",
            Self::Usb => "usb",
        }
    }

    /// The system domain's write, with its audit action id; a handler that restarts or
    /// resets the router is the destructive write.
    pub(super) fn operation(self, handler: &str) -> Operation {
        const SYSTEM: &DomainDescriptor = &system::DESCRIPTOR;
        match self {
            Self::Power => Operation::write(SYSTEM, "led_power", "web.system_led_power"),
            Self::Led => Operation::write(SYSTEM, "led", "web.system_led"),
            Self::Button => Operation::write(
                SYSTEM,
                buttons::button_operation(handler),
                "web.system_button",
            ),
            Self::Usb => Operation::write(SYSTEM, "usb_mode", "web.system_usb_mode"),
        }
    }

    /// The dialog's title.
    pub(super) const fn title(self) -> MessageKey {
        match self {
            Self::Power => keys::WEB_SYSTEM_DEVICE_POWER_TITLE,
            Self::Led => keys::WEB_SYSTEM_DEVICE_LED_TITLE,
            Self::Button => keys::WEB_SYSTEM_DEVICE_BUTTON_TITLE,
            Self::Usb => keys::WEB_SYSTEM_DEVICE_USB_TITLE,
        }
    }

    /// The dialog on `router` for the thing `params` name, showing what the router holds now.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(super) async fn dialog(
        self,
        domain: &RouterCtx,
        router: &str,
        locale: Locale,
        params: &Params,
    ) -> FormDialog {
        let post_to = format!("/ui/r/{router}/system/device/{}", self.slug());
        let (name, press) = (params.text("name"), params.text("action"));
        let held = indicators::read(domain).await.ok();
        let choice = |value: &str, label: MessageKey| Choice::word(locale, value, label);
        let form = FormDialog::new(locale, self.title(), post_to).refusing_in_dialog();
        match self {
            Self::Power => form.with_input(
                Input::new(
                    "value",
                    keys::WEB_SYSTEM_DEVICE_POWER,
                    params.text("value").to_owned(),
                )
                .select(vec![
                    choice("all", keys::WEB_SYSTEM_DEVICE_POWER_ALL),
                    choice("back", keys::WEB_SYSTEM_DEVICE_POWER_BACK),
                    choice("front", keys::WEB_SYSTEM_DEVICE_POWER_FRONT),
                ]),
            ),
            Self::Led => {
                let allowed = catalog_values(domain, "system led", "control");
                let shown = held.as_ref().map_or_default(|read| {
                    read.controls
                        .iter()
                        .map(|control| control.name.clone())
                        .filter(|control| allowed.contains(control))
                        .collect::<Vec<_>>()
                });
                let current = held
                    .as_ref()
                    .and_then(|read| read.leds.iter().find(|row| row.led == name))
                    .and_then(|row| row.active_control.clone())
                    .unwrap_or_default();
                form.with_input(Input::hidden("name", name.to_owned()))
                    .with_input(
                        Input::new("value", keys::WEB_SYSTEM_DEVICE_LED_CONTROL, current)
                            .select(shown.iter().map(|control| Choice::plain(control)).collect()),
                    )
            }
            Self::Button => {
                let allowed = catalog_values(domain, "system button", "handler");
                let shown = held.as_ref().map_or_default(|read| {
                    read.handlers
                        .iter()
                        .map(|handler| handler.name.clone())
                        .filter(|handler| allowed.contains(handler))
                        .collect::<Vec<_>>()
                });
                let current = held
                    .as_ref()
                    .and_then(|read| {
                        read.buttons
                            .iter()
                            .find(|row| row.button == name && row.action == press)
                    })
                    .and_then(|row| row.active_handler.clone())
                    .unwrap_or_default();
                form.with_input(Input::hidden("name", name.to_owned()))
                    .with_input(Input::hidden("action", press.to_owned()))
                    .with_input(
                        Input::new("value", keys::WEB_SYSTEM_DEVICE_HANDLER, current)
                            .select(shown.iter().map(|handler| Choice::plain(handler)).collect())
                            .help(keys::WEB_SYSTEM_DEVICE_HANDLER_DESTRUCTIVE),
                    )
            }
            Self::Usb => {
                let on = usb::read(domain)
                    .await
                    .ok()
                    .and_then(|read| read.settings.into_iter().find(|row| row.name == name))
                    .is_some_and(|row| row.value.as_deref() == Some("1"));
                form.with_input(Input::hidden("name", name.to_owned()))
                    .with_input(
                        Input::check("enabled", keys::WEB_SYSTEM_OPTIONS_ON, on)
                            .help(keys::WEB_SYSTEM_DEVICE_USB_HELP),
                    )
            }
        }
    }

    /// What the submitted `params` ask for.
    ///
    /// # Errors
    ///
    /// Returns the finding that stops the change: a value the dialog does not offer.
    pub(super) fn check(self, params: &Params) -> Result<Chosen, Invalid> {
        let (name, value) = (params.text("name"), params.text("value"));
        let wrong = |field: &'static str| Invalid::at(field, keys::WEB_NETWORK_LINK_ERROR);
        match self {
            Self::Power => PowerShutdown::from_word(value)
                .map(Chosen::Power)
                .ok_or_else(|| wrong("value")),
            Self::Led | Self::Button if name.is_empty() || value.is_empty() => Err(wrong("value")),
            Self::Led => Ok(Chosen::Led {
                led: name.to_owned(),
                control: value.to_owned(),
            }),
            Self::Button => Ok(Chosen::Button {
                button: name.to_owned(),
                action: params.text("action").to_owned(),
                handler: value.to_owned(),
            }),
            Self::Usb if name.is_empty() => Err(wrong("enabled")),
            Self::Usb => Ok(Chosen::Usb {
                name: name.to_owned(),
                on: params.get("enabled").is_some_and(|flag| !flag.is_empty()),
            }),
        }
    }

    /// The plan of removing what the row `name` / `press` of the item configures.
    ///
    /// # Errors
    ///
    /// Returns the domain's refusal: nothing of the row's own is configured, or the
    /// catalog's findings.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, read requests; cancellation changes nothing on the router.
    pub(super) async fn plan_reset(
        self,
        domain: &RouterCtx,
        name: &str,
        press: &str,
    ) -> DomainResult<ChangeOp> {
        match self {
            Self::Power => indicators::plan_power_reset(domain).await,
            Self::Led => indicators::plan_led_reset(domain, name).await,
            Self::Button => buttons::plan_button_removal(domain, name, press).await,
            Self::Usb => usb::plan_mode_reset(domain, name).await,
        }
    }
}

impl Chosen {
    /// The plan of the choice on the router of `domain`.
    ///
    /// # Errors
    ///
    /// Returns the domain's refusal: the catalog's findings, or a setting the router does
    /// not list.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, read requests; cancellation changes nothing on the router.
    pub(super) async fn plan(self, domain: &RouterCtx) -> DomainResult<ChangeOp> {
        match self {
            Self::Power(mode) => indicators::plan_power(domain, mode).await,
            Self::Led { led, control } => indicators::plan_led(domain, &led, &control).await,
            Self::Button {
                button,
                action,
                handler,
            } => buttons::plan_button(domain, &button, &action, &handler).await,
            Self::Usb { name, on } => usb::plan_mode(domain, &name, on).await,
        }
    }
}

/// The values the catalog documents for the argument `argument` of `command`.
fn catalog_values(domain: &RouterCtx, command: &str, argument: &str) -> Vec<String> {
    domain
        .catalog
        .lookup(command)
        .and_then(|found| found.arguments.get(argument))
        .map_or_default(|found| found.values.clone())
}
