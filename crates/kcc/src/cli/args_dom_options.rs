//! System option commands: caption, CDN, zRAM, accelerator, conntrack limits, indicators,
//! buttons and USB, and the port link settings of the interfaces.

use clap::{Subcommand, ValueEnum};

use super::args_domains::Toggle;

/// A caption template the router documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum CaptionChoice {
    /// The router's own default.
    Default,
    /// The host name.
    Hostname,
    /// The hardware identifier.
    Hwid,
    /// The product name.
    Product,
}

/// A CDN mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum CdnChoice {
    /// The router decides.
    Auto,
    /// Never use a CDN.
    Disable,
    /// Use a CDN except for local access.
    NonLocal,
}

/// An accelerator engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum EngineChoice {
    /// The hardware engine.
    Hardware,
    /// The software engine.
    Software,
}

/// A conntrack setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum ConntrackChoice {
    /// The most connections tracked at once (no reset).
    MaxEntries,
    /// Switch the lockout off (`on` switches it off, `--reset` back on).
    LockoutDisable,
    /// How long a locked-out client stays locked out.
    LockoutDuration,
    /// How many connections a public client may hold.
    LockoutThreshold,
    /// How many connections trigger the sweep of stale ones.
    SweepThreshold,
}

/// An indicator power mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum PowerChoice {
    /// Every indicator off.
    All,
    /// The back panel's off.
    Back,
    /// The front panel's off.
    Front,
}

/// A port speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum SpeedChoice {
    /// Negotiated.
    Auto,
    /// 10 Mbit/s.
    #[value(name = "10")]
    Mbit10,
    /// 100 Mbit/s.
    #[value(name = "100")]
    Mbit100,
    /// 1 Gbit/s.
    #[value(name = "1000")]
    Mbit1000,
}

/// A port duplex mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum DuplexChoice {
    /// Negotiated.
    Auto,
    /// Full duplex.
    Full,
    /// Half duplex.
    Half,
}

/// The system option commands, part of `kcc system`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum OptionCommand {
    /// Show the caption, performance options, conntrack limits and operating mode.
    Options,
    /// Show the LED and button maps.
    Indicators,
    /// Show the router's USB settings.
    Usb,
    /// Set the caption template (or `--reset` it to the default).
    Caption {
        /// Template.
        #[arg(
            value_enum,
            required_unless_present = "reset",
            conflicts_with = "reset"
        )]
        template: Option<CaptionChoice>,
        /// Return the caption to the router's default.
        #[arg(long)]
        reset: bool,
    },
    /// Set the CDN mode of the web interface (applied after a restart).
    Cdn {
        /// Mode.
        #[arg(value_enum)]
        mode: CdnChoice,
    },
    /// Switch zRAM on or off (applied after a restart).
    Zram {
        /// On or off.
        state: Toggle,
        /// Size, with `on`.
        #[arg(long)]
        size: Option<u32>,
    },
    /// Switch a hardware accelerator engine on or off (applied after a restart).
    Accelerator {
        /// Engine.
        #[arg(value_enum)]
        engine: EngineChoice,
        /// On or off.
        state: Toggle,
    },
    /// Set a conntrack limit (or `--reset` it to the default).
    Conntrack {
        /// Setting.
        #[arg(value_enum)]
        setting: ConntrackChoice,
        /// The limit, for a number setting.
        #[arg(conflicts_with = "reset")]
        value: Option<u32>,
        /// Return the setting to the router's default (the lockout switch: back on).
        #[arg(long)]
        reset: bool,
    },
    /// Point a LED at a control (or `--reset` it to its default control).
    Led {
        /// LED name, such as `FN_1`.
        led: String,
        /// Control name, such as `BackupWan`.
        #[arg(required_unless_present = "reset", conflicts_with = "reset")]
        control: Option<String>,
        /// Return the LED to its default control.
        #[arg(long)]
        reset: bool,
    },
    /// Set the indicator power mode (or `--reset` it).
    LedPower {
        /// Mode.
        #[arg(
            value_enum,
            required_unless_present = "reset",
            conflicts_with = "reset"
        )]
        mode: Option<PowerChoice>,
        /// Return the mode to the router's default.
        #[arg(long)]
        reset: bool,
    },
    /// Run a handler on a button press (or `--reset` removes it); a handler that restarts or
    /// resets the router is destructive.
    Button {
        /// Button name, such as `FN1`.
        button: String,
        /// Press: `click`, `double-click` or `hold`.
        action: String,
        /// Handler name, such as `WifiToggle`.
        #[arg(required_unless_present = "reset", conflicts_with = "reset")]
        handler: Option<String>,
        /// Remove the handler of the press.
        #[arg(long)]
        reset: bool,
    },
    /// Set one of the router's USB settings by the name `usb` lists (or `--reset` it).
    UsbMode {
        /// The router's name of the setting.
        name: String,
        /// On (`1`) or off (`0`).
        #[arg(required_unless_present = "reset", conflicts_with = "reset")]
        state: Option<Toggle>,
        /// Return the setting to the router's default.
        #[arg(long)]
        reset: bool,
    },
}

/// Port link commands, part of `kcc interfaces`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum LinkCommand {
    /// Set the link speed of a port (a management change when the port carries kcc's traffic).
    Speed {
        /// Port name, such as `GigabitEthernet0/1`.
        name: String,
        /// Speed.
        #[arg(
            value_enum,
            required_unless_present = "reset",
            conflicts_with = "reset"
        )]
        speed: Option<SpeedChoice>,
        /// Return the speed to the router's default.
        #[arg(long)]
        reset: bool,
    },
    /// Set the duplex mode of a port (a management change when the port carries kcc's traffic).
    Duplex {
        /// Port name.
        name: String,
        /// Mode.
        #[arg(
            value_enum,
            required_unless_present = "reset",
            conflicts_with = "reset"
        )]
        mode: Option<DuplexChoice>,
        /// Return the mode to the router's default.
        #[arg(long)]
        reset: bool,
    },
    /// Switch flow control of a port on or off.
    FlowControl {
        /// Port name.
        name: String,
        /// On or off.
        state: Toggle,
    },
    /// Join a port to the link aggregation group, or remove it from it.
    LinkGroup {
        /// Port name.
        name: String,
        /// On or off.
        state: Toggle,
    },
}
