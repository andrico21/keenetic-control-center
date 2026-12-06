//! System option commands and port link settings.

use kcc_app::permissions::Permission;
use kcc_domain::{
    ChangeOp, DomainError,
    interfaces::{
        self,
        port_link::{self, Duplex, Kind as LinkKind, Setting, Speed},
    },
    system::{
        self, buttons,
        caption::{self, Template},
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        performance::{self, CdnMode, Engine, ZramSize},
        setting, usb,
    },
};
use kcc_rci::RciError;
use serde_json::json;

use super::{
    args_dom_options::{
        CaptionChoice, CdnChoice, ConntrackChoice, DuplexChoice, EngineChoice, LinkCommand,
        OptionCommand, PowerChoice, SpeedChoice,
    },
    change::{Gate, applied},
    context::Ctx,
    dom_wire::object,
    domains::Session,
    exit::{Failure, Outcome},
};

/// Runs a system option command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn run(ctx: &Ctx, command: OptionCommand) -> Outcome {
    let read = matches!(
        command,
        OptionCommand::Options | OptionCommand::Indicators | OptionCommand::Usb
    );
    let session = Session::open(
        ctx,
        if read {
            Permission::Read
        } else {
            Permission::Write
        },
    )
    .await?;
    let router = session.router();
    let operation = match command {
        OptionCommand::Options => return session.show(&options(router).await?),
        OptionCommand::Indicators => return session.show(&indicators::read(router).await?),
        OptionCommand::Usb => return session.show(&usb::read(router).await?),
        OptionCommand::Caption { template, reset } => match (template, reset) {
            (_, true) => caption::plan_reset(router).await?,
            (Some(choice), false) => caption::plan(router, template_of(choice))?,
            (None, false) => return Err(Failure::from(DomainError::InvalidResponse)),
        },
        OptionCommand::Cdn { mode } => performance::plan_cdn(router, cdn_of(mode))?,
        OptionCommand::Zram { state, size } if state.enabled() => {
            performance::plan_zram(router, size.map(ZramSize::new).transpose()?).await?
        }
        OptionCommand::Zram { state: _, size: _ } => performance::plan_zram_removal(router).await?,
        OptionCommand::Accelerator { engine, state } if state.enabled() => {
            performance::plan_engine(router, engine_of(engine)).await?
        }
        OptionCommand::Accelerator { engine, state: _ } => {
            performance::plan_engine_removal(router, engine_of(engine)).await?
        }
        OptionCommand::Conntrack {
            setting,
            value,
            reset,
        } => conntrack_plan(router, setting, value, reset).await?,
        OptionCommand::Led {
            led,
            control,
            reset,
        } => match (control, reset) {
            (_, true) => indicators::plan_led_reset(router, &led).await?,
            (Some(named), false) => indicators::plan_led(router, &led, &named).await?,
            (None, false) => return Err(Failure::from(DomainError::InvalidResponse)),
        },
        OptionCommand::LedPower { mode, reset } => match (mode, reset) {
            (_, true) => indicators::plan_power_reset(router).await?,
            (Some(choice), false) => indicators::plan_power(router, power_of(choice)).await?,
            (None, false) => return Err(Failure::from(DomainError::InvalidResponse)),
        },
        OptionCommand::Button {
            button,
            action,
            handler,
            reset,
        } => match (handler, reset) {
            (_, true) => buttons::plan_button_removal(router, &button, &action).await?,
            (Some(named), false) => buttons::plan_button(router, &button, &action, &named).await?,
            (None, false) => return Err(Failure::from(DomainError::InvalidResponse)),
        },
        OptionCommand::UsbMode { name, state, reset } => match (state, reset) {
            (_, true) => usb::plan_mode_reset(router, &name).await?,
            (Some(toggle), false) => usb::plan_mode(router, &name, toggle.enabled()).await?,
            (None, false) => return Err(Failure::from(DomainError::InvalidResponse)),
        },
    };
    session.cli(&operation, setting::request(&operation)?).await
}

/// The caption, the performance options, the conntrack limits and the operating mode, which a
/// router that does not report one leaves out.
///
/// # Errors
///
/// Returns the read's failure.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
async fn options(router: &kcc_domain::RouterCtx) -> Result<serde_json::Value, Failure> {
    let mode = if router.catalog.lookup("show system mode").is_some() {
        match system::read_system_mode(router).await {
            Ok(mode) => Some(mode),
            Err(DomainError::Rci(RciError::NotFound)) => None,
            Err(error) => return Err(Failure::from(error)),
        }
    } else {
        None
    };
    Ok(json!({
        "caption": caption::read(router).await?,
        "performance": performance::read(router).await?,
        "conntrack": conntrack::read(router).await?,
        "mode": mode,
    }))
}

/// Plans a conntrack setting or its reset.
///
/// # Errors
///
/// Returns the planner's refusal as a failure.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
async fn conntrack_plan(
    router: &kcc_domain::RouterCtx,
    choice: ConntrackChoice,
    value: Option<u32>,
    reset: bool,
) -> Result<ChangeOp, Failure> {
    let kind = match choice {
        ConntrackChoice::MaxEntries => Kind::MaxEntries,
        ConntrackChoice::LockoutDisable => Kind::LockoutDisable,
        ConntrackChoice::LockoutDuration => Kind::LockoutDuration,
        ConntrackChoice::LockoutThreshold => Kind::LockoutThreshold,
        ConntrackChoice::SweepThreshold => Kind::SweepThreshold,
    };
    if reset {
        return Ok(conntrack::plan_reset(router, kind).await?);
    }
    let limit = value.map(Limit::new).transpose()?;
    Ok(conntrack::plan(router, kind, limit).await?)
}

/// Runs a port link command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn link(ctx: &Ctx, command: LinkCommand) -> Outcome {
    let session = Session::open(ctx, Permission::Write).await?;
    let router = session.router();
    let (name, operation) = match command {
        LinkCommand::Speed { name, speed, reset } => {
            let port = object(&name)?;
            let operation = match (speed, reset) {
                (_, true) => port_link::plan_reset(router, &port, LinkKind::Speed).await?,
                (Some(choice), false) => {
                    port_link::plan(router, &port, Setting::Speed(speed_of(choice))).await?
                }
                (None, false) => return Err(Failure::from(DomainError::InvalidResponse)),
            };
            (port, operation)
        }
        LinkCommand::Duplex { name, mode, reset } => {
            let port = object(&name)?;
            let operation = match (mode, reset) {
                (_, true) => port_link::plan_reset(router, &port, LinkKind::Duplex).await?,
                (Some(choice), false) => {
                    port_link::plan(router, &port, Setting::Duplex(duplex_of(choice))).await?
                }
                (None, false) => return Err(Failure::from(DomainError::InvalidResponse)),
            };
            (port, operation)
        }
        LinkCommand::FlowControl { name, state } => {
            let port = object(&name)?;
            let operation = if state.enabled() {
                port_link::plan(router, &port, Setting::FlowControl).await?
            } else {
                port_link::plan_reset(router, &port, LinkKind::FlowControl).await?
            };
            (port, operation)
        }
        LinkCommand::LinkGroup { name, state } => {
            let port = object(&name)?;
            let operation = if state.enabled() {
                port_link::plan(router, &port, Setting::Aggregation).await?
            } else {
                port_link::plan_reset(router, &port, LinkKind::Aggregation).await?
            };
            (port, operation)
        }
    };
    session
        .change(Gate::of(&operation), async |changes, _context| {
            let result = interfaces::apply(changes, &name, &operation)
                .await
                .map_err(Failure::from)?;
            Ok(applied(result.unsaved))
        })
        .await
}

/// The domain template of a choice.
const fn template_of(choice: CaptionChoice) -> Template {
    match choice {
        CaptionChoice::Default => Template::Default,
        CaptionChoice::Hostname => Template::Hostname,
        CaptionChoice::Hwid => Template::Hwid,
        CaptionChoice::Product => Template::Product,
    }
}

/// The domain CDN mode of a choice.
const fn cdn_of(choice: CdnChoice) -> CdnMode {
    match choice {
        CdnChoice::Auto => CdnMode::Auto,
        CdnChoice::Disable => CdnMode::Disable,
        CdnChoice::NonLocal => CdnMode::NonLocal,
    }
}

/// The domain engine of a choice.
const fn engine_of(choice: EngineChoice) -> Engine {
    match choice {
        EngineChoice::Hardware => Engine::Hardware,
        EngineChoice::Software => Engine::Software,
    }
}

/// The domain power mode of a choice.
const fn power_of(choice: PowerChoice) -> PowerShutdown {
    match choice {
        PowerChoice::All => PowerShutdown::All,
        PowerChoice::Back => PowerShutdown::Back,
        PowerChoice::Front => PowerShutdown::Front,
    }
}

/// The domain port speed of a choice.
const fn speed_of(choice: SpeedChoice) -> Speed {
    match choice {
        SpeedChoice::Auto => Speed::Auto,
        SpeedChoice::Mbit10 => Speed::Mbit10,
        SpeedChoice::Mbit100 => Speed::Mbit100,
        SpeedChoice::Mbit1000 => Speed::Mbit1000,
    }
}

/// The domain duplex mode of a choice.
const fn duplex_of(choice: DuplexChoice) -> Duplex {
    match choice {
        DuplexChoice::Auto => Duplex::Auto,
        DuplexChoice::Full => Duplex::Full,
        DuplexChoice::Half => Duplex::Half,
    }
}
