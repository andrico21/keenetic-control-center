//! The monitoring reads of `wifi` and `clients`.

use kcc_domain::{clients::traffic, series::Window, wifi::monitor};

use super::{
    args_dom_charts::{ClientTrafficCommand, RadioMonitorCommand},
    domains::Session,
    exit::Outcome,
};

/// Runs a monitoring command of `wifi`.
///
/// # Errors
///
/// Returns the read's failure with its exit code.
// NOT cancel-safe: it only reads, but it may sign in first, and a sign-in dropped mid-way can
// leave an orphaned router session.
pub(crate) async fn radio(session: &Session<'_>, command: RadioMonitorCommand) -> Outcome {
    let router = session.router();
    match command {
        RadioMonitorCommand::Channels { radio } => {
            session.show(&monitor::read_channels(router, &radio).await?)
        }
        RadioMonitorCommand::Utilization { radio, series } => session.show(
            &monitor::read_utilization(
                router,
                &radio,
                Window::new(&series.attribute, series.detail),
            )
            .await?,
        ),
        RadioMonitorCommand::Spectrum {
            radio,
            channel,
            series,
        } => session.show(
            &monitor::read_spectrum(
                router,
                (&radio, channel),
                Window::new(&series.attribute, series.detail),
            )
            .await?,
        ),
    }
}

/// Runs a traffic-chart command of `clients`.
///
/// # Errors
///
/// Returns the read's failure with its exit code.
// NOT cancel-safe: it only reads, but it may sign in first, and a sign-in dropped mid-way can
// leave an orphaned router session.
pub(crate) async fn traffic(session: &Session<'_>, command: ClientTrafficCommand) -> Outcome {
    let router = session.router();
    match command {
        ClientTrafficCommand::Summary { series, count } => session.show(
            &traffic::read_summary(router, Window::new(&series.attribute, series.detail), count)
                .await?,
        ),
        ClientTrafficCommand::Chart => session.show(&traffic::read_chart(router).await?),
        ClientTrafficCommand::Series { mac, series } => session.show(
            &traffic::read_series(router, &mac, Window::new(&series.attribute, series.detail))
                .await?,
        ),
    }
}
