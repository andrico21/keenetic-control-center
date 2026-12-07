//! What a checked dialog plans: the domain's plan of each option, and the work that runs it.

use fluent_bundle::FluentArgs;
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError, RouterCtx,
    dns::{self, DnsChange},
    segments::options::{self, error::OptionError, model::SegmentOption},
    traffic_shape::{self, model::SegmentLimit},
};
use kcc_i18n::{bundle::tr, locale::Locale};
use kcc_rci::ObjectName;

use super::speed::applied;
use crate::page_kit::{
    change::{Applied, Change},
    submit::{
        Planned,
        work::{Report, Stopped},
    },
};

/// What a dialog's values come to once checked.
pub(super) enum Checked {
    /// Options of the multicast, PPPoE and IPv6 services, planned and run in order.
    Options(Vec<SegmentOption>),
    /// A segment's speed limit.
    Speed(SegmentLimit),
    /// The removal of a segment's speed limit.
    SpeedRemoval(ObjectName),
    /// A content-filter change of an interface.
    Filter(DnsChange),
}

impl Checked {
    /// Plans the change on `domain`, at the risk the domain gives it.
    ///
    /// # Errors
    ///
    /// Returns the domain's refusal: a name the router does not list, a value the catalog
    /// refuses.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(super) async fn plan(
        self,
        domain: &RouterCtx,
        locale: Locale,
    ) -> Result<Planned, DomainError> {
        match self {
            Self::Options(wanted) => {
                let mut operations = Vec::new();
                for option in &wanted {
                    operations.push(options::plan_option(domain, option).await?);
                }
                Ok(Planned::reporting(&operations, move |changes, context| {
                    Box::pin(async move {
                        let mut last = None;
                        for option in &wanted {
                            let done = options::apply(changes, context, option)
                                .await
                                .map_err(|error| failure(error, locale))?;
                            last = Some(done);
                        }
                        Ok(
                            last.map_or(Applied::Done { unsaved: false }, |result| Applied::Cli {
                                unsaved: result.unsaved,
                                responses: result.responses,
                            }),
                        )
                    })
                }))
            }
            Self::Speed(limit) => {
                let operation = traffic_shape::plan_segment(domain, &limit).await?;
                Ok(applied(operation))
            }
            Self::SpeedRemoval(interface) => {
                let operation = traffic_shape::plan_remove_segment(domain, &interface).await?;
                Ok(applied(operation))
            }
            Self::Filter(change) => {
                let spelled = dns::require_listed(domain, &change).await?;
                let operation = dns::plan_change(domain, &spelled)?;
                let request = dns::change_request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            }
        }
    }
}

/// The workflow error that stopped an option change, shown with the sentence that says what it
/// left on the router.
fn failure(error: OptionError, locale: Locale) -> Stopped {
    let said = error.left().map(|(key, name)| {
        let mut args = FluentArgs::new();
        args.set("name", name.to_owned());
        Report::Note(tr(locale, key, Some(&args)))
    });
    Stopped::reporting(WorkflowError::from(error), said)
}
