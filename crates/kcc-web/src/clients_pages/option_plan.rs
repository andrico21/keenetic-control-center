//! What a checked dialog plans: the domain's plan of each option, and the work that runs it.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    dns::{self, DnsChange},
    interfaces,
    segments::options::{self, model::SegmentOption},
    traffic_shape::{self, model::SegmentLimit},
};
use kcc_rci::ObjectName;

use crate::page_kit::{
    change::{Applied, Change},
    submit::Planned,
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
    pub(super) async fn plan(self, domain: &RouterCtx) -> Result<Planned, DomainError> {
        match self {
            Self::Options(wanted) => {
                let mut operations = Vec::new();
                for option in &wanted {
                    operations.push(options::plan_option(domain, option).await?);
                }
                Ok(working(operations, Runs::Options))
            }
            Self::Speed(limit) => {
                let verdict = interfaces::detect_management(domain, &limit.interface).await?;
                Ok(working(
                    vec![traffic_shape::plan_segment(domain, &limit, verdict).await?],
                    Runs::Speed,
                ))
            }
            Self::SpeedRemoval(interface) => {
                let verdict = interfaces::detect_management(domain, &interface).await?;
                Ok(working(
                    vec![traffic_shape::plan_remove_segment(domain, &interface, verdict).await?],
                    Runs::Speed,
                ))
            }
            Self::Filter(change) => {
                dns::require_listed(domain, &change).await?;
                let operation = dns::plan_change(domain, &change)?;
                let request = dns::change_request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            }
        }
    }
}

/// Which domain runs a planned operation.
#[derive(Clone, Copy)]
enum Runs {
    /// The segment options.
    Options,
    /// The speed limits.
    Speed,
}

/// The planned `operations`, run in order by their domain on the leased change set.
fn working(operations: Vec<ChangeOp>, runs: Runs) -> Planned {
    let planned = operations.clone();
    Planned::working(&planned, move |changes, _context| {
        Box::pin(async move {
            let mut last = None;
            for operation in &operations {
                last = Some(match runs {
                    Runs::Options => options::apply(changes, operation).await?,
                    Runs::Speed => traffic_shape::apply(changes, operation).await?,
                });
            }
            Ok(
                last.map_or(Applied::Done { unsaved: false }, |result| Applied::Cli {
                    unsaved: result.unsaved,
                    responses: result.responses,
                }),
            )
        })
    })
}
