//! Checked VPN changes: the client, server and WireGuard server changes a dialog asks for,
//! planned as one operation.

use kcc_app::workflow::CliChangeRequest;
use kcc_domain::{
    ChangeOp, DomainError, Result as DomainResult, RouterCtx,
    vpn_clients::{self, VpnClientChange},
    vpn_servers::{self, VpnServerChange, wireguard::WireGuardServerChange},
};

/// Checked VPN changes, ready to plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Planned {
    /// Client changes, in order.
    Clients(Vec<VpnClientChange>),
    /// Server changes, in order.
    Servers(Vec<VpnServerChange>),
    /// WireGuard server changes, in order.
    WireGuard(Vec<WireGuardServerChange>),
}

impl Planned {
    /// The one operation of every change, planned for the router of `ctx`, and its
    /// protected request.
    ///
    /// # Errors
    ///
    /// Returns the catalog's findings.
    // NOT cancel-safe: it only plans, using read-only topology requests, but it may sign in first,
    // and a sign-in dropped mid-way can leave an orphaned router session.
    pub(crate) async fn request(
        &self,
        ctx: &RouterCtx,
    ) -> DomainResult<(ChangeOp, CliChangeRequest)> {
        let operation = match self {
            Self::Clients(changes) => {
                let mut operation = None;
                for change in changes {
                    merge(&mut operation, vpn_clients::plan_change(ctx, change).await?);
                }
                operation.ok_or(DomainError::InvalidResponse)?
            }
            Self::Servers(changes) => {
                let mut operation = None;
                for change in changes {
                    merge(&mut operation, vpn_servers::plan_change(ctx, change)?);
                }
                operation.ok_or(DomainError::InvalidResponse)?
            }
            Self::WireGuard(changes) => {
                let mut operation = None;
                for change in changes {
                    merge(
                        &mut operation,
                        vpn_servers::plan_wireguard(ctx, change).await?,
                    );
                }
                operation.ok_or(DomainError::InvalidResponse)?
            }
        };
        let request = match self {
            Self::Clients(_) => vpn_clients::change_request(&operation)?,
            Self::Servers(_) | Self::WireGuard(_) => vpn_servers::change_request(&operation)?,
        };
        Ok((operation, request))
    }
}

/// Merges one complete operation without losing its maximum risk or verification.
fn merge(aggregate: &mut Option<ChangeOp>, mut operation: ChangeOp) {
    if let Some(planned) = aggregate {
        planned.requests.append(&mut operation.requests);
        planned.commands.append(&mut operation.commands);
        planned.verify.append(&mut operation.verify);
        planned.risk = planned.risk.max(operation.risk);
        planned.persists_immediately |= operation.persists_immediately;
    } else {
        *aggregate = Some(operation);
    }
}
