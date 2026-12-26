//! Curated router domains shared by the Web, MCP, and CLI front-ends.
#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API is exercised by integration tests and downstream crates"
    )
)]

extern crate alloc;

mod beside;
mod cli_token;
mod config_tree;
mod decode;
mod descriptor;
pub mod lenient;
mod planning;
mod pointer;
mod rc_nodes;
mod request_words;
mod show_args;
mod workflow_error;

pub mod applications;
pub mod clients;
pub mod components;
pub mod configuration;
pub mod dhcp;
pub mod diagnostics;
pub mod dns;
pub mod dyndns;
pub mod entware;
pub mod firewall;
pub mod interfaces;
pub mod internet;
pub mod keendns;
pub mod labels;
pub mod logging;
pub mod mesh;
pub mod monitor;
pub mod nat;
pub mod ntce;
pub mod nvox;
pub mod policies;
pub mod router_users;
pub mod routing;
pub mod schedules;
pub mod segments;
pub mod series;
pub mod services;
pub mod storage;
pub mod system;
pub mod traffic_shape;
pub mod verification;
pub mod vpn_clients;
pub mod vpn_servers;
pub mod wan;
pub mod wifi;

use alloc::sync::Arc;
use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand, SecretCommandError, VerificationSpec, WorkflowError},
};
use kcc_catalog::{Catalog, Risk, ValidatedRequest, ValidationIssue};
use kcc_rci::{DecodeDetail, RciClient, RciError, RciPath, decode_value};
use serde::de::DeserializeOwned;
use serde_json::Value;
use thiserror::Error;

/// Router execution context for typed domain reads and planning.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RouterCtx {
    /// Shared authenticated request client.
    pub client: Arc<RciClient>,
    /// Firmware- and model-specific command view.
    pub catalog: Catalog,
}

impl RouterCtx {
    /// Creates a domain context.
    #[inline]
    #[must_use]
    pub const fn new(client: Arc<RciClient>, catalog: Catalog) -> Self {
        Self { client, catalog }
    }
}

/// Stable domain identifier used by every presentation surface.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum DomainId {
    /// Router identity, clock, and global settings.
    System,
    /// Internet state and ping-check profiles.
    Internet,
    /// Persistence and recovery safety controls.
    Configuration,
    /// Logs and network diagnostic jobs.
    Diagnostics,
    /// Connected clients and hotspot controls.
    Clients,
    /// DHCP pools, leases, bindings, and neighbours.
    Dhcp,
    /// UI-visible network segments.
    Segments,
    /// Router login accounts and service tags.
    RouterUsers,
    /// Static routes and routing-table views.
    Routing,
    /// Connection policies and their routing rules.
    Policies,
    /// NAT interfaces, forwarding rules, and runtime translations.
    Nat,
    /// Access lists, interface bindings, and UPnP redirects.
    Firewall,
    /// Router services and management listeners.
    Services,
    /// Firmware component management and update policy.
    Components,
    /// Attached storage inventory and maintenance.
    Storage,
    /// Named schedules and timed actions.
    Schedules,
    /// KeenDNS and remote-access controls.
    KeenDns,
    /// Router log reading and configuration.
    Logging,
    /// DNS proxy, resolvers, records, and domain lists.
    Dns,
    /// Dynamic DNS profiles and the services they update.
    Dyndns,
    /// Packet capture, the cable test and the self-test.
    Monitor,
    /// VPN client tunnels and imports.
    VpnClients,
    /// VPN server configuration and service state.
    VpnServers,
    /// Physical and logical router interfaces.
    Interfaces,
    /// Internet connection interfaces.
    Wan,
    /// Wireless access points, radios, and stations.
    Wifi,
    /// Mesh members and maintenance actions.
    Mesh,
    /// Entware (`opkg`) readiness, settings and eligible drives.
    Entware,
    /// Traffic analyser, `IntelliQoS` and application filter profiles.
    Ntce,
    /// File sharing and media: the SMB server and its shares, `WebDAV`, DLNA, the torrent client,
    /// `udpxy` and printers.
    Applications,
    /// Telephony: the DECT base, SIP lines, phone ports, call history and the phone book.
    Nvox,
}

/// One operation exposed by a domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct OperationDescriptor {
    /// Stable operation name.
    pub name: &'static str,
    /// Catalog command needed by the operation.
    pub catalog_path: &'static str,
    /// Operational risk.
    pub risk: Risk,
    /// Permission needed to execute the operation.
    pub permission: Permission,
    /// Whether the router persists the command immediately.
    pub persists_immediately: bool,
}

impl OperationDescriptor {
    /// States why this operation has no readable postcondition, if it is an action.
    #[inline]
    #[must_use]
    pub fn action_without_state(self) -> Option<&'static str> {
        verification::action_without_state(self.catalog_path)
    }

    /// Returns whether this operation exists in `catalog`.
    #[inline]
    #[must_use]
    pub fn available(self, catalog: &Catalog) -> bool {
        catalog.lookup(self.catalog_path).is_some()
    }

    /// Returns whether the router persists this operation at once on `catalog`'s
    /// firmware: the descriptor's own flag or the catalog's `persists_immediately`.
    #[inline]
    #[must_use]
    pub fn persists_immediately_on(self, catalog: &Catalog) -> bool {
        self.persists_immediately
            || catalog
                .lookup(self.catalog_path)
                .is_some_and(|command| command.persists_immediately)
    }
}

/// Metadata for one curated domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DomainDescriptor {
    /// Stable domain id.
    pub id: DomainId,
    /// Read operation inventory.
    pub read_ops: &'static [OperationDescriptor],
    /// Write operation inventory.
    pub write_ops: &'static [OperationDescriptor],
    /// Router components needed by the domain.
    pub required_components: &'static [&'static str],
}

impl DomainDescriptor {
    /// Filters reads to commands available on a router.
    #[inline]
    pub fn available_reads(
        &self,
        catalog: &Catalog,
    ) -> impl Iterator<Item = &'static OperationDescriptor> {
        self.read_ops
            .iter()
            .filter(|operation| operation.available(catalog))
    }

    /// Filters writes to commands available on a router.
    #[inline]
    pub fn available_writes(
        &self,
        catalog: &Catalog,
    ) -> impl Iterator<Item = &'static OperationDescriptor> {
        self.write_ops
            .iter()
            .filter(|operation| operation.available(catalog))
    }
}

/// A catalog-validated write plan. Execution belongs exclusively to `ChangeSet`.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ChangeOp {
    /// Requests validated against the target router's catalog.
    pub requests: Vec<ValidatedRequest>,
    /// Read-back expectations.
    pub verify: Vec<VerificationSpec>,
    /// Maximum operation risk.
    pub risk: Risk,
    /// Permission required at execution time.
    pub permission: Permission,
    /// Whether this operation persists immediately rather than remaining unsaved.
    pub persists_immediately: bool,
    /// CLI commands planned with their requests, in the same order, for an operation
    /// whose lines carry words its request bodies do not (a context name, a keyword).
    /// Empty when every line is rendered from its request alone.
    pub commands: Vec<CliCommand>,
    /// Whether the change never runs under the recovery timer, whatever the operator asks:
    /// an account creation must not be rolled back, or finished, by a timer.
    pub untimed: bool,
}

impl ChangeOp {
    /// Creates a write plan.
    #[inline]
    #[must_use]
    pub const fn new(
        requests: Vec<ValidatedRequest>,
        verify: Vec<VerificationSpec>,
        risk: Risk,
        permission: Permission,
        persists_immediately: bool,
    ) -> Self {
        Self {
            requests,
            verify,
            risk,
            permission,
            persists_immediately,
            commands: Vec::new(),
            untimed: false,
        }
    }

    /// Appends one planned CLI command and the request it renders.
    #[inline]
    pub fn push(&mut self, command: CliCommand) {
        self.requests.push(command.validated().clone());
        self.commands.push(command);
    }

    /// Returns whether the router persists this plan at once: its own flag or any
    /// catalog-flagged request (no save needed, not undone by the fail-safe timer).
    #[inline]
    #[must_use]
    pub fn persists(&self) -> bool {
        self.persists_immediately
            || self
                .requests
                .iter()
                .any(|request| request.persists_immediately)
    }
}

/// Domain-layer failures.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DomainError {
    /// RCI input or request failed.
    #[error(transparent)]
    Rci(#[from] RciError),
    /// A typed response could not be decoded.
    #[error("router returned an invalid domain response")]
    InvalidResponse,
    /// The router's answer could not be read: the command, the field path and the JSON
    /// kinds, never a value of the answer.
    #[error("the router's answer could not be read: {0}")]
    UnreadableAnswer(Box<DecodeDetail>),
    /// Catalog validation rejected a planned operation.
    #[error("domain operation is unavailable or invalid")]
    Validation {
        /// Detailed catalog failures.
        issues: Vec<ValidationIssue>,
    },
    /// A confirmation string did not match the router name.
    #[error("factory reset confirmation does not match router name")]
    ConfirmationMismatch,
    /// A static lease is outside the subnet of its bound pool.
    #[error("static lease address is outside the bound DHCP pool subnet")]
    StaticLeaseOutsidePool,
    /// A static lease address is already assigned to another MAC.
    #[error("static lease address is already assigned to another MAC")]
    StaticLeaseAddressInUse,
    /// kcc would lose its own access to the router: through its login account, or through
    /// the listener its router profile URL uses.
    #[error("protected router account operation refused")]
    ProtectedAccount,
    /// A value cannot be represented as one safe router CLI token.
    #[error("value is not a valid router CLI token")]
    InvalidCliToken,
    /// A destructive operation lacks explicit confirmation.
    #[error("destructive operation requires explicit confirmation")]
    ConfirmationRequired,
    /// The caller lacks the operation permission or router scope.
    #[error("permission denied for domain operation")]
    PermissionDenied,
    /// Protected workflow execution failed.
    #[error(transparent)]
    Workflow(#[from] WorkflowError),
    /// A single-route operation produced a router-wide clearing status.
    #[error("route operation aborted because the router reported a broad clear")]
    SafetyAbort,
    /// Route removal left the exact route command in the running configuration.
    #[error("route removal verification failed")]
    RouteCountMismatch,
    /// The requested access-list rule was absent before a removal attempt.
    #[error("firewall rule is absent")]
    FirewallRuleAbsent,
    /// No configured row of the router holds the key of the DNS server a removal names;
    /// nothing was sent.
    #[error("the router lists no such DNS server")]
    DnsServerAbsent,
    /// No static route the router keeps is the one a removal names; nothing was sent.
    #[error("the router lists no such static route")]
    RouteAbsent,
    /// More than one static route the router keeps is the one a removal names; nothing was
    /// sent. Naming its gateway and interface (and metric) picks one.
    #[error("the key names more than one static route; name its gateway and interface")]
    RouteAmbiguous,
    /// No port forwarding rule or translated interface the router keeps is the one a
    /// removal names; nothing was sent.
    #[error("the router lists no such port forward or translated interface")]
    NatEntryAbsent,
    /// The router lists no static record, domain list, list entry or route by domain list
    /// with the key a removal names; nothing was sent.
    #[error("the router lists no such DNS entry")]
    DnsEntryAbsent,
    /// The router already lists a domain list, or a route of the list through the
    /// interface, with the key an addition names; nothing was sent.
    #[error("the router already lists this DNS entry")]
    DnsEntryExists,
    /// The router lists no item with the key a removal or a setting names; nothing was sent.
    ///
    /// The item is a static lease, DHCP pool, schedule, schedule action, WireGuard peer, speed
    /// limit, segment option, interface, application filter profile, rule or assignment,
    /// `IntelliQoS` category, IPv6 access list, rule or binding, or IPv6 pinhole.
    #[error("the router lists no such item")]
    ItemAbsent,
    /// More than one row the router keeps has the key a removal names, or another row (an IPv6
    /// rule or pinhole) begins with its words and the router may remove it too; nothing was sent.
    /// An addition that such a row hides is [`DomainError::ItemHidden`].
    #[error("the key names more than one row the router keeps")]
    ItemAmbiguous,
    /// A row the router lists begins with the words of the IPv6 rule or pinhole an addition
    /// names, so a read-back could not tell the addition from that row; nothing was sent.
    #[error("a row the router lists begins with the words of this addition")]
    ItemHidden,
    /// The router already lists the item an addition names (an application filter profile, a
    /// rule of one, an assignment of the same profile, an IPv6 rule, binding or pinhole);
    /// nothing was sent.
    #[error("the router already lists this item")]
    ItemExists,
    /// A client or a segment is still assigned the application or keyword filter profile a
    /// removal names; nothing was sent.
    #[error("the application filter profile is still assigned")]
    FilterProfileInUse,
    /// The router lacks the component a change needs (the keyword filter's); nothing was sent.
    #[error("the router lacks the component this change needs")]
    ComponentMissing,
    /// A DHCP pool still serves a static lease: no other pool holds the lease's address, so
    /// removing the pool would leave the lease outside every pool; nothing was sent.
    #[error("the DHCP pool still serves a static lease")]
    DhcpPoolInUse,
    /// The configuration still refers to a schedule by its name (a client, a rule, an
    /// access point); nothing was sent.
    #[error("the schedule is still in use")]
    ScheduleInUse,
    /// A fresh running configuration did not contain the expected full rule identity.
    #[error("firewall rule verification failed")]
    FirewallVerificationFailed,
    /// The medium is the drive Entware runs from (`opkg disk`), and ejecting or
    /// initializing it was not acknowledged.
    #[error("the medium is the drive Entware runs from")]
    EntwareDriveInUse,
    /// A file manager path is not `<volume>:/<name>`, or holds a traversal, an empty name, a
    /// hostile character or more than the bounds allow; nothing was sent.
    #[error("the path is not a safe router file path")]
    InvalidFilePath,
    /// A file manager operation names a file where the router lists a directory, or a
    /// directory where it lists a file; nothing was sent.
    #[error("the router lists another kind of item under this name")]
    FileKindMismatch,
    /// A directory a removal names still lists a row; nothing was sent.
    #[error("the directory is not empty")]
    DirectoryNotEmpty,
    /// A destructive file manager operation names system storage: a volume `show media` does
    /// not list, or a firmware or startup configuration file name; nothing was sent.
    #[error("the path is system storage, not user storage")]
    SystemFile,
    /// A file is larger than kcc asks the router to show; nothing was sent.
    #[error("the file is too large to view")]
    FileTooLarge,
    /// A backup image was asked for while the router holds no backup password; nothing was
    /// sent.
    #[error("the router holds no backup password")]
    BackupPasswordRequired,
}

impl From<SecretCommandError> for DomainError {
    /// A CLI line that does not render its request fails like any other command
    /// construction: as a workflow error, before anything is sent.
    #[inline]
    fn from(error: SecretCommandError) -> Self {
        Self::Workflow(WorkflowError::from(error))
    }
}

/// Domain result alias.
pub type Result<T> = CoreResult<T, DomainError>;

/// Reads and decodes one typed show resource.
///
/// # Errors
///
/// Returns an error when a router request fails ([`DomainError::Rci`]), when its reply
/// does not decode ([`DomainError::UnreadableAnswer`]), or when the path is not a valid
/// RCI path ([`DomainError::InvalidResponse`]).
// NOT cancel-safe: it only sends one `show` read, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(crate) async fn read_show<T>(client: &RciClient, segments: &[&str]) -> Result<T>
where
    T: DeserializeOwned,
{
    read_show_with(client, segments, decode_value).await
}

/// Reads one show resource and turns its JSON answer into `T` with `read`, which gets the
/// resource name and the answer.
///
/// # Errors
///
/// As [`read_show`], with `read`'s detail as [`DomainError::UnreadableAnswer`].
// NOT cancel-safe: it only sends one `show` read, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(crate) async fn read_show_with<T, F>(
    client: &RciClient,
    segments: &[&str],
    read: F,
) -> Result<T>
where
    F: FnOnce(&str, &Value) -> CoreResult<T, Box<DecodeDetail>>,
{
    let path = RciPath::from_segments(segments).map_err(|_error| DomainError::InvalidResponse)?;
    let body = client.show(&path, &()).await?;
    decode::body_with(client.log_id(), &segments.join(" "), &body, read)
}

/// Returns the complete domain registry.
#[inline]
#[must_use]
pub const fn registry() -> &'static [DomainDescriptor] {
    &[
        system::DESCRIPTOR,
        internet::DESCRIPTOR,
        configuration::DESCRIPTOR,
        diagnostics::DESCRIPTOR,
        clients::DESCRIPTOR,
        dhcp::DESCRIPTOR,
        segments::DESCRIPTOR,
        router_users::DESCRIPTOR,
        routing::descriptor::DESCRIPTOR,
        policies::descriptor::DESCRIPTOR,
        nat::descriptor::DESCRIPTOR,
        firewall::descriptor::DESCRIPTOR,
        services::DESCRIPTOR,
        components::DESCRIPTOR,
        storage::DESCRIPTOR,
        schedules::DESCRIPTOR,
        keendns::DESCRIPTOR,
        logging::DESCRIPTOR,
        dns::DESCRIPTOR,
        dyndns::DESCRIPTOR,
        monitor::DESCRIPTOR,
        vpn_clients::DESCRIPTOR,
        vpn_servers::DESCRIPTOR,
        interfaces::DESCRIPTOR,
        wan::DESCRIPTOR,
        wifi::DESCRIPTOR,
        mesh::DESCRIPTOR,
        entware::DESCRIPTOR,
        ntce::DESCRIPTOR,
        applications::DESCRIPTOR,
        nvox::DESCRIPTOR,
    ]
}
