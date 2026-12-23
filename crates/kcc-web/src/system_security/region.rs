//! What the security page shows, with the actions the role may run.
//!
//! That is each login service's lockout policy and counters, the connection limits, and the
//! configuration backup's password marker and restore state.
//!
//! The backup password is shown only as set or not set: the router reports no more, and kcc
//! would show no more.

use askama::Template;
use kcc_domain::{
    RouterCtx,
    system::{
        backup,
        lockout::{self, Lockout, Service},
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::connections::Connections;
use crate::{
    page::{Localize as _, Shell},
    page_kit::{context::fragment_shell, gate::Controls, request::with_query},
};

/// One service row of the lockout table.
#[derive(Debug, Clone)]
pub(crate) struct Row {
    /// The localized service.
    service: String,
    /// The threshold, the duration and the observation window, localized.
    cells: [String; 3],
    /// The sources blocked now, blocked per hour, tracked and blocked in total, localized.
    counters: [String; 4],
    /// The Edit dialog's address, when the role may change the policy.
    edit: Option<String>,
    /// The Reset confirmation's address, when a policy is configured and the role may change it.
    reset: Option<String>,
}

/// The backup panel.
#[derive(Debug, Clone)]
pub(crate) struct Backup {
    /// Whether a password is set, localized.
    password: String,
    /// The restore state as the router words it, when a configuration is restored.
    restored: Option<String>,
    /// The set-password dialog's address, while none is set and the role may change it.
    set: Option<String>,
    /// The clear-password confirmation's address, while one is set.
    clear: Option<String>,
    /// The image dialog's address, while a password is set.
    image: Option<String>,
    /// The discard confirmation's address, while a configuration is restored.
    discard: Option<String>,
    /// The commit confirmation's address, while a configuration is restored.
    commit: Option<String>,
}

/// The region.
#[derive(Template)]
#[template(path = "partials/system_security_region.html")]
pub(crate) struct Region {
    /// Locale carrier.
    shell: Shell,
    /// The lockout rows; empty on firmware that has no lockout policy.
    rows: Vec<Row>,
    /// The connection limits; none on a router that reports no state.
    connections: Option<Connections>,
    /// The backup panel; none on firmware that has no backup status.
    backup: Option<Backup>,
    /// Whether a read failed: the page then says so instead of what the router lacks.
    unread: bool,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

/// The localized name of `service`.
const fn label(service: Service) -> MessageKey {
    match service {
        Service::Ftp => keys::WEB_SYSTEM_SECURITY_SERVICE_FTP,
        Service::Http => keys::WEB_SYSTEM_SECURITY_SERVICE_HTTP,
        Service::Telnet => keys::WEB_SYSTEM_SECURITY_SERVICE_TELNET,
        Service::Ssh => keys::WEB_SYSTEM_SECURITY_SERVICE_SSH,
        Service::VpnServer => keys::WEB_SYSTEM_SECURITY_SERVICE_VPN,
    }
}

impl Region {
    /// Reads the policies and the backup of the router of `domain` and builds the region for
    /// `router` in `locale`, with the actions `controls` allow.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        locale: Locale,
        router: &str,
        controls: &Controls,
    ) -> Self {
        let (read_policies, read_status) =
            (lockout::read(domain).await, backup::read(domain).await);
        let unread = read_policies.is_err() || read_status.is_err();
        let policies = read_policies.unwrap_or_default();
        let status = read_status.ok().flatten();
        let say = |key: MessageKey| tr(locale, key, None);
        let connections = Connections::read(domain, locale, router).await;
        Self {
            shell: fragment_shell(locale),
            rows: policies
                .iter()
                .map(|policy| Self::row(policy, locale, router, controls))
                .collect(),
            connections,
            backup: status.map(|found| {
                let held = found.password_set == Some(true);
                let restored = found.restored();
                let may = |operation: &str| controls.allows(operation);
                let base = format!("/ui/r/{router}/system/security/backup");
                Backup {
                    password: say(if held {
                        keys::WEB_SYSTEM_SECURITY_BACKUP_SET
                    } else {
                        keys::WEB_SYSTEM_SECURITY_BACKUP_NOT_SET
                    }),
                    restored: restored.then(|| found.state.clone().unwrap_or_default()),
                    set: (!held && may("backup_password")).then(|| format!("{base}/password")),
                    clear: (held && may("backup_password"))
                        .then(|| format!("{base}/password/clear")),
                    image: (held && may("backup_image")).then(|| format!("{base}/image")),
                    discard: (restored && may("backup_reset")).then(|| format!("{base}/discard")),
                    commit: (restored && may("backup_commit")).then(|| format!("{base}/commit")),
                }
            }),
            unread,
            oob: false,
        }
    }

    /// The row of `policy`.
    fn row(policy: &Lockout, locale: Locale, router: &str, controls: &Controls) -> Row {
        let say = |key: MessageKey| tr(locale, key, None);
        let number = |value: Option<u64>| {
            value.map_or_else(
                || say(keys::WEB_SYSTEM_SECURITY_DEFAULT),
                |count| count.to_string(),
            )
        };
        let held = policy.configured.unwrap_or_default();
        let may = controls.allows(policy.service.operation());
        let url = |tail: &str| {
            with_query(
                &format!("/ui/r/{router}/system/security/lockout{tail}"),
                &[("service", policy.service.slug())],
            )
        };
        Row {
            service: say(label(policy.service)),
            cells: [
                number(held.threshold),
                number(held.duration),
                number(held.observation_window),
            ],
            counters: {
                let stats = policy.stats.clone().unwrap_or_default();
                [
                    stats.current_blocked,
                    stats.total_blocked_per_hour,
                    stats.current_quarantine,
                    stats.total_blocked,
                ]
                .map(|value| {
                    value.map_or_else(
                        || say(keys::WEB_KIT_NOT_REPORTED),
                        |count| count.to_string(),
                    )
                })
            },
            edit: may.then(|| url("")),
            reset: (may && policy.configured.is_some()).then(|| url("/reset")),
        }
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
