//! Why the classifier gave a line its disposition, and the operator input a line depends
//! on, as types a caller matches exhaustively.

use core::fmt;

use serde::Deserialize;

/// Why a source line has its disposition: the reason key of the rule or engine branch
/// that decided it.
///
/// Every reason the classifier gives is a variant, so a caller's `match` names each one
/// and a new reason fails its build instead of reading as another. The key
/// ([`Reason::key`]) is the stable machine name in plans, reports and tool results.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers must match every reason; a new one has to break their build"
)]
pub enum Reason {
    /// No rule matched and the target's catalog has the command: copied as it is.
    #[serde(rename = "migration-reason-default-copy")]
    DefaultCopy,
    /// A setting holding a secret, copied as it is.
    #[serde(rename = "migration-reason-copy-secret")]
    CopySecret,
    /// A SIP line's incoming call filter: private phone numbers, copied as they are.
    #[serde(rename = "migration-reason-private-numbers")]
    PrivateNumbersCopy,
    /// A description that changes no behaviour, copied as it is.
    #[serde(rename = "migration-reason-non-critical-description")]
    NonCriticalDescription,
    /// A setting naming an object the maps rename.
    #[serde(rename = "migration-reason-remap-reference")]
    RemapReference,
    /// A router user's password hash bound to the source's realm.
    #[serde(rename = "migration-reason-password-realm")]
    PasswordRealm,
    /// A value that differs from the target's.
    #[serde(rename = "migration-reason-scalar-conflict")]
    ScalarConflict,
    /// A setting that needs a component the target lacks.
    #[serde(rename = "migration-reason-install-component")]
    InstallComponent,
    /// The source's LEDs.
    #[serde(rename = "migration-reason-hardware-led")]
    HardwareLed,
    /// The source's Entware settings.
    #[serde(rename = "migration-reason-hardware-entware")]
    HardwareEntware,
    /// The source's buttons.
    #[serde(rename = "migration-reason-hardware-button")]
    HardwareButton,
    /// The source's USB devices.
    #[serde(rename = "migration-reason-hardware-usb")]
    HardwareUsb,
    /// The source's telephony hardware: the DECT base and the phone ports.
    #[serde(rename = "migration-reason-hardware-telephony")]
    HardwareTelephony,
    /// The source's diagnostic packet capture: its output directory, filter and enable.
    #[serde(rename = "migration-reason-diagnostic-capture")]
    DiagnosticCapture,
    /// The source's radios.
    #[serde(rename = "migration-reason-hardware-radio")]
    HardwareRadio,
    /// The source's printers.
    #[serde(rename = "migration-reason-hardware-printer")]
    HardwarePrinter,
    /// A bridge member the target does not have.
    #[serde(rename = "migration-reason-hardware-interface")]
    HardwareInterface,
    /// The source's dynamic DNS name.
    #[serde(rename = "migration-reason-identity-ndns")]
    IdentityNdns,
    /// The source's cloud registration.
    #[serde(rename = "migration-reason-identity-cloud")]
    IdentityCloud,
    /// The source's certificates.
    #[serde(rename = "migration-reason-identity-certificate")]
    IdentityCertificate,
    /// The source's mesh Wi-Fi system identity.
    #[serde(rename = "migration-reason-identity-mws")]
    IdentityMws,
    /// A setting bound to one mesh member's node, which the target does not know: left out
    /// until the operator includes it.
    #[serde(rename = "migration-reason-bound-mws-member")]
    BoundMwsMember,
    /// The source's MAC addresses.
    #[serde(rename = "migration-reason-identity-mac")]
    IdentityMac,
    /// An agreement the source accepted; the target accepts its own.
    #[serde(rename = "migration-reason-preflight-agreement")]
    PreflightAgreement,
    /// A kernel tunable of the source's hardware.
    #[serde(rename = "migration-reason-kernel-tunable")]
    KernelTunable,
    /// A command that does something on the source, not a setting the target keeps.
    #[serde(rename = "migration-reason-source-action")]
    SourceAction,
    /// A setting of a router-only command that can cut access or holds the source's
    /// addresses; an operator decides.
    #[serde(rename = "migration-reason-review-required")]
    ReviewRequired,
    /// The target's catalog has no such command.
    #[serde(rename = "migration-reason-unsupported-command")]
    UnsupportedCommand,
    /// A management change whose reconnect address the operator has not confirmed.
    #[serde(rename = "migration-reason-management-reconnect")]
    ManagementReconnect,
    /// A setting bound to hardware the target has: copied.
    #[serde(rename = "migration-reason-hardware-on-target")]
    HardwareOnTarget,
    /// A setting bound to a radio the target has by that name only: its frequency bands, or
    /// the source's, were not known, so they were not compared. Copied.
    #[serde(rename = "migration-reason-hardware-on-target-by-name")]
    HardwareOnTargetByName,
    /// A setting bound to hardware the target lacks or did not answer for: left out until
    /// the operator includes it.
    #[serde(rename = "migration-reason-hardware-missing-on-target")]
    HardwareMissingOnTarget,
    /// A setting the operator included although it would have been left out.
    #[serde(rename = "migration-reason-operator-included")]
    OperatorIncluded,
    /// The `enable` line of a Wi-Fi network whose password line is not sent: held, so the
    /// network is never enabled without its password.
    #[serde(rename = "migration-reason-wifi-password-held")]
    WifiPasswordHeld,
    /// A line of an application filter profile, or an assignment of it, held because another
    /// line of the profile is not sent: a profile is sent whole or not at all.
    #[serde(rename = "migration-reason-ntce-profile-held")]
    NtceProfileHeld,
    /// A line of a keyword filter profile, or an assignment of it, held because another line of
    /// the profile is not sent: a profile is sent whole or not at all.
    #[serde(rename = "migration-reason-keyword-profile-held")]
    KeywordProfileHeld,
    /// A share, a media directory or the torrent client's downloads folder: it names a place on
    /// a volume of the source, which the target may not have.
    #[serde(rename = "migration-reason-volume-path")]
    VolumePath,
    /// A line of a SIP line held because its password line is not sent: a line is never sent
    /// without its password.
    #[serde(rename = "migration-reason-nvox-line-held")]
    NvoxLineHeld,
    /// A switch of a call filter list held because the numbers of the list are not sent: a list
    /// is enabled only with its numbers.
    #[serde(rename = "migration-reason-nvox-filter-held")]
    NvoxFilterHeld,
    /// A line of a tunnel connection held because its server, password or far end is not sent: a
    /// connection is sent whole or not at all.
    #[serde(rename = "migration-reason-tunnel-held")]
    TunnelHeld,
    /// A line of a Wi-Fi uplink station held because its password line is not sent: a station
    /// is sent whole or not at all.
    #[serde(rename = "migration-reason-uplink-held")]
    UplinkHeld,
    /// A VRRP group's attachment of a tracking object that is not sent: an object and its
    /// attachment are sent together or not at all.
    #[serde(rename = "migration-reason-tracking-held")]
    TrackingHeld,
}

impl Reason {
    /// The reason's stable machine name, such as `migration-reason-copy-secret`.
    #[inline]
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::DefaultCopy => "migration-reason-default-copy",
            Self::PrivateNumbersCopy => "migration-reason-private-numbers",
            Self::CopySecret => "migration-reason-copy-secret",
            Self::NonCriticalDescription => "migration-reason-non-critical-description",
            Self::RemapReference => "migration-reason-remap-reference",
            Self::PasswordRealm => "migration-reason-password-realm",
            Self::ScalarConflict => "migration-reason-scalar-conflict",
            Self::InstallComponent => "migration-reason-install-component",
            Self::HardwareLed => "migration-reason-hardware-led",
            Self::HardwareEntware => "migration-reason-hardware-entware",
            Self::HardwareButton => "migration-reason-hardware-button",
            Self::HardwareUsb => "migration-reason-hardware-usb",
            Self::HardwareTelephony => "migration-reason-hardware-telephony",
            Self::DiagnosticCapture => "migration-reason-diagnostic-capture",
            Self::HardwareRadio => "migration-reason-hardware-radio",
            Self::HardwarePrinter => "migration-reason-hardware-printer",
            Self::HardwareInterface => "migration-reason-hardware-interface",
            Self::IdentityNdns => "migration-reason-identity-ndns",
            Self::IdentityCloud => "migration-reason-identity-cloud",
            Self::IdentityCertificate => "migration-reason-identity-certificate",
            Self::IdentityMws => "migration-reason-identity-mws",
            Self::BoundMwsMember => "migration-reason-bound-mws-member",
            Self::IdentityMac => "migration-reason-identity-mac",
            Self::PreflightAgreement => "migration-reason-preflight-agreement",
            Self::KernelTunable => "migration-reason-kernel-tunable",
            Self::SourceAction => "migration-reason-source-action",
            Self::ReviewRequired => "migration-reason-review-required",
            Self::UnsupportedCommand => "migration-reason-unsupported-command",
            Self::ManagementReconnect => "migration-reason-management-reconnect",
            Self::HardwareOnTarget => "migration-reason-hardware-on-target",
            Self::HardwareOnTargetByName => "migration-reason-hardware-on-target-by-name",
            Self::HardwareMissingOnTarget => "migration-reason-hardware-missing-on-target",
            Self::OperatorIncluded => "migration-reason-operator-included",
            Self::WifiPasswordHeld => "migration-reason-wifi-password-held",
            Self::NtceProfileHeld => "migration-reason-ntce-profile-held",
            Self::KeywordProfileHeld => "migration-reason-keyword-profile-held",
            Self::VolumePath => "migration-reason-volume-path",
            Self::NvoxLineHeld => "migration-reason-nvox-line-held",
            Self::NvoxFilterHeld => "migration-reason-nvox-filter-held",
            Self::TunnelHeld => "migration-reason-tunnel-held",
            Self::UplinkHeld => "migration-reason-uplink-held",
            Self::TrackingHeld => "migration-reason-tracking-held",
        }
    }
}

impl fmt::Display for Reason {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.key())
    }
}

/// The operator input a classified line depends on.
#[derive(Clone, Debug, Eq, PartialEq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers must match every input; a new one has to break their build"
)]
pub enum NeededInput {
    /// Consent to install `component` on the target first.
    Install {
        /// The component's name, such as `wireguard`.
        component: String,
    },
    /// A new password for router user `user`, whose hash is bound to the source's realm.
    Password {
        /// The router user.
        user: String,
    },
    /// Confirmation of the address to reach the router at after a management change.
    ReconnectUrl,
}

impl fmt::Display for NeededInput {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Install { component } => write!(f, "install {component}"),
            Self::Password { user } => write!(f, "new password for {user}"),
            Self::ReconnectUrl => f.write_str("confirm reconnect URL"),
        }
    }
}
