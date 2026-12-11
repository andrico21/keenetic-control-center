//! Where an option of the telephony node lives, and the headings and pages options are shown
//! under.

use kcc_i18n::{bundle::MessageKey, keys};

/// Where an option lives in the configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Scope {
    /// `nvox <family> <option>`: call history, phone book, parallel calls, phone timers and
    /// dialling.
    Station,
    /// `nvox dect base <option>`: the DECT base.
    Base,
    /// `nvox dect handset <ipui> <option>`: one handset.
    Handset,
    /// `nvox fxs <option>`: the phone ports' shared settings.
    Fxs,
    /// `nvox fxs port <id> <option>`: one phone port.
    FxsPort,
    /// `nvox sip-common <option>`: the settings every SIP line shares.
    SipCommon,
    /// `nvox sip <id> <option>`: one SIP line.
    Sip,
}

impl Scope {
    /// Every scope.
    pub const ALL: [Self; 7] = [
        Self::Station,
        Self::Base,
        Self::Handset,
        Self::Fxs,
        Self::FxsPort,
        Self::SipCommon,
        Self::Sip,
    ];

    /// The word that names the scope in an option's key.
    #[inline]
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Station => "station",
            Self::Base => "dect-base",
            Self::Handset => "dect-handset",
            Self::Fxs => "fxs",
            Self::FxsPort => "fxs-port",
            Self::SipCommon => "sip-common",
            Self::Sip => "sip",
        }
    }

    /// The message that heads a panel of the scope's options; it takes the item's id as `$id`.
    #[inline]
    #[must_use]
    pub const fn heading(self) -> MessageKey {
        match self {
            Self::Station => keys::WEB_NVOX_SCOPE_STATION,
            Self::Base => keys::WEB_NVOX_SCOPE_DECT_BASE,
            Self::Handset => keys::WEB_NVOX_SCOPE_DECT_HANDSET,
            Self::Fxs => keys::WEB_NVOX_SCOPE_FXS,
            Self::FxsPort => keys::WEB_NVOX_SCOPE_FXS_PORT,
            Self::SipCommon => keys::WEB_NVOX_SCOPE_SIP_COMMON,
            Self::Sip => keys::WEB_NVOX_SCOPE_SIP,
        }
    }

    /// The page the scope's options are shown on.
    #[inline]
    #[must_use]
    pub const fn page(self) -> Page {
        match self {
            Self::Station | Self::Base | Self::Handset => Page::Station,
            Self::Fxs | Self::FxsPort | Self::SipCommon | Self::Sip => Page::Lines,
        }
    }

    /// Whether the scope names one item of a list (a handset, a phone port or a SIP line).
    #[inline]
    #[must_use]
    pub const fn is_item(self) -> bool {
        matches!(self, Self::Handset | Self::FxsPort | Self::Sip)
    }

    /// The words of the catalog path below which an option of the scope lives.
    pub(super) const fn path(self) -> &'static [&'static str] {
        match self {
            Self::Station => &["nvox"],
            Self::Base => &["nvox", "dect", "base"],
            Self::Handset => &["nvox", "dect", "handset"],
            Self::Fxs => &["nvox", "fxs"],
            Self::FxsPort => &["nvox", "fxs", "port"],
            Self::SipCommon => &["nvox", "sip-common"],
            Self::Sip => &["nvox", "sip"],
        }
    }

    /// The words of a line that name the scope: its path, with the item that follows it.
    pub(super) fn head(self, item: Option<&str>) -> Vec<String> {
        self.path()
            .iter()
            .map(|word| (*word).to_owned())
            .chain(item.map(str::to_owned))
            .collect()
    }
}

/// The heading an option is shown under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Group {
    /// How many calls the history keeps and where.
    CallHistory,
    /// The phone book's behaviour.
    Phonebook,
    /// The key codes of parallel calls.
    Parallel,
    /// The phones' timers and ring cadences.
    Phone,
    /// The key and timers of dialling.
    Postdial,
    /// The DECT base.
    DectBase,
    /// One DECT handset.
    Handset,
    /// The settings every SIP line shares.
    SipCommon,
    /// The phone ports' shared settings.
    Fxs,
    /// One phone port.
    FxsPort,
    /// A SIP line's account.
    Account,
    /// How a SIP line registers.
    Registration,
    /// A SIP line's media.
    Media,
    /// Call forwarding and do-not-disturb of a SIP line.
    Forwarding,
    /// The dial rules of a SIP line.
    DialRules,
    /// The switches of a SIP line.
    LineState,
}

/// The two pages the options are shown on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Page {
    /// The phone station: the DECT base, its handsets, parallel calls, call history and the phone
    /// book.
    Station,
    /// The phone lines: SIP lines, their common settings and the phone ports.
    Lines,
}

impl Group {
    /// The word that names the group in a message key.
    #[inline]
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::CallHistory => "call-history",
            Self::Phonebook => "phonebook",
            Self::Parallel => "parallel",
            Self::Phone => "phone",
            Self::Postdial => "postdial",
            Self::DectBase => "dect-base",
            Self::Handset => "handset",
            Self::SipCommon => "sip-common",
            Self::Fxs => "fxs",
            Self::FxsPort => "fxs-port",
            Self::Account => "account",
            Self::Registration => "registration",
            Self::Media => "media",
            Self::Forwarding => "forwarding",
            Self::DialRules => "dial-rules",
            Self::LineState => "line-state",
        }
    }

    /// The message that heads the group's options.
    #[inline]
    #[must_use]
    pub const fn heading(self) -> MessageKey {
        match self {
            Self::CallHistory => keys::WEB_NVOX_GROUP_CALL_HISTORY,
            Self::Phonebook => keys::WEB_NVOX_GROUP_PHONEBOOK,
            Self::Parallel => keys::WEB_NVOX_GROUP_PARALLEL,
            Self::Phone => keys::WEB_NVOX_GROUP_PHONE,
            Self::Postdial => keys::WEB_NVOX_GROUP_POSTDIAL,
            Self::DectBase => keys::WEB_NVOX_GROUP_DECT_BASE,
            Self::Handset => keys::WEB_NVOX_GROUP_HANDSET,
            Self::SipCommon => keys::WEB_NVOX_GROUP_SIP_COMMON,
            Self::Fxs => keys::WEB_NVOX_GROUP_FXS,
            Self::FxsPort => keys::WEB_NVOX_GROUP_FXS_PORT,
            Self::Account => keys::WEB_NVOX_GROUP_ACCOUNT,
            Self::Registration => keys::WEB_NVOX_GROUP_REGISTRATION,
            Self::Media => keys::WEB_NVOX_GROUP_MEDIA,
            Self::Forwarding => keys::WEB_NVOX_GROUP_FORWARDING,
            Self::DialRules => keys::WEB_NVOX_GROUP_DIAL_RULES,
            Self::LineState => keys::WEB_NVOX_GROUP_LINE_STATE,
        }
    }

    /// The page the group is shown on.
    #[inline]
    #[must_use]
    pub const fn page(self) -> Page {
        match self {
            Self::CallHistory
            | Self::Phonebook
            | Self::Parallel
            | Self::Phone
            | Self::Postdial
            | Self::DectBase
            | Self::Handset => Page::Station,
            Self::SipCommon
            | Self::Fxs
            | Self::FxsPort
            | Self::Account
            | Self::Registration
            | Self::Media
            | Self::Forwarding
            | Self::DialRules
            | Self::LineState => Page::Lines,
        }
    }
}
