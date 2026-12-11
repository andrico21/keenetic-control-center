//! The switches: a line the router keeps while the option is on and drops with its `no` form.

use kcc_catalog::Risk;
use serde::Serialize;

use super::{
    app::App,
    plan::{at_least, printer, require},
};
use crate::{
    ChangeOp, Result, RouterCtx,
    ntce::line::{around, invalid, one},
};

/// A line the router keeps while the option is on.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Switch {
    /// Share every connected volume without a share of its own.
    CifsAutomount,
    /// Show hidden files as hidden.
    CifsMapHidden,
    /// Let a connection in without checking the user's rights.
    CifsPermissive,
    /// Serve `WebDAV`.
    WebdavEnable,
    /// Let a `WebDAV` connection in without checking the user's rights.
    WebdavPermissive,
    /// Talk back to a printer as well as to it.
    PrinterBidirectional,
    /// Poll a printer for its state.
    PrinterStatusPolling,
}

impl Switch {
    /// Every switch.
    pub const ALL: [Self; 7] = [
        Self::CifsAutomount,
        Self::CifsMapHidden,
        Self::CifsPermissive,
        Self::WebdavEnable,
        Self::WebdavPermissive,
        Self::PrinterBidirectional,
        Self::PrinterStatusPolling,
    ];

    /// The word a surface names the switch by.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::CifsAutomount => "cifs-automount",
            Self::CifsMapHidden => "cifs-map-hidden",
            Self::CifsPermissive => "cifs-permissive",
            Self::WebdavEnable => "webdav-enable",
            Self::WebdavPermissive => "webdav-permissive",
            Self::PrinterBidirectional => "printer-bidirectional",
            Self::PrinterStatusPolling => "printer-status-polling",
        }
    }

    /// The switch a surface's `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|switch| switch.word().eq_ignore_ascii_case(word))
    }

    /// The catalog words of the line; a printer's line has the printer's id after `printer`.
    #[inline]
    #[must_use]
    pub const fn words(self) -> &'static [&'static str] {
        match self {
            Self::CifsAutomount => &["cifs", "automount"],
            Self::CifsMapHidden => &["cifs", "map-hidden"],
            Self::CifsPermissive => &["cifs", "permissive"],
            Self::WebdavEnable => &["ip", "http", "webdav", "enable"],
            Self::WebdavPermissive => &["ip", "http", "webdav", "permissive"],
            Self::PrinterBidirectional => &["printer", "bidirectional"],
            Self::PrinterStatusPolling => &["printer", "status-polling"],
        }
    }

    /// The application the switch belongs to; a printer's switch belongs to none.
    #[inline]
    #[must_use]
    pub const fn app(self) -> Option<App> {
        match self {
            Self::CifsAutomount | Self::CifsMapHidden | Self::CifsPermissive => Some(App::Cifs),
            Self::WebdavEnable | Self::WebdavPermissive => Some(App::Webdav),
            Self::PrinterBidirectional | Self::PrinterStatusPolling => None,
        }
    }

    /// Whether the switch is a printer's, named by the printer's id.
    #[inline]
    #[must_use]
    pub const fn per_printer(self) -> bool {
        self.app().is_none()
    }

    /// Whether switching it on opens the files of the router to more of the network: a change
    /// that asks to be confirmed.
    #[inline]
    #[must_use]
    pub const fn exposes(self) -> bool {
        matches!(
            self,
            Self::CifsAutomount
                | Self::CifsPermissive
                | Self::WebdavEnable
                | Self::WebdavPermissive
        )
    }
}

/// The words of the line that turns `switch` on: a printer's has the printer's id after `printer`.
fn line_words(switch: Switch, printer_id: Option<&str>) -> Vec<String> {
    let mut words: Vec<String> = switch
        .words()
        .iter()
        .map(|word| (*word).to_owned())
        .collect();
    if let Some(id) = printer_id {
        words.insert(1, id.to_owned());
    }
    words
}

/// Plans switching `switch` on or off; a printer's switch names the printer, which the router
/// must list under exactly this id.
///
/// Switching on a switch that [`Switch::exposes`] is a management change: confirmed and run
/// under the router's recovery timer. Switching anything off is an ordinary write.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for a switch of an application the router lacks,
/// for a printer named for a switch that is no printer's and for none named for one that is,
/// [`crate::DomainError::ItemAbsent`] for a printer the router does not list, and the read's
/// errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn plan(
    router: &RouterCtx,
    switch: Switch,
    printer_id: Option<&str>,
    on: bool,
) -> Result<ChangeOp> {
    let listed = match (switch.app(), printer_id) {
        (Some(app), None) => {
            require(router, app)?;
            None
        }
        (None, Some(typed)) => Some(printer(router, typed).await?),
        (Some(_), Some(_)) | (None, None) => return Err(invalid("printer")),
    };
    let words = line_words(switch, listed.as_deref());
    let line = format!("{}{}", if on { "" } else { "no " }, words.join(" "));
    let mut operation = one(router, &line)?;
    if on && switch.exposes() {
        operation = at_least(operation, Risk::Management);
    }
    let Some((_last, context)) = words.split_last() else {
        return Err(invalid("switch"));
    };
    let family: Vec<&str> = context.iter().map(String::as_str).collect();
    around(router, operation, &family, words.len()).await
}
