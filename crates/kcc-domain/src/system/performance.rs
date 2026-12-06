//! Performance options: the CDN mode, zRAM and the hardware network accelerator.
//!
//! Evidence (run-9 capture of a KN-1811 on 5.1.10): `show rc cloud webui cdn` answers
//! `{cloud: {webui: {cdn: {mode}}}}`, `show system zram` `{enabled}`, `show rc system zram`
//! `{system: {zram: {}}}` for a configured zRAM and `show rc ppe` `{ppe: [{engine}, ...]}`.
//! Catalog: `cloud webui cdn <auto|disable|non-local>` (no `no` form), `system zram [size]`
//! and `ppe <hardware|software>`, both with a `no` form. The router applies the three at
//! boot, so a change takes effect after a restart; kcc never restarts by itself.

use kcc_app::permissions::Permission;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub mod restart;

use super::setting::{self, invalid, without, words};
use crate::{ChangeOp, DomainError, Result, RouterCtx, rc_nodes, read_show};

/// The CDN mode of the router's web interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum CdnMode {
    /// The router decides.
    Auto,
    /// Never use a CDN.
    Disable,
    /// Use a CDN except for local access.
    NonLocal,
}

impl CdnMode {
    /// Every mode, in the order a picker lists them.
    pub const ALL: [Self; 3] = [Self::Auto, Self::Disable, Self::NonLocal];

    /// The router's word for the mode.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Disable => "disable",
            Self::NonLocal => "non-local",
        }
    }

    /// The mode the router's `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.word() == word)
    }
}

/// A packet processing engine of the accelerator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Engine {
    /// The hardware engine.
    Hardware,
    /// The software engine.
    Software,
}

impl Engine {
    /// Both engines.
    pub const ALL: [Self; 2] = [Self::Hardware, Self::Software];

    /// The router's word for the engine.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Software => "software",
        }
    }

    /// The engine the router's `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|engine| engine.word() == word)
    }
}

/// A zRAM size, as the router's own `system zram` argument counts it: at least 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ZramSize(u32);

impl ZramSize {
    /// The size `value`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] for 0 or a value above `i32::MAX`.
    #[inline]
    pub fn new(value: u32) -> Result<Self> {
        if (1..=i32::MAX.unsigned_abs()).contains(&value) {
            Ok(Self(value))
        } else {
            Err(invalid("size"))
        }
    }

    /// The size as the router counts it.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// What the router reports for zRAM.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Zram {
    /// Whether zRAM is on.
    pub enabled: Option<bool>,
    /// The configured size, when the router reports one.
    #[serde(skip_deserializing)]
    pub size: Option<u64>,
}

/// The performance options as the router reports them.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Performance {
    /// The configured CDN mode word; none when the router keeps no setting.
    pub cdn: Option<String>,
    /// zRAM.
    pub zram: Zram,
    /// The accelerator engines the router has switched on.
    pub engines: Vec<String>,
}

/// Reads the performance options.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Performance> {
    let mut nodes = rc_nodes::read(
        router,
        &[
            ("cloud", json!({"webui": {"cdn": {}}})),
            ("system", json!({"zram": {}})),
            ("ppe", json!({})),
        ],
    )
    .await?
    .into_iter();
    let (cloud, system, ppe) = (
        nodes.next().flatten(),
        nodes.next().flatten(),
        nodes.next().flatten(),
    );
    let mut zram = if router.catalog.lookup("show system zram").is_some() {
        read_show(&router.client, &["show", "system", "zram"]).await?
    } else {
        Zram::default()
    };
    zram.size = system
        .as_ref()
        .and_then(|tree| tree.pointer("/zram/size"))
        .and_then(Value::as_u64);
    if zram.enabled.is_none() {
        zram.enabled = system.as_ref().map(|tree| tree.get("zram").is_some());
    }
    Ok(Performance {
        cdn: cloud
            .as_ref()
            .and_then(|tree| tree.pointer("/webui/cdn/mode"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        zram,
        engines: ppe
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|row| row.get("engine").and_then(Value::as_str))
            .map(str::to_owned)
            .collect(),
    })
}

/// Plans setting the CDN mode; `auto` is the router's default.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog lacks the command (firmware before
/// 5.1) or refuses the line.
#[inline]
pub fn plan_cdn(router: &RouterCtx, mode: CdnMode) -> Result<ChangeOp> {
    let line = format!("cloud webui cdn {}", mode.word());
    setting::plan_checked(router, &line)
}

/// Plans switching zRAM on, with the router's default size or `size`.
///
/// A plain `system zram` takes the place of a sized one, and the read-back of a line is
/// satisfied by any longer line that begins with the same words: the sized line that was
/// configured must also be gone, or a router that ignored the line would read back fine.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_zram(router: &RouterCtx, size: Option<ZramSize>) -> Result<ChangeOp> {
    let line = size.map_or_else(
        || "system zram".to_owned(),
        |bytes| format!("system zram {}", bytes.get()),
    );
    let mut operation = setting::plan_checked(router, &line)?;
    if size.is_none() {
        let lines = setting::running_lines(router).await?;
        let sized = setting::starting(&lines, &["system", "zram"])
            .filter(|configured| configured.len() > 2);
        operation
            .verify
            .extend(sized.map(|configured| setting::present(configured, false)));
    }
    Ok(operation)
}

/// Plans switching zRAM off (`no system zram`).
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when zRAM is not configured (nothing is sent), and
/// the read's or the catalog's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_zram_removal(router: &RouterCtx) -> Result<ChangeOp> {
    let lines = setting::running_lines(router).await?;
    if setting::starting(&lines, &["system", "zram"])
        .next()
        .is_none()
    {
        return Err(DomainError::ItemAbsent);
    }
    let operation = setting::plan(router, "no system zram", Permission::Write)?;
    Ok(without(operation, &words(&["system", "zram"]), &[]))
}

/// Plans switching one accelerator engine on, with the read-back of the other engine.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_engine(router: &RouterCtx, engine: Engine) -> Result<ChangeOp> {
    setting::plan_beside(
        router,
        &format!("ppe {}", engine.word()),
        (&["ppe"], &words(&["ppe", engine.word()])),
    )
    .await
}

/// Plans switching one accelerator engine off (`no ppe <engine>`), leaving the other.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the engine is not switched on (nothing is
/// sent), and the read's or the catalog's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_engine_removal(router: &RouterCtx, engine: Engine) -> Result<ChangeOp> {
    let lines = setting::running_lines(router).await?;
    let named = words(&["ppe", engine.word()]);
    if setting::starting(&lines, &["ppe", engine.word()])
        .next()
        .is_none()
    {
        return Err(DomainError::ItemAbsent);
    }
    let operation = setting::plan(
        router,
        &format!("no ppe {}", engine.word()),
        Permission::Write,
    )?;
    Ok(without(
        operation,
        &named,
        &setting::neighbours(&lines, &["ppe"], &named),
    ))
}
