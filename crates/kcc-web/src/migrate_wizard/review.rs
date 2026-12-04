//! Step 4: every source setting and what happens to it.
//!
//! Filtered by fate and paged by 50; settings that can be left out have Migrate,
//! settings whose value differs from the router's have the choice of value. Choices save
//! as they change. A setting bound to hardware says what the target answered about it;
//! one left out for its hardware has Migrate too, unchecked.

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use kcc_migrate::rules::{ClassifiedItem, Disposition, evidence::Evidence};
use serde::Deserialize;

use super::{
    access::{Migration as _, Visit},
    plan::Classified,
    reasons::{Fate, Resolution, evidence_text, reason},
    record::Record,
    target::problem_text,
};
use crate::{
    page::{Localize as _, Shell},
    page_kit::context::fragment_shell,
    table::pager::Pager,
    wizard::{
        filters::{Filter, filters},
        flow::Flow as _,
        screen,
    },
};

/// The review's filter and page.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct View {
    /// The fate shown; all when absent.
    #[serde(default)]
    show: Option<String>,
    /// The page shown, from 1.
    #[serde(default)]
    page: Option<usize>,
}

/// The step's panel.
#[derive(Template)]
#[template(path = "partials/migrate_review.html")]
pub(super) struct Panel {
    /// Locale carrier.
    shell: Shell,
    /// Migration id.
    id: String,
    /// The filter links.
    filters: Vec<Filter>,
    /// The shown page of settings.
    rows: Vec<Row>,
    /// The page links.
    pager: Pager,
    /// What the target answered about the settings bound to hardware; none when no setting
    /// is.
    hardware: Option<Hardware>,
    /// Why Continue was refused.
    error: String,
    /// Why the settings cannot be shown.
    problem: String,
}

localized!(Panel);

/// The sentence above the table and the counts it states.
struct Hardware {
    /// The sentence, in the user's language.
    text: String,
    /// How many settings are bound to hardware.
    total: usize,
    /// How many of them the plan leaves out for their hardware.
    left: usize,
    /// How many of those the target lacks the hardware of.
    lacks: usize,
    /// How many of those the target was not asked about.
    not_checked: usize,
    /// How many of those are radios on other frequency bands.
    other_bands: usize,
}

/// The control of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    /// The setting cannot be left out or changed.
    None,
    /// Migrate it or leave it out; whether it is migrated.
    Include(bool),
    /// Which value stays.
    Resolve(Resolution),
}

/// One setting.
struct Row {
    /// Its source index, the form's value.
    index: usize,
    /// Its line in the source configuration.
    line: usize,
    /// Its fate's slug.
    fate: &'static str,
    /// Its fate.
    label: String,
    /// Why.
    reason: String,
    /// The key of what the target answered about its hardware; empty when it is not
    /// bound to hardware.
    evidence: &'static str,
    /// What the target answered about its hardware.
    evidence_text: String,
    /// The source's setting, redacted.
    before: String,
    /// What the router gets, redacted; empty when nothing.
    after: String,
    /// The row's control.
    control: Control,
    /// The words beside the row's Migrate box.
    include_label: String,
    /// The box's accessible name: the label, the item number and the setting.
    include_name: String,
}

impl Row {
    /// The row of `item`, under the choices of `record`.
    fn of(
        item: &ClassifiedItem,
        (classified, record): (&Classified, &Record),
        locale: Locale,
    ) -> Self {
        let index = item.source_index;
        let excluded = record.excluded().contains(&index);
        let conflict = classified.conflicts(index);
        let resolution = conflict.then(|| {
            if record.overwrite().contains(&index) {
                Resolution::Source
            } else if excluded {
                Resolution::Router
            } else {
                Resolution::Undecided
            }
        });
        let fate = Fate::of(item, conflict, excluded && !conflict);
        let includable = classified.includable(index, record);
        let control = match (resolution, fate) {
            (Some(chosen), _) => Control::Resolve(chosen),
            (None, _) if includable => Control::Include(record.included().contains(&index)),
            (None, Fate::Migrated | Fate::Input) => Control::Include(true),
            (None, Fate::Excluded) => Control::Include(false),
            (None, Fate::Conflict | Fate::Skipped | Fate::Unsupported) => Control::None,
        };
        let anyway = includable && matches!(control, Control::Include(_));
        let label_key = if anyway {
            keys::WEB_MIGRATE_REVIEW_INCLUDE_ANYWAY
        } else {
            keys::WEB_MIGRATE_REVIEW_INCLUDE
        };
        Self {
            index,
            line: item.line_no,
            fate: fate.slug(),
            label: tr(locale, fate.label(), None),
            reason: reason(item, resolution, locale),
            evidence: item.evidence.map_or("", Evidence::key),
            evidence_text: item.evidence.map_or_else(String::new, |answer| {
                tr(locale, evidence_text(answer), None)
            }),
            before: item.before.clone(),
            after: item
                .after
                .clone()
                .filter(|after| *after != item.before)
                .unwrap_or_default(),
            control,
            include_label: tr(locale, label_key, None),
            include_name: include_name(item, label_key, locale),
        }
    }

    /// Whether the row's Migrate box is checked.
    const fn included(&self) -> bool {
        matches!(self.control, Control::Include(true))
    }

    /// Whether the row has a Migrate box.
    const fn includes(&self) -> bool {
        matches!(self.control, Control::Include(_))
    }

    /// Whether the row has the choice of value.
    const fn resolves(&self) -> bool {
        matches!(self.control, Control::Resolve(_))
    }

    /// Whether the value `side` (`source` or `router`) is chosen.
    fn chose(&self, side: &str) -> bool {
        match self.control {
            Control::Resolve(Resolution::Source) => side == "source",
            Control::Resolve(Resolution::Router) => side == "router",
            Control::Resolve(Resolution::Undecided) | Control::None | Control::Include(_) => false,
        }
    }
}

impl Panel {
    /// The review of `visit`, filtered and paged by `view`.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(super) async fn new(visit: &Visit<'_>, view: &View) -> Self {
        let locale = visit.services().user().locale();
        let id = visit.record().id().to_owned();
        let shown = view.show.as_deref().and_then(Fate::from_slug);
        let mut panel = Self {
            shell: fragment_shell(locale),
            filters: Vec::new(),
            rows: Vec::new(),
            pager: Pager::paginate(Vec::<()>::new(), 1, String::new(), Vec::new()).1,
            hardware: None,
            error: String::new(),
            problem: String::new(),
            id,
        };
        let found =
            match visit.analysis().await {
                Ok(analysis) => visit.passwords().await.ok().and_then(|passwords| {
                    Classified::new(&analysis, visit.record(), &passwords).ok()
                }),
                Err(problem) => {
                    panel.problem = problem_text(&problem, locale);
                    return panel;
                }
            };
        let Some(classified) = found else {
            panel.problem = tr(locale, keys::WEB_MIGRATE_PROBLEM_SOURCE, None);
            return panel;
        };
        let record = visit.record();
        let all = classified
            .items()
            .iter()
            .map(|item| Row::of(item, (&classified, record), locale))
            .collect::<Vec<_>>();
        panel.hardware = hardware(classified.items(), locale);
        let fates = all.iter().map(|row| row.fate).collect::<Vec<_>>();
        let links = Fate::ALL.map(|fate| (fate.slug(), fate.label(), shown == Some(fate)));
        panel.filters = filters(&fates, links, (&screen::href::<Record>(&panel.id), locale));
        let picked = all
            .into_iter()
            .filter(|row| shown.is_none_or(|fate| row.fate == fate.slug()))
            .collect::<Vec<_>>();
        let query = shown.map_or_else(Vec::new, |fate| {
            vec![("show".to_owned(), fate.slug().to_owned())]
        });
        let (rows, pager) = Pager::paginate(
            picked,
            view.page.unwrap_or(1),
            format!("/ui/migrate/{}", panel.id),
            query,
        );
        panel.rows = rows;
        panel.pager = pager;
        panel
    }

    /// The panel refusing Continue with `error`.
    pub(super) fn refusing(mut self, error: String) -> Self {
        self.error = error;
        self
    }
}

/// The most words of a setting its Migrate box is named by.
const NAME_WORDS: usize = 6;

/// The accessible name of the Migrate box of `item`: the box's words, the item number and
/// the first words of the setting without its last one, which may be a secret.
fn include_name(item: &ClassifiedItem, label: MessageKey, locale: Locale) -> String {
    let words = item.before.split_whitespace().collect::<Vec<_>>();
    let shown = words.len().saturating_sub(1).clamp(1, NAME_WORDS);
    let mut args = FluentArgs::new();
    args.set("action", tr(locale, label, None));
    args.set("index", item.source_index.to_string());
    args.set("setting", words.get(..shown).unwrap_or_default().join(" "));
    tr(locale, keys::WEB_MIGRATE_REVIEW_INCLUDE_NAME, Some(&args))
}

/// What the target answered about the settings of `items` that are bound to hardware, in
/// `locale`; none when no setting is bound.
///
/// A setting is left out for its hardware while its disposition is skipped, so including it
/// takes it out of the counts of what is left out.
fn hardware(items: &[ClassifiedItem], locale: Locale) -> Option<Hardware> {
    let total = items.iter().filter(|item| item.evidence.is_some()).count();
    if total == 0 {
        return None;
    }
    let left_out = |answer: Evidence| {
        items
            .iter()
            .filter(|item| {
                item.evidence == Some(answer) && item.disposition == Disposition::SkipHardware
            })
            .count()
    };
    let (lacks, not_checked, other_bands) = (
        left_out(Evidence::TargetLacks),
        left_out(Evidence::NotAsked),
        left_out(Evidence::Differs),
    );
    let count = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
    let parts = [
        (lacks, keys::WEB_MIGRATE_REVIEW_HARDWARE_LACKS),
        (not_checked, keys::WEB_MIGRATE_REVIEW_HARDWARE_NOT_CHECKED),
        (other_bands, keys::WEB_MIGRATE_REVIEW_HARDWARE_OTHER_BANDS),
    ]
    .into_iter()
    .filter(|(found, _key)| *found > 0)
    .map(|(found, key)| {
        let mut args = FluentArgs::new();
        args.set("count", count(found));
        tr(locale, key, Some(&args))
    })
    .collect::<Vec<_>>();
    let left = lacks
        .saturating_add(not_checked)
        .saturating_add(other_bands);
    let mut args = FluentArgs::new();
    args.set("total", count(total));
    args.set("left", count(left));
    args.set("parts", parts.join(", "));
    Some(Hardware {
        text: tr(locale, keys::WEB_MIGRATE_REVIEW_HARDWARE, Some(&args)),
        total,
        left,
        lacks,
        not_checked,
        other_bands,
    })
}
