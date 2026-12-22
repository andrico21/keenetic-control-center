//! Redacted migration reports in JSON, Markdown, and standalone HTML.

use alloc::collections::BTreeMap;
use core::fmt::Write as _;

use askama::Template;
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    planner::{MigrationPlan, PlanItem},
    rules::Disposition,
};

#[cfg(test)]
mod tests;

/// Current machine-readable report schema.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// One report item containing redacted commands and a localized reason.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "ReportItem is the public schema name for one migration report row"
)]
pub struct ReportItem {
    /// Source replay index: the item's number, as `--include` and `--exclude` take it and
    /// as the Markdown and HTML reports print it (`#N`).
    pub source_index: usize,
    /// Classification result.
    pub disposition: Disposition,
    /// Redacted source command.
    pub before: String,
    /// Redacted resulting command.
    pub after: Option<String>,
    /// Localized explanation.
    pub reason: String,
    /// Key of what the target answered about the hardware the line is bound to; `None` for
    /// a line that is not bound to hardware.
    #[serde(default)]
    pub evidence: Option<String>,
}

/// Schema-versioned, fully redacted migration report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public report aggregate is named MigrationReport by the plan"
)]
pub struct MigrationReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Plan identity.
    pub plan_id: String,
    /// Per-disposition item counts.
    pub counts: BTreeMap<String, usize>,
    /// How many items are bound to hardware: the ones with an answer of the target.
    #[serde(default)]
    pub hardware_bound: usize,
    /// Every classified item in source order.
    pub items: Vec<ReportItem>,
    /// Whether the target had non-source residual settings before apply.
    pub target_not_clean: bool,
    /// Unpruned target residual lines.
    pub residual: Vec<String>,
}

impl MigrationReport {
    /// Builds a localized report from redacted plan fields only.
    #[inline]
    #[must_use]
    pub fn from_plan(plan: &MigrationPlan, locale: Locale) -> Self {
        let items = plan
            .items
            .iter()
            .map(|item| report_item(item, locale))
            .collect::<Vec<_>>();
        let mut counts = BTreeMap::new();
        for item in &items {
            let key = disposition_name(item.disposition).to_owned();
            let count = counts.entry(key).or_insert(0_usize);
            *count = count.saturating_add(1);
        }
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            plan_id: plan.plan_id.clone(),
            counts,
            hardware_bound: items.iter().filter(|item| item.evidence.is_some()).count(),
            items,
            target_not_clean: plan.target_not_clean,
            residual: plan.residual.clone(),
        }
    }

    /// Serializes the report as schema-versioned JSON.
    ///
    /// # Errors
    ///
    /// Returns a serialization error when the report cannot be encoded.
    #[inline]
    pub fn to_json(&self) -> Result<String, ReportError> {
        serde_json::to_string_pretty(self).map_err(ReportError::Json)
    }

    /// Renders a self-contained Markdown report with headings in `locale`; command text
    /// stays inside code spans.
    #[inline]
    #[must_use]
    pub fn to_markdown(&self, locale: Locale) -> String {
        let labels = Labels::of(locale);
        let mut output = format!(
            "# {}\n\n{}: {}\n\n## {}\n\n",
            labels.title,
            labels.plan,
            code_span(&self.plan_id),
            labels.counts
        );
        for (name, count) in &self.counts {
            let _result = writeln!(output, "- {name}: {count}");
        }
        output.push_str("- hardware-bound: ");
        output.push_str(&self.hardware_bound.to_string());
        output.push('\n');
        output.push_str("\n## ");
        output.push_str(&labels.items);
        output.push_str("\n\n");
        for item in &self.items {
            let after = item
                .after
                .as_deref()
                .map_or_else(|| "-".to_owned(), code_span);
            let evidence = item
                .evidence
                .as_deref()
                .map_or_default(|key| format!(", {}", localized_evidence(key, locale)));
            let _result = writeln!(
                output,
                "- {} -> {after} ({}, {}{evidence}, #{})",
                code_span(&item.before),
                disposition_name(item.disposition),
                item.reason,
                item.source_index
            );
        }
        output.push_str("\n## ");
        output.push_str(&labels.residual);
        output.push_str("\n\n");
        for line in &self.residual {
            let _result = writeln!(output, "- {}", code_span(line));
        }
        output
    }

    /// Renders a standalone HTML document with no external assets, its skeleton in
    /// `locale`.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::Html`] when the template fails to render.
    #[inline]
    pub fn to_html(&self, locale: Locale) -> Result<String, ReportError> {
        ReportTemplate {
            report: self,
            lang: locale.tag(),
            labels: Labels::of(locale),
        }
        .render()
        .map_err(ReportError::Html)
    }
}

/// Report rendering failures.
#[derive(Debug, Error)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "ReportError identifies the public report rendering domain"
)]
pub enum ReportError {
    /// JSON serialization failed.
    #[error("migration report JSON rendering failed")]
    Json(serde_json::Error),
    /// HTML template rendering failed.
    #[error("migration report HTML rendering failed")]
    Html(askama::Error),
}

/// Standalone report document.
#[derive(Template)]
#[template(
    source = r#"<!doctype html><html lang="{{ lang }}"><head><meta charset="utf-8"><title>{{ labels.title }}</title></head><body><main><h1>{{ labels.title }}</h1><p>{{ labels.plan }}: <code>{{ report.plan_id }}</code></p><h2>{{ labels.counts }}</h2><ul>{% for pair in report.counts %}<li>{{ pair.0 }}: {{ pair.1 }}</li>{% endfor %}<li>hardware-bound: {{ report.hardware_bound }}</li></ul><h2>{{ labels.items }}</h2><ol>{% for item in report.items %}<li value="{{ item.source_index }}"><code>{{ item.before }}</code>{% match item.after %}{% when Some with (after) %} &rarr; <code>{{ after }}</code>{% when None %}{% endmatch %}<p>{{ item.reason }}</p>{% match item.evidence %}{% when Some with (key) %}<p>{{ labels.evidence(key) }}</p>{% when None %}{% endmatch %}<p>#{{ item.source_index }}</p></li>{% endfor %}</ol><h2>{{ labels.residual }}</h2><ul>{% for line in report.residual %}<li><code>{{ line }}</code></li>{% endfor %}</ul></main></body></html>"#,
    ext = "html"
)]
struct ReportTemplate<'report> {
    /// Redacted report view.
    report: &'report MigrationReport,
    /// Language tag of the skeleton text.
    lang: &'static str,
    /// Localized skeleton text.
    labels: Labels,
}

/// Localized headings shared by the Markdown and HTML reports.
struct Labels {
    /// Document title and top heading.
    title: String,
    /// Label of the plan identity.
    plan: String,
    /// Heading of the per-disposition counts.
    counts: String,
    /// Heading of the item list.
    items: String,
    /// Heading of the residual target settings.
    residual: String,
    /// The language of the evidence texts.
    locale: Locale,
}

impl Labels {
    /// The text of the evidence `key`.
    fn evidence(&self, key: &str) -> String {
        localized_evidence(key, self.locale)
    }

    /// The headings in `locale`.
    fn of(locale: Locale) -> Self {
        Self {
            locale,
            title: tr(locale, keys::MIGRATE_REPORT_TITLE, None),
            plan: tr(locale, keys::MIGRATE_REPORT_PLAN, None),
            counts: tr(locale, keys::MIGRATE_REPORT_COUNTS, None),
            items: tr(locale, keys::MIGRATE_REPORT_ITEMS, None),
            residual: tr(locale, keys::MIGRATE_REPORT_RESIDUAL, None),
        }
    }
}

/// A Markdown code span showing `text` literally: its fence is one backtick longer than the
/// longest backtick run in `text`, and line breaks become spaces.
fn code_span(text: &str) -> String {
    let longest = text
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or_default();
    let fence = "`".repeat(longest.saturating_add(1));
    let flat = text.replace(['\r', '\n'], " ");
    if longest == 0 {
        format!("{fence}{flat}{fence}")
    } else {
        format!("{fence} {flat} {fence}")
    }
}

/// Converts one redacted plan record to its localized report form.
fn report_item(item: &PlanItem, locale: Locale) -> ReportItem {
    ReportItem {
        source_index: item.source_index,
        disposition: item.disposition,
        before: report_safe_line(&item.before),
        after: item.after.as_deref().map(report_safe_line),
        reason: localized_reason(&item.reason_key, locale),
        evidence: item.evidence.clone(),
    }
}

/// Removes the typed NS3 marker as an additional defense against encoded-secret reports.
fn report_safe_line(line: &str) -> String {
    line.replace("ns3 <redacted>", "<redacted>")
}

/// Resolves embedded policy reason ids to compile-time checked Fluent keys.
fn localized_reason(reason_key: &str, locale: Locale) -> String {
    let key = match reason_key {
        "migration-reason-default-copy"
        | "migration-reason-copy-secret"
        | "migration-reason-non-critical-description"
        | "preset-add"
        | "preset-already-present"
        | "preset-wireguard-key-kept" => keys::MIGRATE_REASON_COPY,
        "migration-reason-private-numbers" => keys::MIGRATE_REASON_PRIVATE_NUMBERS,
        "migration-reason-remap-reference"
        | "migration-reason-password-realm"
        | "preset-wireguard-regenerate" => keys::MIGRATE_REASON_REMAP,
        "migration-reason-hardware-led"
        | "migration-reason-hardware-entware"
        | "migration-reason-hardware-button"
        | "migration-reason-hardware-usb"
        | "migration-reason-hardware-radio"
        | "migration-reason-hardware-interface"
        | "migration-reason-hardware-telephony"
        | "migration-reason-hardware-printer"
        | "migration-reason-bound-mws-member" => keys::MIGRATE_REASON_SKIP_HARDWARE,
        "migration-reason-diagnostic-capture" => keys::MIGRATE_REASON_SKIP_DIAGNOSTICS,
        "migration-reason-identity-ndns"
        | "migration-reason-identity-cloud"
        | "migration-reason-identity-certificate"
        | "migration-reason-identity-mws"
        | "migration-reason-preflight-agreement"
        | "migration-reason-kernel-tunable"
        | "migration-reason-identity-mac" => keys::MIGRATE_REASON_SKIP_IDENTITY,
        "migration-reason-source-action" => keys::MIGRATE_REASON_SKIP_ACTION,
        "migration-reason-install-component"
        | "migration-reason-scalar-conflict"
        | "migration-reason-management-reconnect"
        | "migration-reason-review-required"
        | "preset-needs-input" => keys::MIGRATE_REASON_NEEDS_INPUT,
        "migration-reason-operator-prune" | "preset-mirror-remove" => keys::MIGRATE_REASON_PRUNE,
        "migration-reason-hardware-on-target" => keys::MIGRATE_REASON_HARDWARE_ON_TARGET,
        "migration-reason-hardware-on-target-by-name" => {
            keys::MIGRATE_REASON_HARDWARE_ON_TARGET_BY_NAME
        }
        "migration-reason-hardware-missing-on-target" => keys::MIGRATE_REASON_HARDWARE_MISSING,
        "migration-reason-operator-included" => keys::MIGRATE_REASON_INCLUDED,
        "migration-reason-wifi-password-held" => keys::MIGRATE_REASON_WIFI_PASSWORD_HELD,
        "migration-reason-ntce-profile-held" => keys::MIGRATE_REASON_NTCE_PROFILE_HELD,
        "migration-reason-keyword-profile-held" => keys::MIGRATE_REASON_KEYWORD_PROFILE_HELD,
        "migration-reason-volume-path" => keys::MIGRATE_REASON_VOLUME_PATH,
        "migration-reason-nvox-line-held" => keys::MIGRATE_REASON_NVOX_LINE_HELD,
        "migration-reason-nvox-filter-held" => keys::MIGRATE_REASON_NVOX_FILTER_HELD,
        "migration-reason-tunnel-held" => keys::MIGRATE_REASON_TUNNEL_HELD,
        "migration-reason-uplink-held" => keys::MIGRATE_REASON_UPLINK_HELD,
        "migration-reason-tracking-held" => keys::MIGRATE_REASON_TRACKING_HELD,
        _ => keys::MIGRATE_REASON_UNSUPPORTED,
    };
    tr(locale, key, None)
}

/// Resolves an evidence key to its text; an unknown key reads as itself.
fn localized_evidence(key: &str, locale: Locale) -> String {
    let message = match key {
        "migration-evidence-matches" => keys::MIGRATE_EVIDENCE_MATCHES,
        "migration-evidence-differs" => keys::MIGRATE_EVIDENCE_DIFFERS,
        "migration-evidence-target-lacks" => keys::MIGRATE_EVIDENCE_TARGET_LACKS,
        "migration-evidence-not-asked" => keys::MIGRATE_EVIDENCE_NOT_ASKED,
        _ => return key.to_owned(),
    };
    tr(locale, message, None)
}

/// Stable serialization name for a disposition.
const fn disposition_name(disposition: Disposition) -> &'static str {
    match disposition {
        Disposition::Copy => "copy",
        Disposition::Remap => "remap",
        Disposition::SkipHardware => "skip-hardware",
        Disposition::SkipIdentity => "skip-identity",
        Disposition::NeedsInput => "needs-input",
        Disposition::Unsupported => "unsupported",
        Disposition::Conflict => "conflict",
    }
}
