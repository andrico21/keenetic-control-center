//! A monitoring series drawn as an inline SVG line, with the numbers it spans in words for
//! those who do not see the picture.
//!
//! The geometry is whole numbers: a point of the series is placed by its position among the
//! samples that hold a value and by its value between the lowest and the highest of them. The
//! line is bounded by the series itself (`kcc_domain::series::MAX_POINTS`), never by a count
//! the router chose.

use fluent_bundle::FluentArgs;
use kcc_domain::series::Series;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

/// The width of the drawing, in drawing units.
const WIDTH: i128 = 600;

/// The height of the drawing, in drawing units.
const HEIGHT: i128 = 160;

/// Where a single sample, or a flat series, sits across the drawing.
const MIDDLE_X: i128 = 300;

/// Where a flat series sits up the drawing.
const MIDDLE_Y: i128 = 80;

/// One series ready to render.
#[derive(Debug, Clone)]
pub(crate) struct SeriesChart {
    /// The accessible name: what the chart shows, how many samples and their range.
    label: String,
    /// The `points` attribute of the line.
    points: String,
    /// The visible caption: the range of the samples.
    caption: String,
    /// The note that older samples were left out, when some were.
    cut: Option<String>,
}

impl SeriesChart {
    /// The chart of `series` titled `title`; `None` when no sample holds a value.
    pub(crate) fn of(series: &Series, title: &str, locale: Locale) -> Option<Self> {
        let values: Vec<i64> = series
            .points
            .iter()
            .filter_map(|point| point.value)
            .collect();
        let low = *values.iter().min()?;
        let high = *values.iter().max()?;
        let span = i128::from(high).saturating_sub(i128::from(low));
        let last = i128::try_from(values.len().saturating_sub(1)).unwrap_or_default();
        let points = values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let at = i128::try_from(index).unwrap_or_default();
                let x = WIDTH
                    .saturating_mul(at)
                    .checked_div(last)
                    .unwrap_or(MIDDLE_X);
                let rise = i128::from(*value)
                    .saturating_sub(i128::from(low))
                    .saturating_mul(HEIGHT)
                    .checked_div(span)
                    .unwrap_or(MIDDLE_Y);
                format!("{x},{}", HEIGHT.saturating_sub(rise))
            })
            .collect::<Vec<_>>()
            .join(" ");
        let mut args = FluentArgs::new();
        args.set("name", title);
        args.set("count", values.len());
        args.set("min", low);
        args.set("max", high);
        let readable = series.total.saturating_sub(series.skipped);
        let cut = (series.points.len() < readable).then(|| {
            let mut counts = FluentArgs::new();
            counts.set("current", series.points.len());
            counts.set("total", series.total);
            tr(locale, keys::WEB_MONITOR_CHART_CUT, Some(&counts))
        });
        Some(Self {
            label: tr(locale, keys::WEB_MONITOR_CHART_LABEL, Some(&args)),
            points,
            caption: tr(locale, keys::WEB_MONITOR_CHART_RANGE, Some(&args)),
            cut,
        })
    }

    /// The accessible name.
    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    /// The `points` attribute of the line.
    pub(crate) fn points(&self) -> &str {
        &self.points
    }

    /// The visible caption.
    pub(crate) fn caption(&self) -> &str {
        &self.caption
    }

    /// The note that older samples were left out.
    pub(crate) fn cut(&self) -> Option<&str> {
        self.cut.as_deref()
    }
}
