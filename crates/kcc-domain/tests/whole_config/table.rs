//! Rows of the value-free text tables: `#` comments, fields separated by ` | `.

/// The rows of `text` with exactly `width` fields each, trimmed.
///
/// # Errors
///
/// A row with another number of fields, named by its line number.
pub(crate) fn rows(text: &'static str, width: usize) -> Result<Vec<Vec<&'static str>>, String> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split(" |").map(str::trim).collect();
        if fields.len() != width {
            return Err(format!(
                "table line {}: {} fields, expected {width}",
                index.saturating_add(1),
                fields.len()
            ));
        }
        found.push(fields);
    }
    Ok(found)
}
