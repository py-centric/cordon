//! Locale lookup with English fallback.

use super::*;

/// Translates a key, falling back to English and then the key itself.
#[must_use]
pub fn tr(locale: Locale, key: &'static str) -> &'static str {
    let table = match locale {
        Locale::En => EN,
        Locale::Af => AF,
        Locale::Zu => ZU,
        Locale::Ve => VE,
        Locale::Es => ES,
    };
    lookup(table, key)
        .or_else(|| lookup(EN, key))
        .unwrap_or(key)
}

pub(crate) fn lookup(
    table: &'static [(&'static str, &'static str)],
    key: &str,
) -> Option<&'static str> {
    table
        .iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, value)| *value)
}
