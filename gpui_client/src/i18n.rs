//! Small locale table for the workbench.
//!
//! English is the complete table. Afrikaans and Zulu override shared surfaces
//! and fall back to English for GPUI-only operational labels.

use serde::{Deserialize, Serialize};

/// Interface locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Locale {
    /// English.
    #[default]
    En,
    /// Afrikaans.
    Af,
    /// isiZulu.
    Zu,
}

impl Locale {
    /// Cycles to the next locale.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::En => Self::Af,
            Self::Af => Self::Zu,
            Self::Zu => Self::En,
        }
    }

    /// Uppercase locale code for the toggle.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::Af => "AF",
            Self::Zu => "ZU",
        }
    }
}

mod catalog;
use catalog::EN;

use crate::i18n_locales::{AF, ZU};

mod lookup;
pub use lookup::tr;

#[cfg(test)]
#[path = "i18n_tests.rs"]
mod tests;
