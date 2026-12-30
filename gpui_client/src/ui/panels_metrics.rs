//! Metrics panel.

use gpui::{AnyElement, div, prelude::*};

use crate::theme::Palette;

use super::CordonApp;
use super::components::row;

pub(super) fn metrics(app: &CordonApp, colors: &Palette) -> AnyElement {
    let metrics = app.metrics.unwrap_or_default();
    let rows = vec![
        row("Profiles", metrics.profiles_total.to_string(), colors).into_any_element(),
        row(
            "Buffered events",
            metrics.audit_events_buffered.to_string(),
            colors,
        )
        .into_any_element(),
        row(
            "Blocked events",
            metrics.audit_events_blocked.to_string(),
            colors,
        )
        .into_any_element(),
        row("Running jobs", metrics.jobs_running.to_string(), colors).into_any_element(),
        row(
            "Health",
            app.health
                .as_ref()
                .and_then(|value| value.get("status"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            colors,
        )
        .into_any_element(),
        row(
            "Readiness",
            app.readiness
                .as_ref()
                .and_then(|value| value.get("status"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            colors,
        )
        .into_any_element(),
    ];
    div()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
        .into_any_element()
}
