//! Event-panel helpers used by the audit-stream panel.

use gpui::{AnyElement, Context, prelude::*};
use serde_json::Value;

use super::CordonApp;
use super::components::chip;

/// Labels an audit event row based on the details it carries.
pub(super) fn activity_label(event: &Value) -> String {
    let details = event.get("details");
    if details.and_then(|value| value.get("rule")).is_some() {
        "URL simulation".to_owned()
    } else if details.and_then(|value| value.get("command")).is_some() {
        "Launch preview".to_owned()
    } else if details.and_then(|value| value.get("engine")).is_some() {
        "Service started".to_owned()
    } else {
        format!(
            "{} event",
            event
                .get("plane")
                .and_then(Value::as_str)
                .unwrap_or("service")
        )
    }
}

/// Builds the event-severity filter chips for the events panel.
pub(super) fn event_severity_chips(
    app: &CordonApp,
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> Vec<AnyElement> {
    let severities = ["ALL", "INFO", "WARNING", "CRITICAL"];
    severities
        .into_iter()
        .enumerate()
        .map(|(index, severity)| {
            let active = app.event_severity.as_deref() == (severity != "ALL").then_some(severity);
            chip(("event-severity", index), severity, active, colors)
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.event_severity = (severity != "ALL").then(|| severity.to_owned());
                    cx.notify();
                }))
                .into_any_element()
        })
        .collect()
}

/// Builds the event-verdict filter chips for the events panel.
pub(super) fn event_verdict_chips(
    app: &CordonApp,
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> Vec<AnyElement> {
    let verdicts = ["ALL", "ALLOW", "BLOCK", "AUDIT"];
    verdicts
        .into_iter()
        .enumerate()
        .map(|(index, verdict)| {
            let active = app.event_verdict.as_deref() == (verdict != "ALL").then_some(verdict);
            chip(("event-verdict", index), verdict, active, colors)
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.event_verdict = (verdict != "ALL").then(|| verdict.to_owned());
                    cx.notify();
                }))
                .into_any_element()
        })
        .collect()
}
