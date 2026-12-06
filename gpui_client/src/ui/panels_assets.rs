//! Audit stream, snapshot, and image panels.

use gpui::{AnyElement, Context, Window, div, prelude::*};
use serde_json::Value;

use super::CordonApp;
use super::Field;
use super::components::{button, chip};
use super::panels::{filter_row, message};

pub(super) fn events(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let filter = filter_row(app, Field::EventSearch, colors, window, cx);
    let severities = ["ALL", "INFO", "WARNING", "CRITICAL"];
    let severity_chips = severities.into_iter().enumerate().map(|(index, severity)| {
        let active = app.event_severity.as_deref() == (severity != "ALL").then_some(severity);
        chip(("event-severity", index), severity, active, colors).on_click(cx.listener(
            move |app, _, _, cx| {
                app.event_severity = (severity != "ALL").then(|| severity.to_owned());
                cx.notify();
            },
        ))
    });
    let verdicts = ["ALL", "ALLOW", "BLOCK", "AUDIT"];
    let verdict_chips = verdicts.into_iter().enumerate().map(|(index, verdict)| {
        let active = app.event_verdict.as_deref() == (verdict != "ALL").then_some(verdict);
        chip(("event-verdict", index), verdict, active, colors).on_click(cx.listener(
            move |app, _, _, cx| {
                app.event_verdict = (verdict != "ALL").then(|| verdict.to_owned());
                cx.notify();
            },
        ))
    });
    let copy = button(
        "copy-events",
        app.t("events.copy"),
        false,
        !app.events.is_empty(),
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(app.events_jsonl()));
        app.status = app.t("events.copied").to_owned();
        cx.notify();
    }));
    let events = app.filtered_events();
    let rows = events.iter().take(200).enumerate().map(|(index, event)| {
        let key = event
            .get("event_id")
            .and_then(Value::as_str)
            .map_or_else(|| index.to_string(), str::to_owned);
        let expanded = app.operations.expanded_events.contains(&key);
        let details = serde_json::to_string_pretty(event).unwrap_or_default();
        let severity = event.get("severity").and_then(Value::as_str).unwrap_or("-");
        let verdict = event.get("verdict").and_then(Value::as_str).unwrap_or("-");
        let profile = event.get("profile").and_then(Value::as_str).unwrap_or("-");
        let subject = event.get("subject").and_then(Value::as_str).unwrap_or("-");
        let timestamp = event
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("-");
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_1()
            .rounded_md()
            .bg(colors.background)
            .child(
                div()
                    .flex()
                    .justify_between()
                    .text_xs()
                    .child(format!("{severity} / {verdict} / {profile}"))
                    .child(timestamp.to_owned()),
            )
            .child(div().text_sm().child(subject.to_owned()))
            .child(
                chip(
                    ("event-details", index),
                    app.t("events.details"),
                    expanded,
                    colors,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if !app.operations.expanded_events.remove(&key) {
                        app.operations.expanded_events.insert(key.clone());
                    }
                    cx.notify();
                })),
            )
            .when(expanded, |this| this.child(div().text_xs().child(details)))
            .into_any_element()
    });
    let body = if events.is_empty() {
        message(app.t("empty.events"), colors)
    } else {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .children(rows)
            .into_any_element()
    };
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(filter)
        .child(div().text_xs().child(match &app.operations.event_scope {
            super::operations::EventScope::Global => app.t("events.global").to_owned(),
            super::operations::EventScope::Sandbox(id) => {
                format!("{}: {id}", app.t("events.selected"))
            }
        }))
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap_1()
                .child(
                    chip("events-global", app.t("events.global"), false, colors).on_click(
                        cx.listener(|app, _, _, cx| {
                            app.set_event_scope(false, cx);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    chip("events-selected", app.t("events.selected"), false, colors).on_click(
                        cx.listener(|app, _, _, cx| {
                            app.set_event_scope(true, cx);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    chip(
                        "events-pause",
                        app.t(if app.operations.events_paused {
                            "monitor.resume"
                        } else {
                            "monitor.pause"
                        }),
                        app.operations.events_paused,
                        colors,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.operations.events_paused = !app.operations.events_paused;
                        cx.notify();
                    })),
                ),
        )
        .child(div().flex().flex_wrap().gap_1().children(severity_chips))
        .child(div().flex().flex_wrap().gap_1().children(verdict_chips))
        .child(div().flex().justify_between().child(copy))
        .child(body)
        .into_any_element()
}

pub(super) fn snapshots(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let name_input = filter_row(app, Field::SnapshotName, colors, window, cx);
    let rows = app
        .snapshots
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, snapshot)| {
            let name = snapshot.name.clone();
            let restore = name.clone();
            let restore_run = name.clone();
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_md()
                .bg(colors.background)
                .child(div().text_sm().child(name.clone()))
                .child(div().text_xs().text_color(colors.disabled).child(format!(
                    "{} state / {} memory",
                    snapshot.vm_state_bytes, snapshot.memory_bytes
                )))
                .child(
                    div()
                        .text_xs()
                        .text_color(colors.disabled)
                        .child(snapshot.directory.clone()),
                )
                .when_some(snapshot.modified_at.clone(), |this, modified| {
                    this.child(div().text_xs().text_color(colors.disabled).child(modified))
                })
                .child(
                    div()
                        .flex()
                        .gap_1()
                        .child(
                            chip(("restore", index), app.t("toolbar.restore"), false, colors)
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.apply_snapshot(&restore);
                                    cx.notify();
                                })),
                        )
                        .child(
                            chip(
                                ("restore-run", index),
                                app.t("toolbar.restore_run"),
                                true,
                                colors,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.request_restore(restore_run.clone());
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            chip(
                                ("delete-snapshot", index),
                                app.t("toolbar.delete"),
                                false,
                                colors,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.delete_snapshot(name.clone());
                                    cx.notify();
                                },
                            )),
                        ),
                )
                .into_any_element()
        })
        .collect::<Vec<_>>();
    let progress = app.snapshot_job.as_ref().map(|job| {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded_md()
            .border_1()
            .border_color(colors.border)
            .bg(colors.container)
            .child(
                div()
                    .text_sm()
                    .child(app.t("snapshots.progress").replace("{}", &job.job_id)),
            )
            .child(div().text_xs().text_color(colors.disabled).child(format!(
                        "{} | exit {}",
                        job.status.label(),
                        job.exit_code
                            .map_or_else(|| "-".to_owned(), |code| code.to_string())
                    )))
            .into_any_element()
    });
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_sm().child(app.t("snapshots.output_name")))
        .child(name_input)
        .child(
            button(
                "create-named-snapshot",
                app.t("toolbar.snapshot"),
                true,
                !app.busy && !app.dirty(),
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.create_snapshot(cx);
                cx.notify();
            })),
        )
        .when_some(progress, |this, progress| this.child(progress))
        .when(app.snapshots.is_empty(), |this| {
            this.child(message(app.t("empty.snapshots"), colors))
        })
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .children(rows)
                .into_any_element(),
        )
        .into_any_element()
}

pub(super) fn images(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if app.images.is_empty() {
        return message(app.t("empty.images"), colors);
    }
    let rows = app
        .images
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, image)| {
            let selected = image.clone();
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_md()
                .bg(colors.background)
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .child(div().text_sm().child(image.name.clone()))
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.disabled)
                                .child(format!("{} / {} bytes", image.kind, image.size_bytes)),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(colors.disabled)
                        .child(image.path.clone()),
                )
                .child(
                    chip(("use-image", index), app.t("toolbar.use"), false, colors).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.apply_image(&selected);
                            cx.notify();
                        }),
                    ),
                )
                .into_any_element()
        });
    div()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
        .into_any_element()
}
