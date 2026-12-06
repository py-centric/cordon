//! Audit stream, snapshot, and image panels.

use gpui::{AnyElement, Context, Window, div, prelude::*};
use serde_json::Value;

use super::CordonApp;
use super::components::{button, chip};
use super::panels::{filter_row, message};
use super::{ConfirmAction, Field};

pub(super) fn events(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let filter = filter_row(app, Field::EventSearch, colors, window, cx);
    let severities = ["ALL", "INFO", "WARNING", "CRITICAL"];
    let severity_chips = severities.into_iter().enumerate().map(|(index, severity)| {
        let active = app
            .event_severity
            .as_deref()
            .is_none_or(|current| current == severity);
        chip(("event-severity", index), severity, active, colors).on_click(cx.listener(
            move |app, _, _, cx| {
                app.event_severity = (severity != "ALL").then(|| severity.to_owned());
                cx.notify();
            },
        ))
    });
    let verdicts = ["ALL", "ALLOW", "BLOCK", "AUDIT"];
    let verdict_chips = verdicts.into_iter().enumerate().map(|(index, verdict)| {
        let active = app
            .event_verdict
            .as_deref()
            .is_none_or(|current| current == verdict);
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
    let rows = events.iter().take(200).map(|event| {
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
        .child(div().flex().flex_wrap().gap_1().children(severity_chips))
        .child(div().flex().flex_wrap().gap_1().children(verdict_chips))
        .child(div().flex().justify_between().child(copy))
        .child(body)
        .into_any_element()
}

pub(super) fn jobs(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let filter = filter_row(app, Field::JobSearch, colors, window, cx);
    let running = chip(
        "jobs-running",
        app.t("jobs.running_only"),
        app.job_running_only,
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        app.job_running_only = !app.job_running_only;
        cx.notify();
    }));
    let jobs = app.filtered_jobs();
    let empty = jobs.is_empty();
    let rows = jobs.into_iter().take(200).map(|job| {
        let sandbox = app
            .sandboxes
            .iter()
            .find(|record| record.id == job.sandbox_id)
            .map_or_else(|| job.sandbox_id.clone(), |record| record.name.clone());
        let select_id = job.sandbox_id.clone();
        let status = job.status.label();
        let color = match status {
            "failed" => colors.danger,
            "stopped" => colors.warning,
            _ => colors.success,
        };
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
                    .child(div().text_sm().child(format!("{sandbox} / {}", job.job_id)))
                    .child(div().text_xs().text_color(color).child(status.to_owned())),
            )
            .child(div().text_xs().text_color(colors.disabled).child(format!(
                        "{} | exit {} | {}",
                        job.command.join(" "),
                        job.exit_code
                            .map_or_else(|| "-".to_owned(), |code| code.to_string()),
                        job.started_at
                    )))
            .child(
                chip(
                    ("job-select", rows_index(&job.job_id)),
                    app.t("jobs.select"),
                    false,
                    colors,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.request_select(select_id.clone(), cx);
                    cx.notify();
                })),
            )
            .into_any_element()
    });
    let body = if empty {
        message(app.t("empty.jobs"), colors)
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
        .child(running)
        .child(body)
        .into_any_element()
}

fn rows_index(id: &str) -> usize {
    id.bytes().fold(0_usize, |acc, byte| {
        acc.wrapping_mul(31).wrapping_add(usize::from(byte))
    })
}

pub(super) fn snapshots(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if app.snapshots.is_empty() {
        return message(app.t("empty.snapshots"), colors);
    }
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
                                    app.confirm =
                                        Some(ConfirmAction::RestoreSnapshot(restore_run.clone()));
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
        .when_some(progress, |this, progress| this.child(progress))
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
