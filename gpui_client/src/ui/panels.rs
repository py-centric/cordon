//! Monitoring, job, snapshot, and image panels.

use gpui::{AnyElement, colors::Colors, Context, div, prelude::*, px, rgb};
use serde_json::Value;

use super::components::{chip, row, status_dot};
use super::{CordonApp, PanelTab};

pub(super) fn panel(
    app: &mut CordonApp,
    colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let tabs = PanelTab::ALL.into_iter().enumerate().map(|(index, tab)| {
        let active = app.tab == tab;
        chip(("tab", index), tab.label(), active).on_click(cx.listener(
            move |app, _, _, cx| {
                app.tab = tab;
                match tab {
                    PanelTab::Doctor => app.load_doctor(cx),
                    PanelTab::Events => app.load_events(cx),
                    _ => {}
                }
                cx.notify();
            },
        ))
    });
    div()
        .id("monitor-panel")
        .w(px(430.))
        .flex()
        .flex_col()
        .gap_2()
        .overflow_y_scroll()
        .child(div().text_lg().child("Monitor"))
        .child(div().flex().flex_wrap().gap_1().children(tabs))
        .child(content(app, colors, cx))
}

fn content(
    app: &mut CordonApp,
    colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    match app.tab {
        PanelTab::Plan => plan(app, colors),
        PanelTab::Status => status(app, colors),
        PanelTab::Logs => logs(app, colors),
        PanelTab::Doctor => doctor(app, colors),
        PanelTab::Events => events(app, colors),
        PanelTab::Snapshots => snapshots(app, colors, cx),
        PanelTab::Images => images(app, colors, cx),
        PanelTab::Metrics => metrics(app, colors),
        PanelTab::Templates => templates(app, colors, cx),
    }
}

fn plan(app: &CordonApp, colors: &Colors) -> AnyElement {
    let Some(plan) = &app.plan else {
        return message("Compile a sandbox to inspect its launch plan.", colors);
    };
    let profile = plan.get("profile_name").and_then(Value::as_str).unwrap_or("-");
    let gates = plan
        .get("gates_applied")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let vm = plan.get("microvm");
    let mut rows = vec![
        row("Profile", profile, colors).into_any_element(),
        row("Gates", gates.len().to_string(), colors).into_any_element(),
    ];
    if let Some(vm) = vm {
        for key in ["backend", "disk_mode", "vcpus", "memory_mib"] {
            if let Some(value) = vm.get(key) {
                rows.push(
                    row(
                        key,
                        value
                            .as_str()
                            .map_or_else(|| value.to_string(), ToOwned::to_owned),
                        colors,
                    )
                    .into_any_element(),
                );
            }
        }
    }
    for gate in gates {
        if let Some(gate) = gate.as_str() {
            rows.push(
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .child(gate.to_owned())
                    .into_any_element(),
            );
        }
    }
    div().flex().flex_col().gap_1().children(rows).into_any_element()
}

fn status(app: &CordonApp, colors: &Colors) -> AnyElement {
    let mut rows = Vec::new();
    if let Some(job) = &app.job {
        rows.push(row("Job", job.job_id.clone(), colors).into_any_element());
        rows.push(row("Sandbox", job.sandbox_id.clone(), colors).into_any_element());
        rows.push(row("Job status", job.status.label(), colors).into_any_element());
        rows.push(row("PID", job.pid.map(|p| p.to_string()).unwrap_or_default(), colors).into_any_element());
        rows.push(row("Exit", job.exit_code.map(|c| c.to_string()).unwrap_or_default(), colors).into_any_element());
        rows.push(row("Started", job.started_at.clone(), colors).into_any_element());
        rows.push(row("Ended", job.ended_at.clone().unwrap_or_default(), colors).into_any_element());
        rows.push(row("Command", job.command.join(" "), colors).into_any_element());
    } else {
        rows.push(message("No job has run for this sandbox.", colors));
    }
    if let Some(record) = app
        .selected_id
        .as_ref()
        .and_then(|id| app.sandboxes.iter().find(|record| &record.id == id))
    {
        rows.push(row("Sandbox status", record.status.label(), colors).into_any_element());
        rows.push(row("Created", record.created_at.clone(), colors).into_any_element());
        rows.push(row("Updated", record.updated_at.clone(), colors).into_any_element());
        if let Some(error) = &record.last_error {
            rows.push(div().text_xs().text_color(rgb(0xf85149)).child(error.clone()).into_any_element());
        }
    }
    div().flex().flex_col().gap_1().children(rows).into_any_element()
}

fn logs(app: &CordonApp, colors: &Colors) -> AnyElement {
    if app.logs.is_empty() {
        return message("No log lines for the selected sandbox.", colors);
    }
    div()
        .flex()
        .flex_col()
        .gap_1()
        .text_xs()
        .children(
            app.logs
                .iter()
                .map(|line| div().child(line.clone()).into_any_element()),
        )
        .into_any_element()
}

fn doctor(app: &CordonApp, colors: &Colors) -> AnyElement {
    let Some(doctor) = &app.doctor else {
        return message("Run Doctor to inspect host gates.", colors);
    };
    let checks = doctor
        .get("checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if checks.is_empty() {
        return message(&doctor.to_string(), colors);
    }
    let rows = checks.into_iter().map(|check| {
        let passed = check.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let name = check.get("name").and_then(Value::as_str).unwrap_or("-");
        let detail = check.get("detail").and_then(Value::as_str).unwrap_or("");
        div()
            .flex()
            .gap_2()
            .items_start()
            .child(status_dot(passed))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(div().text_sm().child(name.to_owned()))
                    .child(div().text_xs().text_color(colors.disabled).child(detail.to_owned())),
            )
            .into_any_element()
    });
    div().flex().flex_col().gap_2().children(rows).into_any_element()
}

fn events(app: &CordonApp, colors: &Colors) -> AnyElement {
    if app.events.is_empty() {
        return message("No audit events loaded.", colors);
    }
    let rows = app.events.iter().rev().take(80).map(|event| {
        let severity = event.get("severity").and_then(Value::as_str).unwrap_or("-");
        let verdict = event.get("verdict").and_then(Value::as_str).unwrap_or("-");
        let profile = event.get("profile").and_then(Value::as_str).unwrap_or("-");
        let subject = event.get("subject").and_then(Value::as_str).unwrap_or("-");
        let timestamp = event.get("timestamp").and_then(Value::as_str).unwrap_or("-");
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
    div().flex().flex_col().gap_1().children(rows).into_any_element()
}

fn snapshots(
    app: &mut CordonApp,
    colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if app.snapshots.is_empty() {
        return message("No named snapshots found.", colors);
    }
    let rows = app.snapshots.iter().cloned().enumerate().map(|(index, snapshot)| {
        let name = snapshot.name.clone();
        let restore = name.clone();
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded_md()
            .bg(colors.background)
            .child(div().text_sm().child(name.clone()))
            .child(
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .child(format!(
                        "{} state / {} memory",
                        snapshot.vm_state_bytes, snapshot.memory_bytes
                    )),
            )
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
                        chip(("restore", index), "Restore", false).on_click(cx.listener(
                            move |app, _, _, cx| {
                                app.apply_snapshot(&restore);
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        chip(("delete-snapshot", index), "Delete", false).on_click(
                            cx.listener(move |app, _, _, cx| {
                                app.delete_snapshot(name.clone());
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .into_any_element()
    });
    div().flex().flex_col().gap_1().children(rows).into_any_element()
}

fn images(
    app: &mut CordonApp,
    colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if app.images.is_empty() {
        return message("No kernel or rootfs images found in allowlisted roots.", colors);
    }
    let rows = app.images.iter().cloned().enumerate().map(|(index, image)| {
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
                chip(("use-image", index), "Use", false).on_click(cx.listener(
                    move |app, _, _, cx| {
                        app.apply_image(&selected);
                        cx.notify();
                    },
                )),
            )
            .into_any_element()
    });
    div().flex().flex_col().gap_1().children(rows).into_any_element()
}
fn templates(
    app: &mut CordonApp,
    colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if app.templates.is_empty() {
        return message("No reproducible templates loaded.", colors);
    }
    let rows = app.templates.iter().cloned().enumerate().map(|(index, template)| {
        let applied = template.clone();
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded_md()
            .bg(colors.background)
            .child(div().text_sm().child(template.slug.clone()))
            .child(
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .child(format!("{} -> {}", template.base_profile, template.default_filename)),
            )
            .child(div().text_xs().child(template.summary.clone()))
            .child(
                chip(("use-template", index), "Use", false).on_click(cx.listener(
                    move |app, _, _, cx| {
                        app.apply_template(&applied);
                        cx.notify();
                    },
                )),
            )
            .into_any_element()
    });
    div().flex().flex_col().gap_1().children(rows).into_any_element()
}

fn metrics(app: &CordonApp, colors: &Colors) -> AnyElement {
    let metrics = app.metrics.unwrap_or_default();
    let rows = vec![
        row("Profiles", metrics.profiles_total.to_string(), colors).into_any_element(),
        row("Buffered events", metrics.audit_events_buffered.to_string(), colors).into_any_element(),
        row("Blocked events", metrics.audit_events_blocked.to_string(), colors).into_any_element(),
        row("Running jobs", metrics.jobs_running.to_string(), colors).into_any_element(),
        row(
            "Health",
            app.health
                .as_ref()
                .and_then(|value| value.get("status"))
                .and_then(Value::as_str)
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
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            colors,
        )
        .into_any_element(),
    ];
    div().flex().flex_col().gap_1().children(rows).into_any_element()
}

fn message(text: &str, colors: &Colors) -> AnyElement {
    div()
        .text_sm()
        .text_color(colors.disabled)
        .child(text.to_owned())
        .into_any_element()
}
