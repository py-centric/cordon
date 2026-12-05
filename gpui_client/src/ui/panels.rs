//! Monitoring, job, snapshot, and image panels.

use gpui::{AnyElement, Context, Window, div, prelude::*, px};
use serde_json::Value;

use super::components::{chip, row, status_dot};
use super::{
    CordonApp, PanelTab, panels_assets, panels_catalog, panels_connection, panels_features,
};

pub(super) fn panel(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let tabs = PanelTab::ALL.into_iter().enumerate().map(|(index, tab)| {
        let active = app.tab == tab;
        chip(("tab", index), app.t(tab.key()), active, colors).on_click(cx.listener(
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
        .child(div().text_lg().child(app.t("monitor.title")))
        .child(div().flex().flex_wrap().gap_1().children(tabs))
        .child(content(app, colors, window, cx))
}

fn content(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    match app.tab {
        PanelTab::Plan => plan(app, colors),
        PanelTab::Status => status(app, colors),
        PanelTab::Logs => logs(app, colors),
        PanelTab::Doctor => doctor(app, colors),
        PanelTab::Events => panels_assets::events(app, colors),
        PanelTab::Snapshots => panels_assets::snapshots(app, colors, cx),
        PanelTab::Images => panels_assets::images(app, colors, cx),
        PanelTab::Metrics => panels_features::metrics(app, colors),
        PanelTab::Templates => panels_catalog::templates(app, colors, cx),
        PanelTab::Gates => panels_catalog::gates(app, colors),
        PanelTab::Simulator => panels_features::simulator(app, colors, window, cx),
        PanelTab::Profiles => panels_catalog::profiles(app, colors, cx),
        PanelTab::Connection => panels_connection::connection(app, colors, cx),
    }
}

fn plan(app: &CordonApp, colors: &crate::theme::Palette) -> AnyElement {
    let Some(plan) = &app.plan else {
        return message(app.t("empty.plan"), colors);
    };
    let profile = plan
        .get("profile_name")
        .and_then(Value::as_str)
        .unwrap_or("-");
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
    div()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
        .into_any_element()
}

fn status(app: &CordonApp, colors: &crate::theme::Palette) -> AnyElement {
    let mut rows = Vec::new();
    if let Some(job) = &app.job {
        rows.push(row("Job", job.job_id.clone(), colors).into_any_element());
        rows.push(row("Sandbox", job.sandbox_id.clone(), colors).into_any_element());
        rows.push(row("Job status", job.status.label(), colors).into_any_element());
        rows.push(
            row(
                "PID",
                job.pid.map(|p| p.to_string()).unwrap_or_default(),
                colors,
            )
            .into_any_element(),
        );
        rows.push(
            row(
                "Exit",
                job.exit_code.map(|c| c.to_string()).unwrap_or_default(),
                colors,
            )
            .into_any_element(),
        );
        rows.push(row("Started", job.started_at.clone(), colors).into_any_element());
        rows.push(
            row("Ended", job.ended_at.clone().unwrap_or_default(), colors).into_any_element(),
        );
        rows.push(row("Command", job.command.join(" "), colors).into_any_element());
    } else {
        rows.push(message(app.t("empty.job"), colors));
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
            rows.push(
                div()
                    .text_xs()
                    .text_color(colors.danger)
                    .child(error.clone())
                    .into_any_element(),
            );
        }
    }
    div()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
        .into_any_element()
}

fn logs(app: &CordonApp, colors: &crate::theme::Palette) -> AnyElement {
    if app.logs.is_empty() {
        return message(app.t("empty.logs"), colors);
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

fn doctor(app: &CordonApp, colors: &crate::theme::Palette) -> AnyElement {
    let Some(doctor) = &app.doctor else {
        return message(app.t("empty.doctor"), colors);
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
        let passed = check
            .get("passed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let name = check.get("name").and_then(Value::as_str).unwrap_or("-");
        let detail = check.get("detail").and_then(Value::as_str).unwrap_or("");
        div()
            .flex()
            .gap_2()
            .items_start()
            .child(status_dot(passed, colors))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(div().text_sm().child(name.to_owned()))
                    .child(
                        div()
                            .text_xs()
                            .text_color(colors.disabled)
                            .child(detail.to_owned()),
                    ),
            )
            .into_any_element()
    });
    div()
        .flex()
        .flex_col()
        .gap_2()
        .children(rows)
        .into_any_element()
}

pub(super) fn message(text: &str, colors: &crate::theme::Palette) -> AnyElement {
    div()
        .text_sm()
        .text_color(colors.disabled)
        .child(text.to_owned())
        .into_any_element()
}
