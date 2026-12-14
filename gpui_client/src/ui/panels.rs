//! Monitoring, job, snapshot, and image panels.

use gpui::{AnyElement, Context, Window, div, prelude::*};
use serde_json::Value;

use super::components::{button, chip, row, status_dot};
use super::{
    CordonApp, PanelTab, panels_assets, panels_builder, panels_catalog, panels_connection,
    panels_features, panels_metrics, panels_policy, panels_settings,
};

pub(super) fn panel(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let tabs = PanelTab::OPERATOR_CONSOLE
        .into_iter()
        .chain(
            PanelTab::ALL
                .into_iter()
                .filter(|tab| !PanelTab::OPERATOR_CONSOLE.contains(tab)),
        )
        .enumerate()
        .map(|(index, tab)| {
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
        .size_full()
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
        PanelTab::Logs => logs(app, colors, window, cx),
        PanelTab::Doctor => doctor(app, colors),
        PanelTab::Events => panels_assets::events(app, colors, window, cx),
        PanelTab::Snapshots => panels_assets::snapshots(app, colors, window, cx),
        PanelTab::Images => panels_assets::images(app, colors, cx),
        PanelTab::Metrics => panels_metrics::metrics(app, colors),
        PanelTab::Templates => panels_catalog::templates(app, colors, cx),
        PanelTab::Gates => panels_catalog::gates(app, colors),
        PanelTab::Simulator => panels_features::simulator(app, colors, window, cx),
        PanelTab::Profiles => panels_catalog::profiles(app, colors, cx),
        PanelTab::Connection => panels_connection::connection(app, colors, window, cx),
        PanelTab::Jobs => super::panels_jobs::jobs(app, colors, window, cx),
        PanelTab::Policy => panels_policy::policy(app, colors, cx),
        PanelTab::About => panels_policy::about(app, colors, cx),
        PanelTab::Builder => panels_builder::builder(app, colors, window, cx),
        PanelTab::Settings => panels_settings::settings(app, colors, cx),
    }
}

fn plan(app: &CordonApp, colors: &crate::theme::Palette) -> AnyElement {
    if let Some(error) = &app.operations.plan_error {
        return error_message(
            &format!("Launch preview unavailable. {error} No command was run."),
            colors,
        );
    }
    let Some(plan) = &app.plan else {
        return message(
            "No preview yet. Compile a sandbox or Cordonfile to inspect its launch plan. No command will run.",
            colors,
        );
    };
    let Some(profile) = plan.get("profile_name").and_then(Value::as_str) else {
        return error_message(
            "Launch preview unavailable. Cordon returned a plan without a profile. No command was run.",
            colors,
        );
    };
    let gates = plan
        .get("gates_applied")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let masked = plan
        .get("masked_binaries")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let vm = plan.get("microvm");
    let mut rows = vec![
        row("Profile", super::state::profile_label(profile), colors).into_any_element(),
        row(
            "Workspace",
            plan.get("canonical_workspace")
                .and_then(Value::as_str)
                .unwrap_or("Unavailable"),
            colors,
        )
        .into_any_element(),
        row(
            "File access",
            super::state::filesystem_label(plan.get("filesystem_mode").and_then(Value::as_str)),
            colors,
        )
        .into_any_element(),
        row(
            "Network",
            super::state::network_label(plan.get("network_mode").and_then(Value::as_str)),
            colors,
        )
        .into_any_element(),
        row("Masked programs", masked.to_string(), colors).into_any_element(),
        row("Isolation gates", gates.len().to_string(), colors).into_any_element(),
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
    let source = if app.plan_is_preview {
        "Unsaved Cordonfile input was compiled for inspection."
    } else {
        "The selected saved sandbox was compiled for inspection."
    };
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child("Launch preview"))
        .child(message(source, colors))
        .children(rows)
        .child(message(
            "Preview only. No command was run and no host protection was verified. Review the plan before running it in your terminal.",
            colors,
        ))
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

fn logs(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let lines = app.filtered_logs();
    let filter = filter_row(app, super::Field::LogSearch, colors, window, cx);
    let copy = button(
        "copy-logs",
        app.t("logs.copy"),
        false,
        !lines.is_empty(),
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(app.logs_text()));
        app.status = app.t("logs.copied").to_owned();
        cx.notify();
    }));
    let body = if lines.is_empty() {
        message(app.t("empty.logs"), colors)
    } else {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .text_xs()
            .children(
                lines
                    .iter()
                    .map(|line| div().child(line.clone()).into_any_element()),
            )
            .into_any_element()
    };
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(filter)
        .child(
            chip(
                "logs-pause",
                app.t(if app.operations.logs_paused {
                    "monitor.resume"
                } else {
                    "monitor.pause"
                }),
                app.operations.logs_paused,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.operations.logs_paused = !app.operations.logs_paused;
                cx.notify();
            })),
        )
        .child(div().flex().justify_between().child(copy))
        .child(body)
        .into_any_element()
}

pub(super) fn filter_row(
    app: &mut CordonApp,
    field: super::Field,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let active = app.active_field == field;
    let fallback = app.text(field);
    div()
        .id(("filter", field as usize))
        .p_2()
        .rounded_md()
        .bg(if active {
            colors.selected
        } else {
            colors.container
        })
        .cursor_pointer()
        .child(super::editor_view::editor_value(
            app, field, window, colors, &fallback, cx,
        ))
        .role(gpui::Role::TextInput)
        .aria_label(app.t(field.label_key()))
        .on_click(cx.listener(move |app, _, window, cx| {
            app.click_field(field, window, cx);
        }))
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

pub(super) fn error_message(text: &str, colors: &crate::theme::Palette) -> AnyElement {
    div()
        .id("resource-error")
        .role(gpui::Role::Alert)
        .text_sm()
        .text_color(colors.danger)
        .child(text.to_owned())
        .into_any_element()
}
