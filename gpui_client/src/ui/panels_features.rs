//! Gates, L7 simulator, templates, and metrics panels.

use gpui::{AnyElement, Context, Role, Window, div, prelude::*, px};

use crate::theme::Palette;

use super::components::{button, chip, row};
use super::panels::message;
use super::{CordonApp, Field, SimulatorPreset};

pub(super) fn simulator(
    app: &mut CordonApp,
    colors: &Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let presets = [
        SimulatorPreset::AllowLlm,
        SimulatorPreset::BlockDoh,
        SimulatorPreset::BlockPyPi,
        SimulatorPreset::BlockSecret,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, preset)| {
        chip(
            ("sim-preset", index),
            app.t(preset.label_key()),
            false,
            colors,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.apply_preset(preset);
            cx.notify();
        }))
    })
    .collect::<Vec<_>>();
    let mut children = vec![
        div().text_lg().child(app.t("sim.title")).into_any_element(),
        sim_field(app, Field::SimProfile, colors, window, cx),
        sim_options(app, Field::SimProfile, colors, cx),
        sim_field(app, Field::SimUrl, colors, window, cx),
        sim_field(app, Field::SimMethod, colors, window, cx),
        sim_options(app, Field::SimMethod, colors, cx),
        sim_field(app, Field::SimBody, colors, window, cx),
        div()
            .flex()
            .flex_wrap()
            .gap_1()
            .children(presets)
            .into_any_element(),
        div()
            .child(
                button("sim-evaluate", app.t("sim.evaluate"), true, true, colors).on_click(
                    cx.listener(|app, _, _, cx| {
                        app.evaluate_l7(cx);
                        cx.notify();
                    }),
                ),
            )
            .into_any_element(),
    ];
    if let Some(decision) = &app.decision {
        children.push(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_md()
                .border_1()
                .border_color(colors.border)
                .bg(colors.background)
                .child(row(app.t("sim.verdict"), decision.verdict.clone(), colors))
                .child(row(app.t("sim.url"), decision.url.clone(), colors))
                .child(row(app.t("sim.method"), decision.method.clone(), colors))
                .child(row(
                    app.t("sim.status_code"),
                    decision.status_code.to_string(),
                    colors,
                ))
                .child(row(app.t("sim.reason"), decision.reason.clone(), colors))
                .child(row(
                    app.t("sim.rule"),
                    decision.matched_rule.clone(),
                    colors,
                ))
                .child(row(
                    app.t("sim.latency"),
                    decision.evaluation_latency_us.to_string(),
                    colors,
                ))
                .when_some(decision.secret_fingerprint.clone(), |this, fingerprint| {
                    this.child(row("Secret fingerprint", fingerprint, colors))
                })
                .into_any_element(),
        );
    } else {
        children.push(message(app.t("sim.empty"), colors));
    }
    div()
        .flex()
        .flex_col()
        .gap_2()
        .children(children)
        .into_any_element()
}

fn sim_field(
    app: &mut CordonApp,
    field: Field,
    colors: &Palette,
    _window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let active = app.active_field == field;
    let text = if active {
        app.active_editor().display_text()
    } else {
        app.text(field)
    };
    let value = if text.is_empty() {
        app.t("form.empty").to_owned()
    } else {
        text
    };
    let aria = format!("{}: {}", app.t(field.label_key()), value);
    div()
        .id(("sim-field", field as usize))
        .role(Role::Button)
        .aria_label(aria)
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded_md()
        .border_1()
        .border_color(colors.border)
        .bg(if active {
            colors.selected
        } else {
            colors.background
        })
        .cursor_pointer()
        .child(
            div()
                .text_xs()
                .text_color(colors.disabled)
                .child(app.t(field.label_key())),
        )
        .child(
            div()
                .id(("sim-value", field as usize))
                .text_sm()
                .whitespace_normal()
                .max_h(px(140.))
                .overflow_y_scroll()
                .child(value),
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            app.click_field(field, window, cx);
        }))
        .into_any_element()
}

fn sim_options(
    app: &mut CordonApp,
    field: Field,
    colors: &Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let options = app.select_options(field);
    let chips = options.into_iter().enumerate().map(|(index, option)| {
        let active = app.text(field) == option;
        let value = option.clone();
        chip(
            ("sim-option", field as usize * 100 + index),
            option,
            active,
            colors,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.set_select(field, value.clone());
            cx.notify();
        }))
    });
    div()
        .flex()
        .flex_wrap()
        .gap_1()
        .children(chips)
        .into_any_element()
}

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
