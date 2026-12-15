//! Gates, L7 simulator, templates, and metrics panels.

use gpui::{AnyElement, Context, Role, Window, div, prelude::*, px};

use crate::theme::Palette;

use super::components::{button, chip, row};
use super::panels::{error_message, message};
use super::state::{profile_label, verdict_explanation, verdict_label};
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
    let can_evaluate = !app.busy && app.selected_simulator_profile().is_some();
    let mut children = vec![
        div().text_lg().child(app.t("sim.title")).into_any_element(),
        message(
            "Check how a profile would handle one request. The destination is never contacted.",
            colors,
        ),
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
                button(
                    "sim-evaluate",
                    app.t("sim.evaluate"),
                    true,
                    can_evaluate,
                    colors,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.evaluate_l7(cx);
                    cx.notify();
                })),
            )
            .into_any_element(),
    ];
    if app.selected_simulator_profile().is_none() {
        children.push(message(
            "Choose a workload profile explicitly. No profile is selected by default.",
            colors,
        ));
    }
    if let Some(error) = &app.operations.simulator_error {
        children.push(error_message(error, colors));
        children.push(message(
            "No result available. Correct the problem and try again.",
            colors,
        ));
    } else if let Some(decision) = &app.decision {
        let advice = match decision.verdict.as_str() {
            "ALLOW" => "Only this URL and method were checked. No connection was made.",
            "BLOCK" => {
                "Change the destination, method or profile before proceeding. No connection was made."
            }
            "AUDIT" => "Confirm this destination with the policy owner before proceeding.",
            _ => "No connection was made.",
        };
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
                .child(div().text_lg().child(verdict_label(&decision.verdict)))
                .child(
                    div()
                        .text_sm()
                        .child(verdict_explanation(&decision.matched_rule)),
                )
                .child(row(
                    "Profile",
                    profile_label(&app.text(Field::SimProfile)),
                    colors,
                ))
                .child(row(app.t("sim.url"), decision.url.clone(), colors))
                .child(row(app.t("sim.method"), decision.method.clone(), colors))
                .child(row(
                    "Simulated HTTP status",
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
                .child(div().text_xs().text_color(colors.disabled).child(advice))
                .into_any_element(),
        );
    } else {
        children.push(message(app.t("sim.empty"), colors));
    }
    children.push(message(
        "Use a test URL without credentials. Cordon records the evaluated URL in memory.",
        colors,
    ));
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
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let active = app.active_field == field;
    let fallback = app.text(field);
    let aria = format!("{}: {}", app.t(field.label_key()), fallback);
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
                .max_h(px(140.))
                .overflow_y_scroll()
                .child(super::editor_view::editor_value(
                    app, field, window, colors, &fallback, cx,
                )),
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
    if options.is_empty() && field == Field::SimProfile {
        if let Some(error) = &app.operations.profiles.error {
            return error_message(
                &format!("Profiles unavailable. {error} Use Refresh to retry."),
                colors,
            );
        }
        if !app.operations.profiles.loaded && app.refreshing {
            return message("Loading profiles...", colors);
        }
        return message(
            "No profiles available. Use Refresh before simulating a request.",
            colors,
        );
    }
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
