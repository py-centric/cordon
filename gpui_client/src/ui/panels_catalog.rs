//! Profile, gate, and template catalog panels.

use gpui::{AnyElement, Context, div, prelude::*};

use crate::theme::Palette;

use super::components::chip;
use super::panels::{error_message, message};
use super::state::{filesystem_label, network_label, profile_label};
use super::{CordonApp, Field, PanelTab};

pub(super) fn profiles(
    app: &mut CordonApp,
    colors: &Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if let Some(error) = &app.operations.profiles.error {
        return error_message(
            &format!("Profiles unavailable. {error} Use Refresh to retry."),
            colors,
        );
    }
    if !app.operations.profiles.loaded && app.refreshing {
        return message("Loading profiles...", colors);
    }
    if app.profiles.is_empty() {
        return message(
            "No profiles available. Use Refresh to retry; no profile is selected by default.",
            colors,
        );
    }
    let selected = app.text(Field::SimProfile);
    let rows = app
        .profiles
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, profile)| {
            let slug = profile.name.clone();
            let active = selected == slug;
            let meta = format!(
                "Workspace: {} | Network: {} | .git read only: {}",
                filesystem_label(profile.filesystem_mode.as_deref()),
                network_label(profile.network_mode.as_deref()),
                if profile.protect_git_dir.unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
            );
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_md()
                .border_1()
                .border_color(if active { colors.accent } else { colors.border })
                .bg(if active {
                    colors.selected
                } else {
                    colors.background
                })
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .child(div().text_sm().child(profile_label(&slug).to_owned()))
                        .child(div().text_xs().child(slug.clone())),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(colors.disabled)
                        .child(profile.description.clone()),
                )
                .child(div().text_xs().child(meta))
                .child(
                    chip(
                        ("simulate-profile", index),
                        if active {
                            "Selected for Simulator"
                        } else {
                            "Use in Simulator"
                        },
                        active,
                        colors,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.set_text(Field::SimProfile, slug.clone());
                        app.tab = PanelTab::Simulator;
                        cx.notify();
                    })),
                )
                .into_any_element()
        });
    let selection = if selected.is_empty() {
        "No Simulator profile selected. Choose a profile explicitly."
    } else {
        "The selected profile is used only when you choose Simulate request."
    };
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child("Workload profiles"))
        .child(message(
            "Compare filesystem and network permissions. Choose a profile to take back to the Simulator.",
            colors,
        ))
        .child(message(selection, colors))
        .children(rows)
        .into_any_element()
}

pub(super) fn gates(app: &CordonApp, colors: &Palette) -> AnyElement {
    let gates = (1..=5).map(|index| {
        let title = app.t(match index {
            1 => "gates.gate1.title",
            2 => "gates.gate2.title",
            3 => "gates.gate3.title",
            4 => "gates.gate4.title",
            _ => "gates.gate5.title",
        });
        let body = app.t(match index {
            1 => "gates.gate1.body",
            2 => "gates.gate2.body",
            3 => "gates.gate3.body",
            4 => "gates.gate4.body",
            _ => "gates.gate5.body",
        });
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded_md()
            .border_1()
            .border_color(colors.border)
            .bg(colors.background)
            .child(div().text_sm().child(title.to_owned()))
            .child(
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .child(body.to_owned()),
            )
            .into_any_element()
    });
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child(app.t("gates.title")))
        .children(gates)
        .into_any_element()
}

pub(super) fn templates(
    app: &mut CordonApp,
    colors: &Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if app.templates.is_empty() {
        return message(app.t("empty.templates"), colors);
    }
    let rows =
        app.templates
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, template)| {
                let applied = template.clone();
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_md()
                    .border_1()
                    .border_color(colors.border)
                    .bg(colors.background)
                    .child(div().text_sm().child(template.slug.clone()))
                    .child(div().text_xs().text_color(colors.disabled).child(format!(
                        "{} -> {}",
                        template.base_profile, template.default_filename
                    )))
                    .child(div().text_xs().child(template.summary.clone()))
                    .child(
                        chip(("use-template", index), app.t("toolbar.use"), false, colors)
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.load_template(&applied, cx);
                                cx.notify();
                            })),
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
