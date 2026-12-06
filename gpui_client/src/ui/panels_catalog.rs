//! Profile, gate, and template catalog panels.

use gpui::{AnyElement, Context, div, prelude::*};

use crate::theme::Palette;

use super::components::chip;
use super::panels::message;
use super::{CordonApp, Field, PanelTab};

pub(super) fn profiles(
    app: &mut CordonApp,
    colors: &Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    if app.profiles.is_empty() {
        return message(app.t("profiles.empty"), colors);
    }
    let rows = app
        .profiles
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, profile)| {
            let slug = profile.name.clone();
            let meta = app
                .t("profiles.meta")
                .replacen(
                    "{}",
                    profile.filesystem_mode.as_deref().unwrap_or("unknown"),
                    1,
                )
                .replacen(
                    "{}",
                    profile.network_mode.as_deref().unwrap_or("unknown"),
                    1,
                )
                .replacen(
                    "{}",
                    if profile.protect_git_dir.unwrap_or(false) {
                        "yes"
                    } else {
                        "no"
                    },
                    1,
                );
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_md()
                .border_1()
                .border_color(colors.border)
                .bg(colors.background)
                .child(div().text_sm().child(slug.clone()))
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
                        app.t("profiles.simulate"),
                        false,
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
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_lg().child(app.t("profiles.title")))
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
