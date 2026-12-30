//! Rendered policy and service metadata panels.

use gpui::{AnyElement, Context, div, prelude::*};

use crate::theme::Palette;

use super::components::{button, chip, row};
use super::panels::message;
use super::{CordonApp, PolicyView};

pub(super) fn policy(
    app: &mut CordonApp,
    colors: &Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let profiles = app
        .policy_profile_options()
        .into_iter()
        .enumerate()
        .map(|(index, profile)| {
            let active = app.policy_profile == profile;
            let selected = profile.clone();
            chip(("policy-profile", index), profile, active, colors).on_click(cx.listener(
                move |app, _, _, cx| {
                    app.select_policy_profile(selected.clone(), cx);
                    cx.notify();
                },
            ))
        })
        .collect::<Vec<_>>();
    let views = PolicyView::ALL
        .into_iter()
        .enumerate()
        .map(|(index, view)| {
            chip(
                ("policy-view", index),
                app.t(view.key()),
                app.policy_view == view,
                colors,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                app.policy_view = view;
                cx.notify();
            }))
        });
    let text = match app.policy_view {
        PolicyView::AppArmor => app.policy_text.clone(),
        PolicyView::Network => app.network_text.clone(),
    };
    let copy_text = text.clone();
    let body = text.map_or_else(
        || message(app.t("policy.empty"), colors),
        |text| {
            div()
                .id("policy-text")
                .p_2()
                .rounded_md()
                .bg(colors.background)
                .text_xs()
                .whitespace_nowrap()
                .overflow_x_scroll()
                .child(text)
                .into_any_element()
        },
    );
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child(app.t("policy.title")))
        .child(div().flex().flex_wrap().gap_1().children(profiles))
        .child(div().flex().flex_wrap().gap_1().children(views))
        .child(
            div()
                .flex()
                .gap_2()
                .child(
                    button("policy-load", app.t("policy.load"), true, true, colors).on_click(
                        cx.listener(|app, _, _, cx| {
                            app.load_policy(cx);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    button(
                        "policy-copy",
                        app.t("policy.copy"),
                        false,
                        copy_text.is_some(),
                        colors,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(text) = match app.policy_view {
                            PolicyView::AppArmor => app.policy_text.clone(),
                            PolicyView::Network => app.network_text.clone(),
                        } {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                            app.status = app.t("policy.copied").to_owned();
                            cx.notify();
                        }
                    })),
                ),
        )
        .child(row(
            app.t("policy.profile"),
            app.policy_profile.clone(),
            colors,
        ))
        .child(message(app.t("policy.note"), colors))
        .child(body)
        .into_any_element()
}

pub(super) fn about(
    app: &mut CordonApp,
    colors: &Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let meta = app.meta.clone().unwrap_or_default();
    let field = |key: &str| {
        meta.get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-")
            .to_owned()
    };
    let paths = app
        .openapi
        .as_ref()
        .and_then(|value| value.get("paths"))
        .and_then(serde_json::Value::as_object)
        .map_or(0, serde_json::Map::len);
    let source = field("corresponding_source");
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child(app.t("about.title")))
        .child(row(app.t("about.service"), field("service"), colors))
        .child(row(app.t("about.version"), field("version"), colors))
        .child(row(app.t("about.licence"), field("licence"), colors))
        .child(row(app.t("about.source"), source.clone(), colors))
        .child(row(
            app.t("about.openapi"),
            app.t("about.openapi_paths")
                .replace("{}", &paths.to_string()),
            colors,
        ))
        .child(row(app.t("about.api"), app.api.base().to_owned(), colors))
        .child(
            div()
                .flex()
                .gap_2()
                .child(
                    button("about-reload", app.t("about.reload"), true, true, colors).on_click(
                        cx.listener(|app, _, _, cx| {
                            app.load_about(cx);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    button(
                        "about-copy",
                        app.t("about.copy_source"),
                        false,
                        !source.is_empty(),
                        colors,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let source = app
                            .meta
                            .as_ref()
                            .and_then(|meta| meta.get("corresponding_source"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(source));
                        app.status = app.t("about.copied").to_owned();
                        cx.notify();
                    })),
                ),
        )
        .child(message(app.t("about.attribution"), colors))
        .into_any_element()
}
