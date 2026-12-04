//! Audit stream, snapshot, and image panels.

use gpui::{AnyElement, Context, div, prelude::*};
use serde_json::Value;

use super::CordonApp;
use super::components::chip;
use super::panels::message;

pub(super) fn events(app: &CordonApp, colors: &crate::theme::Palette) -> AnyElement {
    if app.events.is_empty() {
        return message(app.t("empty.events"), colors);
    }
    let rows = app.events.iter().rev().take(80).map(|event| {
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
    div()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
        .into_any_element()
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
        });
    div()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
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
