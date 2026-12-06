//! Status bar, footer, and confirmation dialog chrome.

use gpui::{Context, Role, div, prelude::*, px};

use super::CordonApp;
use super::components::button;

pub(super) fn status_bar(
    app: &CordonApp,
    colors: &crate::theme::Palette,
    dirty: bool,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let elapsed = app.last_refresh.elapsed().as_secs();
    div()
        .id("status-bar")
        .flex()
        .justify_between()
        .items_center()
        .p_2()
        .rounded_md()
        .bg(colors.container)
        .text_sm()
        .role(Role::Status)
        .child(
            div()
                .id("status-message")
                .flex()
                .items_center()
                .gap_2()
                .when(app.error.is_some(), |this| this.role(Role::Alert))
                .text_color(if app.error.is_some() {
                    colors.danger
                } else {
                    colors.text
                })
                .child(app.error.clone().unwrap_or_else(|| app.status.clone()))
                .when(app.error.is_some(), |this| {
                    this.child(
                        button("retry", app.t("toolbar.retry"), false, true, colors).on_click(
                            cx.listener(|app, _, _, cx| {
                                app.refresh_async(cx, true);
                                cx.notify();
                            }),
                        ),
                    )
                }),
        )
        .child(
            div()
                .flex()
                .gap_3()
                .text_color(colors.disabled)
                .child(if dirty {
                    app.t("status.unsaved")
                } else {
                    app.t("status.saved")
                })
                .child({
                    let (line, column) = app.active_editor().line_column();
                    app.t("status.cursor")
                        .replace("{}", &line.to_string())
                        .replace("{}", &column.to_string())
                })
                .child(app.t("status.synced").replace("{}", &elapsed.to_string())),
        )
}

pub(super) fn footer(app: &CordonApp, colors: &crate::theme::Palette) -> impl IntoElement {
    div()
        .flex()
        .justify_between()
        .text_xs()
        .text_color(colors.disabled)
        .child("AGPL-3.0-only | PyCentric Cordon")
        .child(app.t("footer.attribution"))
}

pub(super) fn confirm_overlay(
    action: super::ConfirmAction,
    colors: &crate::theme::Palette,
    locale: crate::i18n::Locale,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    div()
        .id("confirm-dialog")
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(colors.overlay)
        .role(Role::AlertDialog)
        .aria_modal(true)
        .aria_label(crate::i18n::tr(locale, "confirm.title"))
        .child(
            div()
                .w(px(520.))
                .p_4()
                .rounded_lg()
                .bg(colors.container)
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .text_lg()
                        .child(crate::i18n::tr(locale, "confirm.title")),
                )
                .child(div().child(action.prompt(locale)))
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            button(
                                "cancel",
                                crate::i18n::tr(locale, "confirm.cancel"),
                                false,
                                true,
                                colors,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.cancel_confirm();
                                cx.notify();
                            })),
                        )
                        .child(
                            button(
                                "confirm",
                                crate::i18n::tr(locale, "confirm.confirm"),
                                true,
                                true,
                                colors,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.confirm(cx);
                                cx.notify();
                            })),
                        ),
                ),
        )
}
