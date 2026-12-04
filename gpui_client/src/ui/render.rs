//! Root layout for the GPUI workbench.

use gpui::{Context, IntoElement, Window, div, prelude::*, px};

use crate::api::JobStatus;

use super::components::{button, chip, status_dot};
use super::{CordonApp, form_view, panels};

pub(super) fn render(
    app: &mut CordonApp,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let colors = crate::theme::Palette::for_preset(app.theme);
    let filtered = app.filtered_sandboxes();
    let health_ok = app
        .health
        .as_ref()
        .and_then(|value| value.get("status"))
        .and_then(serde_json::Value::as_str)
        == Some("ok");
    let readiness_ok = app
        .readiness
        .as_ref()
        .and_then(|value| value.get("status"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|status| status == "ready" || status == "ok");
    let running = app
        .job
        .as_ref()
        .is_some_and(|job| job.status == JobStatus::Running);
    let selected = app.selected_id.is_some();
    let dirty = app.dirty();
    let confirm = app.confirm.clone();

    div()
        .relative()
        .size_full()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .bg(colors.background)
        .text_color(colors.text)
        .track_focus(&app.focus)
        .on_key_down(cx.listener(|app, event, window, cx| {
            app.handle_key(event, window, cx);
        }))
        .child(header(app, &colors, health_ok, readiness_ok, dirty, cx))
        .child(toolbar(app, &colors, selected, running, cx))
        .child(
            div()
                .flex()
                .gap_3()
                .flex_1()
                .min_h(px(0.))
                .child(form_view::sandbox_list(app, &filtered, &colors, cx))
                .child(form_view::form(app, &colors, window, cx))
                .child(panels::panel(app, &colors, window, cx)),
        )
        .child(status_bar(app, &colors, dirty, cx))
        .child(footer(app, &colors))
        .children(confirm.map(|action| confirm_overlay(action, &colors, app.locale, cx)))
}

fn header(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    health_ok: bool,
    readiness_ok: bool,
    dirty: bool,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let health = app
        .health
        .as_ref()
        .and_then(|value| value.get("status"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unreachable");
    let jobs = app.metrics.map_or(0, |metrics| metrics.jobs_running);
    div()
        .flex()
        .justify_between()
        .items_center()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(div().text_xl().child(app.t("app.title")))
                .when(dirty, |this| {
                    this.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_md()
                            .bg(colors.warning)
                            .text_xs()
                            .child(app.t("status.unsaved")),
                    )
                }),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .text_sm()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .child(status_dot(health_ok, colors))
                        .child(app.t("health.online").replace("{}", health)),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .child(status_dot(readiness_ok, colors))
                        .child(app.t("health.readiness")),
                )
                .child(app.t("health.jobs").replace("{}", &jobs.to_string()))
                .child(
                    div()
                        .text_color(colors.disabled)
                        .child(app.api.base().to_owned()),
                )
                .when(app.busy, |this| this.child(app.t("status.busy")))
                .child(
                    chip("theme-toggle", app.theme_label(), false, colors).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.cycle_theme();
                            cx.notify();
                        },
                    )),
                )
                .child(
                    chip("locale-toggle", app.locale.code(), false, colors).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.cycle_locale();
                            cx.notify();
                        },
                    )),
                ),
        )
}

fn toolbar(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    selected: bool,
    running: bool,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let _ = colors;
    div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(
            button("refresh", app.t("toolbar.refresh"), false, true, colors).on_click(cx.listener(
                |app, _, _, cx| {
                    app.refresh_async(cx, true);
                    cx.notify();
                },
            )),
        )
        .child(
            button("new", app.t("toolbar.new"), false, true, colors).on_click(cx.listener(
                |app, _, _, cx| {
                    app.request_new();
                    cx.notify();
                },
            )),
        )
        .child(
            button("create", app.t("toolbar.create"), true, true, colors).on_click(cx.listener(
                |app, _, _, cx| {
                    app.create(cx);
                    cx.notify();
                },
            )),
        )
        .child(
            button("save", app.t("toolbar.save"), false, selected, colors).on_click(cx.listener(
                |app, _, _, cx| {
                    app.save(cx);
                    cx.notify();
                },
            )),
        )
        .child(
            button("delete", app.t("toolbar.delete"), false, selected, colors).on_click(
                cx.listener(|app, _, _, cx| {
                    app.delete(cx);
                    cx.notify();
                }),
            ),
        )
        .child(
            button("compile", app.t("toolbar.compile"), false, selected, colors).on_click(
                cx.listener(|app, _, _, cx| {
                    app.compile(cx);
                    cx.notify();
                }),
            ),
        )
        .child(
            button(
                "run",
                app.t("toolbar.run"),
                true,
                selected && !running,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.run(cx);
                cx.notify();
            })),
        )
        .child(
            button(
                "stop",
                app.t("toolbar.stop"),
                false,
                selected && running,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.stop(cx);
                cx.notify();
            })),
        )
        .child(
            button(
                "snapshot",
                app.t("toolbar.snapshot"),
                false,
                selected,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.create_snapshot(cx);
                cx.notify();
            })),
        )
        .child(
            button("doctor", app.t("toolbar.doctor"), false, true, colors).on_click(cx.listener(
                |app, _, _, cx| {
                    app.load_doctor(cx);
                    cx.notify();
                },
            )),
        )
        .child(
            button("events", app.t("toolbar.events"), false, true, colors).on_click(cx.listener(
                |app, _, _, cx| {
                    app.load_events(cx);
                    cx.notify();
                },
            )),
        )
}

fn status_bar(
    app: &CordonApp,
    colors: &crate::theme::Palette,
    dirty: bool,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let elapsed = app.last_refresh.elapsed().as_secs();
    div()
        .flex()
        .justify_between()
        .items_center()
        .p_2()
        .rounded_md()
        .bg(colors.container)
        .text_sm()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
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
                .child(app.t("status.synced").replace("{}", &elapsed.to_string())),
        )
}

fn footer(app: &CordonApp, colors: &crate::theme::Palette) -> impl IntoElement {
    div()
        .flex()
        .justify_between()
        .text_xs()
        .text_color(colors.disabled)
        .child("AGPL-3.0-only | PyCentric Cordon")
        .child(app.t("footer.attribution"))
}

fn confirm_overlay(
    action: super::ConfirmAction,
    colors: &crate::theme::Palette,
    locale: crate::i18n::Locale,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    div()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(colors.overlay)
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
