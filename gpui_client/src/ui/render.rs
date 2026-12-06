//! Root layout for the GPUI workbench.

use gpui::{
    Context, DefiniteLength, DragMoveEvent, IntoElement, Window, div, prelude::*, px, relative,
};

use crate::api::JobStatus;

use super::chrome::{confirm_overlay, footer, status_bar};
use super::components::{button, chip, status_dot};
use super::split::{DraggedPane, SplitPane, split_handle};
use super::{CordonApp, form_view, panels};

pub(super) fn render(
    app: &mut CordonApp,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    window.set_rem_size(px(app.settings.font_size));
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
    let panes = app.settings.panes.normalized();
    let density = app.settings.density;

    div()
        .relative()
        .size_full()
        .flex()
        .flex_col()
        .gap(px(density.gap()))
        .p(px(density.padding()))
        .text_size(px(app.settings.font_size))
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
                .id("work-area")
                .flex()
                .gap_1()
                .flex_1()
                .min_h(px(0.))
                .on_drag_move::<DraggedPane>(cx.listener(
                    |app, event: &DragMoveEvent<DraggedPane>, _window, cx| {
                        let width = f32::from(event.bounds.size.width);
                        if width > 0.0 {
                            let left = f32::from(event.bounds.left());
                            let right = f32::from(event.bounds.right());
                            let x = f32::from(event.event.position.x);
                            match event.drag(cx).pane {
                                SplitPane::List => {
                                    app.settings.panes.list = ((x - left) / width).clamp(
                                        crate::settings::PaneRatios::MIN_LIST,
                                        crate::settings::PaneRatios::MAX_LIST,
                                    );
                                }
                                SplitPane::Monitor => {
                                    app.settings.panes.monitor = ((right - x) / width).clamp(
                                        crate::settings::PaneRatios::MIN_MONITOR,
                                        crate::settings::PaneRatios::MAX_MONITOR,
                                    );
                                }
                            }
                        }
                        cx.notify();
                    },
                ))
                .on_drop::<DraggedPane>(cx.listener(|app, _event, _window, cx| {
                    app.persist_settings();
                    cx.notify();
                }))
                .child(
                    div()
                        .id("sandbox-pane")
                        .flex_basis(DefiniteLength::Relative(relative(panes.list)))
                        .flex_shrink_0()
                        .min_w(px(180.))
                        .h_full()
                        .child(form_view::sandbox_list(app, &filtered, &colors, cx)),
                )
                .child(split_handle("split-list", SplitPane::List, &colors, cx))
                .child(
                    div()
                        .id("form-pane")
                        .flex_1()
                        .min_w(px(260.))
                        .h_full()
                        .child(form_view::form(app, &colors, window, cx)),
                )
                .child(split_handle(
                    "split-monitor",
                    SplitPane::Monitor,
                    &colors,
                    cx,
                ))
                .child(
                    div()
                        .id("monitor-pane")
                        .flex_basis(DefiniteLength::Relative(relative(panes.monitor)))
                        .flex_shrink_0()
                        .min_w(px(260.))
                        .h_full()
                        .child(panels::panel(app, &colors, window, cx)),
                ),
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
    let version = app
        .health
        .as_ref()
        .and_then(|value| value.get("version"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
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
                        .child(format!("v{version}")),
                )
                .child(
                    div()
                        .text_color(colors.disabled)
                        .child(app.api.base().to_owned()),
                )
                .when(app.busy, |this| this.child(app.t("status.busy")))
                .when(app.refreshing, |this| {
                    this.child(app.t("status.refreshing"))
                })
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
    let clean = selected && !app.dirty() && !app.busy;
    let snapshot_ready = clean
        && app.form.microvm_enabled
        && app.text(super::Field::VmBackend) == "firecracker"
        && app.text(super::Field::VmDisk) != "snapshot-restore";
    div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(
            button(
                "refresh",
                app.t("toolbar.refresh"),
                false,
                !app.refreshing,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.refresh_async(cx, true);
                cx.notify();
            })),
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
            button("create", app.t("toolbar.create"), true, !app.busy, colors).on_click(
                cx.listener(|app, _, _, cx| {
                    app.create(cx);
                    cx.notify();
                }),
            ),
        )
        .child(
            button(
                "save",
                app.t("toolbar.save"),
                false,
                selected && !app.busy,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.save(cx);
                cx.notify();
            })),
        )
        .child(
            button(
                "delete",
                app.t("toolbar.delete"),
                false,
                selected && !app.busy,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.delete(cx);
                cx.notify();
            })),
        )
        .child(
            button(
                "compile",
                app.t("toolbar.compile"),
                false,
                selected && !app.busy,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.compile(cx);
                cx.notify();
            })),
        )
        .child(
            button("run", app.t("toolbar.run"), true, clean && !running, colors).on_click(
                cx.listener(|app, _, _, cx| {
                    app.run(cx);
                    cx.notify();
                }),
            ),
        )
        .child(
            button(
                "stop",
                app.t("toolbar.stop"),
                false,
                selected && running && !app.busy,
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
                snapshot_ready,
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
