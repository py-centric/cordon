//! Root layout for the GPUI workbench.

use gpui::{colors::Colors, Context, IntoElement, Window, div, prelude::*, px, rgb, rgba};

use crate::api::JobStatus;

use super::components::{button, status_dot};
use super::{CordonApp, form_view, panels};

pub(super) fn render(
    app: &mut CordonApp,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let colors = Colors::for_appearance(window);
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
                .child(panels::panel(app, &colors, cx)),
        )
        .child(status_bar(app, &colors, dirty, cx))
        .children(confirm.map(|action| confirm_overlay(action, &colors, cx)))
}

fn header(
    app: &CordonApp,
    colors: &Colors,
    health_ok: bool,
    readiness_ok: bool,
    dirty: bool,
    _cx: &mut Context<CordonApp>,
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
                .child(div().text_xl().child("Cordon Sandbox Workbench"))
                .when(dirty, |this| {
                    this.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_md()
                            .bg(rgb(0x9e6a03))
                            .text_xs()
                            .child("UNSAVED"),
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
                        .child(status_dot(health_ok))
                        .child(format!("API {health}")),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .child(status_dot(readiness_ok))
                        .child("readiness"),
                )
                .child(format!("{jobs} job(s)"))
                .child(div().text_color(colors.disabled).child(app.api.base().to_owned()))
                .when(app.busy, |this| this.child("syncing...")),
        )
}

fn toolbar(
    _app: &mut CordonApp,
    colors: &Colors,
    selected: bool,
    running: bool,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let _ = colors;
    div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(button("refresh", "Refresh", false, true).on_click(cx.listener(
            |app, _, _, cx| {
                app.refresh_async(cx, true);
                cx.notify();
            },
        )))
        .child(button("new", "New", false, true).on_click(cx.listener(
            |app, _, _, cx| {
                app.request_new();
                cx.notify();
            },
        )))
        .child(button("create", "Create", true, true).on_click(cx.listener(
            |app, _, _, cx| {
                app.create(cx);
                cx.notify();
            },
        )))
        .child(button("save", "Save", false, selected).on_click(cx.listener(
            |app, _, _, cx| {
                app.save(cx);
                cx.notify();
            },
        )))
        .child(button("delete", "Delete", false, selected).on_click(cx.listener(
            |app, _, _, cx| {
                app.delete(cx);
                cx.notify();
            },
        )))
        .child(button("compile", "Compile", false, selected).on_click(cx.listener(
            |app, _, _, cx| {
                app.compile(cx);
                cx.notify();
            },
        )))
        .child(button("run", "Run", true, selected && !running).on_click(cx.listener(
            |app, _, _, cx| {
                app.run(cx);
                cx.notify();
            },
        )))
        .child(button("stop", "Stop", false, selected && running).on_click(cx.listener(
            |app, _, _, cx| {
                app.stop(cx);
                cx.notify();
            },
        )))
        .child(button("snapshot", "Snapshot", false, selected).on_click(cx.listener(
            |app, _, _, cx| {
                app.create_snapshot(cx);
                cx.notify();
            },
        )))
        .child(button("doctor", "Doctor", false, true).on_click(cx.listener(
            |app, _, _, cx| {
                app.load_doctor(cx);
                cx.notify();
            },
        )))
        .child(button("events", "Events", false, true).on_click(cx.listener(
            |app, _, _, cx| {
                app.load_events(cx);
                cx.notify();
            },
        )))
}

fn status_bar(
    app: &CordonApp,
    colors: &Colors,
    dirty: bool,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let _ = cx;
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
                .text_color(if app.error.is_some() {
                    rgb(0xf85149)
                } else {
                    colors.text
                })
                .child(
                    app.error
                        .clone()
                        .unwrap_or_else(|| app.status.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .gap_3()
                .text_color(colors.disabled)
                .child(if dirty { "unsaved changes" } else { "saved" })
                .child(format!("synced {elapsed}s ago")),
        )
}

fn confirm_overlay(
    action: super::ConfirmAction,
    colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    div()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x000000aa))
        .child(
            div()
                .w(px(520.))
                .p_4()
                .rounded_lg()
                .bg(colors.container)
                .flex()
                .flex_col()
                .gap_3()
                .child(div().text_lg().child("Confirm action"))
                .child(div().child(action.prompt()))
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            button("cancel", "Cancel", false, true).on_click(cx.listener(
                                |app, _, _, cx| {
                                    app.cancel_confirm();
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            button("confirm", "Confirm", true, true).on_click(cx.listener(
                                |app, _, _, cx| {
                                    app.confirm(cx);
                                    cx.notify();
                                },
                            )),
                        ),
                ),
        )
}
