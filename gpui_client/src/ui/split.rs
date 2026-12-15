//! Responsive panes, accessible splitters, and persisted layout controls.

use gpui::{
    Context, DragMoveEvent, Empty, IntoElement, MouseButton, Role, Window, div, prelude::*, px,
};

use super::components::chip;
use super::{CordonApp, form_view, panels};
use crate::settings::{ActivePane, PaneRatios, WorkbenchSettings};

const HANDLE_WIDTH: f32 = 48.;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SplitPane {
    List,
    Monitor,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct DraggedPane {
    pub(super) pane: SplitPane,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Breakpoint {
    Mobile,
    Tablet,
    Desktop,
}

impl Breakpoint {
    fn for_width(width: f32) -> Self {
        if width < 600. {
            Self::Mobile
        } else if width <= 840. {
            Self::Tablet
        } else {
            Self::Desktop
        }
    }
}

#[derive(Debug)]
struct Layout {
    list: bool,
    form: bool,
    monitor: bool,
    content_width: f32,
    ratios: PaneRatios,
}

impl Layout {
    fn new(width: f32, viewport: f32, settings: &WorkbenchSettings) -> Self {
        let (list, form, monitor) = match Breakpoint::for_width(viewport) {
            Breakpoint::Mobile => (
                settings.active_pane == ActivePane::List,
                settings.active_pane == ActivePane::Form,
                settings.active_pane == ActivePane::Monitor,
            ),
            Breakpoint::Tablet => (
                settings.active_pane == ActivePane::List,
                true,
                settings.active_pane == ActivePane::Monitor,
            ),
            Breakpoint::Desktop => (!settings.list_collapsed, true, !settings.monitor_collapsed),
        };
        let handles = u8::from(list && form) + u8::from(monitor && form);
        Self {
            list,
            form,
            monitor,
            content_width: (width - f32::from(handles) * HANDLE_WIDTH).max(0.),
            ratios: settings.panes.normalized(),
        }
    }
}

pub(super) fn pane_navigation(
    app: &CordonApp,
    colors: &crate::theme::Palette,
    window: &Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let desktop =
        Breakpoint::for_width(f32::from(window.viewport_size().width)) == Breakpoint::Desktop;
    let controls = [
        (ActivePane::List, "list.title"),
        (ActivePane::Form, "form.title"),
        (ActivePane::Monitor, "layout.monitor"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (pane, key))| {
        let active = if desktop {
            match pane {
                ActivePane::List => !app.settings.list_collapsed,
                ActivePane::Monitor => !app.settings.monitor_collapsed,
                ActivePane::Form => app.settings.list_collapsed && app.settings.monitor_collapsed,
            }
        } else {
            app.settings.active_pane == pane
        };
        chip(("pane-navigation", index), app.t(key), active, colors)
            .aria_expanded(active)
            .on_click(cx.listener(move |app, _, _, cx| {
                app.settings.active_pane = pane;
                if desktop {
                    match pane {
                        ActivePane::List => {
                            app.settings.list_collapsed = !app.settings.list_collapsed
                        }
                        ActivePane::Monitor => {
                            app.settings.monitor_collapsed = !app.settings.monitor_collapsed
                        }
                        ActivePane::Form => {
                            app.settings.list_collapsed = true;
                            app.settings.monitor_collapsed = true;
                        }
                    }
                }
                app.persist_settings();
                cx.notify();
            }))
    });
    div().flex().flex_wrap().gap_1().children(controls)
}

pub(super) fn work_area(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let viewport = f32::from(window.viewport_size().width);
    let width = (viewport - 2. * app.settings.density.padding()).max(0.);
    let layout = Layout::new(width, viewport, &app.settings);
    let filtered = app.filtered_sandboxes();
    div()
        .id("work-area")
        .flex()
        .flex_1()
        .min_h(px(160.))
        .min_w(px(0.))
        .on_drag_move::<DraggedPane>(cx.listener(
            move |app, event: &DragMoveEvent<DraggedPane>, _, cx| {
                let width = layout.content_width;
                if width.is_finite() && width > 0. {
                    let left = f32::from(event.bounds.left());
                    let right = f32::from(event.bounds.right());
                    let x = f32::from(event.event.position.x);
                    let pane = event.drag(cx).pane;
                    let ratio = match pane {
                        SplitPane::List => (x - left - HANDLE_WIDTH / 2.) / width,
                        SplitPane::Monitor => (right - x - HANDLE_WIDTH / 2.) / width,
                    };
                    set_ratio(&mut app.settings.panes, pane, ratio);
                    cx.notify();
                }
            },
        ))
        // Capture release anywhere, including outside the work area. Dropping
        // on a specific handle is not required to persist a completed resize.
        .on_mouse_up(MouseButton::Left, cx.listener(persist_drag))
        .on_mouse_up_out(MouseButton::Left, cx.listener(persist_drag))
        .when(layout.list, |this| {
            this.child(
                div()
                    .id("sandbox-pane")
                    .min_w(px(0.))
                    .h_full()
                    .when(layout.form, |this| {
                        this.w(px(layout.content_width * layout.ratios.list))
                            .flex_shrink_0()
                    })
                    .when(!layout.form, |this| this.flex_1())
                    .child(form_view::sandbox_list(app, &filtered, colors, cx)),
            )
        })
        .when(layout.list && layout.form, |this| {
            this.child(split_handle("split-list", SplitPane::List, app, colors, cx))
        })
        .when(layout.form, |this| {
            this.child(
                div()
                    .id("form-pane")
                    .flex_1()
                    .min_w(px(0.))
                    .h_full()
                    .child(form_view::form(app, colors, window, cx)),
            )
        })
        .when(layout.monitor && layout.form, |this| {
            this.child(split_handle(
                "split-monitor",
                SplitPane::Monitor,
                app,
                colors,
                cx,
            ))
        })
        .when(layout.monitor, |this| {
            this.child(
                div()
                    .id("monitor-pane")
                    .min_w(px(0.))
                    .h_full()
                    .when(layout.form, |this| {
                        this.w(px(layout.content_width * layout.ratios.monitor))
                            .flex_shrink_0()
                    })
                    .when(!layout.form, |this| this.flex_1())
                    .child(panels::panel(app, colors, window, cx)),
            )
        })
}

fn persist_drag(
    app: &mut CordonApp,
    _: &gpui::MouseUpEvent,
    _: &mut Window,
    cx: &mut Context<CordonApp>,
) {
    if cx.has_active_drag() {
        app.persist_settings();
        cx.notify();
    }
}

fn set_ratio(ratios: &mut PaneRatios, pane: SplitPane, value: f32) {
    if !value.is_finite() {
        return;
    }
    let current = ratios.normalized();
    *ratios = match pane {
        SplitPane::List => PaneRatios {
            list: value.clamp(
                PaneRatios::MIN_LIST,
                PaneRatios::MAX_LIST.min(1. - PaneRatios::MIN_FORM - current.monitor),
            ),
            ..current
        },
        SplitPane::Monitor => PaneRatios {
            monitor: value.clamp(
                PaneRatios::MIN_MONITOR,
                PaneRatios::MAX_MONITOR.min(1. - PaneRatios::MIN_FORM - current.list),
            ),
            ..current
        },
    };
}

fn split_handle(
    id: &'static str,
    pane: SplitPane,
    app: &CordonApp,
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let ratios = app.settings.panes.normalized();
    let value = match pane {
        SplitPane::List => ratios.list,
        SplitPane::Monitor => ratios.monitor,
    };
    div()
        .id(id)
        .w(px(HANDLE_WIDTH))
        .h_full()
        .min_h(px(48.))
        .flex_shrink_0()
        .flex()
        .justify_center()
        .cursor_col_resize()
        .role(Role::Splitter)
        .focusable()
        .aria_label(app.t(match pane {
            SplitPane::List => "layout.resize_list",
            SplitPane::Monitor => "layout.resize_monitor",
        }))
        .aria_numeric_value(f64::from(value) * 100.)
        .aria_numeric_value_step(2.)
        .aria_min_numeric_value(
            f64::from(match pane {
                SplitPane::List => PaneRatios::MIN_LIST,
                SplitPane::Monitor => PaneRatios::MIN_MONITOR,
            }) * 100.,
        )
        .aria_max_numeric_value(
            f64::from(match pane {
                SplitPane::List => {
                    PaneRatios::MAX_LIST.min(1. - PaneRatios::MIN_FORM - ratios.monitor)
                }
                SplitPane::Monitor => {
                    PaneRatios::MAX_MONITOR.min(1. - PaneRatios::MIN_FORM - ratios.list)
                }
            }) * 100.,
        )
        .aria_description(app.t("layout.resize_hint"))
        .hover(|style| style.bg(colors.selected))
        .focus(|style| {
            style
                .bg(colors.selected)
                .border_1()
                .border_color(colors.accent)
        })
        .child(div().w(px(4.)).h_full().bg(colors.border))
        .on_key_down(cx.listener(move |app, event: &gpui::KeyDownEvent, _, cx| {
            let key = event.keystroke.key.as_str();
            let current = match pane {
                SplitPane::List => app.settings.panes.list,
                SplitPane::Monitor => app.settings.panes.monitor,
            };
            let delta = if event.keystroke.modifiers.shift {
                0.05
            } else {
                0.02
            };
            let direction = if pane == SplitPane::Monitor { -1. } else { 1. };
            match key {
                "left" => set_ratio(&mut app.settings.panes, pane, current - delta * direction),
                "right" => set_ratio(&mut app.settings.panes, pane, current + delta * direction),
                "home" => app.reset_panes(),
                _ => return,
            }
            app.persist_settings();
            cx.stop_propagation();
            cx.notify();
        }))
        .on_click(cx.listener(move |app, event: &gpui::ClickEvent, _, cx| {
            if event.click_count() >= 2 {
                app.reset_panes();
            }
            cx.stop_propagation();
            cx.notify();
        }))
        .on_drag(DraggedPane { pane }, |_, _, _, cx| cx.new(|_| Empty))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responsive_breakpoints_keep_every_pane_reachable() {
        assert_eq!(Breakpoint::for_width(599.), Breakpoint::Mobile);
        assert_eq!(Breakpoint::for_width(600.), Breakpoint::Tablet);
        assert_eq!(Breakpoint::for_width(840.), Breakpoint::Tablet);
        assert_eq!(Breakpoint::for_width(841.), Breakpoint::Desktop);
        for pane in [ActivePane::List, ActivePane::Form, ActivePane::Monitor] {
            let settings = WorkbenchSettings {
                active_pane: pane,
                ..WorkbenchSettings::default()
            };
            let mobile = Layout::new(280., 320., &settings);
            assert_eq!(
                u8::from(mobile.list) + u8::from(mobile.form) + u8::from(mobile.monitor),
                1
            );
            let tablet = Layout::new(576., 600., &settings);
            assert!(tablet.form);
            assert!(!(tablet.list && tablet.monitor));
        }
        let hidden = WorkbenchSettings {
            list_collapsed: true,
            monitor_collapsed: true,
            ..WorkbenchSettings::default()
        };
        let desktop = Layout::new(1000., 1024., &hidden);
        assert!(!desktop.list && desktop.form && !desktop.monitor);
    }

    #[test]
    fn resizing_never_squeezes_form_or_changes_the_other_pane() {
        let mut ratios = PaneRatios::default();
        set_ratio(&mut ratios, SplitPane::List, 0.99);
        assert_eq!(ratios.monitor, 0.30);
        assert!(ratios.list + ratios.monitor <= 1. - PaneRatios::MIN_FORM + f32::EPSILON);
        let before = ratios;
        set_ratio(&mut ratios, SplitPane::Monitor, f32::NAN);
        assert_eq!(ratios, before);
        set_ratio(&mut ratios, SplitPane::Monitor, -1.);
        assert_eq!(ratios.monitor, PaneRatios::MIN_MONITOR);
    }
}
