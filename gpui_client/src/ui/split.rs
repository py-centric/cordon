//! Resizable workbench split handles.

use gpui::{Context, Empty, IntoElement, div, prelude::*, px};

use super::CordonApp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SplitPane {
    List,
    Monitor,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct DraggedPane {
    pub(super) pane: SplitPane,
}

pub(super) fn split_handle(
    id: &'static str,
    pane: SplitPane,
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(6.))
        .h_full()
        .flex_shrink_0()
        .cursor_col_resize()
        .bg(colors.border)
        .hover(|style| style.bg(colors.accent))
        .block_mouse_except_scroll()
        .on_click(cx.listener(move |app, event: &gpui::ClickEvent, _, cx| {
            if event.click_count() >= 2 {
                app.reset_panes();
            }
            cx.stop_propagation();
            cx.notify();
        }))
        .on_drag(DraggedPane { pane }, |_, _, _, cx| cx.new(|_| Empty))
        .on_drop::<DraggedPane>(cx.listener(|app, _event, _window, cx| {
            app.persist_settings();
            cx.notify();
        }))
}
