//! Small GPUI building blocks shared by the workbench views.

use gpui::{colors::Colors, ElementId, Stateful, div, prelude::*, px, rgb};

/// Toolbar button.
pub fn button(id: &'static str, label: &'static str, accent: bool, enabled: bool) -> Stateful<gpui::Div> {
    let base = if accent { rgb(0x2f6feb) } else { rgb(0x30363d) };
    let button = div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .bg(base)
        .text_color(rgb(0xffffff))
        .cursor_pointer()
        .hover(|style| style.opacity(0.9))
        .child(label);
    if enabled {
        button
    } else {
        button.opacity(0.35).cursor_default()
    }
}

/// Tab or filter chip.
pub fn chip(id: impl Into<ElementId>, label: impl Into<String>, active: bool) -> Stateful<gpui::Div> {
    let background = if active { rgb(0x2f6feb) } else { rgb(0x21262d) };
    div()
        .id(id)
        .px_2()
        .py_1()
        .rounded_md()
        .bg(background)
        .text_sm()
        .text_color(rgb(0xffffff))
        .cursor_pointer()
        .hover(|style| style.opacity(0.9))
        .child(label.into())
}

/// Section wrapper.
pub fn section(
    title: impl Into<String>,
    colors: &Colors,
    children: impl IntoIterator<Item = gpui::AnyElement>,
) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded_md()
        .bg(colors.container)
        .child(
            div()
                .text_sm()
                .text_color(colors.disabled)
                .child(title.into()),
        )
        .children(children)
}

/// Small label/value row.
pub fn row(label: impl Into<String>, value: impl Into<String>, colors: &Colors) -> gpui::Div {
    div()
        .flex()
        .justify_between()
        .gap_3()
        .text_sm()
        .child(div().text_color(colors.disabled).child(label.into()))
        .child(div().whitespace_nowrap().child(value.into()))
}

/// Colored status dot.
pub fn status_dot(ok: bool) -> gpui::Div {
    div()
        .w(px(8.))
        .h(px(8.))
        .rounded_full()
        .bg(if ok { rgb(0x3fb950) } else { rgb(0xf85149) })
}
