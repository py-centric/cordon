//! Small GPUI building blocks shared by the workbench views.

use gpui::{ElementId, Role, Stateful, div, prelude::*, px};

use crate::theme::Palette;

/// Toolbar button.
pub fn button(
    id: &'static str,
    label: &'static str,
    accent: bool,
    enabled: bool,
    colors: &Palette,
) -> Stateful<gpui::Div> {
    let base = if accent {
        colors.accent
    } else {
        colors.container
    };
    let text = if accent {
        colors.background
    } else {
        colors.text
    };
    let button = div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .border_1()
        .border_color(colors.border)
        .bg(base)
        .text_color(text)
        .role(Role::Button)
        .aria_label(label)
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
pub fn chip(
    id: impl Into<ElementId>,
    label: impl Into<String>,
    active: bool,
    colors: &Palette,
) -> Stateful<gpui::Div> {
    let background = if active {
        colors.accent
    } else {
        colors.container
    };
    let text = if active {
        colors.background
    } else {
        colors.text
    };
    let label = label.into();
    div()
        .id(id)
        .px_2()
        .py_1()
        .rounded_md()
        .border_1()
        .border_color(colors.border)
        .bg(background)
        .text_sm()
        .text_color(text)
        .role(Role::Button)
        .aria_label(label.clone())
        .cursor_pointer()
        .hover(|style| style.opacity(0.9))
        .child(label)
}

/// Section wrapper.
pub fn section(
    title: impl Into<String>,
    colors: &Palette,
    children: impl IntoIterator<Item = gpui::AnyElement>,
) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded_md()
        .border_1()
        .border_color(colors.border)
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
pub fn row(label: impl Into<String>, value: impl Into<String>, colors: &Palette) -> gpui::Div {
    div()
        .flex()
        .justify_between()
        .gap_3()
        .text_sm()
        .child(div().text_color(colors.disabled).child(label.into()))
        .child(div().whitespace_nowrap().child(value.into()))
}

/// Colored status dot.
pub fn status_dot(ok: bool, colors: &Palette) -> gpui::Div {
    div()
        .w(px(8.))
        .h(px(8.))
        .rounded_full()
        .bg(if ok { colors.success } else { colors.danger })
}
