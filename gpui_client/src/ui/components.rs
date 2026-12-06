//! Small GPUI building blocks shared by the workbench views.

use gpui::{App, ClickEvent, ElementId, Role, Stateful, Window, div, prelude::*, px};

use crate::theme::Palette;

/// A button whose disabled state also prevents listener registration.
pub struct Button {
    element: Stateful<gpui::Div>,
    enabled: bool,
}

impl Button {
    /// Disabled buttons cannot activate through pointer, keyboard, or a11y.
    pub fn on_click(
        self,
        listener: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Stateful<gpui::Div> {
        if self.enabled {
            self.element.on_click(listener)
        } else {
            self.element
        }
    }
}

/// Toolbar button.
pub fn button(
    id: impl Into<ElementId>,
    label: &'static str,
    accent: bool,
    enabled: bool,
    colors: &Palette,
) -> Button {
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
        .min_w(px(48.))
        .min_h(px(48.))
        .flex()
        .items_center()
        .justify_center()
        .px_3()
        .py_1()
        .rounded_md()
        .border_1()
        .border_color(colors.border)
        .bg(base)
        .text_color(text)
        .role(Role::Button)
        .aria_label(label)
        .aria_disabled(!enabled)
        .child(label);
    let element = if enabled {
        button
            .focusable()
            .cursor_pointer()
            .hover(|style| style.border_color(colors.accent))
    } else {
        button
            .bg(colors.background)
            .text_color(colors.disabled)
            .cursor_default()
    };
    Button { element, enabled }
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
        .min_w(px(48.))
        .min_h(px(48.))
        .flex()
        .items_center()
        .justify_center()
        .px_2()
        .py_1()
        .rounded_md()
        .border_1()
        .border_color(colors.border)
        .bg(background)
        .text_sm()
        .text_color(text)
        .role(Role::Button)
        .focusable()
        .aria_label(label.clone())
        .cursor_pointer()
        .hover(|style| style.border_color(colors.accent))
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
