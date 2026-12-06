//! Shared editor value rendering with selection and line numbers.

use gpui::{AnyElement, StyledText, TextStyle, Window, div, prelude::*, rgb_to_hsla};

use super::{CordonApp, Field, TextEditor};

pub(super) fn editor_value(
    app: &CordonApp,
    field: Field,
    window: &Window,
    colors: &crate::theme::Palette,
    fallback: &str,
) -> AnyElement {
    let active = app.active_field == field;
    let (display, selection) = if active {
        app.editor(field)
            .map_or_else(|| (fallback.to_owned(), None), TextEditor::display_parts)
    } else {
        (fallback.to_owned(), None)
    };
    let value = if display.is_empty() {
        app.t("form.empty").to_owned()
    } else {
        display
    };
    let text = if let Some((start, end)) = selection {
        let style = window.text_style();
        let normal = TextStyle {
            color: rgb_to_hsla(colors.text),
            ..style.clone()
        };
        let selected = TextStyle {
            color: rgb_to_hsla(colors.background),
            background_color: Some(rgb_to_hsla(colors.accent)),
            ..style
        };
        let mut runs = Vec::new();
        if start > 0 {
            runs.push(normal.to_run(start));
        }
        if end > start {
            runs.push(selected.to_run(end - start));
        }
        if end < value.len() {
            runs.push(normal.to_run(value.len() - end));
        }
        StyledText::new(value).with_runs(runs).into_any_element()
    } else {
        div().child(value).into_any_element()
    };
    let line_numbers = active && field.multiline() && app.settings.show_line_numbers;
    if line_numbers {
        let count = app.editor(field).map_or(1, TextEditor::line_count);
        let gutter = (1..=count)
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        div()
            .flex()
            .items_start()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .whitespace_nowrap()
                    .child(gutter),
            )
            .child(
                div()
                    .id(("editor-text", field as usize))
                    .flex_1()
                    .min_w_0()
                    .whitespace_nowrap()
                    .overflow_x_scroll()
                    .child(text),
            )
            .into_any_element()
    } else {
        div()
            .id(("editor-text", field as usize))
            .when(!app.settings.soft_wrap && field.multiline(), |this| {
                this.whitespace_nowrap().overflow_x_scroll()
            })
            .child(text)
            .into_any_element()
    }
}
