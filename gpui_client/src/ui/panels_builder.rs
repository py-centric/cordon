//! Structured Cordonfile builder panel.

use gpui::{AnyElement, Context, Window, div, prelude::*};

use crate::cordonfile_builder::BuilderDirective;
use crate::theme::Palette;

use super::components::{button, chip};
use super::panels::message;
use super::{CordonApp, Field};

pub(super) fn builder(
    app: &mut CordonApp,
    colors: &Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let directives = BuilderDirective::ALL
        .into_iter()
        .enumerate()
        .map(|(index, directive)| {
            chip(
                ("builder-directive", index),
                app.t(directive.key()),
                app.builder_directive == directive,
                colors,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                app.builder_directive = directive;
                cx.notify();
            }))
        });
    let input = app.text(Field::BuilderInput);
    let add = button("builder-add", app.t("builder.add"), true, true, colors).on_click(
        cx.listener(|app, _, _, cx| {
            app.add_builder_entry(cx);
            cx.notify();
        }),
    );
    let generate = button(
        "builder-generate",
        app.t("builder.generate"),
        true,
        true,
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        app.generate_cordonfile(cx);
        cx.notify();
    }));
    let load = button(
        "builder-load",
        app.t("builder.load"),
        false,
        !app.text(Field::Config).trim().is_empty(),
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        app.load_builder_from_config(cx);
        cx.notify();
    }));
    let validate = button(
        "builder-validate",
        app.t("config.validate"),
        false,
        !app.text(Field::Config).trim().is_empty() && !app.busy,
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        app.validate_config(cx);
        cx.notify();
    }));
    let normalize = button(
        "builder-normalize",
        app.t("config.normalize"),
        false,
        !app.text(Field::Config).trim().is_empty() && !app.busy,
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        app.normalize_config("json", cx);
        cx.notify();
    }));
    let schema = button(
        "builder-schema",
        app.t("config.schema"),
        false,
        !app.busy,
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        app.load_schema(cx);
        cx.notify();
    }));
    let entries = app
        .builder
        .values(app.builder_directive)
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            let directive = app.builder_directive;
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .p_1()
                .rounded_md()
                .bg(colors.background)
                .child(div().text_xs().child(value))
                .child(
                    chip(
                        ("builder-remove", index),
                        app.t("builder.remove"),
                        false,
                        colors,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.remove_builder_entry(directive, index, cx);
                        cx.notify();
                    })),
                )
                .into_any_element()
        })
        .collect::<Vec<_>>();
    let preview = app.builder.render();
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child(app.t("builder.title")))
        .child(message(app.t("builder.note"), colors))
        .child(div().flex().flex_wrap().gap_1().children(directives))
        .child(
            div()
                .id("builder-input")
                .p_2()
                .rounded_md()
                .bg(if app.active_field == Field::BuilderInput {
                    colors.selected
                } else {
                    colors.container
                })
                .cursor_pointer()
                .child(super::editor_view::editor_value(
                    app,
                    Field::BuilderInput,
                    window,
                    colors,
                    &input,
                    cx,
                ))
                .on_click(cx.listener(|app, _, window, cx| {
                    app.click_field(Field::BuilderInput, window, cx);
                })),
        )
        .child(
            div()
                .text_xs()
                .text_color(colors.disabled)
                .child(app.builder_directive.placeholder().to_owned()),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .child(add)
                .child(load)
                .child(validate)
                .child(normalize)
                .child(schema),
        )
        .when_some(app.operations.validation.clone(), |this, value| {
            this.child(div().text_xs().child(value.to_string()))
        })
        .when_some(app.operations.schema.clone(), |this, value| {
            this.child(div().text_xs().child(value.to_string()))
        })
        .child(div().flex().flex_col().gap_1().children(entries))
        .child(generate)
        .child(
            div()
                .id("builder-preview")
                .p_2()
                .rounded_md()
                .bg(colors.background)
                .text_xs()
                .whitespace_nowrap()
                .overflow_x_scroll()
                .child(preview),
        )
        .into_any_element()
}
