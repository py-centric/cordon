//! Sandbox list and configuration form views.

use gpui::{AnyElement, colors::Colors, Context, Window, div, prelude::*, px, rgb};

use crate::model::SandboxRecord;

use super::components::{chip, section, status_dot};
use super::{CordonApp, Field, TextEditor};

pub(super) fn sandbox_list(
    app: &mut CordonApp,
    records: &[SandboxRecord],
    colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let search_active = app.active_field == Field::Search;
    let search_text = if search_active {
        app.search.display_text()
    } else if app.search.text().is_empty() {
        "Filter by name, profile, or id".to_owned()
    } else {
        app.search.text().to_owned()
    };
    let rows = records.iter().enumerate().map(|(index, record)| {
        let selected = app.selected_id.as_deref() == Some(record.id.as_str());
        let id = record.id.clone();
        div()
            .id(("sandbox", index))
            .p_2()
            .rounded_md()
            .bg(if selected { colors.selected } else { colors.container })
            .cursor_pointer()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(status_dot(record.status.label() == "running"))
                    .child(div().text_sm().child(record.name.clone()))
                    .child(div().text_xs().text_color(colors.disabled).child(record.status.label())),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .child(format!("{}  {}", record.profile, record.id)),
            )
            .when_some(record.last_error.clone(), |this, error| {
                this.child(div().text_xs().text_color(rgb(0xf85149)).child(error))
            })
            .on_click(cx.listener(move |app, _, _, cx| {
                app.request_select(id.clone(), cx);
                cx.notify();
            }))
    });

    div()
        .id("sandbox-list")
        .w(px(320.))
        .flex()
        .flex_col()
        .gap_2()
        .overflow_y_scroll()
        .child(div().text_lg().child("Sandboxes"))
        .child(
            div()
                .id("sandbox-search")
                .p_2()
                .rounded_md()
                .bg(if search_active { colors.selected } else { colors.container })
                .text_sm()
                .cursor_pointer()
                .child(search_text)
                .on_click(cx.listener(|app, _, window, cx| {
                    app.click_field(Field::Search, window, cx);
                })),
        )
        .children(rows)
}

pub(super) fn form(
    app: &mut CordonApp,
    colors: &Colors,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let microvm = app.form.microvm_enabled;
    div()
        .id("config-form")
        .flex_1()
        .flex()
        .flex_col()
        .gap_2()
        .overflow_y_scroll()
        .child(div().text_lg().child("Configuration"))
        .child(section(
            "General",
            colors,
            vec![
                field_row(app, Field::Name, colors, window, cx, true),
                field_row(app, Field::Profile, colors, window, cx, true),
                select_chips(app, Field::Profile, colors, cx),
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .child(
                        app.profiles
                            .iter()
                            .find(|profile| profile.name == app.text(Field::Profile))
                            .map_or_else(String::new, |profile| profile.description.clone()),
                    )
                    .into_any_element(),
                field_row(app, Field::Workspace, colors, window, cx, true),
                field_row(app, Field::Command, colors, window, cx, true),
            ],
        ))
        .child(section(
            "Resource quotas",
            colors,
            vec![
                field_row_with_clear(app, Field::Memory, colors, window, cx),
                field_row_with_clear(app, Field::Cpu, colors, window, cx),
                field_row_with_clear(app, Field::Pids, colors, window, cx),
            ],
        ))
        .child(section(
            "Cordonfile",
            colors,
            vec![
                field_row(app, Field::ConfigFormat, colors, window, cx, true),
                select_chips(app, Field::ConfigFormat, colors, cx),
                field_row_with_clear(app, Field::Config, colors, window, cx),
            ],
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_2()
                .rounded_md()
                .bg(colors.container)
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(div().text_sm().text_color(colors.disabled).child("MicroVM"))
                        .child(
                            chip(
                                "microvm-toggle",
                                if microvm { "Disable MicroVM" } else { "Enable MicroVM" },
                                microvm,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.toggle_microvm(!app.form.microvm_enabled);
                                cx.notify();
                            })),
                        ),
                )
                .children(vec![
                    field_row(app, Field::VmBackend, colors, window, cx, microvm),
                    select_chips(app, Field::VmBackend, colors, cx),
                    field_row(app, Field::VmCpus, colors, window, cx, microvm),
                    field_row(app, Field::VmMemory, colors, window, cx, microvm),
                    field_row(app, Field::VmDisk, colors, window, cx, microvm),
                    select_chips(app, Field::VmDisk, colors, cx),
                    field_row(app, Field::VmKernel, colors, window, cx, microvm),
                    field_row(app, Field::VmRootfs, colors, window, cx, microvm),
                    field_row(app, Field::VmSnapshot, colors, window, cx, microvm),
                    field_row(app, Field::VmDiskIops, colors, window, cx, microvm),
                    field_row(app, Field::VmDiskMib, colors, window, cx, microvm),
                    field_row(app, Field::VmNetMbit, colors, window, cx, microvm),
                ]),
        )
}

fn field_row_with_clear(
    app: &mut CordonApp,
    field: Field,
    colors: &Colors,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let clear = chip(("clear", field as usize), "Clear", false).on_click(cx.listener(
        move |app, _, _, cx| {
            app.set_text(field, "");
            cx.notify();
        },
    ));
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(field_row(app, field, colors, window, cx, true))
        .child(div().flex().justify_end().child(clear))
        .into_any_element()
}

fn field_row(
    app: &mut CordonApp,
    field: Field,
    colors: &Colors,
    _window: &mut Window,
    cx: &mut Context<CordonApp>,
    enabled: bool,
) -> AnyElement {
    let active = app.active_field == field;
    let enabled = enabled && (!field.is_microvm() || app.form.microvm_enabled);
    let text = if active {
        app.editors
            .get(&field)
            .map_or_else(String::new, TextEditor::display_text)
    } else {
        app.text(field)
    };
    let value = if text.is_empty() { "(empty)".to_owned() } else { text };
    div()
        .id(("field", field as usize))
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded_md()
        .bg(if active { colors.selected } else { colors.background })
        .opacity(if enabled { 1.0 } else { 0.45 })
        .cursor_pointer()
        .child(
            div()
                .text_xs()
                .text_color(colors.disabled)
                .child(field.label()),
        )
        .child(
            div()
                .id(("field-value", field as usize))
                .text_sm()
                .whitespace_normal()
                .max_h(px(180.))
                .overflow_y_scroll()
                .child(value),
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            if enabled {
                app.click_field(field, window, cx);
            }
        }))
        .into_any_element()
}

fn select_chips(
    app: &mut CordonApp,
    field: Field,
    _colors: &Colors,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let options = app.select_options(field);
    if options.is_empty() {
        return div().into_any_element();
    }
    let chips = options.into_iter().enumerate().map(|(index, option)| {
        let active = app.text(field) == option;
        let value = option.clone();
        chip(
            ("option", field as usize * 100 + index),
            option,
            active,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.set_select(field, value.clone());
            cx.notify();
        }))
    });
    div()
        .flex()
        .flex_wrap()
        .gap_1()
        .children(chips)
        .into_any_element()
}
