//! Sandbox list and configuration form views.

use gpui::{AnyElement, Context, Role, Window, div, prelude::*, px};

use crate::model::SandboxRecord;

use super::components::{button, chip, section, status_dot};
use super::{CordonApp, Field, editor_view};

pub(super) fn sandbox_list(
    app: &mut CordonApp,
    records: &[SandboxRecord],
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> impl IntoElement {
    let search_active = app.active_field == Field::Search;
    let search_text = if search_active {
        app.search.display_text()
    } else if app.search.text().is_empty() {
        app.t("list.search").to_owned()
    } else {
        app.search.text().to_owned()
    };
    let rows = records.iter().enumerate().map(|(index, record)| {
        let selected = app.selected_id.as_deref() == Some(record.id.as_str());
        let id = record.id.clone();
        let aria = format!(
            "{} {} {}",
            record.name,
            record.status.label(),
            record.profile
        );
        div()
            .id(("sandbox", index))
            .role(Role::Button)
            .aria_label(aria)
            .p_2()
            .rounded_md()
            .bg(if selected {
                colors.selected
            } else {
                colors.container
            })
            .cursor_pointer()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(status_dot(record.status.label() == "running", colors))
                    .child(div().text_sm().child(record.name.clone()))
                    .child(
                        div()
                            .text_xs()
                            .text_color(colors.disabled)
                            .child(record.status.label()),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(colors.disabled)
                    .child(format!("{}  {}", record.profile, record.id)),
            )
            .child(
                chip(
                    ("bulk-select", index),
                    app.t("sandbox.select_bulk"),
                    app.operations.bulk_selection.contains(&record.id),
                    colors,
                )
                .on_click(cx.listener({
                    let id = record.id.clone();
                    move |app, _, _, cx| {
                        if !app.operations.bulk_selection.remove(&id) {
                            app.operations.bulk_selection.insert(id.clone());
                        }
                        cx.notify();
                    }
                })),
            )
            .when_some(record.last_error.clone(), |this, error| {
                this.child(div().text_xs().text_color(colors.danger).child(error))
            })
            .on_click(cx.listener(move |app, _, _, cx| {
                app.request_select(id.clone(), cx);
                cx.notify();
            }))
    });

    div()
        .id("sandbox-list")
        .size_full()
        .flex()
        .flex_col()
        .gap_2()
        .overflow_y_scroll()
        .child(div().text_lg().child(app.t("list.title")))
        .child(
            div()
                .id("sandbox-search")
                .p_2()
                .rounded_md()
                .bg(if search_active {
                    colors.selected
                } else {
                    colors.container
                })
                .text_sm()
                .role(Role::Button)
                .aria_label(app.t("list.search"))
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
    colors: &crate::theme::Palette,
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
        .child(div().text_lg().child(app.t("form.title")))
        .child(section(
            app.t("form.general"),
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
            app.t("form.quotas"),
            colors,
            vec![
                field_row_with_clear(app, Field::Memory, colors, window, cx),
                field_row_with_clear(app, Field::Cpu, colors, window, cx),
                field_row_with_clear(app, Field::Pids, colors, window, cx),
            ],
        ))
        .child(section(
            app.t("form.cordonfile"),
            colors,
            vec![
                field_row(app, Field::ConfigFormat, colors, window, cx, true),
                select_chips(app, Field::ConfigFormat, colors, cx),
                field_row_with_clear(app, Field::Config, colors, window, cx),
                div()
                    .flex()
                    .justify_end()
                    .child(
                        button(
                            "preview-config",
                            app.t("config.preview"),
                            true,
                            true,
                            colors,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.preview_config(cx);
                            cx.notify();
                        })),
                    )
                    .into_any_element(),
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
                        .child(
                            div()
                                .text_sm()
                                .text_color(colors.disabled)
                                .child(app.t("form.microvm")),
                        )
                        .child(
                            chip(
                                "microvm-toggle",
                                if microvm {
                                    app.t("form.disable_microvm")
                                } else {
                                    app.t("form.enable_microvm")
                                },
                                microvm,
                                colors,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.toggle_microvm(!app.form.microvm_enabled);
                                cx.notify();
                            })),
                        ),
                )
                .children({
                    let mut rows: Vec<AnyElement> = Vec::new();
                    if microvm && app.text(Field::VmBackend) == "qemu-microvm" {
                        rows.push(
                            div()
                                .text_xs()
                                .text_color(colors.warning)
                                .child(app.t("form.qemu_unqualified"))
                                .into_any_element(),
                        );
                    }
                    rows.extend([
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
                    ]);
                    rows
                }),
        )
}

fn field_row_with_clear(
    app: &mut CordonApp,
    field: Field,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let clear = chip(
        ("clear", field as usize),
        app.t("form.clear"),
        false,
        colors,
    )
    .on_click(cx.listener(move |app, _, _, cx| {
        app.set_text(field, "");
        cx.notify();
    }));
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
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
    enabled: bool,
) -> AnyElement {
    let active = app.active_field == field;
    let enabled = enabled && (!field.is_microvm() || app.form.microvm_enabled);
    let fallback = app.text(field);
    let aria = format!("{}: {}", app.t(field.label_key()), fallback);
    let editor_value = editor_view::editor_value(app, field, window, colors, &fallback, cx);
    div()
        .id(("field", field as usize))
        .role(Role::Button)
        .aria_label(aria)
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded_md()
        .bg(if active {
            colors.selected
        } else {
            colors.background
        })
        .opacity(if enabled { 1.0 } else { 0.45 })
        .cursor_pointer()
        .child(
            div()
                .text_xs()
                .text_color(colors.disabled)
                .child(app.t(field.label_key())),
        )
        .child(
            div()
                .id(("field-value", field as usize))
                .text_sm()
                .max_h(px(180.))
                .overflow_y_scroll()
                .child(editor_value),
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
    colors: &crate::theme::Palette,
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
            colors,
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
