use super::*;

impl Render for CordonApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = Colors::for_appearance(window);
        let sandbox_rows = self.sandboxes.iter().enumerate().map(|(index, record)| {
            let selected = self.selected == Some(index);
            let background = if selected {
                colors.selected
            } else {
                colors.container
            };
            div()
                .id(("sandbox", index))
                .p_2()
                .rounded_md()
                .bg(background)
                .cursor_pointer()
                .child(format!(
                    "{}  [{}]  {}\n{}",
                    record.name,
                    record.status.label(),
                    record.profile,
                    record.id
                ))
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.select(index);
                    cx.notify();
                }))
        });

        let fields = Field::ALL.into_iter().map(|field| {
            let active = self.active_field == field;
            let value = if field == Field::Config && self.field_value(field).chars().count() > 80 {
                format!(
                    "{}...",
                    self.field_value(field).chars().take(80).collect::<String>()
                )
            } else {
                self.field_value(field).to_owned()
            };
            div()
                .id(("field", field as usize))
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_md()
                .bg(if active {
                    colors.selected
                } else {
                    colors.container
                })
                .cursor_pointer()
                .child(
                    div()
                        .text_sm()
                        .text_color(colors.disabled)
                        .child(field.label()),
                )
                .child(div().text_sm().child(if value.is_empty() {
                    "(empty)".to_owned()
                } else {
                    value
                }))
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.active_field = field;
                    window.focus(&app.focus, cx);
                    cx.notify();
                }))
        });

        let plan = self
            .plan
            .clone()
            .unwrap_or_else(|| "Compile a sandbox to inspect its launch plan.".to_owned());
        let doctor = self
            .doctor
            .clone()
            .unwrap_or_else(|| "Run Doctor to inspect host gates.".to_owned());
        let events = if self.events.is_empty() {
            "No events loaded.".to_owned()
        } else {
            self.events.join("\n\n")
        };

        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .bg(colors.background)
            .text_color(colors.text)
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|app, event: &KeyDownEvent, _, cx| {
                app.handle_key(event);
                cx.notify();
            }))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(div().text_xl().child("Cordon Sandbox Workbench"))
                    .child(
                        div()
                            .text_sm()
                            .text_color(colors.disabled)
                            .child(format!("API: {}", self.api.base())),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Self::button("refresh", "Refresh", false).on_click(cx.listener(
                            |app, _, _, cx| {
                                app.refresh();
                                cx.notify();
                            },
                        )),
                    )
                    .child(Self::button("new", "New", false).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.form = SandboxForm::default();
                            app.selected = None;
                            app.plan = None;
                            app.status = "New sandbox form.".to_owned();
                            cx.notify();
                        },
                    )))
                    .child(Self::button("create", "Create", true).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.create();
                            cx.notify();
                        },
                    )))
                    .child(Self::button("save", "Save", false).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.save();
                            cx.notify();
                        },
                    )))
                    .child(
                        Self::button("delete", "Delete", false).on_click(cx.listener(
                            |app, _, _, cx| {
                                app.delete();
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        Self::button("compile", "Compile", false).on_click(cx.listener(
                            |app, _, _, cx| {
                                app.compile();
                                cx.notify();
                            },
                        )),
                    )
                    .child(Self::button("start", "Start", false).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.set_status("running");
                            cx.notify();
                        },
                    )))
                    .child(Self::button("stop", "Stop", false).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.set_status("stopped");
                            cx.notify();
                        },
                    )))
                    .child(
                        Self::button("doctor", "Doctor", false).on_click(cx.listener(
                            |app, _, _, cx| {
                                app.load_doctor();
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        Self::button("events", "Events", false).on_click(cx.listener(
                            |app, _, _, cx| {
                                app.load_events();
                                cx.notify();
                            },
                        )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .flex_1()
                    .min_h(px(0.))
                    .child(
                        div()
                            .id("sandbox-list")
                            .w(px(320.))
                            .flex()
                            .flex_col()
                            .gap_2()
                            .overflow_y_scroll()
                            .child(div().text_lg().child("Sandboxes"))
                            .children(sandbox_rows),
                    )
                    .child(
                        div()
                            .id("config-form")
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .overflow_y_scroll()
                            .child(div().text_lg().child("Configuration"))
                            .children(fields),
                    )
                    .child(
                        div()
                            .id("monitor-panel")
                            .w(px(420.))
                            .flex()
                            .flex_col()
                            .gap_2()
                            .overflow_y_scroll()
                            .child(div().text_lg().child("Launch plan"))
                            .child(div().text_xs().child(plan))
                            .child(div().text_lg().child("Doctor"))
                            .child(div().text_xs().child(doctor))
                            .child(div().text_lg().child("Events"))
                            .child(div().text_xs().child(events)),
                    ),
            )
            .child(
                div()
                    .p_2()
                    .rounded_md()
                    .bg(colors.container)
                    .text_sm()
                    .child(self.status.clone()),
            )
    }
}
