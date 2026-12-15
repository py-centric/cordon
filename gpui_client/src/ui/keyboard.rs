//! Keyboard dispatch for the workbench editors and dialogs.

use gpui::{ClipboardItem, Context, KeyDownEvent, Window};

use super::{CordonApp, Field, TextEditor};

impl CordonApp {
    fn cycle_field(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let fields: &[Field] = if self.active_field.is_simulator() {
            &Field::SIM_ALL
        } else {
            &Field::ALL
        };
        let index = fields
            .iter()
            .position(|field| *field == self.active_field)
            .unwrap_or(0) as isize;
        let next = (index + delta).rem_euclid(fields.len() as isize) as usize;
        self.focus_field(fields[next], window, cx);
    }

    pub(crate) fn active_editor(&self) -> &TextEditor {
        self.editor(self.active_field)
            .or_else(|| self.editors.get(&Field::Name))
            .expect("name editor")
    }

    pub(super) fn active_editor_mut(&mut self) -> &mut TextEditor {
        let field = self.active_field;
        let field = if self.editor(field).is_some() {
            field
        } else {
            Field::Name
        };
        self.editor_mut(field).expect("name editor")
    }

    pub(super) fn input_editor(&self) -> &TextEditor {
        let editor = self.active_editor();
        editor.find.as_ref().map_or(editor, |panel| {
            if panel.replacement_active {
                &panel.replacement
            } else {
                &panel.query
            }
        })
    }

    #[allow(clippy::unnecessary_unwrap)]
    pub(super) fn input_editor_mut(&mut self) -> &mut TextEditor {
        let editor = self.active_editor_mut();
        if editor.find.is_some() {
            let panel = editor.find.as_mut().unwrap();
            if panel.replacement_active {
                &mut panel.replacement
            } else {
                &mut panel.query
            }
        } else {
            editor
        }
    }

    pub(super) fn editor_input_enabled(&self) -> bool {
        self.confirm.is_none() && (!self.active_field.is_microvm() || self.form.microvm_enabled)
    }

    pub(super) fn finish_editor_edit(&mut self, before: String, cx: &mut Context<Self>) {
        self.sync_form();
        if self.text(self.active_field) != before {
            self.mark_field_edited(self.active_field);
        }
        cx.notify();
    }

    pub(crate) fn handle_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.confirm.is_some() {
            match event.keystroke.key.as_str() {
                "escape" => self.confirm = None,
                "enter" => self.confirm(cx),
                _ => {}
            }
            cx.notify();
            return;
        }
        let key = event.keystroke.key.as_str();
        let modifiers = event.keystroke.modifiers;
        let command = modifiers.control || modifiers.platform;
        if !self.editor_input_enabled() {
            return;
        }
        let edited = self.active_field;
        let before = self.text(edited);
        if command && matches!(key, "f" | "h") && edited != Field::ConnectionToken {
            self.active_editor_mut().open_find(key == "h");
            cx.stop_propagation();
            cx.notify();
            return;
        }
        if self.active_editor().find.is_some() {
            match key {
                "escape" => self.active_editor_mut().find = None,
                "tab" => {
                    if let Some(panel) = self.active_editor_mut().find.as_mut() {
                        panel.replacement_active = panel.replace && !panel.replacement_active;
                    }
                }
                "enter" => {
                    if let Some(panel) = self.active_editor().find.as_ref() {
                        let query = panel.query.text().to_owned();
                        let replacement = panel.replacement.text().to_owned();
                        if command && modifiers.shift {
                            self.active_editor_mut().replace_all(&query, &replacement);
                        } else if command {
                            self.active_editor_mut().replace_match(&query, &replacement);
                        } else {
                            self.active_editor_mut().find_next(&query, modifiers.shift);
                        }
                    }
                }
                _ => {
                    self.handle_input_key(key, command, modifiers.shift, cx);
                    self.finish_editor_edit(before, cx);
                    return;
                }
            }
            self.finish_editor_edit(before, cx);
            cx.stop_propagation();
            return;
        }
        if command {
            match key {
                "a" => self.active_editor_mut().select_all(),
                "c" => {
                    if edited != Field::ConnectionToken
                        && let Some(text) = self.active_editor().selected_text()
                    {
                        cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
                    }
                }
                "x" => {
                    if edited != Field::ConnectionToken
                        && let Some(text) = self.active_editor_mut().cut()
                    {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        self.sync_form();
                    }
                }
                "v" => {
                    if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                        self.active_editor_mut().insert(&text);
                        self.sync_form();
                    }
                }
                "z" if modifiers.shift => {
                    self.active_editor_mut().redo();
                    self.sync_form();
                }
                "z" => {
                    self.active_editor_mut().undo();
                    self.sync_form();
                }
                "left" => self.active_editor_mut().word_left(modifiers.shift),
                "right" => self.active_editor_mut().word_right(modifiers.shift),
                "backspace" => self.active_editor_mut().delete_word_backward(),
                "delete" => self.active_editor_mut().delete_word_forward(),
                "home" => self.active_editor_mut().document_start(modifiers.shift),
                "end" => self.active_editor_mut().document_end(modifiers.shift),
                "tab" => {
                    self.cycle_field(if modifiers.shift { -1 } else { 1 }, window, cx);
                    return;
                }
                "pageup" => self.cycle_tab(-1),
                "pagedown" => self.cycle_tab(1),
                "s" => self.save(cx),
                "d" if modifiers.shift => self.cycle_density(),
                _ => {}
            }
            self.finish_editor_edit(before, cx);
            cx.stop_propagation();
            return;
        }
        match key {
            "backspace" => self.active_editor_mut().backspace(),
            "delete" => self.active_editor_mut().delete(),
            "left" => self.active_editor_mut().left(modifiers.shift),
            "right" => self.active_editor_mut().right(modifiers.shift),
            "up" => self.active_editor_mut().up(modifiers.shift),
            "down" => self.active_editor_mut().down(modifiers.shift),
            "pageup" => self.active_editor_mut().page_up(modifiers.shift),
            "pagedown" => self.active_editor_mut().page_down(modifiers.shift),
            "home" => self.active_editor_mut().home(modifiers.shift),
            "end" => self.active_editor_mut().end(modifiers.shift),
            "tab" if self.active_editor().multiline() => {
                let tab_size = self.settings.tab_size;
                if modifiers.shift {
                    self.active_editor_mut().outdent(tab_size);
                } else {
                    self.active_editor_mut().indent(tab_size);
                }
            }
            "tab" => {
                self.cycle_field(if modifiers.shift { -1 } else { 1 }, window, cx);
                return;
            }
            "escape" => {
                self.error = None;
                self.confirm = None;
            }
            "enter" if edited.is_simulator() && !self.active_editor().multiline() => {
                self.evaluate_l7(cx);
                return;
            }
            "enter" if self.active_editor().multiline() => {
                let indent = self.active_editor().current_line_indent();
                self.active_editor_mut().insert(&format!("\n{indent}"));
            }
            "enter" if edited.is_filter() => {}
            "enter" if matches!(edited, Field::ConnectionUrl | Field::ConnectionToken) => {
                self.reconnect(cx);
                return;
            }
            "enter" if edited == Field::SnapshotName => {
                self.create_snapshot(cx);
                return;
            }
            "enter" if edited.is_builder() => {
                self.add_builder_entry(cx);
                return;
            }
            "enter" => {
                self.save(cx);
                return;
            }
            // Printable text is delivered exclusively by EntityInputHandler.
            _ => return,
        }
        self.finish_editor_edit(before, cx);
        cx.stop_propagation();
    }

    fn handle_input_key(&mut self, key: &str, command: bool, shift: bool, cx: &mut Context<Self>) {
        match (command, key) {
            (true, "a") => self.input_editor_mut().select_all(),
            (true, "c") => {
                if let Some(text) = self.input_editor().selected_text() {
                    cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
                }
            }
            (true, "x") => {
                if let Some(text) = self.input_editor_mut().cut() {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                }
            }
            (true, "v") => {
                if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                    self.input_editor_mut().insert(&text);
                }
            }
            (true, "z") if shift => self.input_editor_mut().redo(),
            (true, "z") => self.input_editor_mut().undo(),
            (false, "left") => self.input_editor_mut().left(shift),
            (false, "right") => self.input_editor_mut().right(shift),
            (false, "home") => self.input_editor_mut().home(shift),
            (false, "end") => self.input_editor_mut().end(shift),
            (false, "backspace") => self.input_editor_mut().backspace(),
            (false, "delete") => self.input_editor_mut().delete(),
            _ => return,
        }
        cx.stop_propagation();
    }
}
