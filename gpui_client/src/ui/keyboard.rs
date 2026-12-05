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
        match self.active_field {
            Field::Search => &self.search,
            Field::SimProfile => &self.simulator.profile,
            Field::SimUrl => &self.simulator.url,
            Field::SimMethod => &self.simulator.method,
            Field::SimBody => &self.simulator.body,
            _ => self
                .editors
                .get(&self.active_field)
                .unwrap_or_else(|| self.editors.get(&Field::Name).expect("name editor")),
        }
    }

    fn active_editor_mut(&mut self) -> &mut TextEditor {
        match self.active_field {
            Field::Search => &mut self.search,
            Field::SimProfile => &mut self.simulator.profile,
            Field::SimUrl => &mut self.simulator.url,
            Field::SimMethod => &mut self.simulator.method,
            Field::SimBody => &mut self.simulator.body,
            _ => {
                if self.editors.contains_key(&self.active_field) {
                    return self
                        .editors
                        .get_mut(&self.active_field)
                        .expect("active editor");
                }
                self.editors.get_mut(&Field::Name).expect("name editor")
            }
        }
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
        if command {
            match key {
                "a" => self.active_editor_mut().select_all(),
                "c" => {
                    if let Some(text) = self.active_editor().selected_text() {
                        cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
                    }
                }
                "x" => {
                    if let Some(text) = self.active_editor_mut().cut() {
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
                "z" => {
                    self.active_editor_mut().undo();
                    self.sync_form();
                }
                "tab" => {
                    self.cycle_tab(if modifiers.shift { -1 } else { 1 });
                }
                "s" => self.save(cx),
                _ => {}
            }
            cx.notify();
            return;
        }
        let edited = self.active_field;
        let before = self.text(edited);
        match key {
            "backspace" => self.active_editor_mut().backspace(),
            "delete" => self.active_editor_mut().delete(),
            "left" => self.active_editor_mut().left(modifiers.shift),
            "right" => self.active_editor_mut().right(modifiers.shift),
            "up" => self.active_editor_mut().up(modifiers.shift),
            "down" => self.active_editor_mut().down(modifiers.shift),
            "home" => self.active_editor_mut().home(modifiers.shift),
            "end" => self.active_editor_mut().end(modifiers.shift),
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
            "enter" if self.active_editor().multiline() => self.active_editor_mut().insert("\n"),
            "enter" => {
                self.save(cx);
                return;
            }
            "space" => self.active_editor_mut().insert(" "),
            key if key.chars().count() == 1 => {
                let text = event.keystroke.key_char.as_deref().unwrap_or(key);
                self.active_editor_mut().insert(text);
            }
            _ => {}
        }
        self.sync_form();
        if self.text(edited) != before {
            self.mark_field_edited(edited);
        }
        cx.notify();
    }
}
