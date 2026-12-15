//! Native platform text input and IME bridge.

use super::super::CordonApp;
use super::input::utf8_to_utf16_offset;
use gpui::{Bounds, Context, EntityInputHandler, Pixels, Point, UTF16Selection, Window};
use std::ops::Range;

impl EntityInputHandler for CordonApp {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        if self.active_field == super::super::Field::ConnectionToken {
            return None;
        }
        let editor = self.input_editor();
        let range = editor.byte_range(range);
        *adjusted = Some(editor.utf16_range(range.clone()));
        editor.text().get(range).map(str::to_owned)
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let editor = self.input_editor();
        let (start, end) = editor
            .selection()
            .unwrap_or((editor.cursor(), editor.cursor()));
        Some(UTF16Selection {
            range: editor.utf16_range(start..end),
            reversed: editor.cursor() == start && start != end,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        let editor = self.input_editor();
        editor.marked.clone().map(|range| editor.utf16_range(range))
    }

    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.input_editor_mut().marked = None;
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.editor_input_enabled() {
            return;
        }
        let before = self.text(self.active_field);
        self.input_editor_mut()
            .replace_platform(range, text, false, None);
        self.finish_editor_edit(before, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.editor_input_enabled() {
            return;
        }
        let before = self.text(self.active_field);
        self.input_editor_mut()
            .replace_platform(range, text, true, selected);
        self.finish_editor_edit(before, cx);
    }

    fn bounds_for_range(
        &mut self,
        range: Range<usize>,
        _: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let editor = self.input_editor();
        editor
            .geometry
            .as_ref()?
            .caret(editor.byte_range(range).start)
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let editor = self.input_editor();
        Some(utf8_to_utf16_offset(
            editor.text(),
            editor.geometry.as_ref()?.hit(point),
        ))
    }

    fn set_selected_text_range(
        &mut self,
        range: Range<usize>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let editor = self.input_editor_mut();
        editor.select_range(editor.byte_range(range));
        cx.notify();
    }

    fn text_length_utf16(&mut self, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        Some(self.input_editor().text().encode_utf16().count())
    }

    fn accepts_text_input(&self, _: &mut Window, _: &mut Context<Self>) -> bool {
        self.editor_input_enabled()
    }
}
