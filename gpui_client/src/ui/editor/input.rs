//! Bounded normalization and UTF-16 platform composition operations.

use super::{MAX_BUFFER_BYTES, TextEditor};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

/// Converts a UTF-8 byte offset to a UTF-16 code-unit offset.
pub(super) fn utf8_to_utf16_offset(text: &str, utf8_offset: usize) -> usize {
    text.char_indices()
        .take_while(|(offset, _)| *offset < utf8_offset)
        .map(|(_, character)| character.len_utf16())
        .sum()
}

/// Converts a UTF-16 code-unit offset to a UTF-8 byte offset.
pub(super) fn utf16_to_utf8_offset(text: &str, utf16_offset: usize) -> usize {
    let mut consumed_utf16 = 0;
    for (utf8_offset, character) in text.char_indices() {
        if consumed_utf16 >= utf16_offset {
            return utf8_offset;
        }
        consumed_utf16 += character.len_utf16();
    }
    text.len()
}

pub(super) fn bounded_input(value: &str, multiline: bool, available: usize) -> String {
    let mut result = String::with_capacity(value.len().min(available));
    let mut previous_cr = false;
    for character in value.chars() {
        if character == '\n' && previous_cr {
            previous_cr = false;
            continue;
        }
        previous_cr = character == '\r';
        let character = match character {
            '\r' | '\n' | '\u{2028}' | '\u{2029}' if !multiline => ' ',
            '\r' | '\u{2028}' | '\u{2029}' => '\n',
            '\t' if !multiline => ' ',
            value if value.is_control() && value != '\n' && value != '\t' => continue,
            value => value,
        };
        if result.len() + character.len_utf8() > available {
            break;
        }
        result.push(character);
    }
    result
}

impl TextEditor {
    pub(crate) fn byte_range(&self, range: Range<usize>) -> Range<usize> {
        let start = utf16_to_utf8_offset(&self.text, range.start.min(range.end));
        let end = utf16_to_utf8_offset(&self.text, range.end.max(range.start));
        start..end
    }

    pub(crate) fn utf16_range(&self, range: Range<usize>) -> Range<usize> {
        utf8_to_utf16_offset(&self.text, range.start)..utf8_to_utf16_offset(&self.text, range.end)
    }

    /// Places a caret at the closest preceding grapheme boundary.
    pub fn place_cursor(&mut self, offset: usize, extend: bool) {
        self.begin_selection(extend);
        self.cursor = self.snap_offset(offset);
        self.finish_selection(extend);
    }

    fn snap_offset(&self, offset: usize) -> usize {
        if offset >= self.text.len() {
            return self.text.len();
        }
        self.text
            .grapheme_indices(true)
            .take_while(|(index, _)| *index <= offset)
            .last()
            .map_or(0, |(index, _)| index)
    }

    pub(crate) fn select_range(&mut self, range: Range<usize>) {
        self.cursor = self.snap_offset(range.end);
        self.anchor = Some(self.snap_offset(range.start));
        self.reveal_cursor = true;
    }

    pub(crate) fn replace_platform(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        composing: bool,
        selected: Option<Range<usize>>,
    ) {
        let bytes = range
            .map(|range| self.byte_range(range))
            .or_else(|| self.marked.clone())
            .unwrap_or_else(|| {
                self.selection()
                    .map_or(self.cursor..self.cursor, |(a, b)| a..b)
            });
        // Keep an entire composition in one undo transaction.
        if self.marked.is_none() {
            self.checkpoint();
        }
        let text = bounded_input(
            text,
            self.multiline,
            MAX_BUFFER_BYTES - (self.text.len() - bytes.len()),
        );
        let start = bytes.start;
        self.text.replace_range(bytes, &text);
        self.cursor = start + text.len();
        self.anchor = None;
        self.marked = composing.then_some(start..self.cursor);
        if composing && let Some(range) = selected {
            let a = start + utf16_to_utf8_offset(&text, range.start.min(range.end));
            let b = start + utf16_to_utf8_offset(&text, range.end.max(range.start));
            self.select_range(a..b);
        }
        self.reveal_cursor = true;
    }
}
