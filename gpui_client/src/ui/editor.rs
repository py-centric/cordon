//! Small, testable text editor used by the GPUI form fields.

use input::bounded_input;
use unicode_segmentation::UnicodeSegmentation;

/// Maximum editable UTF-8 buffer size.
pub const MAX_BUFFER_BYTES: usize = 1024 * 1024;

/// One undo checkpoint.
#[derive(Debug, Clone)]
struct Snapshot {
    text: String,
    cursor: usize,
    anchor: Option<usize>,
}

/// Cursor and selection state for a text field.
#[derive(Debug, Clone)]
pub struct TextEditor {
    text: String,
    cursor: usize,
    anchor: Option<usize>,
    multiline: bool,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    pub(super) marked: Option<std::ops::Range<usize>>,
    pub(super) geometry: Option<geometry::EditorGeometry>,
    pub(super) dragging: bool,
    pub(super) reveal_cursor: bool,
    pub(super) find: Option<Box<find::FindPanel>>,
}

impl TextEditor {
    /// Creates an editor.
    #[must_use]
    pub fn new(text: impl Into<String>, multiline: bool) -> Self {
        let text = bounded_input(&text.into(), multiline, MAX_BUFFER_BYTES);
        let cursor = text.len();
        Self {
            text,
            cursor,
            anchor: None,
            multiline,
            undo: Vec::new(),
            redo: Vec::new(),
            marked: None,
            geometry: None,
            dragging: false,
            reveal_cursor: true,
            find: None,
        }
    }

    /// Replaces the text and moves the cursor to the end.
    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = bounded_input(&text.into(), self.multiline, MAX_BUFFER_BYTES);
        self.cursor = self.text.len();
        self.anchor = None;
        self.undo.clear();
        self.redo.clear();
        self.marked = None;
        self.geometry = None;
        self.reveal_cursor = true;
    }

    /// Current text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// True when the field accepts newlines.
    #[must_use]
    pub const fn multiline(&self) -> bool {
        self.multiline
    }

    /// Cursor byte offset.
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Returns the selected range, normalized.
    #[must_use]
    pub fn selection(&self) -> Option<(usize, usize)> {
        self.anchor
            .filter(|anchor| *anchor != self.cursor)
            .map(|anchor| {
                if anchor <= self.cursor {
                    (anchor, self.cursor)
                } else {
                    (self.cursor, anchor)
                }
            })
    }

    /// Selected text.
    #[must_use]
    pub fn selected_text(&self) -> Option<&str> {
        self.selection().map(|(start, end)| &self.text[start..end])
    }

    /// Returns the display text with a caret marker at the cursor.
    #[must_use]
    pub fn display_text(&self) -> String {
        self.display_parts().0
    }

    /// Returns display text plus the selected byte range after caret insertion.
    #[must_use]
    pub fn display_parts(&self) -> (String, Option<(usize, usize)>) {
        let caret = '\u{258f}';
        let caret_len = caret.len_utf8();
        let mut display = String::with_capacity(self.text.len() + caret_len);
        display.push_str(&self.text[..self.cursor]);
        display.push(caret);
        display.push_str(&self.text[self.cursor..]);
        let selection = self.selection().map(|(start, end)| {
            if self.cursor <= start {
                (start + caret_len, end + caret_len)
            } else {
                (start, end)
            }
        });
        (display, selection)
    }

    /// One-based line and column for the status bar.
    #[must_use]
    pub fn line_column(&self) -> (usize, usize) {
        let line = self.text[..self.cursor].matches('\n').count() + 1;
        let line_start = self.line_start();
        let column = self.text[line_start..self.cursor].graphemes(true).count() + 1;
        (line, column)
    }

    /// Total number of lines.
    #[cfg(test)]
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.text.matches('\n').count() + 1
    }

    /// Leading whitespace of the line containing the cursor.
    #[must_use]
    pub fn current_line_indent(&self) -> String {
        let start = self.line_start();
        let end = self.line_end();
        self.text[start..end]
            .chars()
            .take_while(|character| character.is_whitespace())
            .collect()
    }

    /// Inserts text, replacing any selection.
    pub fn insert(&mut self, value: &str) {
        let removed = self.selection().map_or(0, |(start, end)| end - start);
        let value = bounded_input(
            value,
            self.multiline,
            MAX_BUFFER_BYTES - (self.text.len() - removed),
        );
        if value.is_empty() && removed == 0 {
            return;
        }
        self.checkpoint();
        self.delete_selection();
        self.text.insert_str(self.cursor, &value);
        self.cursor += value.len();
        self.anchor = None;
        self.marked = None;
    }

    /// Backspace.
    pub fn backspace(&mut self) {
        if self.selection().is_some() {
            self.checkpoint();
            self.delete_selection();
            return;
        }
        let Some(start) = previous_grapheme_start(&self.text, self.cursor) else {
            return;
        };
        self.checkpoint();
        self.text.replace_range(start..self.cursor, "");
        self.cursor = start;
    }

    /// Delete forward.
    pub fn delete(&mut self) {
        if self.selection().is_some() {
            self.checkpoint();
            self.delete_selection();
            return;
        }
        let Some(end) = next_grapheme_end(&self.text, self.cursor) else {
            return;
        };
        self.checkpoint();
        self.text.replace_range(self.cursor..end, "");
    }

    /// Moves left.
    pub fn left(&mut self, extend: bool) {
        self.begin_selection(extend);
        if let Some(start) = previous_grapheme_start(&self.text, self.cursor) {
            self.cursor = start;
        }
        self.finish_selection(extend);
    }

    /// Moves right.
    pub fn right(&mut self, extend: bool) {
        self.begin_selection(extend);
        if let Some(end) = next_grapheme_end(&self.text, self.cursor) {
            self.cursor = end;
        }
        self.finish_selection(extend);
    }

    /// Moves to the start of the current line, toggling to the first non-whitespace character.
    pub fn home(&mut self, extend: bool) {
        self.begin_selection(extend);
        let start = self.line_start();
        let end = self.line_end();
        let first = self.text[start..end]
            .find(|character: char| !character.is_whitespace())
            .map_or(start, |offset| start + offset);
        self.cursor = if self.cursor == first && first != start {
            start
        } else {
            first
        };
        self.finish_selection(extend);
    }

    /// Moves to the end of the current line.
    pub fn end(&mut self, extend: bool) {
        self.begin_selection(extend);
        self.cursor = self.line_end();
        self.finish_selection(extend);
    }

    /// Moves up one line, preserving the column where possible.
    pub fn up(&mut self, extend: bool) {
        if !self.multiline {
            return;
        }
        self.begin_selection(extend);
        let column = self.text[self.line_start()..self.cursor]
            .graphemes(true)
            .count();
        if self.line_start() == 0 {
            self.cursor = 0;
        } else {
            let previous_end = self.line_start() - 1;
            let previous_start = self.text[..previous_end]
                .rfind('\n')
                .map_or(0, |index| index + 1);
            self.cursor =
                grapheme_offset(&self.text[previous_start..previous_end], column) + previous_start;
        }
        self.finish_selection(extend);
    }

    /// Moves down one line, preserving the column where possible.
    pub fn down(&mut self, extend: bool) {
        if !self.multiline {
            return;
        }
        self.begin_selection(extend);
        let column = self.text[self.line_start()..self.cursor]
            .graphemes(true)
            .count();
        let end = self.line_end();
        if end == self.text.len() {
            self.cursor = end;
        } else {
            let next_start = end + 1;
            let next_end = self.text[next_start..]
                .find('\n')
                .map_or(self.text.len(), |index| next_start + index);
            self.cursor = grapheme_offset(&self.text[next_start..next_end], column) + next_start;
        }
        self.finish_selection(extend);
    }

    /// Selects everything.
    pub fn select_all(&mut self) {
        self.anchor = Some(0);
        self.cursor = self.text.len();
    }

    /// Removes the selection and returns it.
    pub fn cut(&mut self) -> Option<String> {
        let selected = self.selected_text()?.to_owned();
        self.checkpoint();
        self.delete_selection();
        Some(selected)
    }

    /// Returns true when the editor is empty.
    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
    }

    fn delete_selection(&mut self) {
        if let Some((start, end)) = self.selection() {
            self.text.replace_range(start..end, "");
            self.cursor = start;
            self.anchor = None;
        }
    }

    fn begin_selection(&mut self, extend: bool) {
        if extend && self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
    }

    fn finish_selection(&mut self, extend: bool) {
        self.reveal_cursor = true;
        self.marked = None;
        if !extend {
            self.anchor = None;
        }
    }

    fn line_start(&self) -> usize {
        self.text[..self.cursor]
            .rfind('\n')
            .map_or(0, |index| index + 1)
    }

    fn line_end(&self) -> usize {
        self.text[self.cursor..]
            .find('\n')
            .map_or(self.text.len(), |index| self.cursor + index)
    }
}

fn grapheme_offset(text: &str, column: usize) -> usize {
    text.grapheme_indices(true)
        .nth(column)
        .map_or(text.len(), |(index, _)| index)
}

fn previous_grapheme_start(text: &str, cursor: usize) -> Option<usize> {
    if cursor == 0 {
        return None;
    }
    text[..cursor]
        .grapheme_indices(true)
        .next_back()
        .map(|(index, _)| index)
}

fn next_grapheme_end(text: &str, cursor: usize) -> Option<usize> {
    if cursor >= text.len() {
        return None;
    }
    text[cursor..]
        .graphemes(true)
        .next()
        .map(|grapheme| cursor + grapheme.len())
}

pub(super) mod find;
pub(super) mod geometry;
mod input;
mod ops;
mod platform;
pub(super) mod syntax;

#[cfg(test)]
#[path = "editor_tests.rs"]
mod tests;
