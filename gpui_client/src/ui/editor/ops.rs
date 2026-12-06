//! Extended editing operations for the workbench text editor.

use unicode_segmentation::UnicodeSegmentation;

use super::*;

impl TextEditor {
    /// Moves left by one word.
    pub fn word_left(&mut self, extend: bool) {
        self.begin_selection(extend);
        if let Some(start) = previous_word_start(&self.text, self.cursor) {
            self.cursor = start;
        }
        self.finish_selection(extend);
    }

    /// Moves right by one word.
    pub fn word_right(&mut self, extend: bool) {
        self.begin_selection(extend);
        if let Some(end) = next_word_end(&self.text, self.cursor) {
            self.cursor = end;
        }
        self.finish_selection(extend);
    }

    /// Moves up by a page-sized number of lines.
    pub fn page_up(&mut self, extend: bool) {
        for _ in 0..10 {
            self.up(extend);
        }
    }

    /// Moves down by a page-sized number of lines.
    pub fn page_down(&mut self, extend: bool) {
        for _ in 0..10 {
            self.down(extend);
        }
    }

    /// Moves to the start of the document.
    pub fn document_start(&mut self, extend: bool) {
        self.begin_selection(extend);
        self.cursor = 0;
        self.finish_selection(extend);
    }

    /// Moves to the end of the document.
    pub fn document_end(&mut self, extend: bool) {
        self.begin_selection(extend);
        self.cursor = self.text.len();
        self.finish_selection(extend);
    }

    /// Deletes the word before the cursor.
    pub fn delete_word_backward(&mut self) {
        if self.selection().is_some() {
            self.checkpoint();
            self.delete_selection();
            return;
        }
        let Some(start) = previous_word_start(&self.text, self.cursor) else {
            return;
        };
        self.checkpoint();
        self.text.replace_range(start..self.cursor, "");
        self.cursor = start;
        self.anchor = None;
    }

    /// Deletes the word after the cursor.
    pub fn delete_word_forward(&mut self) {
        if self.selection().is_some() {
            self.checkpoint();
            self.delete_selection();
            return;
        }
        let Some(end) = next_word_end(&self.text, self.cursor) else {
            return;
        };
        self.checkpoint();
        self.text.replace_range(self.cursor..end, "");
        self.anchor = None;
    }

    /// Inserts indentation at the cursor or across selected lines.
    pub fn indent(&mut self, tab_size: u8) {
        let spaces = " ".repeat(usize::from(tab_size.clamp(1, 8)));
        if let Some((start, end)) = self.selection()
            && self.text[start..end].contains('\n')
        {
            self.checkpoint();
            let line_starts = self.line_starts_between(start, end);
            if self.text.len() + line_starts.len() * spaces.len() > MAX_BUFFER_BYTES {
                return;
            }
            let original_cursor = self.cursor;
            let original_anchor = self.anchor.unwrap_or(original_cursor);
            for line_start in line_starts.iter().rev() {
                self.text.insert_str(*line_start, &spaces);
            }
            let shift = |position: usize| {
                position
                    + spaces.len()
                        * line_starts
                            .iter()
                            .filter(|line_start| **line_start <= position)
                            .count()
            };
            self.cursor = shift(original_cursor);
            self.anchor = Some(shift(original_anchor));
            return;
        }
        let column = self.text[self.line_start()..self.cursor]
            .graphemes(true)
            .count();
        let width = usize::from(tab_size.clamp(1, 8));
        let padding = width - (column % width);
        self.insert(&" ".repeat(padding));
    }

    /// Removes one indentation level from the cursor or selected lines.
    pub fn outdent(&mut self, tab_size: u8) {
        let width = usize::from(tab_size.clamp(1, 8));
        if let Some((start, end)) = self.selection()
            && self.text[start..end].contains('\n')
        {
            self.checkpoint();
            let line_starts = self.line_starts_between(start, end);
            let original_cursor = self.cursor;
            let original_anchor = self.anchor.unwrap_or(original_cursor);
            let mut removed = Vec::new();
            for line_start in line_starts.iter().rev() {
                let count = self.text[*line_start..]
                    .chars()
                    .take(width)
                    .take_while(|character| *character == ' ')
                    .count();
                if count > 0 {
                    self.text
                        .replace_range(*line_start..*line_start + count, "");
                }
                removed.push((*line_start, count));
            }
            let shift = |position: usize| {
                position
                    - removed
                        .iter()
                        .filter(|(line_start, count)| *count > 0 && *line_start < position)
                        .map(|(start, count)| (*count).min(position.saturating_sub(*start)))
                        .sum::<usize>()
            };
            self.cursor = shift(original_cursor);
            self.anchor = Some(shift(original_anchor));
            return;
        }
        let start = self.line_start();
        let removable = self.text[start..]
            .chars()
            .take(width)
            .take_while(|character| *character == ' ')
            .count();
        if removable > 0 {
            self.checkpoint();
            self.text.replace_range(start..start + removable, "");
            self.cursor = self
                .cursor
                .saturating_sub(removable.min(self.cursor - start));
            self.anchor = None;
        }
    }

    /// Undoes the last mutation.
    pub fn undo(&mut self) {
        if let Some(snapshot) = self.undo.pop() {
            self.redo.push(self.snapshot());
            self.restore(snapshot);
        }
    }

    /// Redoes the last undone mutation.
    pub fn redo(&mut self) {
        if let Some(snapshot) = self.redo.pop() {
            self.undo.push(self.snapshot());
            self.restore(snapshot);
        }
    }

    pub(super) fn snapshot(&self) -> Snapshot {
        Snapshot {
            text: self.text.clone(),
            cursor: self.cursor,
            anchor: self.anchor,
        }
    }

    pub(super) fn restore(&mut self, snapshot: Snapshot) {
        self.text = snapshot.text;
        self.cursor = snapshot.cursor;
        self.anchor = snapshot.anchor;
        self.marked = None;
        self.reveal_cursor = true;
    }

    pub(super) fn checkpoint(&mut self) {
        self.undo.push(self.snapshot());
        self.redo.clear();
        self.marked = None;
        self.reveal_cursor = true;
        while self.undo.len() > 200
            || self
                .undo
                .iter()
                .map(|snapshot| snapshot.text.len())
                .sum::<usize>()
                > 8 * MAX_BUFFER_BYTES
        {
            self.undo.remove(0);
        }
    }

    fn line_start_of(&self, position: usize) -> usize {
        self.text[..position]
            .rfind('\n')
            .map_or(0, |index| index + 1)
    }

    fn line_starts_between(&self, start: usize, end: usize) -> Vec<usize> {
        let mut starts = Vec::new();
        let mut index = self.line_start_of(start);
        loop {
            starts.push(index);
            let Some(next) = self.text[index..]
                .find('\n')
                .map(|offset| index + offset + 1)
            else {
                break;
            };
            if next >= end {
                break;
            }
            index = next;
        }
        starts
    }
}

fn is_word_character(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '-' | '.' | '/' | ':' | '@')
}

fn previous_word_start(text: &str, cursor: usize) -> Option<usize> {
    if cursor == 0 {
        return None;
    }
    let mut index = cursor;
    while let Some(previous) = previous_grapheme_start(text, index) {
        let character = text[previous..index].chars().next()?;
        if is_word_character(character) {
            break;
        }
        index = previous;
    }
    while let Some(previous) = previous_grapheme_start(text, index) {
        let character = text[previous..index].chars().next()?;
        if !is_word_character(character) {
            break;
        }
        index = previous;
    }
    (index < cursor).then_some(index)
}

fn next_word_end(text: &str, cursor: usize) -> Option<usize> {
    if cursor >= text.len() {
        return None;
    }
    let mut index = cursor;
    while let Some(next) = next_grapheme_end(text, index) {
        let character = text[index..next].chars().next()?;
        if is_word_character(character) {
            break;
        }
        index = next;
    }
    while let Some(next) = next_grapheme_end(text, index) {
        let character = text[index..next].chars().next()?;
        if !is_word_character(character) {
            break;
        }
        index = next;
    }
    (index > cursor).then_some(index)
}
