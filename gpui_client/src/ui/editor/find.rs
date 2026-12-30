//! Literal Unicode-safe find and replace, with independent query inputs.

use super::{MAX_BUFFER_BYTES, TextEditor, input::bounded_input};

#[derive(Debug, Clone)]
pub(crate) struct FindPanel {
    pub query: TextEditor,
    pub replacement: TextEditor,
    pub replace: bool,
    pub replacement_active: bool,
}

impl TextEditor {
    pub(crate) fn open_find(&mut self, replace: bool) {
        let query = self.selected_text().unwrap_or_default().to_owned();
        let panel = self.find.get_or_insert_with(|| {
            Box::new(FindPanel {
                query: Self::new("", false),
                replacement: Self::new("", false),
                replace,
                replacement_active: false,
            })
        });
        panel.replace = replace;
        panel.replacement_active = false;
        if !query.is_empty() {
            panel.query.set_text(query);
        }
        panel.query.select_all();
    }

    /// Finds the next literal match, wrapping once at document boundaries.
    pub fn find_next(&mut self, query: &str, backwards: bool) -> bool {
        if query.is_empty() {
            return false;
        }
        let (start, end) = self.selection().unwrap_or((self.cursor, self.cursor));
        let found = if backwards {
            self.text[..start]
                .rfind(query)
                .or_else(|| self.text[start..].rfind(query).map(|index| start + index))
        } else {
            self.text[end..]
                .find(query)
                .map(|index| end + index)
                .or_else(|| self.text[..end].find(query))
        };
        if let Some(start) = found {
            self.select_range(start..start + query.len());
            true
        } else {
            false
        }
    }

    /// Replaces the current exact match and selects the next match.
    pub fn replace_match(&mut self, query: &str, replacement: &str) -> bool {
        if query.is_empty() {
            return false;
        }
        if self.selected_text() == Some(query) {
            self.insert(replacement);
            self.find_next(query, false);
            true
        } else {
            self.find_next(query, false);
            false
        }
    }

    /// Replaces all non-overlapping literal matches in one undo transaction.
    pub fn replace_all(&mut self, query: &str, replacement: &str) -> usize {
        if query.is_empty() {
            return 0;
        }
        let replacement = bounded_input(replacement, self.multiline, MAX_BUFFER_BYTES);
        let count = self.text.matches(query).count();
        if count == 0 {
            return 0;
        }
        let base = self.text.len() - count * query.len();
        if replacement
            .len()
            .checked_mul(count)
            .and_then(|size| size.checked_add(base))
            .is_none_or(|size| size > MAX_BUFFER_BYTES)
        {
            return 0;
        }
        self.checkpoint();
        self.text = self.text.replace(query, &replacement);
        self.cursor = self.text.len();
        self.anchor = None;
        count
    }
}
