use super::*;

#[test]
fn insertion_backspace_delete_and_undo_are_char_safe() {
    let mut editor = TextEditor::new("a\u{00e9}b", false);
    editor.left(false);
    editor.insert("X");
    assert_eq!(editor.text(), "a\u{00e9}Xb");
    editor.backspace();
    assert_eq!(editor.text(), "a\u{00e9}b");
    editor.delete();
    assert_eq!(editor.text(), "a\u{00e9}");
    editor.undo();
    assert_eq!(editor.text(), "a\u{00e9}b");
}

#[test]
fn selection_cut_and_paste_replace_the_range() {
    let mut editor = TextEditor::new("hello world", false);
    editor.home(false);
    editor.right(true);
    editor.right(true);
    editor.right(true);
    editor.right(true);
    editor.right(true);
    assert_eq!(editor.selected_text(), Some("hello"));
    assert_eq!(editor.cut().as_deref(), Some("hello"));
    editor.insert("goodbye");
    assert_eq!(editor.text(), "goodbye world");
}

#[test]
fn multiline_navigation_and_display_caret_work() {
    let mut editor = TextEditor::new("one\ntwo\nthree", true);
    editor.home(false);
    editor.up(false);
    assert_eq!(editor.cursor(), 4);
    editor.down(false);
    assert_eq!(editor.cursor(), 8);
    editor.end(false);
    assert_eq!(editor.cursor(), 13);
    assert!(editor.display_text().contains('\u{258f}'));
    editor.select_all();
    assert_eq!(editor.selected_text(), Some("one\ntwo\nthree"));
}

#[test]
fn empty_and_short_text_operations_are_noops() {
    let mut editor = TextEditor::new("", false);
    editor.backspace();
    editor.delete();
    editor.left(false);
    editor.right(false);
    editor.up(false);
    editor.down(false);
    assert!(editor.is_empty());
    assert!(editor.selected_text().is_none());
}

#[test]
fn word_navigation_and_deletion_skip_whitespace() {
    let mut editor = TextEditor::new("alpha beta gamma", false);
    editor.home(false);
    editor.word_right(false);
    assert_eq!(editor.cursor(), 5);
    editor.word_right(false);
    assert_eq!(editor.cursor(), 10);
    editor.word_left(false);
    assert_eq!(editor.cursor(), 6);
    editor.word_right(false);
    assert_eq!(editor.cursor(), 10);
    editor.delete_word_backward();
    assert_eq!(editor.text(), "alpha  gamma");
    editor.delete_word_forward();
    assert_eq!(editor.text(), "alpha ");
}

#[test]
fn redo_restores_undone_text_and_new_edits_clear_it() {
    let mut editor = TextEditor::new("abc", false);
    editor.insert("d");
    assert_eq!(editor.text(), "abcd");
    editor.undo();
    assert_eq!(editor.text(), "abc");
    editor.redo();
    assert_eq!(editor.text(), "abcd");
    editor.undo();
    editor.insert("x");
    editor.redo();
    assert_eq!(editor.text(), "abcx");
}

#[test]
fn indent_and_outdent_shift_multiline_selections() {
    let mut editor = TextEditor::new("one\ntwo", true);
    editor.select_all();
    editor.indent(2);
    assert_eq!(editor.text(), "  one\n  two");
    editor.outdent(2);
    assert_eq!(editor.text(), "one\ntwo");
}

#[test]
fn newline_and_document_motion_respect_lines() {
    let mut editor = TextEditor::new("  one\ntwo", true);
    editor.document_start(false);
    editor.home(false);
    assert_eq!(editor.current_line_indent(), "  ");
    editor.document_end(false);
    assert_eq!(editor.cursor(), 9);
    editor.document_start(false);
    assert_eq!(editor.cursor(), 0);
    assert_eq!(editor.line_column(), (1, 1));
    assert_eq!(editor.line_count(), 2);
}

#[test]
fn display_parts_include_selection_offsets() {
    let mut editor = TextEditor::new("hello", false);
    editor.home(false);
    editor.right(true);
    let (display, selection) = editor.display_parts();
    assert!(display.contains('\u{258f}'));
    assert_eq!(selection, Some((0, 1)));
}

#[test]
fn grapheme_clusters_move_and_delete_as_one_unit() {
    let mut editor = TextEditor::new("e\u{301}x", false);
    editor.left(false);
    assert_eq!(editor.cursor(), 3);
    editor.left(false);
    assert_eq!(editor.cursor(), 0);
    editor.right(false);
    assert_eq!(editor.cursor(), 3);
    editor.right(false);
    assert_eq!(editor.cursor(), 4);
    editor.backspace();
    assert_eq!(editor.text(), "e\u{301}");
    assert_eq!(editor.cursor(), 3);
    editor.backspace();
    assert_eq!(editor.text(), "");
    assert_eq!(editor.cursor(), 0);

    let mut editor = TextEditor::new("e\u{301}x", false);
    editor.home(false);
    editor.delete();
    assert_eq!(editor.text(), "x");
}

#[test]
fn find_next_replace_and_replace_all_are_unicode_safe() {
    let mut editor = TextEditor::new("alpha beta alpha", false);
    editor.document_start(false);
    assert!(editor.find_next("alpha", false));
    assert_eq!(editor.selected_text(), Some("alpha"));
    assert!(editor.find_next("alpha", false));
    assert_eq!(editor.selection(), Some((11, 16)));
    assert!(editor.find_next("alpha", true));
    assert_eq!(editor.selection(), Some((0, 5)));
    assert!(!editor.find_next("missing", false));

    editor.select_range(0..5);
    assert!(editor.replace_match("alpha", "A"));
    assert_eq!(editor.text(), "A beta alpha");
    assert_eq!(editor.replace_all("alpha", "X"), 1);
    assert_eq!(editor.text(), "A beta X");

    let mut unicode = TextEditor::new("éé", false);
    unicode.document_start(false);
    assert!(unicode.find_next("é", false));
    assert_eq!(unicode.selected_text(), Some("é"));
    assert_eq!(unicode.replace_all("é", "e"), 2);
    assert_eq!(unicode.text(), "ee");
}

#[test]
fn find_panel_starts_with_selection_and_replace_mode() {
    let mut editor = TextEditor::new("query", false);
    editor.select_all();
    editor.open_find(true);
    let panel = editor.find.as_ref().unwrap_or_else(|| panic!("find panel"));
    assert_eq!(panel.query.text(), "query");
    assert!(panel.replace);
    editor.find_next("query", false);
    assert_eq!(editor.selected_text(), Some("query"));
}
