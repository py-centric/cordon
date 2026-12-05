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
