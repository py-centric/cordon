//! Syntax, selection and composition text runs for the shaped editor.

use super::super::editor::syntax::{Language, Token, tokens};
use gpui::{TextRun, TextStyle, UnderlineStyle, px};

pub(super) fn runs(
    text: &str,
    language: Language,
    selection: Option<(usize, usize)>,
    marked: Option<std::ops::Range<usize>>,
    normal: &TextStyle,
    colors: &crate::theme::Palette,
) -> Vec<TextRun> {
    let tokens = tokens(text, language);
    let mut boundaries = vec![0, text.len()];
    for (range, _) in &tokens {
        boundaries.extend([range.start, range.end]);
    }
    if let Some((start, end)) = selection {
        boundaries.extend([start, end]);
    }
    if let Some(range) = &marked {
        boundaries.extend([range.start, range.end]);
    }
    boundaries.sort_unstable();
    boundaries.dedup();
    boundaries
        .windows(2)
        .map(|range| {
            let start = range[0];
            let end = range[1];
            let mut style = normal.clone();
            if let Some((_, token)) = tokens.iter().find(|(r, _)| r.contains(&start)) {
                // Palette text and accent both retain accessible foreground contrast.
                style.color = gpui::Hsla::from(match token {
                    Token::Comment | Token::Number | Token::String => colors.text,
                    Token::Key | Token::Keyword => colors.accent,
                });
                if matches!(token, Token::Key | Token::Keyword) {
                    style.font_weight = gpui::FontWeight::BOLD;
                }
            }
            if selection.is_some_and(|(a, b)| start >= a && start < b) {
                style.color = gpui::Hsla::from(colors.background);
                style.background_color = Some(gpui::Hsla::from(colors.accent));
            }
            if marked.as_ref().is_some_and(|range| range.contains(&start)) {
                style.underline = Some(UnderlineStyle {
                    thickness: px(1.),
                    color: Some(style.color),
                    wavy: false,
                });
            }
            style.to_run(end - start)
        })
        .collect()
}
