//! Small deterministic lexer for Cordonfile, TOML and JSON editor decorations.

use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Language {
    Plain,
    Cordonfile,
    Toml,
    Json,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    Comment,
    String,
    Key,
    Number,
    Keyword,
}

pub(crate) fn tokens(text: &str, language: Language) -> Vec<(Range<usize>, Token)> {
    if language == Language::Plain {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut cursor = 0;
    let bytes = text.as_bytes();
    let mut line_start = true;
    while cursor < bytes.len() {
        let start = cursor;
        let byte = bytes[cursor];
        if byte == b'\n' {
            line_start = true;
            cursor += 1;
            continue;
        }
        if byte.is_ascii_whitespace() {
            cursor += 1;
            continue;
        }
        if byte == b'#' && language != Language::Json {
            cursor += text[cursor..].find('\n').unwrap_or(bytes.len() - cursor);
            result.push((start..cursor, Token::Comment));
            continue;
        }
        let token = if byte == b'"' || byte == b'\'' {
            let quote = byte;
            cursor += 1;
            while cursor < bytes.len() {
                if bytes[cursor] == b'\\' {
                    cursor = (cursor + 2).min(bytes.len());
                } else if bytes[cursor] == quote {
                    cursor += 1;
                    break;
                } else {
                    cursor += 1;
                }
            }
            if language == Language::Json && text[cursor..].trim_start().starts_with(':') {
                Token::Key
            } else {
                Token::String
            }
        } else if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            cursor += 1;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric()
                    || matches!(bytes[cursor], b'_' | b'-' | b'.' | b'+'))
            {
                cursor += 1;
            }
            let value = &text[start..cursor];
            if matches!(value, "true" | "false" | "null") {
                Token::Keyword
            } else if byte.is_ascii_digit() || byte == b'-' {
                Token::Number
            } else if (language == Language::Cordonfile && line_start)
                || (language == Language::Toml && text[cursor..].trim_start().starts_with('='))
            {
                Token::Key
            } else {
                line_start = false;
                continue;
            }
        } else {
            cursor += text[cursor..].chars().next().map_or(1, char::len_utf8);
            line_start = false;
            continue;
        };
        result.push((start..cursor, token));
        line_start = false;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lexers_preserve_utf8_and_cover_each_format() {
        for (text, language) in [
            ("PROFILE ai-agent # note", Language::Cordonfile),
            ("name = \"日本語\"\nactive=true", Language::Toml),
            ("{\"é\": 42, \"ok\": true}", Language::Json),
        ] {
            let spans = tokens(text, language);
            assert!(!spans.is_empty());
            for (range, _) in spans {
                assert!(text.get(range).is_some());
            }
        }
        assert!(tokens("plain", Language::Plain).is_empty());
    }
}
