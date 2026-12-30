//! URL, redaction, and problem-detail helpers for the API client.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// Percent-encodes one URL path segment.
#[must_use]
pub(crate) fn encode_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

pub(crate) fn normalize_base(base: &str) -> Result<String, String> {
    let trimmed = base.trim();
    let url = reqwest::Url::parse(trimmed).map_err(|e| format!("invalid API URL: {e}"))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "API URL scheme must be http or https, not '{other}'"
            ));
        }
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("API URL must not contain a query or fragment".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("API URL must not contain credentials; use the bearer token field".to_owned());
    }
    if url.host_str().is_none() {
        return Err("API URL must have a host".to_owned());
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

pub(crate) fn is_loopback(base: &str) -> bool {
    reqwest::Url::parse(base)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .is_some_and(|host| {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            host == "localhost"
                || host.ends_with(".localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        })
}

pub(crate) fn new_idempotency_key() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("cordon-gpui-{}-{nanos}-{sequence}", std::process::id())
}

pub(crate) fn format_problem(method: &str, path: &str, status: u16, text: &str) -> String {
    let redacted = redact(text);
    if let Ok(problem) = serde_json::from_str::<Value>(&redacted) {
        let title = problem.get("title").and_then(Value::as_str);
        let detail = problem.get("detail").and_then(Value::as_str);
        let trace = problem.get("trace_id").and_then(Value::as_str);
        if title.is_some() || detail.is_some() {
            let mut message = format!("{method} {path} -> {status}");
            if let Some(title) = title {
                message.push_str(": ");
                message.push_str(title);
            }
            if let Some(detail) = detail {
                message.push_str(" - ");
                message.push_str(detail);
            }
            if let Some(trace) = trace {
                message.push_str(" (trace ");
                message.push_str(trace);
                message.push(')');
            }
            return message;
        }
    }
    format!("{method} {path} -> {status}: {}", truncate(&redacted, 512))
}

pub(crate) fn redact(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find("Bearer ") {
        output.push_str(&rest[..index]);
        output.push_str("Bearer [redacted]");
        rest = &rest[index + "Bearer ".len()..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\\' || c == ',')
            .unwrap_or(rest.len());
        rest = &rest[end..];
    }
    output.push_str(rest);
    output
}

pub(crate) fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    text.chars().take(limit).collect::<String>() + "..."
}
