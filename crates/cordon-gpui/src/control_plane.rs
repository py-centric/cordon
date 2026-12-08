#![forbid(unsafe_code)]
//! Lightweight synchronous HTTP/1.1 client for the Cordon `:8095` Control Plane.
//!
//! Uses `std::net::TcpStream` with a strict 300ms timeout so health probes never
//! stall the GPUI render loop.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Snapshot of a running or recent sandbox returned by `:8095/api/v1/sandboxes`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxEntry {
    pub id: String,
    pub profile: String,
    pub status: String,
    pub pid: Option<u32>,
}

/// Live `:8095` Control Plane probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneSnapshot {
    pub endpoint: String,
    pub online: bool,
    pub status_line: String,
    pub sandboxes: Vec<SandboxEntry>,
}

impl ControlPlaneSnapshot {
    pub fn offline(endpoint: &str, detail: String) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            online: false,
            status_line: detail,
            sandboxes: Vec::new(),
        }
    }
}

/// Extract `host:port` from an HTTP URL such as `http://127.0.0.1:8095`.
pub fn parse_host_port(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or("127.0.0.1:8095");
    if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:8095")
    }
}

fn http_get(host_port: &str, path: &str, timeout: Duration) -> Result<String, String> {
    let addr: SocketAddr = host_port
        .parse()
        .map_err(|e| format!("invalid socket address {host_port}: {e}"))?;
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    Ok(buf)
}

fn split_http_body(raw: &str) -> (&str, &str) {
    if let Some((head, body)) = raw.split_once("\r\n\r\n") {
        (head.lines().next().unwrap_or(""), body.trim())
    } else {
        ("", raw.trim())
    }
}

/// Parse `/api/v1/sandboxes` JSON array or object payload defensively.
pub fn parse_sandboxes_json(body: &str) -> Vec<SandboxEntry> {
    if let Ok(list) = serde_json::from_str::<Vec<SandboxEntry>>(body) {
        return list;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(arr) = val.get("sandboxes").and_then(|v| v.as_array())
    {
        return arr
            .iter()
            .filter_map(|item| {
                Some(SandboxEntry {
                    id: item.get("id")?.as_str()?.to_string(),
                    profile: item
                        .get("profile")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                    status: item
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("running")
                        .to_string(),
                    pid: item.get("pid").and_then(|v| v.as_u64()).map(|n| n as u32),
                })
            })
            .collect();
    }
    Vec::new()
}

/// Probe `:8095/health` and `:8095/api/v1/sandboxes`.
pub fn probe_control_plane(endpoint: &str) -> ControlPlaneSnapshot {
    let host_port = parse_host_port(endpoint);
    let timeout = Duration::from_millis(300);
    match http_get(&host_port, "/health", timeout) {
        Ok(raw) => {
            let (status_line, _) = split_http_body(&raw);
            let online = status_line.contains("200");
            let sandboxes = if online {
                http_get(&host_port, "/api/v1/sandboxes", timeout)
                    .ok()
                    .map(|resp| {
                        let (_, body) = split_http_body(&resp);
                        parse_sandboxes_json(body)
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            ControlPlaneSnapshot {
                endpoint: endpoint.to_string(),
                online,
                status_line: if online {
                    format!("ONLINE ({status_line})")
                } else {
                    format!("DEGRADED ({status_line})")
                },
                sandboxes,
            }
        }
        Err(_) => ControlPlaneSnapshot::offline(
            endpoint,
            "OFFLINE - Start daemon with: cordon serve --port 8095".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_port_cleanly() {
        assert_eq!(parse_host_port("http://127.0.0.1:8095"), "127.0.0.1:8095");
        assert_eq!(
            parse_host_port("http://127.0.0.1:8095/health"),
            "127.0.0.1:8095"
        );
        assert_eq!(parse_host_port("127.0.0.1"), "127.0.0.1:8095");
    }

    #[test]
    fn parses_sandbox_array_and_wrapped_object() {
        let raw_arr = r#"[{"id":"sbx-01","profile":"ai-agent","status":"running","pid":4242}]"#;
        let parsed = parse_sandboxes_json(raw_arr);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "sbx-01");
        assert_eq!(parsed[0].pid, Some(4242));

        let raw_obj = r#"{"sandboxes":[{"id":"sbx-02","profile":"strict","status":"stopped"}]}"#;
        let parsed2 = parse_sandboxes_json(raw_obj);
        assert_eq!(parsed2.len(), 1);
        assert_eq!(parsed2[0].profile, "strict");
    }
}
