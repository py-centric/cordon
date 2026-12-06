use std::io::{Read, Write};
use std::net::TcpListener;

use super::*;
use crate::api_support::truncate;

fn record_json() -> String {
    serde_json::json!({
        "id": "id-1",
        "name": "demo",
        "profile": "ai-agent",
        "workspace": ".",
        "command": ["true"],
        "memory_limit_mb": 512,
        "cpu_quota_percent": 100,
        "pids_max": 64,
        "status": "configured",
        "created_at": "now",
        "updated_at": "now"
    })
    .to_string()
}

fn job_json() -> String {
    serde_json::json!({
        "job_id": "job-1",
        "sandbox_id": "id-1",
        "status": "running",
        "pid": 42,
        "exit_code": null,
        "started_at": "now",
        "ended_at": null,
        "command": ["cordon", "run"]
    })
    .to_string()
}

fn spawn_mock() -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let handle = std::thread::spawn(move || {
        for _ in 0..64 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut raw = Vec::new();
            let mut buf = [0_u8; 1024];
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&raw);
            let first = text.lines().next().unwrap_or_default();
            let path = first.split_whitespace().nth(1).unwrap_or("/");
            let body = if path == "/metrics" {
                "cordon_profiles_total 6\ncordon_audit_events_buffered 3\ncordon_audit_events_blocked_total 1\ncordon_jobs_running 2\n".to_owned()
            } else if path == "/api/v1/sandboxes" && first.starts_with("GET") {
                format!("[{}]", record_json())
            } else if path == "/api/v1/sandboxes" {
                record_json()
            } else if path.contains("/logs") {
                "{\"lines\":[\"hello\"]}".to_owned()
            } else if path.contains("/status")
                || path.contains("/run")
                || path.contains("/stop")
                || (path.starts_with("/api/v1/sandboxes/") && path.contains("/snapshots"))
            {
                job_json()
            } else if path.ends_with("/compile") || path.ends_with("/compile-config") {
                "{\"profile_name\":\"ai-agent\"}".to_owned()
            } else if path.ends_with("/evaluate-l7") {
                "{\"verdict\":\"BLOCK\",\"status_code\":403,\"reason\":\"blocked\",\"matched_rule\":\"doh\",\"url\":\"https://1.1.1.1/dns-query\",\"method\":\"GET\",\"evaluation_latency_us\":12,\"secret_fingerprint\":null}".to_owned()
            } else if path == "/health" {
                "{\"status\":\"ok\"}".to_owned()
            } else if path == "/health/readiness" {
                "{\"status\":\"ready\"}".to_owned()
            } else if path == "/api/v1/doctor" {
                "{\"healthy\":true}".to_owned()
            } else if path == "/api/v1/profiles" {
                "{\"profiles\":[{\"name\":\"ai-agent\",\"description\":\"agent\",\"filesystem_mode\":\"workspace_rw\",\"network_mode\":\"inspected\",\"protect_git_dir\":true}]}".to_owned()
            } else if path == "/api/v1/templates" {
                "{\"templates\":[{\"slug\":\"opencode\",\"base_profile\":\"ai-agent\",\"summary\":\"s\",\"default_filename\":\"Cordonfile\"}]}".to_owned()
            } else if path == "/api/v1/snapshots" && first.starts_with("GET") {
                "{\"snapshots\":[{\"name\":\"warm-01\",\"directory\":\"/snap/warm-01\",\"vm_state_bytes\":1,\"memory_bytes\":2,\"modified_at\":null}]}".to_owned()
            } else if path == "/api/v1/images" {
                "{\"images\":[{\"kind\":\"kernel\",\"path\":\"/boot/vmlinux\",\"name\":\"vmlinux\",\"size_bytes\":3}]}".to_owned()
            } else if path == "/api/v1/jobs" {
                format!("[{}]", job_json())
            } else if path.starts_with("/api/v1/jobs/") {
                job_json()
            } else if path == "/api/v1/meta" {
                "{\"service\":\"cordon\",\"version\":\"1.0.0\",\"licence\":\"AGPL-3.0-only\",\"corresponding_source\":\"https://example.invalid/source\"}".to_owned()
            } else if path == "/openapi.json" {
                "{\"info\":{\"title\":\"Cordon\",\"version\":\"1.0.0\"},\"paths\":{\"/health\":{}}}"
                    .to_owned()
            } else if path.starts_with("/api/v1/apparmor/") {
                serde_json::json!({
                    "profile":"ai-agent", "attach_path":"/usr/bin/bwrap",
                    "apparmor_policy":"profile cordon_ai_agent /usr/bin/bwrap"
                })
                .to_string()
            } else if path.starts_with("/api/v1/network/") {
                serde_json::json!({
                    "profile":"ai-agent", "netns_name":"agent-net",
                    "commands":["ip netns add agent-net", "ip link set lo up"]
                })
                .to_string()
            } else if path.starts_with("/api/v1/templates/") {
                serde_json::json!({"slug":"opencode","format":"cordonfile","config_content":"FROM ai-agent"}).to_string()
            } else if path == "/api/v1/config/validate" {
                serde_json::json!({"valid":true,"config":{"name":"demo"}}).to_string()
            } else if path == "/api/v1/config/normalize" {
                serde_json::json!({"format":"json","config_content":"{\"name\":\"demo\"}","config":{"name":"demo"}}).to_string()
            } else if path == "/api/v1/config/schema" {
                serde_json::json!({"type":"object"}).to_string()
            } else if path.contains("/events") && first.starts_with("GET") {
                if path.starts_with("/api/v1/events") {
                    "{\"events\":[]}".to_owned()
                } else {
                    "[]".to_owned()
                }
            } else if first.starts_with("DELETE") {
                "{}".to_owned()
            } else {
                record_json()
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn client_covers_crud_runtime_monitoring_and_inventory() {
    let (base, handle) = spawn_mock();
    let client = ApiClient::new(base.clone(), Some("token".to_owned()))
        .unwrap_or_else(|e| panic!("client: {e}"));
    let records = client
        .list_sandboxes()
        .unwrap_or_else(|e| panic!("list: {e}"));
    assert_eq!(records.len(), 1);
    let form = SandboxForm::from_record(&records[0]);
    assert_eq!(
        client
            .create_sandbox(&form)
            .unwrap_or_else(|e| panic!("create: {e}"))
            .name,
        "demo"
    );
    assert_eq!(
        client
            .update_sandbox("id-1", &form, Some("running"))
            .unwrap_or_else(|e| panic!("update: {e}"))
            .name,
        "demo"
    );
    assert!(client.delete_sandbox("id-1").is_ok());
    assert!(client.compile_sandbox("id-1").is_ok());
    assert!(
        client
            .compile_config(
                "FROM ai-agent\n",
                "cordonfile",
                ".",
                &["/bin/true".to_owned()]
            )
            .is_ok()
    );
    let decision = client
        .evaluate_l7("ai-agent", "https://1.1.1.1/dns-query", "GET", "")
        .unwrap_or_else(|e| panic!("evaluate: {e}"));
    assert_eq!(decision.verdict, "BLOCK");
    assert_eq!(decision.status_code, 403);
    assert_eq!(
        client
            .run_sandbox("id-1")
            .unwrap_or_else(|e| panic!("run: {e}"))
            .status,
        JobStatus::Running
    );
    assert_eq!(
        client
            .stop_sandbox("id-1")
            .unwrap_or_else(|e| panic!("stop: {e}"))
            .status,
        JobStatus::Running
    );
    assert!(client.sandbox_job("id-1").unwrap_or_default().is_some());
    assert_eq!(
        client.sandbox_logs("id-1", 10).unwrap_or_default(),
        vec!["hello".to_owned()]
    );
    assert!(client.sandbox_events("id-1").is_ok());
    assert!(client.events().is_ok());
    assert!(client.health().is_ok());
    assert!(client.readiness().is_ok());
    assert!(client.doctor().is_ok());
    assert_eq!(client.profiles().unwrap_or_default()[0].name, "ai-agent");
    assert_eq!(client.templates().unwrap_or_default()[0].slug, "opencode");
    let metrics = client.metrics().unwrap_or_default();
    assert_eq!(metrics.profiles_total, 6);
    assert_eq!(metrics.jobs_running, 2);
    assert_eq!(client.snapshots().unwrap_or_default()[0].name, "warm-01");
    assert_eq!(
        client
            .create_snapshot("id-1", "warm-01")
            .unwrap_or_else(|e| panic!("snapshot: {e}"))
            .job_id,
        "job-1"
    );
    assert!(client.delete_snapshot("warm-01").is_ok());
    assert_eq!(client.images().unwrap_or_default()[0].kind, "kernel");
    assert_eq!(client.jobs().unwrap_or_default()[0].job_id, "job-1");
    assert_eq!(
        client
            .job("job-1")
            .unwrap_or_default()
            .map(|job| job.job_id),
        Some("job-1".to_owned())
    );
    assert_eq!(client.job_logs("job-1", 10).unwrap_or_default(), ["hello"]);
    assert_eq!(
        client
            .meta()
            .unwrap_or_default()
            .get("licence")
            .and_then(serde_json::Value::as_str),
        Some("AGPL-3.0-only")
    );
    assert!(client.openapi().is_ok());
    assert_eq!(
        client.apparmor_policy("ai-agent").unwrap_or_default(),
        "profile cordon_ai_agent /usr/bin/bwrap"
    );
    assert_eq!(
        client.network_policy("ai-agent").unwrap_or_default(),
        "ip netns add agent-net\nip link set lo up"
    );
    assert_eq!(
        client
            .template_content("opencode", "cordonfile")
            .unwrap_or_default(),
        "FROM ai-agent"
    );
    assert!(
        client
            .config_validate("FROM ai-agent", "cordonfile", ".", &[])
            .is_ok()
    );
    assert!(
        client
            .config_normalize("FROM ai-agent", "cordonfile", "json", ".", &[])
            .is_ok()
    );
    assert!(client.config_schema().is_ok());
    assert_eq!(client.base(), base.trim_end_matches('/'));
    drop(handle);
}

#[test]
fn client_rejects_invalid_tokens() {
    assert!(ApiClient::new("http://127.0.0.1:1", Some("bad\ntoken".to_owned())).is_err());
    assert!(ApiClient::new("http://127.0.0.1:1", Some("bad token".to_owned())).is_err());
    assert!(ApiClient::new("http://127.0.0.1:1", Some("good-token\n".to_owned())).is_ok());
    assert!(ApiClient::new("http://127.0.0.1:1", None).is_ok());
}

#[test]
fn client_validates_urls_and_token_transport() {
    assert!(ApiClient::new("ftp://127.0.0.1:1", None).is_err());
    assert!(ApiClient::new("http://127.0.0.1:1/?q=1", None).is_err());
    assert!(ApiClient::new("http://127.0.0.1:1/#frag", None).is_err());
    assert!(ApiClient::new("http://example.com", Some("token".to_owned())).is_err());
    assert!(ApiClient::new("https://example.com", Some("token".to_owned())).is_ok());
    assert!(ApiClient::new("http://localhost:8095/", Some("token".to_owned())).is_ok());
    let client =
        ApiClient::new("http://127.0.0.1:8095/", None).unwrap_or_else(|e| panic!("client: {e}"));
    assert_eq!(client.base(), "http://127.0.0.1:8095");
}

#[test]
fn path_segments_are_percent_encoded() {
    assert_eq!(encode_segment("warm-01"), "warm-01");
    assert_eq!(encode_segment("a b/c"), "a%20b%2Fc");
    assert_eq!(encode_segment("../x"), "..%2Fx");
}

#[test]
fn idempotency_keys_are_unique_and_bounded() {
    let first = new_idempotency_key();
    let second = new_idempotency_key();
    assert_ne!(first, second);
    assert!(first.len() <= 128);
    assert!(first.starts_with("cordon-gpui-"));
}

#[test]
fn problem_details_are_redacted_and_include_trace_ids() {
    let body = serde_json::json!({
        "title": "Forbidden",
        "detail": "Bearer sk-secret-value denied",
        "trace_id": "trace-1"
    })
    .to_string();
    let message = format_problem("POST", "/api/v1/run", 403, &body);
    assert!(message.contains("Forbidden"));
    assert!(message.contains("trace trace-1"));
    assert!(!message.contains("sk-secret-value"));
    let plain = format_problem("GET", "/health", 500, &"x".repeat(600));
    assert!(plain.ends_with("..."));
    assert_eq!(truncate("short", 10), "short");
}
