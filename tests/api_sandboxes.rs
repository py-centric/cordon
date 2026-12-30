//! HTTP contract tests for sandbox CRUD and compilation.

mod common;

use common::{body_of, send_raw, spawn_server, status_of};
use cordon::api::ControlPlaneOptions;

#[tokio::test]
async fn sandbox_crud_and_compile_contract() {
    let addr = spawn_server(ControlPlaneOptions::default()).await;
    let create_body = r#"{"name":"http-demo","profile":"ai-agent","workspace":".","command":["true"],"memory_limit_mb":512,"cpu_quota_percent":100,"pids_max":64}"#;
    let create_req = format!(
        "POST /api/v1/sandboxes HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{create_body}",
        create_body.len()
    );
    let created = send_raw(addr, &create_req).await;
    assert_eq!(status_of(&created), 200, "{created}");
    let value: serde_json::Value =
        serde_json::from_str(body_of(&created)).unwrap_or_else(|e| panic!("json: {e}"));
    let id = value
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("missing id: {value}"));
    assert_eq!(value["name"], "http-demo");

    let list_req =
        format!("GET /api/v1/sandboxes HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    let listed = send_raw(addr, &list_req).await;
    assert_eq!(status_of(&listed), 200);
    assert!(body_of(&listed).contains("http-demo"));

    let update_body = r#"{"name":"http-renamed","status":"running"}"#;
    let update_req = format!(
        "PUT /api/v1/sandboxes/{id} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{update_body}",
        update_body.len()
    );
    let updated = send_raw(addr, &update_req).await;
    assert_eq!(status_of(&updated), 200);
    assert!(body_of(&updated).contains("http-renamed"));

    let get_req =
        format!("GET /api/v1/sandboxes/{id} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    let fetched = send_raw(addr, &get_req).await;
    assert_eq!(status_of(&fetched), 200);

    let events_req = format!(
        "GET /api/v1/sandboxes/{id}/events?limit=10 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    let events = send_raw(addr, &events_req).await;
    assert_eq!(status_of(&events), 200);

    let missing_req = format!(
        "GET /api/v1/sandboxes/does-not-exist HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(status_of(&send_raw(addr, &missing_req).await), 400);

    let bad_create = r#"{"name":"","profile":"ai-agent","workspace":"."}"#;
    let bad_req = format!(
        "POST /api/v1/sandboxes HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_create}",
        bad_create.len()
    );
    assert_eq!(status_of(&send_raw(addr, &bad_req).await), 400);

    let missing_compile = format!(
        "POST /api/v1/sandboxes/does-not-exist/compile HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(status_of(&send_raw(addr, &missing_compile).await), 400);

    let missing_delete = format!(
        "DELETE /api/v1/sandboxes/does-not-exist HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(status_of(&send_raw(addr, &missing_delete).await), 400);

    let compile_req = format!(
        "POST /api/v1/sandboxes/{id}/compile HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let compiled = send_raw(addr, &compile_req).await;
    assert_eq!(status_of(&compiled), 200);
    assert!(body_of(&compiled).contains("resource_limits"));

    let delete_req = format!(
        "DELETE /api/v1/sandboxes/{id} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    let deleted = send_raw(addr, &delete_req).await;
    assert_eq!(status_of(&deleted), 200);
    let after = send_raw(addr, &list_req).await;
    assert!(!body_of(&after).contains("http-renamed"));
}
