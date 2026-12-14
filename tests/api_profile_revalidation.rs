//! Focused profile validator and robots exclusion contracts.

mod common;

use common::{body_of, get_request, header_of, send_raw, spawn_server, status_of};
use cordon::api::{ControlPlaneOptions, CordonControlPlane};

#[tokio::test]
async fn robots_txt_disallows_all_indexing_with_plain_text() {
    let addr = spawn_server(ControlPlaneOptions::default()).await;
    let response = send_raw(addr, &get_request("/robots.txt", "")).await;

    assert_eq!(status_of(&response), 200, "{response}");
    assert_eq!(
        header_of(&response, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(body_of(&response), "User-agent: *\nDisallow: /\n");
    assert!(!body_of(&response).contains("Developed by PyCentric"));
}

#[tokio::test]
async fn profile_returns_fnv1a_strong_etag_and_no_cache() {
    let addr = spawn_server(ControlPlaneOptions::default()).await;
    let response = send_raw(
        addr,
        &get_request("/api/v1/profiles/ai-agent", "Trace-ID: trace-etag\r\n"),
    )
    .await;

    assert_eq!(status_of(&response), 200, "{response}");
    assert_eq!(header_of(&response, "cache-control"), Some("no-cache"));
    assert_eq!(header_of(&response, "trace-id"), Some("trace-etag"));
    assert_eq!(
        header_of(&response, "etag").map(str::to_owned),
        Some(expected_etag())
    );
    assert!(body_of(&response).contains("\"name\":\"ai-agent\""));
}

#[tokio::test]
async fn if_none_match_supports_all_validator_forms_with_empty_304_bodies() {
    let addr = spawn_server(ControlPlaneOptions::default()).await;
    let path = "/api/v1/profiles/airgapped";
    let first = send_raw(addr, &get_request(path, "")).await;
    let tag = header_of(&first, "etag")
        .unwrap_or_else(|| panic!("missing ETag: {first}"))
        .to_owned();

    for condition in [
        tag.clone(),
        format!("W/{tag}"),
        format!("\"stale\", W/{tag}"),
        "*".to_owned(),
    ] {
        let response = send_raw(
            addr,
            &get_request(path, &format!("If-None-Match: {condition}\r\n")),
        )
        .await;
        assert_eq!(status_of(&response), 304, "{condition}: {response}");
        assert_eq!(body_of(&response), "", "{condition}");
        assert_eq!(header_of(&response, "etag"), Some(tag.as_str()));
        assert_eq!(header_of(&response, "cache-control"), Some("no-cache"));
    }

    let stale = send_raw(addr, &get_request(path, "If-None-Match: \"stale\"\r\n")).await;
    assert_eq!(status_of(&stale), 200, "{stale}");
    assert!(body_of(&stale).contains("\"name\":\"airgapped\""));
}

fn expected_etag() -> String {
    let profile = CordonControlPlane::default()
        .get_profile("ai-agent")
        .unwrap_or_else(|error| panic!("profile: {error}"));
    let canonical = serde_json::to_vec(&profile).unwrap_or_default();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in canonical {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("\"ai-agent-{hash:016x}\"")
}
