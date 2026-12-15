//! Transport security and real response-envelope regressions.

use std::io::{Read, Write};
use std::net::TcpListener;

use super::*;

fn serve_once(response: Vec<u8>) -> (String, std::thread::JoinHandle<String>) {
    let listener =
        TcpListener::bind(("127.0.0.1", 0)).unwrap_or_else(|error| panic!("listen: {error}"));
    let address = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("address: {error}"));
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener
            .accept()
            .unwrap_or_else(|error| panic!("accept: {error}"));
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap_or_else(|error| panic!("timeout: {error}"));
        let mut request = Vec::new();
        let mut byte = [0; 1];
        while stream.read(&mut byte).unwrap_or(0) > 0 {
            request.push(byte[0]);
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let _ = stream.write_all(&response);
        String::from_utf8_lossy(&request).into_owned()
    });
    (format!("http://{address}"), handle)
}

fn client(base: &str) -> ApiClient {
    ApiClient::new(base, Some("secret-token".to_owned()))
        .unwrap_or_else(|error| panic!("client: {error}"))
}

#[test]
fn rejects_content_length_before_reading_the_body() {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        MAX_RESPONSE_BYTES + 1
    )
    .into_bytes();
    let (base, handle) = serve_once(response);
    let error = client(&base).health().err().unwrap_or_default();
    assert!(error.contains("response exceeds"), "{error}");
    assert!(handle.join().is_ok());
}

#[test]
fn chunked_and_lengthless_responses_are_capped_during_reading() {
    for chunked in [true, false] {
        let mut response = if chunked {
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:X}\r\n",
                MAX_RESPONSE_BYTES + 1
            )
            .into_bytes()
        } else {
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec()
        };
        response.resize(response.len() + MAX_RESPONSE_BYTES + 1, b'x');
        if chunked {
            response.extend_from_slice(b"\r\n0\r\n\r\n");
        }
        let (base, handle) = serve_once(response);
        let error = client(&base).health().err().unwrap_or_default();
        assert!(error.contains("response exceeds"), "{error}");
        assert!(handle.join().is_ok());
    }
}

#[test]
fn redirects_are_not_followed_and_authorization_is_sensitive() {
    let destination =
        TcpListener::bind(("127.0.0.1", 0)).unwrap_or_else(|error| panic!("destination: {error}"));
    destination
        .set_nonblocking(true)
        .unwrap_or_else(|error| panic!("{error}"));
    let address = destination
        .local_addr()
        .unwrap_or_else(|error| panic!("{error}"));
    let response = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{address}/stolen\r\nContent-Length: 0\r\n\r\n"
    );
    let (base, handle) = serve_once(response.into_bytes());
    let client = client(&base);
    let error = client.health().err().unwrap_or_default();
    assert!(error.contains("302"), "{error}");
    assert!(
        destination.accept().is_err(),
        "redirect target received a request"
    );
    assert!(!format!("{client:?}").contains("secret-token"));
    let request = handle.join().unwrap_or_else(|_| panic!("server panic"));
    assert!(
        request
            .to_ascii_lowercase()
            .contains("authorization: bearer secret-token")
    );
}

#[test]
fn reconfiguration_is_atomic_and_clears_auth_only_when_explicit() {
    let mut client = client("https://example.com");
    assert!(
        client
            .reconfigure("http://remote.example", Some("token".to_owned()))
            .is_err()
    );
    assert_eq!(client.base(), "https://example.com");
    assert!(client.has_token());
    assert!(
        client
            .reconfigure("https://user:password@example.com", None)
            .is_err()
    );
    assert_eq!(client.base(), "https://example.com");
    assert!(client.reconfigure("http://127.0.0.1:8095/", None).is_ok());
    assert_eq!(client.base(), "http://127.0.0.1:8095");
    assert!(!client.has_token());
    assert!(ApiClient::new("http://[::1]:8095", Some("token".to_owned())).is_ok());
    assert!(ApiClient::new("http://127.0.0.2:8095", Some("token".to_owned())).is_ok());
    assert!(ApiClient::new("https://user@example.com", None).is_err());
}

#[test]
fn missing_or_malformed_policy_fields_fail_instead_of_displaying_json() {
    for apparmor in [true, false] {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec();
        let (base, handle) = serve_once(response);
        let client = client(&base);
        let result = if apparmor {
            client.apparmor_policy("x")
        } else {
            client.network_policy("x")
        };
        assert!(result.is_err());
        assert!(handle.join().is_ok());
    }
}

#[test]
fn post_keys_are_correlation_headers_not_a_replay_or_retry_mechanism() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec();
    let (base, handle) = serve_once(response);
    assert!(client(&base).compile_sandbox("a/b").is_ok());
    let request = handle.join().unwrap_or_else(|_| panic!("server panic"));
    assert!(request.starts_with("POST /api/v1/sandboxes/a%2Fb/compile "));
    assert!(
        request
            .to_ascii_lowercase()
            .contains("idempotency-key: cordon-gpui-")
    );
}
