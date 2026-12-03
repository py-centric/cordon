//! Upstream HTTP forwarding for the Gate 4 L7 proxy.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use super::{L7ProxyState, RULE_UPSTREAM_ERROR, violation_response};
use crate::l7_policy::build_l7_event;

pub(super) async fn forward_plain_request(
    state: &L7ProxyState,
    uri: &Uri,
    raw_host: &str,
    method: &str,
    headers_map: &BTreeMap<String, String>,
    raw_bytes: Bytes,
) -> Response {
    let scheme = uri.scheme_str().unwrap_or("http");
    if scheme != "http" {
        return violation_response(
            502,
            RULE_UPSTREAM_ERROR,
            "HTTPS transparent interception requires the mitmproxy TLS plane; use CONNECT or configure mitmproxy",
        );
    }
    let authority = state
        .upstream_override
        .map_or_else(|| raw_host.to_owned(), |addr| addr.to_string());
    let path_and_query = uri
        .path_and_query()
        .map_or("/", axum::http::uri::PathAndQuery::as_str);
    let Ok(upstream_uri) = Uri::builder()
        .scheme("http")
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
    else {
        return violation_response(502, RULE_UPSTREAM_ERROR, "invalid upstream URI");
    };

    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(upstream_uri);
    for (name, value) in headers_map {
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "content-length"
        ) {
            continue;
        }
        if let Ok(header_name) = axum::http::HeaderName::from_bytes(name.as_bytes())
            && let Ok(header_value) = HeaderValue::from_str(value)
        {
            builder = builder.header(header_name, header_value);
        }
    }
    if !raw_host.is_empty()
        && let Ok(header_value) = HeaderValue::from_str(raw_host)
    {
        builder = builder.header(header::HOST, header_value);
    }
    let Ok(upstream_request) = builder.body(Full::new(raw_bytes)) else {
        return violation_response(502, RULE_UPSTREAM_ERROR, "failed to build upstream request");
    };

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    match client.request(upstream_request).await {
        Ok(response) => {
            let status = response.status();
            let response_headers = response.headers().clone();
            let body = response
                .into_body()
                .collect()
                .await
                .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
            let mut out = Response::builder().status(status);
            for (name, value) in &response_headers {
                if matches!(
                    name.as_str(),
                    "connection"
                        | "keep-alive"
                        | "transfer-encoding"
                        | "te"
                        | "trailer"
                        | "upgrade"
                ) {
                    continue;
                }
                out = out.header(name, value);
            }
            out.body(Body::from(body))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(err) => {
            let reason = format!("upstream request failed: {err}");
            let event = build_l7_event(
                &state.config,
                &crate::l7_policy::L7AuditEventInput {
                    severity: "WARNING",
                    verdict: "BLOCK",
                    host: raw_host,
                    method,
                    url: &uri.to_string(),
                    rule_id: RULE_UPSTREAM_ERROR,
                    reason: &reason,
                    byte_count: 0,
                    secret_fingerprint: None,
                    session_id: &state.session_id,
                    status_code: Some(502),
                },
            );
            state.record_event(event);
            violation_response(502, RULE_UPSTREAM_ERROR, &reason)
        }
    }
}
