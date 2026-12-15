//! Native Rust Gate 4 Layer 7 HTTP/HTTPS Policy Enforcement Proxy (`cordon l7-proxy`).
//!
//! Runs headless under `systemd` (`cordon-l7.service`), loading the root-owned runtime
//! policy file (`/run/cordon/policy.json` or `$CORDON_POLICY_FILE`), enforcing
//! [`CordonPolicyEvaluator`] rules in-process, and writing canonical `schema_version: 1`
//! JSONL audit records to `stdout` (`/var/log/cordon/audit.jsonl`) per `[INV-STDOUT-JSON]`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;

use crate::domain::Verdict;
use crate::l7_policy::{
    CanonicalL7AuditEvent, CordonPolicyEvaluator, POLICY_FILE_ENV, PolicyConfig,
    RULE_BODY_UNDECODABLE, RULES_VERSION, build_l7_event, event_for_decision, normalize_host,
    resolve_runtime_policy,
};

/// Maximum buffered request body size (`5 MiB`, matching `stream_large_bodies=5m`).
pub const MAX_INSPECTED_BODY_BYTES: usize = 5 * 1024 * 1024;

/// Audit rule marker for an allowed CONNECT tunnel (TLS payload not inspected inline).
pub const RULE_CONNECT_TUNNEL: &str = "CONNECT_TUNNEL_ALLOWED";

/// Audit rule marker for an upstream connection failure after policy approval.
pub const RULE_UPSTREAM_ERROR: &str = "UPSTREAM_ERROR";

/// Shared state for the Gate 4 L7 policy enforcement service.
#[derive(Clone)]
pub struct L7ProxyState {
    config: PolicyConfig,
    session_id: String,
    evaluator: Arc<CordonPolicyEvaluator>,
    audit_log: Arc<Mutex<Vec<CanonicalL7AuditEvent>>>,
    emit_stdout: bool,
    /// Test-only destination override preserving the original Host/SNI policy name.
    upstream_override: Option<SocketAddr>,
}

impl L7ProxyState {
    /// Builds [`L7ProxyState`] from an explicit [`PolicyConfig`] and `session_id`.
    pub fn new(config: PolicyConfig, session_id: String, emit_stdout: bool) -> Self {
        let profile = config.to_profile();
        Self {
            config,
            session_id,
            evaluator: Arc::new(CordonPolicyEvaluator::new(profile)),
            audit_log: Arc::new(Mutex::new(Vec::new())),
            emit_stdout,
            upstream_override: None,
        }
    }

    /// Overrides the TCP destination while keeping the policy-visible Host header.
    #[must_use]
    pub const fn with_upstream_override(mut self, upstream: SocketAddr) -> Self {
        self.upstream_override = Some(upstream);
        self
    }

    /// Resolves [`L7ProxyState`] from the environment and an optional `--policy-file` path.
    pub fn from_policy_file(policy_file: Option<&Path>, emit_stdout: bool) -> Self {
        let mut env: BTreeMap<String, String> = std::env::vars().collect();
        if let Some(path) = policy_file {
            env.insert(
                POLICY_FILE_ENV.to_owned(),
                path.to_string_lossy().into_owned(),
            );
        }
        let resolved = resolve_runtime_policy(&env);
        let state = Self::new(resolved.config, resolved.session_id, emit_stdout);
        for event in resolved.events {
            state.record_event(event);
        }
        state
    }

    /// Returns a snapshot of buffered [`CanonicalL7AuditEvent`] records (for testing/inspection).
    pub fn recorded_events(&self) -> Vec<CanonicalL7AuditEvent> {
        self.audit_log
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.clone())
    }

    fn record_event(&self, event: CanonicalL7AuditEvent) {
        if self.emit_stdout
            && let Ok(line) = serde_json::to_string(&event)
        {
            let mut stdout = std::io::stdout().lock();
            let _ = writeln!(stdout, "{line}");
            let _ = stdout.flush();
        }
        if let Ok(mut guard) = self.audit_log.lock() {
            if guard.len() >= 1000 {
                let _ = guard.remove(0);
            }
            guard.push(event);
        }
    }
}

/// Builds the `axum::Router` for the Gate 4 L7 enforcement service.
pub fn build_l7_proxy_router(state: L7ProxyState) -> Router {
    Router::new()
        .fallback(handle_proxied_request)
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

async fn handle_proxied_request(State(state): State<L7ProxyState>, req: Request) -> Response {
    let method = req.method().as_str().to_ascii_uppercase();
    let uri = req.uri().clone();

    let mut headers_map = BTreeMap::new();
    for (name, value) in req.headers() {
        if let Ok(val_str) = value.to_str() {
            headers_map.insert(name.as_str().to_ascii_lowercase(), val_str.to_owned());
        }
    }

    let raw_host = uri
        .authority()
        .map(|authority| authority.as_str().to_owned())
        .or_else(|| uri.host().map(str::to_owned))
        .or_else(|| headers_map.get("host").cloned())
        .unwrap_or_default();
    let host = normalize_host(&raw_host);

    if method == "CONNECT" {
        return handle_connect_tunnel(state, req, &raw_host, &host).await;
    }

    let path_and_query = uri
        .path_and_query()
        .map_or("/", axum::http::uri::PathAndQuery::as_str);
    let scheme = uri.scheme_str().unwrap_or("http");
    let full_url = if host.is_empty() {
        format!("http://localhost{path_and_query}")
    } else {
        format!("{scheme}://{host}{path_and_query}")
    };

    let content_encoding = headers_map
        .get("content-encoding")
        .map_or("identity", String::as_str)
        .trim()
        .to_ascii_lowercase();

    let body_result = to_bytes(req.into_body(), MAX_INSPECTED_BODY_BYTES).await;
    let Ok(raw_bytes) = body_result else {
        // Streamed or oversized body (> 5 MiB) cannot be buffered for scanning; fail closed.
        let decision =
            state
                .evaluator
                .evaluate_flow(&full_url, &method, Some(""), true, &headers_map);
        let event = event_for_decision(
            &decision,
            &state.config,
            &state.session_id,
            MAX_INSPECTED_BODY_BYTES,
        );
        state.record_event(event);
        return violation_response(
            decision.status_code,
            &decision.matched_rule,
            &decision.reason,
        );
    };

    if !content_encoding.is_empty() && content_encoding != "identity" {
        let reason =
            format!("Request body content-encoding '{content_encoding}' cannot be scanned inline.");
        let event = build_l7_event(
            &state.config,
            &crate::l7_policy::L7AuditEventInput {
                severity: "WARNING",
                verdict: "BLOCK",
                host: &host,
                method: &method,
                url: &full_url,
                rule_id: RULE_BODY_UNDECODABLE,
                reason: &reason,
                byte_count: i64::try_from(raw_bytes.len()).unwrap_or(i64::MAX),
                secret_fingerprint: None,
                session_id: &state.session_id,
                status_code: Some(403),
            },
        );
        state.record_event(event);
        return violation_response(403, RULE_BODY_UNDECODABLE, &reason);
    }

    let body_text = String::from_utf8_lossy(&raw_bytes).into_owned();
    let body_opt = if body_text.is_empty() {
        None
    } else {
        Some(body_text.as_str())
    };
    let decision = state
        .evaluator
        .evaluate_flow(&full_url, &method, body_opt, false, &headers_map);
    let event = event_for_decision(&decision, &state.config, &state.session_id, raw_bytes.len());
    state.record_event(event);

    if decision.verdict == Verdict::Block {
        return violation_response(
            decision.status_code,
            &decision.matched_rule,
            &decision.reason,
        );
    }

    forward::forward_plain_request(&state, &uri, &raw_host, &method, &headers_map, raw_bytes).await
}

async fn handle_connect_tunnel(
    state: L7ProxyState,
    req: Request,
    raw_host: &str,
    host: &str,
) -> Response {
    let full_url = format!("https://{raw_host}/");
    let decision =
        state
            .evaluator
            .evaluate_flow(&full_url, "CONNECT", None, false, &BTreeMap::new());
    let mut event = event_for_decision(&decision, &state.config, &state.session_id, 0);
    if decision.verdict != Verdict::Block {
        RULE_CONNECT_TUNNEL.clone_into(&mut event.rule_id);
        "Allowed CONNECT tunnel; TLS payload is not inspected inline (configure mitmproxy for TLS visibility)."
            .clone_into(&mut event.reason);
    }
    state.record_event(event);
    if decision.verdict == Verdict::Block {
        return violation_response(
            decision.status_code,
            &decision.matched_rule,
            &decision.reason,
        );
    }

    let connect_target = state
        .upstream_override
        .map_or_else(|| raw_host.to_owned(), |addr| addr.to_string());
    let upstream = match TcpStream::connect(&connect_target).await {
        Ok(stream) => stream,
        Err(err) => {
            let reason = format!("CONNECT upstream '{host}' failed: {err}");
            let event = build_l7_event(
                &state.config,
                &crate::l7_policy::L7AuditEventInput {
                    severity: "WARNING",
                    verdict: "BLOCK",
                    host,
                    method: "CONNECT",
                    url: &full_url,
                    rule_id: RULE_UPSTREAM_ERROR,
                    reason: &reason,
                    byte_count: 0,
                    secret_fingerprint: None,
                    session_id: &state.session_id,
                    status_code: Some(502),
                },
            );
            state.record_event(event);
            return violation_response(502, RULE_UPSTREAM_ERROR, &reason);
        }
    };

    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        if let Ok(upgraded) = on_upgrade.await {
            let mut upgraded = TokioIo::new(upgraded);
            let mut upstream = upstream;
            let _ = copy_bidirectional(&mut upstream, &mut upgraded).await;
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn violation_response(status_code: u16, rule_id: &str, reason: &str) -> Response {
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN);
    let payload = json!({
        "error": "CORDON_POLICY_VIOLATION",
        "rule_id": rule_id,
        "rule_version": RULES_VERSION,
        "reason": reason,
    });
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )],
        Body::from(payload.to_string()),
    )
        .into_response()
}

/// Runs the Gate 4 L7 policy enforcement proxy server on `listen_addr`.
pub async fn run_l7_proxy_server(
    listen_addr: SocketAddr,
    policy_file: Option<&Path>,
) -> Result<()> {
    let state = L7ProxyState::from_policy_file(policy_file, true);
    let router = build_l7_proxy_router(state);
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|error| {
            anyhow::anyhow!("failed to bind Gate 4 L7 proxy on {listen_addr}: {error}")
        })?;
    axum::serve(listener, router)
        .await
        .context("Gate 4 L7 proxy server terminated with error")
}

mod forward;
#[cfg(test)]
mod tests;
