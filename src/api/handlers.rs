//! `axum` route handlers and router builder for the Cordon HTTP Control Plane.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};

use crate::config::list_config_templates;
use crate::dashboard::{render_dashboard_html, render_dashboard_js};
use crate::domain::{DoctorReport, Verdict};
use crate::error::CordonError;
use crate::ports::AuditSinkPort;

use super::middleware::{
    ControlPlaneOptions, RateLimiter, attach_common_headers, auth_middleware,
    body_limit_middleware, extract_trace_id, host_guard_middleware, idempotency_middleware,
    problem_response, rate_limit_middleware, security_headers_middleware,
};
use super::{
    CompileConfigRequest, CompileLaunchRequest, CordonControlPlane, EVALUATE_L7_BODY_LIMIT_BYTES,
    EvaluateL7Request, EventsQuery, EventsResponse, HealthResponse, MAX_REQUEST_BODY_BYTES,
    MAX_RING_BUFFER_EVENTS, MetaResponse, ProfilesResponse, RATE_LIMIT_POSTS_PER_MINUTE,
    TemplatesResponse,
};

async fn handle_dashboard() -> Html<&'static str> {
    Html(render_dashboard_html())
}

async fn handle_app_js() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        render_dashboard_js(),
    )
        .into_response()
}

async fn handle_health(State(state): State<CordonControlPlane>) -> Json<HealthResponse> {
    Json(state.health())
}

/// Serves AGPL-3.0-only legal notices (service, version, licence, Corresponding Source).
async fn handle_meta() -> Json<MetaResponse> {
    Json(MetaResponse::for_build())
}

async fn handle_liveness() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "alive" }))
}

async fn handle_readiness(State(state): State<CordonControlPlane>) -> Response {
    let h = state.health();
    let doctor = state.doctor();
    let required_failures: Vec<&str> = doctor
        .checks
        .iter()
        .filter(|check| check.required && !check.passed)
        .map(|check| check.name.as_str())
        .collect();
    let ready = required_failures.is_empty();
    let body = serde_json::json!({
        "status": if ready { "ready" } else { "not_ready" },
        "scope": "control_plane_and_required_host_tools",
        "profiles_loaded": h.profiles_count,
        "required_failures": required_failures,
        "note": "AppArmor attachment and live gate effectiveness are reported by /api/v1/doctor and are not implied by this probe",
    });
    let status = if ready {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body)).into_response()
}

async fn handle_not_found(req: Request) -> Response {
    let trace_id = extract_trace_id(req.headers());
    super::middleware::problem_response(&crate::error::Rfc7807ProblemDetails::from_status(
        404,
        "Not Found",
        "The requested route is not part of the Cordon control plane",
        req.uri().path(),
        &trace_id,
    ))
}

async fn handle_openapi() -> Json<serde_json::Value> {
    Json(super::openapi::build_openapi_spec())
}

async fn handle_metrics(State(state): State<CordonControlPlane>) -> impl IntoResponse {
    let h = state.health();
    let events = state.recent_events(MAX_RING_BUFFER_EVENTS);
    let blocked_count = events
        .iter()
        .filter(|e| e.verdict == Verdict::Block)
        .count();
    let body = format!(
        "# HELP cordon_profiles_total Total registered sandbox profiles\n\
         # TYPE cordon_profiles_total gauge\n\
         cordon_profiles_total {}\n\
         # HELP cordon_audit_events_buffered Total buffered audit events\n\
         # TYPE cordon_audit_events_buffered gauge\n\
         cordon_audit_events_buffered {}\n\
         # HELP cordon_audit_events_blocked_total Buffered blocked security events\n\
         # TYPE cordon_audit_events_blocked_total gauge\n\
         cordon_audit_events_blocked_total {}\n\
         # HELP cordon_jobs_running Active sandbox jobs\n\
         # TYPE cordon_jobs_running gauge\n\
         cordon_jobs_running {}\n",
        h.profiles_count,
        h.buffered_events,
        blocked_count,
        state.running_jobs()
    );
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4"),
        )],
        body,
    )
}

async fn handle_profiles(State(state): State<CordonControlPlane>) -> Json<ProfilesResponse> {
    Json(ProfilesResponse {
        profiles: state.list_profiles(),
    })
}

async fn handle_profile(
    State(state): State<CordonControlPlane>,
    AxumPath(profile_slug): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.get_profile(&profile_slug) {
        Ok(profile) => attach_common_headers(Json(profile).into_response(), &headers, &trace_id),
        Err(err) => problem_response(
            &err.to_problem_details(&format!("/api/v1/profiles/{profile_slug}"), &trace_id),
        ),
    }
}

async fn handle_templates() -> Json<TemplatesResponse> {
    Json(TemplatesResponse {
        templates: list_config_templates(),
    })
}

async fn handle_doctor(State(state): State<CordonControlPlane>) -> Json<DoctorReport> {
    Json(state.doctor())
}

async fn handle_apparmor(
    State(state): State<CordonControlPlane>,
    AxumPath(profile_slug): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.render_apparmor(&profile_slug) {
        Ok(resp) => attach_common_headers(Json(resp).into_response(), &headers, &trace_id),
        Err(err) => problem_response(
            &err.to_problem_details(&format!("/api/v1/apparmor/{profile_slug}"), &trace_id),
        ),
    }
}

async fn handle_network(
    State(state): State<CordonControlPlane>,
    AxumPath(profile_slug): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.render_network(&profile_slug) {
        Ok(resp) => attach_common_headers(Json(resp).into_response(), &headers, &trace_id),
        Err(err) => problem_response(
            &err.to_problem_details(&format!("/api/v1/network/{profile_slug}"), &trace_id),
        ),
    }
}

async fn handle_events(
    State(state): State<CordonControlPlane>,
    Query(query): Query<EventsQuery>,
) -> Json<EventsResponse> {
    Json(EventsResponse {
        events: state.filtered_events(&query, None),
    })
}

async fn handle_compile(
    State(state): State<CordonControlPlane>,
    headers: HeaderMap,
    Json(payload): Json<CompileLaunchRequest>,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.compile_plan(&payload) {
        Ok(plan) => attach_common_headers(Json(plan).into_response(), &headers, &trace_id),
        Err(err) => problem_response(&err.to_problem_details("/api/v1/compile", &trace_id)),
    }
}

async fn handle_compile_config(
    State(state): State<CordonControlPlane>,
    headers: HeaderMap,
    Json(payload): Json<CompileConfigRequest>,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.compile_config_plan(&payload) {
        Ok(plan) => attach_common_headers(Json(plan).into_response(), &headers, &trace_id),
        Err(err) => problem_response(&err.to_problem_details("/api/v1/compile-config", &trace_id)),
    }
}

async fn handle_evaluate_l7(
    State(state): State<CordonControlPlane>,
    headers: HeaderMap,
    Json(payload): Json<EvaluateL7Request>,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.evaluate_l7(&payload) {
        Ok(decision) => attach_common_headers(Json(decision).into_response(), &headers, &trace_id),
        Err(err) => problem_response(&err.to_problem_details("/api/v1/evaluate-l7", &trace_id)),
    }
}

/// Builds the `axum::Router` for the Cordon HTTP Control Plane and Web Dashboard,
/// reading `CORDON_API_TOKEN` from the environment for bearer auth.
pub fn build_router(state: CordonControlPlane) -> Router {
    build_router_with_options(state, ControlPlaneOptions::from_env())
}

/// Builds the `axum::Router` with explicit [`ControlPlaneOptions`] (auth token, bound authority).
///
/// Middleware chain (outermost first): security headers -> host guard -> bearer auth ->
/// body limits -> POST rate limit -> routes. Layer calls below are applied innermost-first.
pub fn build_router_with_options(
    state: CordonControlPlane,
    options: ControlPlaneOptions,
) -> Router {
    let rate_limiter = Arc::new(RateLimiter::new(RATE_LIMIT_POSTS_PER_MINUTE));
    Router::new()
        .route("/", get(handle_dashboard))
        .route("/app.js", get(handle_app_js))
        .route("/health", get(handle_health))
        .route("/healthz", get(handle_health))
        .route("/health/liveness", get(handle_liveness))
        .route("/health/readiness", get(handle_readiness))
        .route("/health/dependencies", get(handle_doctor))
        .route("/metrics", get(handle_metrics))
        .route("/openapi.json", get(handle_openapi))
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/meta", get(handle_meta))
        .route("/api/v1/profiles", get(handle_profiles))
        .route("/api/v1/profiles/{profile}", get(handle_profile))
        .route("/api/v1/templates", get(handle_templates))
        .route(
            "/api/v1/templates/{slug}",
            get(super::config_handlers::template),
        )
        .route("/api/v1/config/schema", get(super::config_handlers::schema))
        .route(
            "/api/v1/config/validate",
            post(super::config_handlers::validate),
        )
        .route(
            "/api/v1/config/normalize",
            post(super::config_handlers::normalize),
        )
        .route("/api/v1/doctor", get(handle_doctor))
        .route("/api/v1/apparmor/{profile}", get(handle_apparmor))
        .route("/api/v1/network/{profile}", get(handle_network))
        .route("/api/v1/events", get(handle_events))
        .route(
            "/api/v1/sandboxes",
            get(super::sandbox_handlers::list).post(super::sandbox_handlers::create),
        )
        .route(
            "/api/v1/sandboxes/{id}",
            get(super::sandbox_handlers::get)
                .put(super::sandbox_handlers::update)
                .delete(super::sandbox_handlers::delete),
        )
        .route(
            "/api/v1/sandboxes/{id}/compile",
            post(super::sandbox_handlers::compile),
        )
        .route(
            "/api/v1/sandboxes/{id}/events",
            get(super::sandbox_handlers::events),
        )
        .route(
            "/api/v1/sandboxes/{id}/run",
            post(super::runtime_handlers::run),
        )
        .route(
            "/api/v1/sandboxes/{id}/stop",
            post(super::runtime_handlers::stop),
        )
        .route(
            "/api/v1/sandboxes/{id}/status",
            get(super::runtime_handlers::status),
        )
        .route(
            "/api/v1/sandboxes/{id}/logs",
            get(super::runtime_handlers::logs),
        )
        .route(
            "/api/v1/sandboxes/{id}/snapshots",
            post(super::runtime_handlers::create_snapshot),
        )
        .route(
            "/api/v1/snapshots",
            get(super::runtime_handlers::list_snapshots),
        )
        .route(
            "/api/v1/snapshots/{name}",
            delete(super::runtime_handlers::delete_snapshot),
        )
        .route("/api/v1/jobs", get(super::runtime_handlers::jobs))
        .route("/api/v1/jobs/{job_id}", get(super::runtime_handlers::job))
        .route(
            "/api/v1/jobs/{job_id}/logs",
            get(super::runtime_handlers::job_logs),
        )
        .route("/api/v1/images", get(super::runtime_handlers::images))
        .route("/api/v1/compile", post(handle_compile))
        .route("/api/v1/compile-config", post(handle_compile_config))
        .route(
            "/api/v1/evaluate-l7",
            post(handle_evaluate_l7).layer(DefaultBodyLimit::max(EVALUATE_L7_BODY_LIMIT_BYTES)),
        )
        .fallback(handle_not_found)
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            rate_limiter,
            rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn(idempotency_middleware))
        .layer(axum::middleware::from_fn(body_limit_middleware))
        .layer(axum::middleware::from_fn_with_state(
            options.auth_token,
            auth_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            options.bound_authority,
            host_guard_middleware,
        ))
        .layer(axum::middleware::from_fn(security_headers_middleware))
}

/// Returns `true` for loopback bind addresses accepted without a bearer token.
fn is_loopback_bind_host(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Starts the async `axum` HTTP Control Plane on `host:port`.
///
/// Non-loopback binds fail closed unless `CORDON_API_TOKEN` or `CORDON_API_TOKEN_FILE`
/// supplies a bearer token. TLS termination and user/tenant identity remain the
/// responsibility of an authenticated reverse proxy for remote deployments.
pub async fn serve_control_plane(host: &str, port: u16) -> Result<(), CordonError> {
    let auth_token = crate::api::middleware::resolve_api_token();
    if !is_loopback_bind_host(host) && auth_token.is_none() {
        return Err(CordonError::InvalidInput(format!(
            "refusing unauthenticated non-loopback bind '{host}:{port}'; set CORDON_API_TOKEN or CORDON_API_TOKEN_FILE, or bind 127.0.0.1 and use SSH forwarding"
        )));
    }
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let options = ControlPlaneOptions {
        auth_token,
        bound_authority: Some(addr),
    };
    let state =
        CordonControlPlane::new().with_sandbox_store(super::sandboxes::SandboxStore::from_env());
    let router = build_router_with_options(state, options);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
