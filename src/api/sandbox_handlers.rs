//! HTTP handlers for persisted sandbox CRUD and compilation.

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};

use crate::api::CordonControlPlane;
use crate::api::EventsQuery;
use crate::api::middleware::{attach_common_headers, extract_trace_id, problem_response};
use crate::api::sandboxes::{SandboxCreateRequest, SandboxRecord, SandboxUpdateRequest};
use crate::ports::AuditSinkPort;

fn problem(
    state: &CordonControlPlane,
    headers: &HeaderMap,
    path: &str,
    err: &crate::error::CordonError,
) -> Response {
    let _ = state;
    let trace_id = extract_trace_id(headers);
    problem_response(&err.to_problem_details(path, &trace_id))
}

/// `GET /api/v1/sandboxes`
pub async fn list(State(state): State<CordonControlPlane>) -> Json<Vec<SandboxRecord>> {
    Json(state.list_sandboxes())
}

/// `POST /api/v1/sandboxes`
pub async fn create(
    State(state): State<CordonControlPlane>,
    headers: HeaderMap,
    Json(payload): Json<SandboxCreateRequest>,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.create_sandbox(payload) {
        Ok(record) => attach_common_headers(Json(record).into_response(), &headers, &trace_id),
        Err(err) => problem(&state, &headers, "/api/v1/sandboxes", &err),
    }
}

/// `GET /api/v1/sandboxes/{id}`
pub async fn get(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.get_sandbox(&id) {
        Ok(record) => attach_common_headers(Json(record).into_response(), &headers, &trace_id),
        Err(err) => problem(&state, &headers, &format!("/api/v1/sandboxes/{id}"), &err),
    }
}

/// `PUT /api/v1/sandboxes/{id}`
pub async fn update(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(payload): Json<SandboxUpdateRequest>,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.update_sandbox(&id, payload) {
        Ok(record) => attach_common_headers(Json(record).into_response(), &headers, &trace_id),
        Err(err) => problem(&state, &headers, &format!("/api/v1/sandboxes/{id}"), &err),
    }
}

/// `DELETE /api/v1/sandboxes/{id}`
pub async fn delete(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.delete_sandbox(&id) {
        Ok(record) => attach_common_headers(Json(record).into_response(), &headers, &trace_id),
        Err(err) => problem(&state, &headers, &format!("/api/v1/sandboxes/{id}"), &err),
    }
}

/// `POST /api/v1/sandboxes/{id}/compile`
pub async fn compile(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.compile_sandbox(&id) {
        Ok(plan) => attach_common_headers(Json(plan).into_response(), &headers, &trace_id),
        Err(err) => problem(
            &state,
            &headers,
            &format!("/api/v1/sandboxes/{id}/compile"),
            &err,
        ),
    }
}

/// `GET /api/v1/sandboxes/{id}/events`
pub async fn events(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<EventsQuery>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    let events: Vec<_> = state
        .recent_events(query.limit)
        .into_iter()
        .filter(|event| {
            event
                .details
                .get("sandbox_id")
                .is_some_and(|value| value == &id)
        })
        .collect();
    attach_common_headers(Json(events).into_response(), &headers, &trace_id)
}
