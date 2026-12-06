//! HTTP handlers for sandbox runtime jobs and named snapshots.

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::api::CordonControlPlane;
use crate::api::images::{self, ImageInfo};
use crate::api::jobs::SandboxJob;
use crate::api::middleware::{attach_common_headers, extract_trace_id, problem_response};
use crate::api::queries::JobsQuery;
use crate::api::snapshots::SnapshotInfo;

/// Snapshot creation request.
#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotCreateRequest {
    /// Snapshot slug.
    pub name: String,
}

/// Snapshot inventory response.
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotListResponse {
    /// Named snapshots.
    pub snapshots: Vec<SnapshotInfo>,
}

/// Image inventory response.
#[derive(Debug, Clone, Serialize)]
pub struct ImageListResponse {
    /// Kernel and rootfs images.
    pub images: Vec<ImageInfo>,
}

/// Job log response.
#[derive(Debug, Clone, Serialize)]
pub struct JobLogsResponse {
    /// Log lines, oldest first.
    pub lines: Vec<String>,
}

/// Job log query.
#[derive(Debug, Clone, Deserialize)]
pub struct JobLogsQuery {
    /// Maximum number of lines to return.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Case-insensitive substring filter applied before the tail limit.
    #[serde(default)]
    pub q: Option<String>,
}

fn problem(headers: &HeaderMap, path: &str, err: &crate::error::CordonError) -> Response {
    let trace_id = extract_trace_id(headers);
    problem_response(&err.to_problem_details(path, &trace_id))
}

/// `POST /api/v1/sandboxes/{id}/run`
pub async fn run(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.start_sandbox(&id) {
        Ok(job) => attach_common_headers(Json(job).into_response(), &headers, &trace_id),
        Err(err) => problem(&headers, &format!("/api/v1/sandboxes/{id}/run"), &err),
    }
}

/// `POST /api/v1/sandboxes/{id}/stop`
pub async fn stop(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.stop_sandbox(&id) {
        Ok(job) => attach_common_headers(Json(job).into_response(), &headers, &trace_id),
        Err(err) => problem(&headers, &format!("/api/v1/sandboxes/{id}/stop"), &err),
    }
}

/// `GET /api/v1/sandboxes/{id}/status`
pub async fn status(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    attach_common_headers(
        Json(state.sandbox_job(&id)).into_response(),
        &headers,
        &trace_id,
    )
}

/// `GET /api/v1/sandboxes/{id}/logs`
pub async fn logs(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<JobLogsQuery>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    let limit = query.limit.unwrap_or(200).clamp(1, 5000);
    let lines = state.jobs.filtered_logs(&id, limit, query.q.as_deref());
    attach_common_headers(
        Json(JobLogsResponse { lines }).into_response(),
        &headers,
        &trace_id,
    )
}

/// `GET /api/v1/jobs`
pub async fn jobs(
    State(state): State<CordonControlPlane>,
    Query(query): Query<JobsQuery>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    attach_common_headers(
        Json::<Vec<SandboxJob>>(query.apply(state.all_jobs())).into_response(),
        &headers,
        &trace_id,
    )
}

fn job_not_found(headers: &HeaderMap, path: &str) -> Response {
    problem_response(&crate::error::Rfc7807ProblemDetails::from_status(
        404,
        "Job Not Found",
        "Requested job is not retained by this control plane",
        path,
        &extract_trace_id(headers),
    ))
}

/// `GET /api/v1/jobs/{job_id}`: retained status, including snapshot metadata.
pub async fn job(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    match state.jobs.get(&id) {
        Some(job) => attach_common_headers(
            Json(job).into_response(),
            &headers,
            &extract_trace_id(&headers),
        ),
        None => job_not_found(&headers, &format!("/api/v1/jobs/{id}")),
    }
}

/// `GET /api/v1/jobs/{job_id}/logs`: stable log identity even after another sandbox run.
pub async fn job_logs(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<JobLogsQuery>,
    headers: HeaderMap,
) -> Response {
    match state
        .jobs
        .job_logs(&id, query.limit.unwrap_or(200), query.q.as_deref())
    {
        Some(lines) => attach_common_headers(
            Json(JobLogsResponse { lines }).into_response(),
            &headers,
            &extract_trace_id(&headers),
        ),
        None => job_not_found(&headers, &format!("/api/v1/jobs/{id}/logs")),
    }
}
/// `POST /api/v1/sandboxes/{id}/snapshots`
pub async fn create_snapshot(
    State(state): State<CordonControlPlane>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(payload): Json<SnapshotCreateRequest>,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.create_snapshot(&id, &payload.name) {
        Ok(job) => attach_common_headers(Json(job).into_response(), &headers, &trace_id),
        Err(err) => problem(&headers, &format!("/api/v1/sandboxes/{id}/snapshots"), &err),
    }
}

/// `GET /api/v1/snapshots`
pub async fn list_snapshots(
    State(state): State<CordonControlPlane>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.list_snapshots() {
        Ok(snapshots) => attach_common_headers(
            Json(SnapshotListResponse { snapshots }).into_response(),
            &headers,
            &trace_id,
        ),
        Err(err) => problem(&headers, "/api/v1/snapshots", &err),
    }
}

/// `GET /api/v1/images`
pub async fn images(headers: HeaderMap) -> Response {
    let trace_id = extract_trace_id(&headers);
    match images::list() {
        Ok(images) => attach_common_headers(
            Json(ImageListResponse { images }).into_response(),
            &headers,
            &trace_id,
        ),
        Err(err) => problem(&headers, "/api/v1/images", &err),
    }
}

/// `DELETE /api/v1/snapshots/{name}`
pub async fn delete_snapshot(
    State(state): State<CordonControlPlane>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    match state.delete_snapshot(&name) {
        Ok(()) => attach_common_headers(Json(()).into_response(), &headers, &trace_id),
        Err(err) => problem(&headers, &format!("/api/v1/snapshots/{name}"), &err),
    }
}

#[cfg(test)]
#[path = "runtime_handlers_tests.rs"]
mod tests;
