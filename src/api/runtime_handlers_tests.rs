use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;

use super::*;

fn state() -> CordonControlPlane {
    CordonControlPlane::new()
}

#[tokio::test]
async fn runtime_handlers_fail_closed_for_missing_sandboxes() {
    let state = state();
    let headers = HeaderMap::new();
    let run = super::run(
        State(state.clone()),
        AxumPath("missing".to_owned()),
        headers.clone(),
    )
    .await;
    assert!(!run.status().is_success());
    let stop = super::stop(
        State(state.clone()),
        AxumPath("missing".to_owned()),
        headers.clone(),
    )
    .await;
    assert!(!stop.status().is_success());
    let snapshot = super::create_snapshot(
        State(state.clone()),
        AxumPath("missing".to_owned()),
        headers.clone(),
        Json(SnapshotCreateRequest {
            name: "warm-01".to_owned(),
        }),
    )
    .await;
    assert!(!snapshot.status().is_success());
    let delete = super::delete_snapshot(
        State(state.clone()),
        AxumPath("Bad Name".to_owned()),
        headers.clone(),
    )
    .await;
    assert!(!delete.status().is_success());
}

#[tokio::test]
async fn runtime_handlers_return_empty_inventory_and_job_views() {
    let state = state();
    let headers = HeaderMap::new();
    let status = super::status(
        State(state.clone()),
        AxumPath("missing".to_owned()),
        headers.clone(),
    )
    .await;
    assert_eq!(status.status(), axum::http::StatusCode::OK);
    let logs = super::logs(
        State(state.clone()),
        AxumPath("missing".to_owned()),
        Query(JobLogsQuery {
            limit: Some(10),
            q: None,
        }),
        headers.clone(),
    )
    .await;
    assert_eq!(logs.status(), axum::http::StatusCode::OK);
    let jobs = super::jobs(
        State(state.clone()),
        Query(JobsQuery::default()),
        headers.clone(),
    )
    .await;
    assert_eq!(jobs.status(), axum::http::StatusCode::OK);
    let snapshots = super::list_snapshots(State(state.clone()), headers.clone()).await;
    assert_eq!(snapshots.status(), axum::http::StatusCode::OK);
    let images = super::images(headers).await;
    assert_eq!(images.status(), axum::http::StatusCode::OK);
}

#[tokio::test]
async fn runtime_handler_json_bodies_are_serializable() {
    let body = Json(SnapshotListResponse {
        snapshots: Vec::new(),
    })
    .into_response();
    assert_eq!(body.status(), axum::http::StatusCode::OK);
    let logs = Json(JobLogsResponse {
        lines: vec!["hello".to_owned()],
    })
    .into_response();
    assert_eq!(logs.status(), axum::http::StatusCode::OK);
}
