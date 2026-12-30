//! Pure editor operations: validate and normalize config, fetch actual starter content.

use axum::Json;
use axum::extract::{Path, Query, rejection::JsonRejection};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::config::{CordonEnvironmentConfig, get_config_template};
use crate::error::{CordonError, Rfc7807ProblemDetails};

use super::CompileConfigRequest;
use super::configuration;
use super::middleware::{attach_common_headers, extract_trace_id, problem_response};

/// Editor conversion request. Input follows compile-config; output defaults to lossless JSON.
#[derive(Debug, Deserialize)]
pub struct ConfigRequest {
    /// Shared input, format and optional command/workspace overrides.
    #[serde(flatten)]
    pub input: CompileConfigRequest,
    /// Requested output syntax.
    #[serde(default = "json_format")]
    pub output_format: String,
}

fn json_format() -> String {
    "json".to_owned()
}

/// Template output format (defaults to lossless JSON).
#[derive(Debug, Deserialize)]
pub struct TemplateQuery {
    /// `json`, `toml`, or `cordonfile`.
    #[serde(default = "json_format")]
    pub format: String,
}

fn parse_request(payload: ConfigRequest) -> Result<(CordonEnvironmentConfig, String), CordonError> {
    let mut cfg = configuration::parse(&payload.input.config_content, &payload.input.format)?;
    if let Some(workspace) = payload.input.workspace_override {
        cfg.workspace = workspace;
    }
    if !payload.input.command_override.is_empty() {
        cfg.command = payload.input.command_override;
    }
    configuration::validate(&cfg)?;
    Ok((cfg, payload.output_format))
}

fn error(headers: &HeaderMap, path: &str, err: &CordonError) -> Response {
    problem_response(&err.to_problem_details(path, &extract_trace_id(headers)))
}

fn invalid_json(headers: &HeaderMap, path: &str) -> Response {
    problem_response(&Rfc7807ProblemDetails::from_status(
        400,
        "Bad Request",
        "Invalid configuration request JSON",
        path,
        &extract_trace_id(headers),
    ))
}

/// `POST /api/v1/config/validate`: no workspace existence or host launch required.
pub async fn validate(
    headers: HeaderMap,
    payload: Result<Json<ConfigRequest>, JsonRejection>,
) -> Response {
    let path = "/api/v1/config/validate";
    let Ok(Json(payload)) = payload else {
        return invalid_json(&headers, path);
    };
    match parse_request(payload) {
        Ok((cfg, _)) => attach_common_headers(
            Json(json!({"valid": true, "config": cfg})).into_response(),
            &headers,
            &extract_trace_id(&headers),
        ),
        Err(err) => error(&headers, path, &err),
    }
}

/// `POST /api/v1/config/normalize`: rejects conversions the serializer cannot round-trip.
pub async fn normalize(
    headers: HeaderMap,
    payload: Result<Json<ConfigRequest>, JsonRejection>,
) -> Response {
    let path = "/api/v1/config/normalize";
    let Ok(Json(payload)) = payload else {
        return invalid_json(&headers, path);
    };
    let result = parse_request(payload).and_then(|(cfg, format)| {
        let content = configuration::serialize(&cfg, &format)?;
        Ok(json!({"format": format, "config_content": content, "config": cfg}))
    });
    match result {
        Ok(body) => attach_common_headers(
            Json(body).into_response(),
            &headers,
            &extract_trace_id(&headers),
        ),
        Err(err) => error(&headers, path, &err),
    }
}

/// `GET /api/v1/templates/{slug}`: real serialized config, not catalog metadata.
pub async fn template(
    Path(slug): Path<String>,
    Query(query): Query<TemplateQuery>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/api/v1/templates/{slug}");
    let Ok(cfg) = get_config_template(&slug) else {
        return problem_response(&Rfc7807ProblemDetails::from_status(
            404,
            "Template Not Found",
            "Requested template is not in the built-in catalog",
            &path,
            &extract_trace_id(&headers),
        ));
    };
    match configuration::serialize(&cfg, &query.format) {
        Ok(content) => attach_common_headers(
            Json(json!({"slug": slug, "format": query.format, "config_content": content, "config": cfg})).into_response(),
            &headers, &extract_trace_id(&headers),
        ),
        Err(err) => error(&headers, &path, &err),
    }
}

/// `GET /api/v1/config/schema`: standalone JSON Schema for the serde JSON representation.
pub async fn schema() -> Json<serde_json::Value> {
    Json(super::config_schema::build_schema())
}
