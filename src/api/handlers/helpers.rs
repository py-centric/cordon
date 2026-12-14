//! Helper utilities for control-plane route handlers: ETag validators,
//! profile rendering, and bind-address checks.

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::api::{
    CordonControlPlane,
    middleware::{attach_common_headers, extract_trace_id, problem_response},
};
use crate::domain::CordonProfile;

/// Computes a deterministic strong validator from canonical profile JSON.
///
/// FNV-1a is a representation validator, not a cryptographic authenticator.
pub(super) fn profile_etag(profile: &CordonProfile) -> String {
    let canonical = serde_json::to_vec(profile).unwrap_or_default();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in canonical {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("\"{}-{hash:016x}\"", profile.name)
}

/// Matches exact tags, wildcards, comma lists, and weak `W/` tags.
pub(super) fn etag_matches(header: &str, tag: &str) -> bool {
    header.split(',').map(str::trim).any(|candidate| {
        candidate == "*"
            || candidate == tag
            || candidate.strip_prefix("W/").is_some_and(|weak| weak == tag)
    })
}

/// Returns one profile with a strong validator and conditional revalidation.
pub(super) async fn handle_profile(
    State(state): State<CordonControlPlane>,
    AxumPath(profile_slug): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = extract_trace_id(&headers);
    let profile = match state.get_profile(&profile_slug) {
        Ok(profile) => profile,
        Err(err) => {
            return problem_response(
                &err.to_problem_details(&format!("/api/v1/profiles/{profile_slug}"), &trace_id),
            );
        }
    };
    let tag = profile_etag(&profile);
    let revalidated = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| etag_matches(value, &tag));
    let mut response = if revalidated {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        Json(profile).into_response()
    };
    if let Ok(value) = HeaderValue::from_str(&tag) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    attach_common_headers(response, &headers, &trace_id)
}

/// Returns `true` for loopback bind addresses accepted without a bearer token.
pub(super) fn is_loopback_bind_host(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}
