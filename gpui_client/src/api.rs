//! Blocking control-plane client used by the GPUI desktop application.

use reqwest::blocking::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::Value;

use crate::form::SandboxForm;
use crate::model::SandboxRecord;

pub use crate::api_types::{
    ImageInfo, Job, JobStatus, Metrics, PolicyDecision, Profile, SnapshotInfo, Template,
};

/// Largest control-plane response body the workbench will accept.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Control-plane API client.
#[derive(Debug, Clone)]
pub struct ApiClient {
    base: String,
    client: Client,
    has_token: bool,
}

impl ApiClient {
    /// Creates a client for the given base URL and optional bearer token.
    ///
    /// The URL must be HTTP or HTTPS without a query or fragment. A bearer token is
    /// refused over plain HTTP unless the host is loopback, so credentials are never
    /// sent in clear text to a remote control plane.
    pub fn new(base: impl Into<String>, token: Option<String>) -> Result<Self, String> {
        let base = normalize_base(&base.into())?;
        let has_token = token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty());
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(token) = token.filter(|token| !token.trim().is_empty()) {
            let token = token.trim();
            if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
                return Err(
                    "invalid API token: expected printable ASCII without whitespace".to_owned(),
                );
            }
            if !base.starts_with("https://") && !is_loopback(&base) {
                return Err(format!(
                    "refusing to send a bearer token over plain HTTP to {base}; use HTTPS or a loopback address"
                ));
            }
            let value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|e| format!("invalid API token: {e}"))?;
            headers.insert(AUTHORIZATION, value);
        }
        let client = Client::builder()
            .default_headers(headers)
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| format!("HTTP client: {e}"))?;
        Ok(Self {
            base,
            client,
            has_token,
        })
    }

    /// Returns the configured base URL.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Returns true when a bearer token is configured.
    #[must_use]
    pub const fn has_token(&self) -> bool {
        self.has_token
    }

    fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let text = self.request_text(method, path, body)?;
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| format!("parse response: {e}"))
    }

    fn request_text(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<String, String> {
        let url = format!("{}{path}", self.base);
        let mut request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| format!("method: {e}"))?,
            &url,
        );
        if method == "POST" {
            request = request.header("Idempotency-Key", new_idempotency_key());
        }
        let response = if let Some(body) = body {
            request.json(&body).send()
        } else {
            request.send()
        }
        .map_err(|e| format!("{method} {path}: {e}"))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .map_err(|e| format!("read response: {e}"))?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(format!(
                "{method} {path} -> {status}: response exceeds {MAX_RESPONSE_BYTES} bytes"
            ));
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if !status.is_success() {
            return Err(format_problem(method, path, status.as_u16(), &text));
        }
        Ok(text)
    }

    /// Lists sandboxes.
    pub fn list_sandboxes(&self) -> Result<Vec<SandboxRecord>, String> {
        let value = self.request("GET", "/api/v1/sandboxes", None)?;
        serde_json::from_value(value).map_err(|e| format!("decode sandboxes: {e}"))
    }

    /// Creates a sandbox.
    pub fn create_sandbox(&self, form: &SandboxForm) -> Result<SandboxRecord, String> {
        let value = self.request("POST", "/api/v1/sandboxes", Some(form.create_payload()?))?;
        serde_json::from_value(value).map_err(|e| format!("decode sandbox: {e}"))
    }

    /// Updates a sandbox.
    pub fn update_sandbox(
        &self,
        id: &str,
        form: &SandboxForm,
        status: Option<&str>,
    ) -> Result<SandboxRecord, String> {
        let mut payload = form.update_payload()?;
        if let Some(status) = status {
            payload["status"] = Value::String(status.to_owned());
        }
        let value = self.request(
            "PUT",
            &format!("/api/v1/sandboxes/{}", encode_segment(id)),
            Some(payload),
        )?;
        serde_json::from_value(value).map_err(|e| format!("decode sandbox: {e}"))
    }

    /// Deletes a sandbox.
    pub fn delete_sandbox(&self, id: &str) -> Result<(), String> {
        self.request(
            "DELETE",
            &format!("/api/v1/sandboxes/{}", encode_segment(id)),
            None,
        )?;
        Ok(())
    }

    /// Compiles a sandbox and returns the plan.
    pub fn compile_sandbox(&self, id: &str) -> Result<Value, String> {
        self.request(
            "POST",
            &format!("/api/v1/sandboxes/{}/compile", encode_segment(id)),
            None,
        )
    }

    /// Starts a sandbox job.
    pub fn run_sandbox(&self, id: &str) -> Result<Job, String> {
        let value = self.request(
            "POST",
            &format!("/api/v1/sandboxes/{}/run", encode_segment(id)),
            None,
        )?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Stops a sandbox job.
    pub fn stop_sandbox(&self, id: &str) -> Result<Job, String> {
        let value = self.request(
            "POST",
            &format!("/api/v1/sandboxes/{}/stop", encode_segment(id)),
            None,
        )?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Returns the latest job status.
    pub fn sandbox_job(&self, id: &str) -> Result<Option<Job>, String> {
        let value = self.request(
            "GET",
            &format!("/api/v1/sandboxes/{}/status", encode_segment(id)),
            None,
        )?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Returns the latest job log lines.
    pub fn sandbox_logs(&self, id: &str, limit: usize) -> Result<Vec<String>, String> {
        let value = self.request(
            "GET",
            &format!(
                "/api/v1/sandboxes/{}/logs?limit={limit}",
                encode_segment(id)
            ),
            None,
        )?;
        let lines = value
            .get("lines")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(lines).map_err(|e| format!("decode logs: {e}"))
    }

    /// Returns sandbox-scoped audit events.
    pub fn sandbox_events(&self, id: &str) -> Result<Vec<Value>, String> {
        let value = self.request(
            "GET",
            &format!("/api/v1/sandboxes/{}/events?limit=100", encode_segment(id)),
            None,
        )?;
        serde_json::from_value(value).map_err(|e| format!("decode events: {e}"))
    }

    /// Returns global health.
    pub fn health(&self) -> Result<Value, String> {
        self.request("GET", "/health", None)
    }

    /// Returns readiness.
    pub fn readiness(&self) -> Result<Value, String> {
        self.request("GET", "/health/readiness", None)
    }

    /// Returns the host doctor report.
    pub fn doctor(&self) -> Result<Value, String> {
        self.request("GET", "/api/v1/doctor", None)
    }

    /// Returns recent audit events.
    pub fn events(&self) -> Result<Vec<Value>, String> {
        let value = self.request("GET", "/api/v1/events?limit=100", None)?;
        let events = value
            .get("events")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(events).map_err(|e| format!("decode events: {e}"))
    }

    /// Returns profiles.
    pub fn profiles(&self) -> Result<Vec<Profile>, String> {
        let value = self.request("GET", "/api/v1/profiles", None)?;
        let profiles = value
            .get("profiles")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(profiles).map_err(|e| format!("decode profiles: {e}"))
    }

    /// Returns templates.
    pub fn templates(&self) -> Result<Vec<Template>, String> {
        let value = self.request("GET", "/api/v1/templates", None)?;
        let templates = value
            .get("templates")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(templates).map_err(|e| format!("decode templates: {e}"))
    }

    /// Returns parsed metrics.
    pub fn metrics(&self) -> Result<Metrics, String> {
        let text = self.request_text("GET", "/metrics", None)?;
        let mut metrics = Metrics::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once(' ') else {
                continue;
            };
            let Ok(value) = value.trim().parse::<u64>() else {
                continue;
            };
            match key {
                "cordon_profiles_total" => metrics.profiles_total = value,
                "cordon_audit_events_buffered" => metrics.audit_events_buffered = value,
                "cordon_audit_events_blocked_total" => metrics.audit_events_blocked = value,
                "cordon_jobs_running" => metrics.jobs_running = value,
                _ => {}
            }
        }
        Ok(metrics)
    }

    /// Evaluates an L7 flow.
    pub fn evaluate_l7(
        &self,
        profile: &str,
        url: &str,
        method: &str,
        body: &str,
    ) -> Result<PolicyDecision, String> {
        let mut payload = serde_json::json!({
            "profile": profile,
            "url": url,
            "method": method,
        });
        if !body.trim().is_empty() {
            payload["body"] = Value::String(body.to_owned());
        }
        let value = self.request("POST", "/api/v1/evaluate-l7", Some(payload))?;
        serde_json::from_value(value).map_err(|e| format!("decode policy decision: {e}"))
    }

    /// Compiles arbitrary Cordonfile, TOML, or JSON content.
    pub fn compile_config(
        &self,
        content: &str,
        format: &str,
        workspace: &str,
        command: &[String],
    ) -> Result<Value, String> {
        let mut payload = serde_json::json!({
            "config_content": content,
            "format": format,
            "command_override": command,
        });
        if !workspace.trim().is_empty() {
            payload["workspace_override"] = Value::String(workspace.trim().to_owned());
        }
        self.request("POST", "/api/v1/compile-config", Some(payload))
    }

    /// Lists snapshots.
    pub fn snapshots(&self) -> Result<Vec<SnapshotInfo>, String> {
        let value = self.request("GET", "/api/v1/snapshots", None)?;
        let snapshots = value
            .get("snapshots")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(snapshots).map_err(|e| format!("decode snapshots: {e}"))
    }

    /// Creates a named snapshot.
    pub fn create_snapshot(&self, id: &str, name: &str) -> Result<Job, String> {
        let value = self.request(
            "POST",
            &format!("/api/v1/sandboxes/{}/snapshots", encode_segment(id)),
            Some(serde_json::json!({ "name": name })),
        )?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Deletes a named snapshot.
    pub fn delete_snapshot(&self, name: &str) -> Result<(), String> {
        self.request(
            "DELETE",
            &format!("/api/v1/snapshots/{}", encode_segment(name)),
            None,
        )?;
        Ok(())
    }

    /// Lists kernel and rootfs images.
    pub fn images(&self) -> Result<Vec<ImageInfo>, String> {
        let value = self.request("GET", "/api/v1/images", None)?;
        let images = value
            .get("images")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(images).map_err(|e| format!("decode images: {e}"))
    }
}

pub(crate) use crate::api_support::{
    encode_segment, format_problem, is_loopback, new_idempotency_key, normalize_base,
};

mod api_extra;

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
