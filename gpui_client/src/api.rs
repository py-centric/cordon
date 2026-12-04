//! Blocking control-plane client used by the GPUI desktop application.

use reqwest::blocking::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::form::SandboxForm;
use crate::model::SandboxRecord;

/// Sandbox job lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Job is running.
    Running,
    /// Job exited successfully.
    Exited,
    /// Job failed.
    Failed,
    /// Job was stopped.
    Stopped,
}

impl JobStatus {
    /// Stable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Failed => "failed",
            Self::Stopped => "stopped",
        }
    }
}

/// Sandbox job view.
#[derive(Debug, Clone, Deserialize)]
pub struct Job {
    /// Job id.
    pub job_id: String,
    /// Sandbox id.
    pub sandbox_id: String,
    /// Status.
    pub status: JobStatus,
    /// PID.
    pub pid: Option<u32>,
    /// Exit code.
    pub exit_code: Option<i32>,
    /// Started timestamp.
    pub started_at: String,
    /// Ended timestamp.
    pub ended_at: Option<String>,
    /// Command line.
    #[serde(default)]
    pub command: Vec<String>,
}

/// Named snapshot.
#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotInfo {
    /// Snapshot name.
    pub name: String,
    /// Directory.
    pub directory: String,
    /// vm.snap size.
    pub vm_state_bytes: u64,
    /// vm.mem size.
    pub memory_bytes: u64,
    /// Modified timestamp.
    pub modified_at: Option<String>,
}

/// Kernel or rootfs image.
#[derive(Debug, Clone, Deserialize)]
pub struct ImageInfo {
    /// `kernel` or `rootfs`.
    pub kind: String,
    /// Path.
    pub path: String,
    /// File name.
    pub name: String,
    /// Size.
    pub size_bytes: u64,
}

/// Workload profile summary.
#[derive(Debug, Clone, Deserialize)]
pub struct Profile {
    /// Profile slug.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
}

/// Reproducible template summary.
#[derive(Debug, Clone, Deserialize)]
pub struct Template {
    /// Template slug.
    pub slug: String,
    /// Base profile.
    pub base_profile: String,
    /// Summary.
    pub summary: String,
    /// Recommended filename.
    pub default_filename: String,
}

/// Parsed control-plane metrics.
#[derive(Debug, Clone, Copy, Default)]
pub struct Metrics {
    /// Registered profiles.
    pub profiles_total: u64,
    /// Buffered audit events.
    pub audit_events_buffered: u64,
    /// Blocked audit events.
    pub audit_events_blocked: u64,
    /// Active jobs.
    pub jobs_running: u64,
}

/// Control-plane API client.
#[derive(Debug, Clone)]
pub struct ApiClient {
    base: String,
    client: Client,
}

impl ApiClient {
    /// Creates a client for the given base URL and optional bearer token.
    pub fn new(base: impl Into<String>, token: Option<String>) -> Result<Self, String> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(token) = token.filter(|token| !token.trim().is_empty()) {
            let value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|e| format!("invalid API token: {e}"))?;
            headers.insert(AUTHORIZATION, value);
        }
        let base = base.into();
        let client = Client::builder()
            .default_headers(headers)
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| format!("HTTP client: {e}"))?;
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            client,
        })
    }

    /// Returns the configured base URL.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let text = self.request_text(method, path, body)?;
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| format!("parse response: {e}"))
    }

    fn request_text(&self, method: &str, path: &str, body: Option<Value>) -> Result<String, String> {
        let url = format!("{}{path}", self.base);
        let request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| format!("method: {e}"))?,
            &url,
        );
        let response = if let Some(body) = body {
            request.json(&body).send()
        } else {
            request.send()
        }
        .map_err(|e| format!("{method} {path}: {e}"))?;
        let status = response.status();
        let text = response.text().map_err(|e| format!("read response: {e}"))?;
        if !status.is_success() {
            return Err(format!("{method} {path} -> {status}: {text}"));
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
        let value = self.request("PUT", &format!("/api/v1/sandboxes/{id}"), Some(payload))?;
        serde_json::from_value(value).map_err(|e| format!("decode sandbox: {e}"))
    }

    /// Deletes a sandbox.
    pub fn delete_sandbox(&self, id: &str) -> Result<(), String> {
        self.request("DELETE", &format!("/api/v1/sandboxes/{id}"), None)?;
        Ok(())
    }

    /// Compiles a sandbox and returns the plan.
    pub fn compile_sandbox(&self, id: &str) -> Result<Value, String> {
        self.request("POST", &format!("/api/v1/sandboxes/{id}/compile"), None)
    }

    /// Starts a sandbox job.
    pub fn run_sandbox(&self, id: &str) -> Result<Job, String> {
        let value = self.request("POST", &format!("/api/v1/sandboxes/{id}/run"), None)?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Stops a sandbox job.
    pub fn stop_sandbox(&self, id: &str) -> Result<Job, String> {
        let value = self.request("POST", &format!("/api/v1/sandboxes/{id}/stop"), None)?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Returns the latest job status.
    pub fn sandbox_job(&self, id: &str) -> Result<Option<Job>, String> {
        let value = self.request("GET", &format!("/api/v1/sandboxes/{id}/status"), None)?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Returns the latest job log lines.
    pub fn sandbox_logs(&self, id: &str, limit: usize) -> Result<Vec<String>, String> {
        let value = self.request(
            "GET",
            &format!("/api/v1/sandboxes/{id}/logs?limit={limit}"),
            None,
        )?;
        let lines = value.get("lines").cloned().unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(lines).map_err(|e| format!("decode logs: {e}"))
    }

    /// Returns sandbox-scoped audit events.
    pub fn sandbox_events(&self, id: &str) -> Result<Vec<Value>, String> {
        let value = self.request(
            "GET",
            &format!("/api/v1/sandboxes/{id}/events?limit=100"),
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
        let events = value.get("events").cloned().unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(events).map_err(|e| format!("decode events: {e}"))
    }

    /// Returns profiles.
    pub fn profiles(&self) -> Result<Vec<Profile>, String> {
        let value = self.request("GET", "/api/v1/profiles", None)?;
        let profiles = value.get("profiles").cloned().unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(profiles).map_err(|e| format!("decode profiles: {e}"))
    }

    /// Returns templates.
    pub fn templates(&self) -> Result<Vec<Template>, String> {
        let value = self.request("GET", "/api/v1/templates", None)?;
        let templates = value.get("templates").cloned().unwrap_or(Value::Array(Vec::new()));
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

    /// Lists snapshots.
    pub fn snapshots(&self) -> Result<Vec<SnapshotInfo>, String> {
        let value = self.request("GET", "/api/v1/snapshots", None)?;
        let snapshots = value.get("snapshots").cloned().unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(snapshots).map_err(|e| format!("decode snapshots: {e}"))
    }

    /// Creates a named snapshot.
    pub fn create_snapshot(&self, id: &str, name: &str) -> Result<Job, String> {
        let value = self.request(
            "POST",
            &format!("/api/v1/sandboxes/{id}/snapshots"),
            Some(serde_json::json!({ "name": name })),
        )?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Deletes a named snapshot.
    pub fn delete_snapshot(&self, name: &str) -> Result<(), String> {
        self.request("DELETE", &format!("/api/v1/snapshots/{name}"), None)?;
        Ok(())
    }

    /// Lists kernel and rootfs images.
    pub fn images(&self) -> Result<Vec<ImageInfo>, String> {
        let value = self.request("GET", "/api/v1/images", None)?;
        let images = value.get("images").cloned().unwrap_or(Value::Array(Vec::new()));
        serde_json::from_value(images).map_err(|e| format!("decode images: {e}"))
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
