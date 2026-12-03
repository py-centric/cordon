//! Blocking control-plane client used by the GPUI desktop application.

use reqwest::blocking::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::Value;

use crate::model::{SandboxForm, SandboxRecord};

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
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| format!("parse response: {e}"))
    }

    /// Lists sandboxes.
    pub fn list_sandboxes(&self) -> Result<Vec<SandboxRecord>, String> {
        let value = self.request("GET", "/api/v1/sandboxes", None)?;
        serde_json::from_value(value).map_err(|e| format!("decode sandboxes: {e}"))
    }

    /// Creates a sandbox.
    pub fn create_sandbox(&self, form: &SandboxForm) -> Result<SandboxRecord, String> {
        let value = self.request("POST", "/api/v1/sandboxes", Some(form.payload()?))?;
        serde_json::from_value(value).map_err(|e| format!("decode sandbox: {e}"))
    }

    /// Updates a sandbox.
    pub fn update_sandbox(
        &self,
        id: &str,
        form: &SandboxForm,
        status: Option<&str>,
    ) -> Result<SandboxRecord, String> {
        let mut payload = form.payload()?;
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
}
