//! Additional read-only control-plane surfaces.

use super::*;

impl ApiClient {
    /// Returns all sandbox jobs.
    pub fn jobs(&self) -> Result<Vec<Job>, String> {
        let value = self.request("GET", "/api/v1/jobs", None)?;
        serde_json::from_value(value).map_err(|e| format!("decode jobs: {e}"))
    }

    /// Returns service metadata and licence details.
    pub fn meta(&self) -> Result<Value, String> {
        self.request("GET", "/api/v1/meta", None)
    }

    /// Returns the OpenAPI document.
    pub fn openapi(&self) -> Result<Value, String> {
        self.request("GET", "/openapi.json", None)
    }

    /// Renders the AppArmor policy for a profile.
    pub fn apparmor_policy(&self, name: &str) -> Result<String, String> {
        let value = self.request(
            "GET",
            &format!("/api/v1/apparmor/{}", encode_segment(name)),
            None,
        )?;
        value
            .get("apparmor_policy")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| "decode AppArmor policy: missing string apparmor_policy".to_owned())
    }

    /// Renders the network namespace and firewall commands for a profile.
    pub fn network_policy(&self, name: &str) -> Result<String, String> {
        let value = self.request(
            "GET",
            &format!("/api/v1/network/{}", encode_segment(name)),
            None,
        )?;
        let commands: Vec<String> = serde_json::from_value(
            value
                .get("commands")
                .cloned()
                .ok_or_else(|| "decode network policy: missing commands".to_owned())?,
        )
        .map_err(|error| format!("decode network commands: {error}"))?;
        Ok(commands.join("\n"))
    }

    /// Returns a specific job, or `None` when it does not exist.
    pub fn job(&self, id: &str) -> Result<Option<Job>, String> {
        let value = self.request("GET", &format!("/api/v1/jobs/{}", encode_segment(id)), None)?;
        serde_json::from_value(value).map_err(|e| format!("decode job: {e}"))
    }

    /// Returns bounded log lines for a specific job.
    pub fn job_logs(&self, id: &str, limit: usize) -> Result<Vec<String>, String> {
        let value = self.request(
            "GET",
            &format!("/api/v1/jobs/{}/logs?limit={limit}", encode_segment(id)),
            None,
        )?;
        serde_json::from_value(
            value
                .get("lines")
                .cloned()
                .ok_or_else(|| "decode job logs: missing lines".to_owned())?,
        )
        .map_err(|e| format!("decode job logs: {e}"))
    }

    /// Returns the actual serialized content of a starter template.
    pub fn template_content(&self, slug: &str, format: &str) -> Result<String, String> {
        let value = self.request(
            "GET",
            &format!(
                "/api/v1/templates/{}?format={}",
                encode_segment(slug),
                encode_segment(format)
            ),
            None,
        )?;
        value
            .get("config_content")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| "decode template: missing config_content".to_owned())
    }

    /// Validates configuration syntax and declarative semantics without launching.
    pub fn config_validate(
        &self,
        content: &str,
        format: &str,
        workspace: &str,
        command: &[String],
    ) -> Result<Value, String> {
        self.request(
            "POST",
            "/api/v1/config/validate",
            Some(config_payload(content, format, workspace, command)),
        )
    }

    /// Normalizes configuration into the requested output syntax.
    pub fn config_normalize(
        &self,
        content: &str,
        format: &str,
        output_format: &str,
        workspace: &str,
        command: &[String],
    ) -> Result<Value, String> {
        let mut payload = config_payload(content, format, workspace, command);
        payload["output_format"] = Value::String(output_format.to_owned());
        self.request("POST", "/api/v1/config/normalize", Some(payload))
    }

    /// Returns the standalone JSON schema for configuration.
    pub fn config_schema(&self) -> Result<Value, String> {
        self.request("GET", "/api/v1/config/schema", None)
    }
}

fn config_payload(content: &str, format: &str, workspace: &str, command: &[String]) -> Value {
    let mut payload = serde_json::json!({
        "config_content": content,
        "format": format,
        "command_override": command,
    });
    if !workspace.trim().is_empty() {
        payload["workspace_override"] = Value::String(workspace.trim().to_owned());
    }
    payload
}
