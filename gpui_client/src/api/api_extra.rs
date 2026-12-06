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
        self.request_text(
            "GET",
            &format!("/api/v1/apparmor/{}", encode_segment(name)),
            None,
        )
    }

    /// Renders the network namespace and firewall commands for a profile.
    pub fn network_policy(&self, name: &str) -> Result<String, String> {
        self.request_text(
            "GET",
            &format!("/api/v1/network/{}", encode_segment(name)),
            None,
        )
    }
}
