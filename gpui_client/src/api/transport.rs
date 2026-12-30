//! Bounded HTTP transport. Correlation keys do not imply exactly-once execution.

use std::io::Read;

use super::*;

impl ApiClient {
    /// Atomically replaces the connection, applying the same URL and token rules.
    /// Failure leaves the current client unchanged. `None` explicitly clears auth.
    pub fn reconfigure(
        &mut self,
        base: impl Into<String>,
        token: Option<String>,
    ) -> Result<(), String> {
        let replacement = Self::new(base, token)?;
        *self = replacement;
        Ok(())
    }

    pub(super) fn request_text(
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
            // One fresh key per user action; the server promises correlation only.
            request = request.header("Idempotency-Key", new_idempotency_key());
        }
        let response = if let Some(body) = body {
            request.json(&body).send()
        } else {
            request.send()
        }
        .map_err(|e| format!("{method} {path}: {}", e.without_url()))?;
        let status = response.status();
        let oversized =
            || format!("{method} {path} -> {status}: response exceeds {MAX_RESPONSE_BYTES} bytes");
        if response
            .content_length()
            .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
        {
            return Err(oversized());
        }
        // Apply the cap to the stream, not to an already allocated full body.
        // Reading one sentinel byte also detects oversized chunked/lengthless bodies.
        let mut bytes = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read response: {e}"))?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(oversized());
        }
        let text = String::from_utf8(bytes).map_err(|e| format!("response is not UTF-8: {e}"))?;
        if !status.is_success() {
            return Err(format_problem(method, path, status.as_u16(), &text));
        }
        Ok(text)
    }
}
