//! Server-side filters applied to retained evidence before response limits.

use serde::Deserialize;

use crate::domain::AuditEvent;
use crate::ports::AuditSinkPort;

use super::jobs::SandboxJob;
use super::{CordonControlPlane, EventsQuery, MAX_RING_BUFFER_EVENTS};

/// Optional job inventory filters. The legacy no-query response remains an array.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct JobsQuery {
    /// Sandbox UUID.
    pub sandbox_id: Option<String>,
    /// Lifecycle status.
    pub status: Option<String>,
    /// Operation kind (`run` or `snapshot_create`).
    pub kind: Option<String>,
    /// Case-insensitive search of command, UUIDs and snapshot name.
    pub q: Option<String>,
    /// Newest matching jobs, capped at 5000. Omission retains legacy unlimited inventory.
    pub limit: Option<usize>,
}

impl JobsQuery {
    /// Selects newest matching jobs, then applies the optional limit.
    pub fn apply(&self, mut jobs: Vec<SandboxJob>) -> Vec<SandboxJob> {
        jobs.retain(|job| {
            self.sandbox_id
                .as_ref()
                .is_none_or(|id| id == &job.sandbox_id)
                && matches_enum(self.status.as_deref(), &job.status)
                && matches_enum(self.kind.as_deref(), &job.kind)
                && text_matches(self.q.as_deref(), job)
        });
        jobs.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then(b.job_id.cmp(&a.job_id))
        });
        if let Some(limit) = self.limit {
            jobs.truncate(limit.clamp(1, 5000));
        }
        jobs
    }
}

/// Matches an enum value case-insensitively against a serialized field.
pub fn matches_enum(value: Option<&str>, field: &impl serde::Serialize) -> bool {
    value.is_none_or(|value| {
        serde_json::to_value(field)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .is_some_and(|field| field.eq_ignore_ascii_case(value))
    })
}

/// Checks if a query string matches any field in a serialized value (case-insensitive).
pub fn text_matches(q: Option<&str>, value: &impl serde::Serialize) -> bool {
    q.is_none_or(|q| {
        serde_json::to_string(value)
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains(&q.to_ascii_lowercase())
    })
}

impl CordonControlPlane {
    /// Filters all retained events first, including sandbox association, then takes newest N.
    pub fn filtered_events(
        &self,
        query: &EventsQuery,
        sandbox_id: Option<&str>,
    ) -> Vec<AuditEvent> {
        self.recent_events(MAX_RING_BUFFER_EVENTS)
            .into_iter()
            .filter(|event| {
                sandbox_id.is_none_or(|id| event.details.get("sandbox_id").is_some_and(|v| v == id))
                    && query.profile.as_ref().is_none_or(|p| p == &event.profile)
                    && matches_enum(query.severity.as_deref(), &event.severity)
                    && matches_enum(query.verdict.as_deref(), &event.verdict)
                    && text_matches(query.q.as_deref(), event)
            })
            .take(query.limit.clamp(1, MAX_RING_BUFFER_EVENTS))
            .collect()
    }
}
