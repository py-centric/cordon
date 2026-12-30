//! Session-only operational state. Credentials and fetched data are never persisted.

use super::{Field, TextEditor};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum EventScope {
    #[default]
    Global,
    Sandbox(String),
}

#[derive(Debug, Default)]
pub(crate) struct ResourceState {
    pub loaded: bool,
    pub error: Option<String>,
}

#[derive(Default)]
pub(crate) struct Operations {
    pub profiles: ResourceState,
    pub events: ResourceState,
    pub plan_error: Option<String>,
    pub simulator_error: Option<String>,
    pub event_scope: EventScope,
    pub events_paused: bool,
    pub logs_paused: bool,
    pub connection_epoch: u64,
    pub connection_url: Option<TextEditor>,
    pub connection_token: Option<TextEditor>,
    pub selected_job: Option<String>,
    pub snapshot_name: Option<TextEditor>,
    pub expanded_events: std::collections::BTreeSet<String>,
    pub bulk_selection: std::collections::BTreeSet<String>,
    pub validation: Option<serde_json::Value>,
    pub schema: Option<serde_json::Value>,
}

impl Operations {
    pub(crate) fn editor(&self, field: Field) -> Option<&TextEditor> {
        match field {
            Field::ConnectionUrl => self.connection_url.as_ref(),
            Field::ConnectionToken => self.connection_token.as_ref(),
            Field::SnapshotName => self.snapshot_name.as_ref(),
            _ => None,
        }
    }
}
