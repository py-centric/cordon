//! GPUI desktop workbench for Cordon sandbox definitions, jobs, and MicroVMs.

mod actions;
mod actions_assets;
mod actions_builder;
mod actions_config;
mod actions_lifecycle;
mod actions_operations;
mod actions_ui;
mod chrome;
mod components;
pub mod editor;
mod editor_view;
mod editors;
mod form_view;
mod keyboard;
mod operations;
mod panels;
mod panels_assets;
mod panels_builder;
mod panels_catalog;
mod panels_connection;
mod panels_features;
mod panels_helpers;
mod panels_jobs;
mod panels_metrics;
mod panels_policy;
mod panels_settings;
mod render;
mod split;
mod state;
mod types;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

use std::collections::BTreeMap;
use std::time::Instant;

use gpui::{Context, FocusHandle, Window};
use serde_json::Value;

use crate::api::{
    ApiClient, ImageInfo, Job, Metrics, PolicyDecision, Profile, SnapshotInfo, Template,
};
use crate::cordonfile_builder::{BuilderDirective, CordonfileDraft};
use crate::form::SandboxForm;
use crate::i18n::Locale;
use crate::model::SandboxRecord;
use crate::settings::WorkbenchSettings;
use crate::theme::ThemePreset;

pub use editor::TextEditor;

pub use types::{ConfirmAction, Field, PanelTab, PolicyView, SimulatorPreset};

/// Editable L7 simulator state.
pub struct SimulatorForm {
    pub profile: TextEditor,
    pub url: TextEditor,
    pub method: TextEditor,
    pub body: TextEditor,
}

impl Default for SimulatorForm {
    fn default() -> Self {
        Self {
            profile: TextEditor::new("", false),
            url: TextEditor::new("", false),
            method: TextEditor::new("GET", false),
            body: TextEditor::new("", true),
        }
    }
}

/// Main GPUI application state.
pub struct CordonApp {
    pub(crate) operations: operations::Operations,
    pub(crate) api: ApiClient,
    pub(crate) form: SandboxForm,
    pub(crate) loaded: SandboxForm,
    pub(crate) editors: BTreeMap<Field, TextEditor>,
    pub(crate) search: TextEditor,
    pub(crate) job_search: TextEditor,
    pub(crate) event_search: TextEditor,
    pub(crate) log_search: TextEditor,
    pub(crate) builder: CordonfileDraft,
    pub(crate) builder_directive: BuilderDirective,
    pub(crate) builder_input: TextEditor,
    pub(crate) job_running_only: bool,
    pub(crate) event_severity: Option<String>,
    pub(crate) event_verdict: Option<String>,
    pub(crate) event_profile: Option<String>,
    pub(crate) sandboxes: Vec<SandboxRecord>,
    pub(crate) selected_id: Option<String>,
    pub(crate) active_field: Field,
    pub(crate) focus: FocusHandle,
    pub(crate) status: String,
    pub(crate) error: Option<String>,
    pub(crate) busy: bool,
    pub(crate) refreshing: bool,
    pub(crate) refresh_seq: u64,
    pub(crate) job_refreshing: bool,
    pub(crate) pending_actions: u32,
    pub(crate) form_revision: u64,
    pub(crate) sim_revision: u64,
    pub(crate) plan_is_preview: bool,
    pub(crate) touched_command: bool,
    pub(crate) poll_failures: u32,
    pub(crate) plan: Option<Value>,
    pub(crate) doctor: Option<Value>,
    pub(crate) events: Vec<Value>,
    pub(crate) health: Option<Value>,
    pub(crate) readiness: Option<Value>,
    pub(crate) metrics: Option<Metrics>,
    pub(crate) job: Option<Job>,
    pub(crate) jobs: Vec<Job>,
    pub(crate) meta: Option<Value>,
    pub(crate) openapi: Option<Value>,
    pub(crate) policy_profile: String,
    pub(crate) policy_view: PolicyView,
    pub(crate) policy_text: Option<String>,
    pub(crate) network_text: Option<String>,
    pub(crate) snapshot_job: Option<Job>,
    pub(crate) logs: Vec<String>,
    pub(crate) profiles: Vec<Profile>,
    pub(crate) templates: Vec<Template>,
    pub(crate) snapshots: Vec<SnapshotInfo>,
    pub(crate) images: Vec<ImageInfo>,
    pub(crate) tab: PanelTab,
    pub(crate) confirm: Option<ConfirmAction>,
    pub(crate) last_refresh: Instant,
    pub(crate) theme: ThemePreset,
    pub(crate) locale: Locale,
    pub(crate) settings: WorkbenchSettings,
    pub(crate) settings_path: std::path::PathBuf,
    pub(crate) simulator: SimulatorForm,
    pub(crate) decision: Option<PolicyDecision>,
}

impl CordonApp {
    /// Creates the application and starts the 5 second polling loop.
    pub fn new(api: ApiClient, cx: &mut Context<Self>) -> Self {
        let form = SandboxForm::default();
        let settings_path = WorkbenchSettings::config_path();
        let settings = WorkbenchSettings::load(&settings_path);
        let mut app = Self {
            operations: operations::Operations {
                connection_url: Some(TextEditor::new(api.base(), false)),
                ..Default::default()
            },
            api,
            loaded: form.clone(),
            editors: Self::editors_for(&form),
            search: TextEditor::new("", false),
            job_search: TextEditor::new("", false),
            event_search: TextEditor::new("", false),
            log_search: TextEditor::new("", false),
            builder: CordonfileDraft::default(),
            builder_directive: BuilderDirective::Mount,
            builder_input: TextEditor::new("", false),
            job_running_only: false,
            event_severity: None,
            event_verdict: None,
            event_profile: None,
            form,
            sandboxes: Vec::new(),
            selected_id: None,
            active_field: Field::Name,
            focus: cx.focus_handle(),
            status: crate::i18n::tr(Locale::En, "status.connecting").to_owned(),
            error: None,
            busy: false,
            refreshing: false,
            refresh_seq: 0,
            job_refreshing: false,
            pending_actions: 0,
            form_revision: 0,
            sim_revision: 0,
            plan_is_preview: false,
            touched_command: false,
            poll_failures: 0,
            plan: None,
            doctor: None,
            events: Vec::new(),
            health: None,
            readiness: None,
            metrics: None,
            job: None,
            jobs: Vec::new(),
            meta: None,
            openapi: None,
            policy_profile: "ai-agent".to_owned(),
            policy_view: PolicyView::AppArmor,
            policy_text: None,
            network_text: None,
            snapshot_job: None,
            logs: Vec::new(),
            profiles: Vec::new(),
            templates: Vec::new(),
            snapshots: Vec::new(),
            images: Vec::new(),
            tab: PanelTab::Plan,
            confirm: None,
            last_refresh: Instant::now(),
            theme: settings.theme,
            locale: settings.locale,
            settings,
            settings_path,
            simulator: SimulatorForm::default(),
            decision: None,
        };
        app.refresh_async(cx, false);
        app.start_polling(cx);
        app
    }

    /// Selects a field and focuses the shared key handler.
    pub(crate) fn focus_field(
        &mut self,
        field: Field,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.active_field = field;
        window.focus(&self.focus, cx);
        cx.notify();
    }

    /// Persists customization after a UI change.
    pub(crate) fn persist_settings(&mut self) {
        self.settings.theme = self.theme;
        self.settings.locale = self.locale;
        self.settings = self.settings.clone().normalized();
        match self.settings.save(&self.settings_path) {
            Ok(()) => {
                self.status = self.t("settings.saved").to_owned();
                self.error = None;
            }
            Err(error) => {
                self.error = Some(format!("{}: {error}", self.t("settings.save_failed")));
            }
        }
    }
}

impl gpui::Render for CordonApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl gpui::IntoElement {
        render::render(self, window, cx)
    }
}
