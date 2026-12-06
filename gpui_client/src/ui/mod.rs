//! GPUI desktop workbench for Cordon sandbox definitions, jobs, and MicroVMs.

mod actions;
mod actions_builder;
mod actions_lifecycle;
mod actions_ui;
mod chrome;
mod components;
pub mod editor;
mod editor_view;
mod form_view;
mod keyboard;
mod panels;
mod panels_assets;
mod panels_builder;
mod panels_catalog;
mod panels_connection;
mod panels_features;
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
            profile: TextEditor::new("ai-agent", false),
            url: TextEditor::new("", false),
            method: TextEditor::new("GET", false),
            body: TextEditor::new("", true),
        }
    }
}

/// Main GPUI application state.
pub struct CordonApp {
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

    fn editors_for(form: &SandboxForm) -> BTreeMap<Field, TextEditor> {
        Field::ALL
            .into_iter()
            .map(|field| {
                (
                    field,
                    TextEditor::new(Self::value(form, field), field.multiline()),
                )
            })
            .collect()
    }

    fn value(form: &SandboxForm, field: Field) -> String {
        match field {
            Field::Search => String::new(),
            Field::Name => form.name.clone(),
            Field::Profile => form.profile.clone(),
            Field::Workspace => form.workspace.clone(),
            Field::Command => form.command.clone(),
            Field::Memory => form.memory_limit_mb.clone(),
            Field::Cpu => form.cpu_quota_percent.clone(),
            Field::Pids => form.pids_max.clone(),
            Field::Config => form.config_content.clone(),
            Field::ConfigFormat => form.config_format.clone(),
            Field::VmBackend => form.microvm.backend.clone(),
            Field::VmCpus => form.microvm.vcpus.clone(),
            Field::VmMemory => form.microvm.memory_mib.clone(),
            Field::VmDisk => form.microvm.disk_mode.clone(),
            Field::VmKernel => form.microvm.kernel_image.clone(),
            Field::VmRootfs => form.microvm.rootfs_image.clone(),
            Field::VmSnapshot => form.microvm.snapshot.clone(),
            Field::VmDiskIops => form.microvm.disk_iops.clone(),
            Field::VmDiskMib => form.microvm.disk_bandwidth_mib_s.clone(),
            Field::VmNetMbit => form.microvm.net_bandwidth_mbit_s.clone(),
            Field::SimProfile
            | Field::SimUrl
            | Field::SimMethod
            | Field::SimBody
            | Field::JobSearch
            | Field::EventSearch
            | Field::LogSearch
            | Field::BuilderInput => String::new(),
        }
    }

    /// Copies editor text into the form model.
    pub(crate) fn sync_form(&mut self) {
        let before = self.form.clone();
        self.form.name = self.text(Field::Name);
        self.form.profile = self.text(Field::Profile);
        self.form.workspace = self.text(Field::Workspace);
        self.form.command = self.text(Field::Command);
        self.form.memory_limit_mb = self.text(Field::Memory);
        self.form.cpu_quota_percent = self.text(Field::Cpu);
        self.form.pids_max = self.text(Field::Pids);
        self.form.config_content = self.text(Field::Config);
        self.form.config_format = self.text(Field::ConfigFormat);
        self.form.microvm.backend = self.text(Field::VmBackend);
        self.form.microvm.vcpus = self.text(Field::VmCpus);
        self.form.microvm.memory_mib = self.text(Field::VmMemory);
        self.form.microvm.disk_mode = self.text(Field::VmDisk);
        self.form.microvm.kernel_image = self.text(Field::VmKernel);
        self.form.microvm.rootfs_image = self.text(Field::VmRootfs);
        self.form.microvm.snapshot = self.text(Field::VmSnapshot);
        self.form.microvm.disk_iops = self.text(Field::VmDiskIops);
        self.form.microvm.disk_bandwidth_mib_s = self.text(Field::VmDiskMib);
        self.form.microvm.net_bandwidth_mbit_s = self.text(Field::VmNetMbit);
        if self.form != before {
            self.form_revision = self.form_revision.wrapping_add(1);
        }
    }

    /// Replaces all editors from a form.
    pub(crate) fn load_form(&mut self, form: SandboxForm) {
        self.editors = Self::editors_for(&form);
        self.form = form;
        self.touched_command = false;
        self.plan_is_preview = false;
    }

    /// Returns the editor backing a field.
    pub(crate) fn editor(&self, field: Field) -> Option<&TextEditor> {
        match field {
            Field::Search => Some(&self.search),
            Field::JobSearch => Some(&self.job_search),
            Field::EventSearch => Some(&self.event_search),
            Field::LogSearch => Some(&self.log_search),
            Field::BuilderInput => Some(&self.builder_input),
            Field::SimProfile => Some(&self.simulator.profile),
            Field::SimUrl => Some(&self.simulator.url),
            Field::SimMethod => Some(&self.simulator.method),
            Field::SimBody => Some(&self.simulator.body),
            _ => self.editors.get(&field),
        }
    }

    /// Returns a field's text.
    pub(crate) fn text(&self, field: Field) -> String {
        match field {
            Field::Search => self.search.text().to_owned(),
            Field::JobSearch => self.job_search.text().to_owned(),
            Field::EventSearch => self.event_search.text().to_owned(),
            Field::LogSearch => self.log_search.text().to_owned(),
            Field::BuilderInput => self.builder_input.text().to_owned(),
            Field::SimProfile => self.simulator.profile.text().to_owned(),
            Field::SimUrl => self.simulator.url.text().to_owned(),
            Field::SimMethod => self.simulator.method.text().to_owned(),
            Field::SimBody => self.simulator.body.text().to_owned(),
            _ => self
                .editors
                .get(&field)
                .map_or_else(String::new, |editor| editor.text().to_owned()),
        }
    }

    /// Sets a field's text.
    pub(crate) fn set_text(&mut self, field: Field, value: impl Into<String>) {
        let value = value.into();
        match field {
            Field::Search => self.search.set_text(value),
            Field::JobSearch => self.job_search.set_text(value),
            Field::EventSearch => self.event_search.set_text(value),
            Field::LogSearch => self.log_search.set_text(value),
            Field::BuilderInput => self.builder_input.set_text(value),
            Field::SimProfile => self.simulator.profile.set_text(value),
            Field::SimUrl => self.simulator.url.set_text(value),
            Field::SimMethod => self.simulator.method.set_text(value),
            Field::SimBody => self.simulator.body.set_text(value),
            _ => {
                if let Some(editor) = self.editors.get_mut(&field) {
                    editor.set_text(value);
                }
                self.sync_form();
            }
        }
        self.mark_field_edited(field);
    }

    /// Invalidates derived results that the edited field made stale.
    fn mark_field_edited(&mut self, field: Field) {
        match field {
            Field::Command => self.touched_command = true,
            Field::Config | Field::ConfigFormat | Field::Workspace if self.plan_is_preview => {
                self.plan = None;
                self.plan_is_preview = false;
            }
            Field::SimProfile | Field::SimUrl | Field::SimMethod | Field::SimBody => {
                self.sim_revision = self.sim_revision.wrapping_add(1);
                self.decision = None;
            }
            _ => {}
        }
    }

    /// True when the form differs from the loaded record.
    pub(crate) fn dirty(&self) -> bool {
        self.form != self.loaded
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
