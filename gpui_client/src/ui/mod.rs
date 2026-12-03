//! GPUI desktop workbench for Cordon sandbox CRUD and monitoring.

use gpui::{
    Context, FocusHandle, KeyDownEvent, Render, Window, colors::Colors, div, prelude::*, px, rgb,
};
use serde_json::Value;

use crate::api::ApiClient;
use crate::model::{SandboxForm, SandboxRecord};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    Profile,
    Workspace,
    Command,
    Memory,
    Cpu,
    Pids,
    Config,
    VmBackend,
    VmCpus,
    VmMemory,
    VmDisk,
}

impl Field {
    const ALL: [Self; 12] = [
        Self::Name,
        Self::Profile,
        Self::Workspace,
        Self::Command,
        Self::Memory,
        Self::Cpu,
        Self::Pids,
        Self::Config,
        Self::VmBackend,
        Self::VmCpus,
        Self::VmMemory,
        Self::VmDisk,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Profile => "Profile",
            Self::Workspace => "Workspace",
            Self::Command => "Command",
            Self::Memory => "Memory MiB",
            Self::Cpu => "CPU quota %",
            Self::Pids => "PIDs max",
            Self::Config => "Cordonfile",
            Self::VmBackend => "MicroVM backend",
            Self::VmCpus => "MicroVM vCPUs",
            Self::VmMemory => "MicroVM MiB",
            Self::VmDisk => "MicroVM disk mode",
        }
    }
}

/// Main GPUI application state.
pub struct CordonApp {
    api: ApiClient,
    form: SandboxForm,
    sandboxes: Vec<SandboxRecord>,
    selected: Option<usize>,
    active_field: Field,
    focus: FocusHandle,
    status: String,
    plan: Option<String>,
    doctor: Option<String>,
    events: Vec<String>,
}

impl CordonApp {
    /// Creates the application with a control-plane endpoint.
    pub fn new(base: String, token: Option<String>, cx: &mut Context<Self>) -> Self {
        let api = ApiClient::new(base, token).unwrap_or_else(|e| {
            eprintln!("cordon-gpui: {e}");
            ApiClient::new("http://127.0.0.1:8095", None)
                .unwrap_or_else(|_| panic!("cannot construct fallback API client"))
        });
        let mut app = Self {
            api,
            form: SandboxForm::default(),
            sandboxes: Vec::new(),
            selected: None,
            active_field: Field::Name,
            focus: cx.focus_handle(),
            status: "Ready. Select a field and type; click buttons to act.".to_owned(),
            plan: None,
            doctor: None,
            events: Vec::new(),
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        match self.api.list_sandboxes() {
            Ok(records) => {
                self.sandboxes = records;
                let health = self.api.health().map_or_else(
                    |_| "control plane unavailable".to_owned(),
                    |value| {
                        value
                            .get("status")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned()
                    },
                );
                self.status = format!(
                    "Loaded {} sandbox definition(s); control plane: {health}.",
                    self.sandboxes.len()
                );
            }
            Err(err) => self.status = err,
        }
    }

    fn selected_id(&self) -> Option<String> {
        self.selected
            .and_then(|index| self.sandboxes.get(index))
            .map(|record| record.id.clone())
    }

    fn select(&mut self, index: usize) {
        if let Some(record) = self.sandboxes.get(index) {
            self.form = SandboxForm::from_record(record);
            self.selected = Some(index);
            self.status = format!("Selected '{}'.", record.name);
            self.plan = None;
        }
    }

    fn create(&mut self) {
        match self.api.create_sandbox(&self.form) {
            Ok(record) => {
                self.status = format!("Created '{}'.", record.name);
                self.refresh();
                if let Some(index) = self.sandboxes.iter().position(|item| item.id == record.id) {
                    self.selected = Some(index);
                }
            }
            Err(err) => self.status = err,
        }
    }

    fn save(&mut self) {
        let Some(id) = self.selected_id() else {
            self.status = "Select a sandbox before saving.".to_owned();
            return;
        };
        match self.api.update_sandbox(&id, &self.form, None) {
            Ok(record) => {
                self.status = format!("Saved '{}'.", record.name);
                self.refresh();
            }
            Err(err) => self.status = err,
        }
    }

    fn set_status(&mut self, status: &str) {
        let Some(id) = self.selected_id() else {
            self.status = "Select a sandbox first.".to_owned();
            return;
        };
        match self.api.update_sandbox(&id, &self.form, Some(status)) {
            Ok(record) => {
                self.status = format!("Sandbox '{}' -> {}.", record.name, record.status.label());
                self.refresh();
            }
            Err(err) => self.status = err,
        }
    }

    fn delete(&mut self) {
        let Some(id) = self.selected_id() else {
            self.status = "Select a sandbox first.".to_owned();
            return;
        };
        match self.api.delete_sandbox(&id) {
            Ok(()) => {
                self.selected = None;
                self.form = SandboxForm::default();
                self.plan = None;
                self.status = "Sandbox deleted.".to_owned();
                self.refresh();
            }
            Err(err) => self.status = err,
        }
    }

    fn compile(&mut self) {
        let Some(id) = self.selected_id() else {
            self.status = "Select a sandbox first.".to_owned();
            return;
        };
        match self.api.compile_sandbox(&id) {
            Ok(plan) => {
                self.plan = Some(pretty_json(&plan));
                self.status = "Launch plan compiled.".to_owned();
            }
            Err(err) => self.status = err,
        }
    }

    fn load_doctor(&mut self) {
        match self.api.doctor() {
            Ok(report) => {
                self.doctor = Some(pretty_json(&report));
                self.status = "Doctor report refreshed.".to_owned();
            }
            Err(err) => self.status = err,
        }
    }

    fn load_events(&mut self) {
        let result = self
            .selected_id()
            .map_or_else(|| self.api.events(), |id| self.api.sandbox_events(&id));
        match result {
            Ok(events) => {
                self.events = events.iter().map(pretty_json).collect();
                self.status = format!("Loaded {} audit event(s).", self.events.len());
            }
            Err(err) => self.status = err,
        }
    }

    fn field_value_mut(&mut self, field: Field) -> &mut String {
        match field {
            Field::Name => &mut self.form.name,
            Field::Profile => &mut self.form.profile,
            Field::Workspace => &mut self.form.workspace,
            Field::Command => &mut self.form.command,
            Field::Memory => &mut self.form.memory_limit_mb,
            Field::Cpu => &mut self.form.cpu_quota_percent,
            Field::Pids => &mut self.form.pids_max,
            Field::Config => &mut self.form.config_content,
            Field::VmBackend => &mut self.form.microvm_backend,
            Field::VmCpus => &mut self.form.microvm_vcpus,
            Field::VmMemory => &mut self.form.microvm_memory_mib,
            Field::VmDisk => &mut self.form.microvm_disk_mode,
        }
    }

    fn field_value(&self, field: Field) -> &str {
        match field {
            Field::Name => &self.form.name,
            Field::Profile => &self.form.profile,
            Field::Workspace => &self.form.workspace,
            Field::Command => &self.form.command,
            Field::Memory => &self.form.memory_limit_mb,
            Field::Cpu => &self.form.cpu_quota_percent,
            Field::Pids => &self.form.pids_max,
            Field::Config => &self.form.config_content,
            Field::VmBackend => &self.form.microvm_backend,
            Field::VmCpus => &self.form.microvm_vcpus,
            Field::VmMemory => &self.form.microvm_memory_mib,
            Field::VmDisk => &self.form.microvm_disk_mode,
        }
    }

    fn handle_key(&mut self, event: &KeyDownEvent) {
        if event.keystroke.modifiers.control || event.keystroke.modifiers.alt {
            return;
        }
        match event.keystroke.key.as_str() {
            "backspace" => {
                self.field_value_mut(self.active_field).pop();
            }
            "space" => self.field_value_mut(self.active_field).push(' '),
            "enter" => self.save(),
            key if key.chars().count() == 1 => {
                self.field_value_mut(self.active_field).push_str(key);
            }
            _ => {}
        }
    }

    fn button(id: &'static str, label: &'static str, accent: bool) -> gpui::Stateful<gpui::Div> {
        let base = if accent { rgb(0x2f6feb) } else { rgb(0x30363d) };
        div()
            .id(id)
            .px_3()
            .py_1()
            .rounded_md()
            .bg(base)
            .text_color(rgb(0xffffff))
            .cursor_pointer()
            .hover(|style| style.opacity(0.9))
            .child(label)
    }
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

mod render;
