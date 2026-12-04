//! GPUI desktop workbench for Cordon sandbox definitions, jobs, and MicroVMs.

mod actions;
mod actions_lifecycle;
mod actions_ui;
mod components;
pub mod editor;
mod types;
mod form_view;
mod panels;
mod render;

use std::collections::BTreeMap;
use std::time::Instant;

use gpui::{ClipboardItem, Context, FocusHandle, KeyDownEvent, Window};
use serde_json::Value;

use crate::api::{ApiClient, ImageInfo, Job, Metrics, Profile, SnapshotInfo, Template};
use crate::form::SandboxForm;
use crate::model::{BACKENDS, CONFIG_FORMATS, DISK_MODES, SandboxRecord};

pub use editor::TextEditor;

pub use types::{ConfirmAction, Field, PanelTab};

/// Main GPUI application state.
pub struct CordonApp {
    pub(crate) api: ApiClient,
    pub(crate) form: SandboxForm,
    pub(crate) loaded: SandboxForm,
    pub(crate) editors: BTreeMap<Field, TextEditor>,
    pub(crate) search: TextEditor,
    pub(crate) sandboxes: Vec<SandboxRecord>,
    pub(crate) selected_id: Option<String>,
    pub(crate) active_field: Field,
    pub(crate) focus: FocusHandle,
    pub(crate) status: String,
    pub(crate) error: Option<String>,
    pub(crate) busy: bool,
    pub(crate) plan: Option<Value>,
    pub(crate) doctor: Option<Value>,
    pub(crate) events: Vec<Value>,
    pub(crate) health: Option<Value>,
    pub(crate) readiness: Option<Value>,
    pub(crate) metrics: Option<Metrics>,
    pub(crate) job: Option<Job>,
    pub(crate) logs: Vec<String>,
    pub(crate) profiles: Vec<Profile>,
    pub(crate) templates: Vec<Template>,
    pub(crate) snapshots: Vec<SnapshotInfo>,
    pub(crate) images: Vec<ImageInfo>,
    pub(crate) tab: PanelTab,
    pub(crate) confirm: Option<ConfirmAction>,
    pub(crate) last_refresh: Instant,
}

impl CordonApp {
    /// Creates the application and starts the 5 second polling loop.
    pub fn new(base: String, token: Option<String>, cx: &mut Context<Self>) -> Self {
        let api = ApiClient::new(base, token).unwrap_or_else(|e| {
            eprintln!("cordon-gpui: {e}");
            ApiClient::new("http://127.0.0.1:8095", None)
                .unwrap_or_else(|_| panic!("cannot construct fallback API client"))
        });
        let form = SandboxForm::default();
        let mut app = Self {
            api,
            loaded: form.clone(),
            editors: Self::editors_for(&form),
            search: TextEditor::new("", false),
            form,
            sandboxes: Vec::new(),
            selected_id: None,
            active_field: Field::Name,
            focus: cx.focus_handle(),
            status: "Connecting to the control plane...".to_owned(),
            error: None,
            busy: true,
            plan: None,
            doctor: None,
            events: Vec::new(),
            health: None,
            readiness: None,
            metrics: None,
            job: None,
            logs: Vec::new(),
            profiles: Vec::new(),
            templates: Vec::new(),
            snapshots: Vec::new(),
            images: Vec::new(),
            tab: PanelTab::Plan,
            confirm: None,
            last_refresh: Instant::now(),
        };
        app.refresh_async(cx, false);
        app.start_polling(cx);
        app
    }

    fn editors_for(form: &SandboxForm) -> BTreeMap<Field, TextEditor> {
        Field::ALL
            .into_iter()
            .map(|field| (field, TextEditor::new(Self::value(form, field), field.multiline())))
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
        }
    }

    /// Copies editor text into the form model.
    pub(crate) fn sync_form(&mut self) {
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
    }

    /// Replaces all editors from a form.
    pub(crate) fn load_form(&mut self, form: SandboxForm) {
        self.editors = Self::editors_for(&form);
        self.form = form;
    }

    /// Returns a field's text.
    pub(crate) fn text(&self, field: Field) -> String {
        if field == Field::Search {
            return self.search.text().to_owned();
        }
        self.editors
            .get(&field)
            .map_or_else(String::new, |editor| editor.text().to_owned())
    }

    /// Sets a field's text.
    pub(crate) fn set_text(&mut self, field: Field, value: impl Into<String>) {
        if field == Field::Search {
            self.search.set_text(value);
            return;
        }
        if let Some(editor) = self.editors.get_mut(&field) {
            editor.set_text(value);
        }
        self.sync_form();
    }

    /// True when the form differs from the loaded record.
    pub(crate) fn dirty(&self) -> bool {
        self.form != self.loaded
    }

    /// Selects a field and focuses the shared key handler.
    pub(crate) fn focus_field(&mut self, field: Field, window: &mut Window, cx: &mut Context<Self>) {
        self.active_field = field;
        window.focus(&self.focus, cx);
        cx.notify();
    }

    fn cycle_field(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let fields = Field::ALL;
        let index = fields
            .iter()
            .position(|field| *field == self.active_field)
            .unwrap_or(0) as isize;
        let next = (index + delta).rem_euclid(fields.len() as isize) as usize;
        self.focus_field(fields[next], window, cx);
    }

    pub(crate) fn active_editor(&self) -> &TextEditor {
        if self.active_field == Field::Search {
            return &self.search;
        }
        self.editors
            .get(&self.active_field)
            .unwrap_or_else(|| self.editors.get(&Field::Name).expect("name editor"))
    }

    fn active_editor_mut(&mut self) -> &mut TextEditor {
        if self.active_field == Field::Search {
            return &mut self.search;
        }
        if self.editors.contains_key(&self.active_field) {
            return self
                .editors
                .get_mut(&self.active_field)
                .expect("active editor");
        }
        self.editors.get_mut(&Field::Name).expect("name editor")
    }

    fn handle_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.is_some() {
            if event.keystroke.key == "escape" {
                self.confirm = None;
                cx.notify();
            }
            return;
        }
        let key = event.keystroke.key.as_str();
        let modifiers = event.keystroke.modifiers;
        let command = modifiers.control || modifiers.platform;
        if command {
            match key {
                "a" => self.active_editor_mut().select_all(),
                "c" => {
                    if let Some(text) = self.active_editor().selected_text() {
                        cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
                    }
                }
                "x" => {
                    if let Some(text) = self.active_editor_mut().cut() {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        self.sync_form();
                    }
                }
                "v" => {
                    if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                        self.active_editor_mut().insert(&text);
                        self.sync_form();
                    }
                }
                "z" => {
                    self.active_editor_mut().undo();
                    self.sync_form();
                }
                "s" => self.save(cx),
                _ => {}
            }
            cx.notify();
            return;
        }
        match key {
            "backspace" => self.active_editor_mut().backspace(),
            "delete" => self.active_editor_mut().delete(),
            "left" => self.active_editor_mut().left(modifiers.shift),
            "right" => self.active_editor_mut().right(modifiers.shift),
            "up" => self.active_editor_mut().up(modifiers.shift),
            "down" => self.active_editor_mut().down(modifiers.shift),
            "home" => self.active_editor_mut().home(modifiers.shift),
            "end" => self.active_editor_mut().end(modifiers.shift),
            "tab" => {
                self.cycle_field(if modifiers.shift { -1 } else { 1 }, window, cx);
                return;
            }
            "escape" => {
                self.error = None;
                self.confirm = None;
            }
            "enter" if self.active_editor().multiline() => self.active_editor_mut().insert("\n"),
            "enter" => {
                self.save(cx);
                return;
            }
            "space" => self.active_editor_mut().insert(" "),
            key if key.chars().count() == 1 => self.active_editor_mut().insert(key),
            _ => {}
        }
        self.sync_form();
        cx.notify();
    }

    pub(crate) fn select_options(&self, field: Field) -> Vec<String> {
        match field {
            Field::Profile => {
                if self.profiles.is_empty() {
                    vec![
                        "ai-agent".to_owned(),
                        "untrusted-code".to_owned(),
                        "package-build".to_owned(),
                        "network-audit".to_owned(),
                        "airgapped".to_owned(),
                    ]
                } else {
                    self.profiles.iter().map(|profile| profile.name.clone()).collect()
                }
            }
            Field::VmBackend => BACKENDS
                .iter()
                .filter(|backend| **backend != "native-bwrap")
                .map(|backend| (*backend).to_owned())
                .collect(),
            Field::VmDisk => {
                let backend = self.text(Field::VmBackend);
                DISK_MODES
                    .iter()
                    .filter(|mode| {
                        (backend != "firecracker" || **mode != "virtio-fs-live")
                            && (backend != "qemu-microvm" || **mode != "snapshot-restore")
                            && (backend != "krun" || **mode == "virtio-fs-live")
                    })
                    .map(|mode| (*mode).to_owned())
                    .collect()
            }
            Field::ConfigFormat => CONFIG_FORMATS.iter().map(|format| (*format).to_owned()).collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn filtered_sandboxes(&self) -> Vec<SandboxRecord> {
        let query = self.search.text().trim().to_lowercase();
        self.sandboxes
            .iter()
            .filter(|record| {
                query.is_empty()
                    || record.name.to_lowercase().contains(&query)
                    || record.profile.to_lowercase().contains(&query)
                    || record.id.to_lowercase().contains(&query)
            })
            .cloned()
            .collect()
    }
}

impl gpui::Render for CordonApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl gpui::IntoElement {
        render::render(self, window, cx)
    }
}
