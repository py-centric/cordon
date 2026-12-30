//! Editor ownership, field synchronization, and derived form text.

use std::collections::BTreeMap;

use crate::form::SandboxForm;

use super::{CordonApp, Field, TextEditor};

impl CordonApp {
    pub(super) fn editors_for(form: &SandboxForm) -> BTreeMap<Field, TextEditor> {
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
            | Field::BuilderInput
            | Field::ConnectionUrl
            | Field::ConnectionToken
            | Field::SnapshotName => String::new(),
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
            _ => self
                .operations
                .editor(field)
                .or_else(|| self.editors.get(&field)),
        }
    }

    /// Returns the mutable editor backing a field.
    pub(crate) fn editor_mut(&mut self, field: Field) -> Option<&mut TextEditor> {
        match field {
            Field::Search => Some(&mut self.search),
            Field::JobSearch => Some(&mut self.job_search),
            Field::EventSearch => Some(&mut self.event_search),
            Field::LogSearch => Some(&mut self.log_search),
            Field::BuilderInput => Some(&mut self.builder_input),
            Field::SimProfile => Some(&mut self.simulator.profile),
            Field::SimUrl => Some(&mut self.simulator.url),
            Field::SimMethod => Some(&mut self.simulator.method),
            Field::SimBody => Some(&mut self.simulator.body),
            Field::ConnectionUrl => Some(
                self.operations
                    .connection_url
                    .get_or_insert_with(|| TextEditor::new("", false)),
            ),
            Field::ConnectionToken => Some(
                self.operations
                    .connection_token
                    .get_or_insert_with(|| TextEditor::new("", false)),
            ),
            Field::SnapshotName => Some(
                self.operations
                    .snapshot_name
                    .get_or_insert_with(|| TextEditor::new("", false)),
            ),
            _ => self.editors.get_mut(&field),
        }
    }

    /// Returns a field's text.
    pub(crate) fn text(&self, field: Field) -> String {
        self.editor(field)
            .map_or_else(String::new, |editor| editor.text().to_owned())
    }

    /// Sets a field's text.
    pub(crate) fn set_text(&mut self, field: Field, value: impl Into<String>) {
        let value = value.into();
        match field {
            Field::ConnectionUrl => {
                self.operations.connection_url = Some(TextEditor::new(value, false))
            }
            Field::ConnectionToken => {
                self.operations.connection_token = Some(TextEditor::new(value, false))
            }
            Field::SnapshotName => {
                self.operations.snapshot_name = Some(TextEditor::new(value, false))
            }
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
    pub(super) fn mark_field_edited(&mut self, field: Field) {
        match field {
            Field::Command => self.touched_command = true,
            Field::Config | Field::ConfigFormat | Field::Workspace if self.plan_is_preview => {
                self.plan = None;
                self.plan_is_preview = false;
                self.operations.plan_error = None;
            }
            Field::SimProfile | Field::SimUrl | Field::SimMethod | Field::SimBody => {
                self.sim_revision = self.sim_revision.wrapping_add(1);
                self.decision = None;
                self.operations.simulator_error = None;
            }
            _ => {}
        }
    }

    /// True when the form differs from the loaded record.
    pub(crate) fn dirty(&self) -> bool {
        self.form != self.loaded
    }
}
