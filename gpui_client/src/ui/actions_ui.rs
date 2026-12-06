//! Selection, confirmation, snapshot, image, and template actions.

use gpui::{Context, Window};

use crate::api::{ImageInfo, Template};
use crate::form::SandboxForm;

use super::{ConfirmAction, CordonApp, Field, PanelTab, SimulatorPreset};

impl CordonApp {
    /// Creates a snapshot using the form's snapshot name.
    pub(crate) fn create_snapshot(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected_id.clone() else {
            self.error = Some(self.t("status.select_snapshot").to_owned());
            return;
        };
        let name = self.text(Field::VmSnapshot);
        if name.trim().is_empty() {
            self.error = Some(self.t("status.snapshot_name_required").to_owned());
            return;
        }
        self.spawn_action(
            cx,
            {
                let name = name.trim().to_owned();
                move |api| api.create_snapshot(&id, &name)
            },
            move |app, cx, job| {
                app.status = app.t("status.snapshot_started").replace("{}", &job.job_id);
                app.snapshot_job = Some(job);
                app.tab = PanelTab::Snapshots;
                app.refresh_async(cx, false);
            },
        );
    }

    /// Restores a snapshot into the selected sandbox and starts it.
    pub(crate) fn restore_snapshot(&mut self, name: String, cx: &mut Context<Self>) {
        let Some(id) = self.selected_id.clone() else {
            self.error = Some(self.t("status.select_snapshot").to_owned());
            return;
        };
        self.apply_snapshot(&name);
        self.sync_form();
        if let Err(error) = self.restore_ready(&name) {
            self.error = Some(error);
            return;
        }
        if let Err(error) = self.form.validate() {
            self.error = Some(error);
            return;
        }
        let form = self.form.clone();
        let revision = self.form_revision;
        self.spawn_action(
            cx,
            {
                let id = id.clone();
                move |api| {
                    let record = api.update_sandbox(&id, &form, None)?;
                    let job = api.run_sandbox(&id)?;
                    Ok((record, job))
                }
            },
            move |app, cx, (record, job)| {
                let loaded = SandboxForm::from_record(&record);
                if app.form_revision == revision {
                    app.load_form(loaded.clone());
                }
                app.loaded = loaded;
                app.selected_id = Some(id.clone());
                app.snapshot_job = Some(job.clone());
                app.job = Some(job);
                app.tab = PanelTab::Logs;
                app.status = app.t("status.restore_started").to_owned();
                app.refresh_job_async(cx, &id);
                app.refresh_async(cx, false);
            },
        );
    }

    /// Requests deletion of a snapshot.
    pub(crate) fn delete_snapshot(&mut self, name: String) {
        self.confirm = Some(ConfirmAction::DeleteSnapshot(name));
    }

    /// Requests selecting a sandbox, guarding unsaved edits.
    pub(crate) fn request_select(&mut self, id: String, cx: &mut Context<Self>) {
        if self.dirty() {
            self.confirm = Some(ConfirmAction::DiscardAndSelect(id));
        } else {
            self.do_select(&id, cx);
        }
    }

    /// Requests a new form, guarding unsaved edits.
    pub(crate) fn request_new(&mut self) {
        if self.dirty() {
            self.confirm = Some(ConfirmAction::DiscardAndNew);
        } else {
            self.do_new();
        }
    }

    pub(super) fn do_select(&mut self, id: &str, cx: &mut Context<Self>) {
        let Some(record) = self
            .sandboxes
            .iter()
            .find(|record| record.id == id)
            .cloned()
        else {
            self.error = Some(self.t("status.sandbox_missing").replace("{}", id));
            return;
        };
        let form = SandboxForm::from_record(&record);
        self.load_form(form.clone());
        self.loaded = form;
        self.selected_id = Some(id.to_owned());
        self.plan = None;
        self.job = None;
        self.logs.clear();
        self.tab = PanelTab::Status;
        self.status = self.t("status.selected").replace("{}", &record.name);
        self.refresh_job_async(cx, id);
    }

    pub(super) fn do_new(&mut self) {
        let form = SandboxForm::default();
        self.load_form(form.clone());
        self.loaded = form;
        self.selected_id = None;
        self.plan = None;
        self.job = None;
        self.logs.clear();
        self.tab = PanelTab::Plan;
        self.status = self.t("status.new_form").to_owned();
    }

    /// Executes a confirmed action.
    pub(crate) fn confirm(&mut self, cx: &mut Context<Self>) {
        let Some(action) = self.confirm.take() else {
            return;
        };
        match action {
            ConfirmAction::DeleteSandbox(id) => {
                self.spawn_action(
                    cx,
                    {
                        let id = id.clone();
                        move |api| api.delete_sandbox(&id)
                    },
                    move |app, cx, ()| {
                        if app.selected_id.as_deref() == Some(id.as_str()) {
                            app.do_new();
                        }
                        app.status = app.t("status.deleted").to_owned();
                        app.refresh_async(cx, false);
                    },
                );
            }
            ConfirmAction::DeleteSnapshot(name) => {
                self.spawn_action(
                    cx,
                    {
                        let name = name.clone();
                        move |api| api.delete_snapshot(&name)
                    },
                    |app, cx, ()| {
                        app.status = app.t("status.snapshot_deleted").to_owned();
                        app.refresh_async(cx, false);
                    },
                );
            }
            ConfirmAction::DiscardAndSelect(id) => self.do_select(&id, cx),
            ConfirmAction::DiscardAndNew => self.do_new(),
            ConfirmAction::RestoreSnapshot(name) => self.restore_snapshot(name, cx),
        }
    }

    /// Cancels the pending confirmation.
    pub(crate) fn cancel_confirm(&mut self) {
        self.confirm = None;
    }

    /// Applies a selected backend or disk mode.
    pub(crate) fn set_select(&mut self, field: Field, value: String) {
        self.set_text(field, value);
        if field == Field::VmBackend || field == Field::VmDisk {
            let backend = self.text(Field::VmBackend);
            let disk = self.text(Field::VmDisk);
            if backend == "krun" && disk != "virtio-fs-live" {
                self.set_text(Field::VmDisk, "virtio-fs-live");
            } else if (backend == "firecracker" && disk == "virtio-fs-live")
                || (backend == "qemu-microvm" && disk == "snapshot-restore")
            {
                self.set_text(Field::VmDisk, "ephemeral-tmpfs");
            }
        }
    }

    /// Applies an image path to the matching MicroVM field.
    pub(crate) fn apply_image(&mut self, image: &ImageInfo) {
        self.form.microvm_enabled = true;
        if image.kind == "kernel" {
            self.set_text(Field::VmKernel, image.path.clone());
        } else {
            self.set_text(Field::VmRootfs, image.path.clone());
        }
        self.tab = PanelTab::Images;
    }

    /// Configures the form to restore a named snapshot.
    pub(crate) fn apply_snapshot(&mut self, name: &str) {
        self.form.microvm_enabled = true;
        self.set_text(Field::VmSnapshot, name.to_owned());
        self.set_text(Field::VmDisk, "snapshot-restore");
        self.set_text(Field::VmBackend, "firecracker");
        self.tab = PanelTab::Snapshots;
    }

    /// Toggles the MicroVM block.
    pub(crate) fn toggle_microvm(&mut self, enabled: bool) {
        self.form.microvm_enabled = enabled;
    }

    /// Loads rendered AppArmor and network policy for the selected profile.
    pub(crate) fn load_policy(&mut self, cx: &mut Context<Self>) {
        let profile = self.policy_profile.clone();
        self.spawn_action(
            cx,
            move |api| Ok((api.apparmor_policy(&profile), api.network_policy(&profile))),
            |app, _cx, (apparmor, network)| {
                match apparmor {
                    Ok(text) => app.policy_text = Some(text),
                    Err(error) => app.error = Some(error),
                }
                match network {
                    Ok(text) => app.network_text = Some(text),
                    Err(error) => app.error = Some(error),
                }
                app.tab = PanelTab::Policy;
                app.status = app.t("status.policy").to_owned();
            },
        );
    }

    /// Selects the profile used by the policy inspector.
    pub(crate) fn select_policy_profile(&mut self, profile: String, cx: &mut Context<Self>) {
        self.policy_profile = profile;
        self.load_policy(cx);
    }

    /// Loads service metadata and the OpenAPI document.
    pub(crate) fn load_about(&mut self, cx: &mut Context<Self>) {
        self.spawn_action(
            cx,
            |api| Ok((api.meta(), api.openapi())),
            |app, _cx, (meta, openapi)| {
                match meta {
                    Ok(value) => app.meta = Some(value),
                    Err(error) => app.error = Some(error),
                }
                match openapi {
                    Ok(value) => app.openapi = Some(value),
                    Err(error) => app.error = Some(error),
                }
                app.tab = PanelTab::About;
                app.status = app.t("status.about").to_owned();
            },
        );
    }
    /// Loads the host doctor report.
    pub(crate) fn load_doctor(&mut self, cx: &mut Context<Self>) {
        self.spawn_action(
            cx,
            |api| api.doctor(),
            |app, _cx, report| {
                app.doctor = Some(report);
                app.tab = PanelTab::Doctor;
                app.status = app.t("status.doctor").to_owned();
            },
        );
    }

    /// Loads audit events for the selected sandbox, or global events.
    pub(crate) fn load_events(&mut self, cx: &mut Context<Self>) {
        let selected = self.selected_id.clone();
        self.spawn_action(
            cx,
            move |api| match selected.as_deref() {
                Some(id) => api.sandbox_events(id),
                None => api.events(),
            },
            |app, _cx, events| {
                app.events = events;
                app.tab = PanelTab::Events;
                app.status = app.t("status.events").to_owned();
            },
        );
    }

    /// Applies an L7 simulator preset.
    pub(crate) fn apply_preset(&mut self, preset: SimulatorPreset) {
        let (url, method, body) = preset.values();
        self.set_text(Field::SimUrl, url);
        self.set_text(Field::SimMethod, method);
        self.set_text(Field::SimBody, body);
    }

    /// Evaluates the current L7 simulator form.
    pub(crate) fn evaluate_l7(&mut self, cx: &mut Context<Self>) {
        let profile = self.text(Field::SimProfile).trim().to_owned();
        let url = self.text(Field::SimUrl).trim().to_owned();
        let method = self.text(Field::SimMethod).trim().to_owned();
        let body = self.text(Field::SimBody);
        if profile.is_empty() {
            self.error = Some(self.t("status.profile_required").to_owned());
            return;
        }
        if url.is_empty() {
            self.error = Some(self.t("status.url_required").to_owned());
            return;
        }
        if !url.starts_with("http://") && !url.starts_with("https://") {
            self.error = Some(self.t("config.invalid_url").to_owned());
            return;
        }
        let revision = self.sim_revision;
        self.spawn_action(
            cx,
            move |api| api.evaluate_l7(&profile, &url, &method, &body),
            move |app, _cx, decision| {
                if app.sim_revision != revision {
                    return;
                }
                app.decision = Some(decision);
                app.tab = PanelTab::Simulator;
                app.status = app.t("status.evaluated").to_owned();
            },
        );
    }

    /// Compiles the current Cordonfile content without saving a sandbox.
    ///
    /// The form command overrides the pasted configuration only when the operator
    /// actually edited the command field. Malformed commands are reported instead of
    /// silently compiling the default form command.
    pub(crate) fn preview_config(&mut self, cx: &mut Context<Self>) {
        self.sync_form();
        let content = self.text(Field::Config);
        if content.trim().is_empty() {
            self.error = Some(self.t("config.empty").to_owned());
            return;
        }
        let format = self.text(Field::ConfigFormat);
        let workspace = self.text(Field::Workspace);
        let command = if self.touched_command {
            match crate::form::parse_command_line(&self.text(Field::Command)) {
                Ok(command) => command,
                Err(error) => {
                    self.error = Some(error);
                    return;
                }
            }
        } else {
            Vec::new()
        };
        self.spawn_action(
            cx,
            move |api| api.compile_config(&content, &format, &workspace, &command),
            |app, _cx, plan| {
                app.plan = Some(plan);
                app.plan_is_preview = true;
                app.tab = PanelTab::Plan;
                app.status = app.t("status.compiled").to_owned();
            },
        );
    }

    /// Applies a reproducible template's base profile.
    pub(crate) fn apply_template(&mut self, template: &Template) {
        self.set_text(Field::Profile, template.base_profile.clone());
        self.status = self.t("status.template").replace("{}", &template.slug);
    }

    /// Focuses a field from a click.
    pub(crate) fn click_field(
        &mut self,
        field: Field,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus_field(field, window, cx);
    }
}
