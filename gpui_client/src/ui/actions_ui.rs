//! Selection, confirmation, snapshot, image, and template actions.

use gpui::{Context, Window};

use crate::form::SandboxForm;

use super::{ConfirmAction, CordonApp, Field, PanelTab};

impl CordonApp {
    /// Creates a snapshot using the form's snapshot name.
    pub(crate) fn create_snapshot(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected_id.clone() else {
            self.error = Some(self.t("status.select_snapshot").to_owned());
            return;
        };
        if self.busy
            || self.dirty()
            || !self.form.microvm_enabled
            || self.form.microvm.backend != "firecracker"
            || self.form.microvm.disk_mode == "snapshot-restore"
        {
            self.error = Some(self.t("status.save_before_run").to_owned());
            return;
        }
        let name = self.text(Field::SnapshotName);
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

    /// Requests deletion of a snapshot.
    pub(crate) fn delete_snapshot(&mut self, name: String) {
        self.confirm = Some(ConfirmAction::DeleteSnapshot(name));
    }

    /// Requests selecting a sandbox, guarding unsaved edits.
    pub(crate) fn request_select(&mut self, id: String, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.dirty() {
            self.confirm = Some(ConfirmAction::DiscardAndSelect(id));
        } else {
            self.do_select(&id, cx);
        }
    }

    /// Requests a new form, guarding unsaved edits.
    pub(crate) fn request_new(&mut self) {
        if self.busy {
            return;
        }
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
        self.policy_profile = record.profile.clone();
        self.policy_text = None;
        self.network_text = None;
        self.operations.selected_job = None;
        self.operations.plan_error = None;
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
        self.operations.selected_job = None;
        self.operations.plan_error = None;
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
            ConfirmAction::RestoreTarget {
                sandbox_id,
                snapshot,
            } => self.restore_target(sandbox_id, snapshot, cx),
            ConfirmAction::StopSandbox(id) => self.spawn_action(
                cx,
                move |api| api.stop_sandbox(&id),
                |app, cx, _| app.refresh_async(cx, false),
            ),
            ConfirmAction::Bulk { ids, delete } => self.run_bulk(ids, delete, cx),
        }
    }

    /// Cancels the pending confirmation.
    pub(crate) fn cancel_confirm(&mut self) {
        self.confirm = None;
    }

    /// Loads rendered AppArmor and network policy for the selected profile.
    pub(crate) fn load_policy(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let profile = self.policy_profile.clone();
        let requested_profile = profile.clone();
        self.policy_text = None;
        self.network_text = None;
        self.spawn_action(
            cx,
            move |api| Ok((api.apparmor_policy(&profile), api.network_policy(&profile))),
            move |app, _cx, (apparmor, network)| {
                if app.policy_profile != requested_profile {
                    return;
                }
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
        if self.busy {
            return;
        }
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
        let scope = self.operations.event_scope.clone();
        let requested_scope = scope.clone();
        self.spawn_action_with_error(
            cx,
            move |api| match &scope {
                super::operations::EventScope::Sandbox(id) => api.sandbox_events(id),
                super::operations::EventScope::Global => api.events(),
            },
            move |app, _cx, events| {
                if app.operations.event_scope != requested_scope || app.operations.events_paused {
                    return;
                }
                app.events = events;
                app.operations.events.loaded = true;
                app.operations.events.error = None;
                app.tab = PanelTab::Events;
                app.status = app.t("status.events").to_owned();
            },
            |app, error| {
                app.operations.events.loaded = true;
                app.operations.events.error = Some(error.clone());
                app.error = Some(error);
            },
        );
    }

    /// Evaluates the current L7 simulator form.
    pub(crate) fn evaluate_l7(&mut self, cx: &mut Context<Self>) {
        self.decision = None;
        self.operations.simulator_error = None;
        let profile = self.text(Field::SimProfile).trim().to_owned();
        let url = self.text(Field::SimUrl).trim().to_owned();
        let method = self.text(Field::SimMethod).trim().to_owned();
        let body = self.text(Field::SimBody);
        if url.is_empty() {
            let error = self.t("status.url_required").to_owned();
            self.operations.simulator_error = Some(error.clone());
            self.error = Some(error);
            return;
        }
        if !url.starts_with("http://") && !url.starts_with("https://") {
            let error = self.t("config.invalid_url").to_owned();
            self.operations.simulator_error = Some(error.clone());
            self.error = Some(error);
            return;
        }
        if profile.is_empty() {
            let error = self.t("status.profile_required").to_owned();
            self.operations.simulator_error = Some(error.clone());
            self.error = Some(error);
            return;
        }
        if self.selected_simulator_profile().is_none() {
            let error = if let Some(unavailable) = &self.operations.profiles.error {
                format!("Profiles unavailable. {unavailable}")
            } else {
                "Choose an available profile before evaluating. No profile is selected by default."
                    .to_owned()
            };
            self.operations.simulator_error = Some(error.clone());
            self.error = Some(error);
            return;
        }
        let revision = self.sim_revision;
        self.spawn_action_with_error(
            cx,
            move |api| api.evaluate_l7(&profile, &url, &method, &body),
            move |app, _cx, decision| {
                if app.sim_revision != revision {
                    return;
                }
                app.decision = Some(decision);
                app.operations.simulator_error = None;
                app.tab = PanelTab::Simulator;
                app.status = app.t("status.evaluated").to_owned();
            },
            |app, error| {
                app.operations.simulator_error = Some(error.clone());
                app.error = Some(error);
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
            let error = self.t("config.empty").to_owned();
            self.operations.plan_error = Some(error.clone());
            self.error = Some(error);
            return;
        }
        let format = self.text(Field::ConfigFormat);
        let workspace = self.text(Field::Workspace);
        let command = if self.touched_command {
            match crate::form::parse_command_line(&self.text(Field::Command)) {
                Ok(command) => command,
                Err(error) => {
                    self.operations.plan_error = Some(error.clone());
                    self.error = Some(error);
                    return;
                }
            }
        } else {
            Vec::new()
        };
        self.operations.plan_error = None;
        self.spawn_action_with_error(
            cx,
            move |api| api.compile_config(&content, &format, &workspace, &command),
            |app, _cx, plan| {
                app.plan = Some(plan);
                app.plan_is_preview = true;
                app.operations.plan_error = None;
                app.tab = PanelTab::Plan;
                app.status = app.t("status.compiled").to_owned();
            },
            |app, error| {
                app.operations.plan_error = Some(error.clone());
                app.error = Some(error);
            },
        );
    }

    /// Applies a reproducible template's base profile.
    #[cfg(test)]
    pub(crate) fn apply_template(&mut self, template: &crate::api::Template) {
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
