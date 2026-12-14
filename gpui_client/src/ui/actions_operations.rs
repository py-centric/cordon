//! Session connection, explicit job targeting, and safe multi-step operations.

use gpui::Context;

use super::operations::EventScope;
use super::{ConfirmAction, CordonApp, Field, PanelTab, TextEditor};

impl CordonApp {
    pub(crate) fn reconnect(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.dirty() {
            self.error = Some(self.t("connection.save_first").to_owned());
            return;
        }
        let url = self.text(Field::ConnectionUrl);
        let token = self.text(Field::ConnectionToken);
        if let Err(error) = self
            .api
            .reconfigure(url, (!token.trim().is_empty()).then_some(token))
        {
            self.error = Some(error);
            return;
        }
        let base = self.api.base().to_owned();
        // Invalidate every in-flight response before switching endpoints.
        self.operations = super::operations::Operations {
            connection_epoch: self.operations.connection_epoch.wrapping_add(1),
            connection_url: Some(TextEditor::new(base, false)),
            ..Default::default()
        };
        self.refreshing = false;
        self.job_refreshing = false;
        self.refresh_seq = self.refresh_seq.wrapping_add(1);
        self.poll_failures = 0;
        self.sandboxes.clear();
        self.jobs.clear();
        self.events.clear();
        self.profiles.clear();
        self.templates.clear();
        self.images.clear();
        self.snapshots.clear();
        self.health = None;
        self.readiness = None;
        self.doctor = None;
        self.meta = None;
        self.openapi = None;
        self.metrics = None;
        self.policy_text = None;
        self.network_text = None;
        self.snapshot_job = None;
        self.decision = None;
        self.simulator = Default::default();
        self.do_new();
        self.tab = PanelTab::Connection;
        self.refresh_async(cx, true);
    }

    pub(crate) fn set_event_scope(&mut self, selected: bool, cx: &mut Context<Self>) {
        self.operations.event_scope = if selected {
            let Some(id) = self.selected_id.clone() else {
                return;
            };
            EventScope::Sandbox(id)
        } else {
            EventScope::Global
        };
        self.events.clear();
        self.load_events(cx);
    }

    pub(crate) fn open_job(&mut self, job: crate::api::Job, cx: &mut Context<Self>) {
        if self.dirty() {
            self.error = Some(self.t("status.save_before_run").to_owned());
            return;
        }
        self.do_select(&job.sandbox_id, cx);
        self.operations.selected_job = Some(job.job_id.clone());
        self.job = Some(job.clone());
        self.logs.clear();
        self.tab = PanelTab::Logs;
        // The inventory poll retries if selecting started a previous refresh.
        self.refresh_job_async(cx, &job.sandbox_id);
    }

    pub(crate) fn request_restore(&mut self, name: String) {
        let Some(id) = self.selected_id.clone() else {
            self.error = Some(self.t("status.select_snapshot").to_owned());
            return;
        };
        if self.dirty() || self.busy {
            self.error = Some(self.t("status.save_before_run").to_owned());
            return;
        }
        if let Err(error) = self.restore_ready(&name) {
            self.error = Some(error);
            return;
        }
        self.confirm = Some(ConfirmAction::RestoreTarget {
            sandbox_id: id,
            snapshot: name,
        });
    }

    pub(crate) fn restore_target(&mut self, id: String, name: String, cx: &mut Context<Self>) {
        if self.selected_id.as_deref() != Some(&id) || self.dirty() || self.busy {
            self.error = Some(self.t("status.save_before_run").to_owned());
            return;
        }
        if let Err(error) = self.restore_ready(&name) {
            self.error = Some(error);
            return;
        }
        let mut form = self.form.clone();
        form.microvm_enabled = true;
        form.microvm.backend = "firecracker".to_owned();
        form.microvm.disk_mode = "snapshot-restore".to_owned();
        form.microvm.snapshot = name;
        if let Err(error) = form.validate() {
            self.error = Some(error);
            return;
        }
        let revision = self.form_revision;
        self.spawn_action(
            cx,
            {
                let id = id.clone();
                move |api| {
                    let record = api.update_sandbox(&id, &form, None)?;
                    // Return the saved record even if launching fails. Never pretend
                    // the server rolled back a successful update.
                    let job = api.run_sandbox(&id);
                    Ok((record, job))
                }
            },
            move |app, cx, (record, job)| {
                if app.selected_id.as_deref() == Some(&id) && app.form_revision == revision {
                    let form = crate::form::SandboxForm::from_record(&record);
                    app.load_form(form.clone());
                    app.loaded = form;
                    match job {
                        Ok(job) => {
                            app.operations.selected_job = Some(job.job_id.clone());
                            app.snapshot_job = Some(job.clone());
                            app.job = Some(job);
                            app.tab = PanelTab::Logs;
                            app.status = app.t("status.restore_started").to_owned();
                        }
                        Err(error) => app.error = Some(error),
                    }
                }
                app.refresh_async(cx, false);
            },
        );
    }

    pub(crate) fn clone_sandbox(&mut self) {
        if self.busy || self.dirty() {
            self.error = Some(self.t("status.save_before_run").to_owned());
            return;
        }
        let mut form = self.form.clone();
        form.name = format!("{}-copy", form.name);
        self.do_new();
        self.load_form(form);
        self.status = self.t("sandbox.cloned").to_owned();
    }

    pub(crate) fn run_bulk(&mut self, ids: Vec<String>, delete: bool, cx: &mut Context<Self>) {
        if self.busy || self.dirty() {
            return;
        }
        self.spawn_action(
            cx,
            move |api| {
                Ok(ids
                    .into_iter()
                    .map(|id| {
                        let result = if delete {
                            api.delete_sandbox(&id)
                        } else {
                            api.stop_sandbox(&id).map(|_| ())
                        };
                        (id, result)
                    })
                    .collect::<Vec<_>>())
            },
            |app, cx, results| {
                let mut errors = Vec::new();
                for (id, result) in results {
                    match result {
                        Ok(()) => {
                            app.operations.bulk_selection.remove(&id);
                            if app.selected_id.as_deref() == Some(&id) {
                                app.do_new();
                            }
                        }
                        Err(error) => errors.push(error),
                    }
                }
                if !errors.is_empty() {
                    app.error = Some(errors.join("\n"));
                }
                app.refresh_async(cx, false);
            },
        );
    }
}
