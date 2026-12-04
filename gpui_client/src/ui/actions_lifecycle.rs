//! Create, save, delete, compile, run, and stop actions.

use gpui::Context;

use crate::form::SandboxForm;

use super::{ConfirmAction, CordonApp, PanelTab};

impl CordonApp {
    pub(crate) fn create(&mut self, cx: &mut Context<Self>) {
        self.sync_form();
        let form = self.form.clone();
        let revision = self.form_revision;
        self.spawn_action(
            cx,
            {
                let form = form.clone();
                move |api| api.create_sandbox(&form)
            },
            move |app, cx, record| {
                let loaded = SandboxForm::from_record(&record);
                if app.form_revision == revision {
                    app.load_form(loaded.clone());
                }
                app.loaded = loaded;
                app.selected_id = Some(record.id.clone());
                app.status = app.t("status.created").replace("{}", &record.name);
                app.tab = PanelTab::Status;
                app.refresh_async(cx, false);
            },
        );
    }

    /// Saves the selected sandbox.
    pub(crate) fn save(&mut self, cx: &mut Context<Self>) {
        self.sync_form();
        let Some(id) = self.selected_id.clone() else {
            self.error = Some("Select a sandbox before saving.".to_owned());
            return;
        };
        let form = self.form.clone();
        let revision = self.form_revision;
        self.spawn_action(
            cx,
            {
                let form = form.clone();
                move |api| api.update_sandbox(&id, &form, None)
            },
            move |app, cx, record| {
                let loaded = SandboxForm::from_record(&record);
                if app.form_revision == revision {
                    app.load_form(loaded.clone());
                }
                app.loaded = loaded;
                app.status = app.t("status.saved_sandbox").replace("{}", &record.name);
                app.refresh_async(cx, false);
            },
        );
    }

    /// Requests deletion of the selected sandbox.
    pub(crate) fn delete(&mut self, _cx: &mut Context<Self>) {
        let Some(id) = self.selected_id.clone() else {
            self.error = Some("Select a sandbox before deleting.".to_owned());
            return;
        };
        self.confirm = Some(ConfirmAction::DeleteSandbox(id));
    }

    /// Compiles the selected sandbox.
    pub(crate) fn compile(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected_id.clone() else {
            self.error = Some("Select a sandbox before compiling.".to_owned());
            return;
        };
        self.spawn_action(
            cx,
            move |api| api.compile_sandbox(&id),
            |app, _cx, plan| {
                app.plan = Some(plan);
                app.plan_is_preview = false;
                app.tab = PanelTab::Plan;
                app.status = app.t("status.compiled").to_owned();
            },
        );
    }

    /// Starts the selected sandbox.
    pub(crate) fn run(&mut self, cx: &mut Context<Self>) {
        if self.dirty() {
            self.error = Some("Save changes before running.".to_owned());
            return;
        }
        let Some(id) = self.selected_id.clone() else {
            self.error = Some("Select a sandbox before running.".to_owned());
            return;
        };
        self.spawn_action(
            cx,
            {
                let id = id.clone();
                move |api| api.run_sandbox(&id)
            },
            move |app, cx, job| {
                app.status = app.t("status.started").replace("{}", &job.job_id);
                app.tab = PanelTab::Logs;
                app.job = Some(job);
                app.refresh_job_async(cx, &id);
                app.refresh_async(cx, false);
            },
        );
    }

    /// Stops the selected sandbox.
    pub(crate) fn stop(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected_id.clone() else {
            self.error = Some("Select a sandbox before stopping.".to_owned());
            return;
        };
        self.spawn_action(
            cx,
            {
                let id = id.clone();
                move |api| api.stop_sandbox(&id)
            },
            move |app, cx, job| {
                app.status = app.t("status.stop_requested").to_owned();
                app.job = Some(job);
                app.refresh_job_async(cx, &id);
                app.refresh_async(cx, false);
            },
        );
    }
}
