//! User actions and asynchronous control-plane work.

use std::time::{Duration, Instant};

use gpui::Context;
use serde_json::Value;

use crate::api::{ApiClient, ImageInfo, Metrics, Profile, SnapshotInfo, Template};
use crate::model::SandboxRecord;

use super::CordonApp;

struct RefreshData {
    sandboxes: Result<Vec<SandboxRecord>, String>,
    health: Result<Value, String>,
    readiness: Result<Value, String>,
    metrics: Result<Metrics, String>,
    profiles: Result<Vec<Profile>, String>,
    templates: Result<Vec<Template>, String>,
    snapshots: Result<Vec<SnapshotInfo>, String>,
    images: Result<Vec<ImageInfo>, String>,
    events: Result<Vec<Value>, String>,
    jobs: Result<Vec<crate::api::Job>, String>,
    meta: Result<Value, String>,
}

impl RefreshData {
    fn load(api: &ApiClient) -> Self {
        Self {
            sandboxes: api.list_sandboxes(),
            health: api.health(),
            readiness: api.readiness(),
            metrics: api.metrics(),
            profiles: api.profiles(),
            templates: api.templates(),
            snapshots: api.snapshots(),
            images: api.images(),
            events: api.events(),
            jobs: api.jobs(),
            meta: api.meta(),
        }
    }
}

impl CordonApp {
    /// Starts the background refresh loop with bounded exponential backoff.
    pub(super) fn start_polling(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |weak, cx| {
            loop {
                let delay = weak
                    .update(cx, |app, _| app.poll_delay())
                    .unwrap_or(Duration::from_secs(5));
                cx.background_executor().timer(delay).await;
                let alive = weak
                    .update(cx, |app, cx| app.refresh_async(cx, false))
                    .is_ok();
                if !alive {
                    break;
                }
            }
        })
        .detach();
    }

    /// Refreshes global inventory and monitoring data without blocking the UI.
    ///
    /// Only one refresh runs at a time. Responses from a superseded refresh are
    /// discarded so a slow poll cannot overwrite newer data.
    pub(crate) fn refresh_async(&mut self, cx: &mut Context<Self>, user: bool) {
        if self.refreshing {
            if user {
                self.status = self.t("status.refresh_in_progress").to_owned();
            }
            return;
        }
        self.refreshing = true;
        self.refresh_seq = self.refresh_seq.wrapping_add(1);
        let seq = self.refresh_seq;
        if user {
            self.error = None;
        }
        let api = self.api.clone();
        cx.spawn(async move |weak, cx| {
            let data = cx
                .background_executor()
                .spawn(async move { RefreshData::load(&api) })
                .await;
            let _ = weak.update(cx, |app, cx| {
                app.refreshing = false;
                if app.refresh_seq != seq {
                    return;
                }
                app.apply_refresh(data, user);
                if let Some(id) = app.selected_id.clone() {
                    app.refresh_job_async(cx, &id);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_refresh(&mut self, data: RefreshData, user: bool) {
        let mut errors = Vec::new();
        match data.sandboxes {
            Ok(records) => self.sandboxes = records,
            Err(err) => errors.push(err),
        }
        match data.health {
            Ok(value) => self.health = Some(value),
            Err(err) => errors.push(err),
        }
        match data.readiness {
            Ok(value) => self.readiness = Some(value),
            Err(err) => errors.push(err),
        }
        match data.metrics {
            Ok(value) => self.metrics = Some(value),
            Err(err) => errors.push(err),
        }
        match data.profiles {
            Ok(value) => self.profiles = value,
            Err(err) => errors.push(err),
        }
        match data.templates {
            Ok(value) => self.templates = value,
            Err(err) => errors.push(err),
        }
        match data.snapshots {
            Ok(value) => self.snapshots = value,
            Err(err) => errors.push(err),
        }
        match data.images {
            Ok(value) => self.images = value,
            Err(err) => errors.push(err),
        }
        match data.events {
            Ok(value) => self.events = value,
            Err(err) => errors.push(err),
        }
        match data.jobs {
            Ok(value) => self.jobs = value,
            Err(err) => errors.push(err),
        }
        match data.meta {
            Ok(value) => self.meta = Some(value),
            Err(err) => errors.push(err),
        }
        if let Some(current) = &self.snapshot_job
            && let Some(updated) = self.jobs.iter().find(|job| job.job_id == current.job_id)
        {
            self.snapshot_job = Some(updated.clone());
        }
        self.last_refresh = Instant::now();
        if errors.is_empty() {
            self.poll_failures = 0;
            if user {
                self.status = self.t("status.refreshed").to_owned();
            }
            self.error = None;
        } else {
            self.poll_failures = self.poll_failures.saturating_add(1);
            self.error = errors.into_iter().next();
        }
    }

    /// Refreshes the selected sandbox job and log tail.
    ///
    /// At most one job refresh runs at a time, and the result is dropped when the
    /// selection changed while the request was in flight.
    pub(crate) fn refresh_job_async(&mut self, cx: &mut Context<Self>, id: &str) {
        if self.job_refreshing {
            return;
        }
        self.job_refreshing = true;
        let api = self.api.clone();
        let id = id.to_owned();
        let task_id = id.clone();
        cx.spawn(async move |weak, cx| {
            let (job, logs) = cx
                .background_executor()
                .spawn(async move {
                    let job = api.sandbox_job(&task_id);
                    let logs = api.sandbox_logs(&task_id, 400);
                    (job, logs)
                })
                .await;
            let _ = weak.update(cx, |app, cx| {
                app.job_refreshing = false;
                if app.selected_id.as_deref() != Some(id.as_str()) {
                    return;
                }
                match job {
                    Ok(Some(job)) => app.job = Some(job),
                    Ok(None) => app.job = None,
                    Err(_) => {}
                }
                if let Ok(logs) = logs {
                    app.logs = logs;
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn spawn_action<T, F, G>(&mut self, cx: &mut Context<Self>, action: F, on_ok: G)
    where
        T: Send + 'static,
        F: FnOnce(ApiClient) -> Result<T, String> + Send + 'static,
        G: FnOnce(&mut Self, &mut Context<Self>, T) + 'static,
    {
        if self.pending_actions > 0 {
            self.error = Some(self.t("status.operation_in_progress").to_owned());
            return;
        }
        self.pending_actions = self.pending_actions.saturating_add(1);
        self.busy = true;
        self.error = None;
        let api = self.api.clone();
        cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { action(api) })
                .await;
            let _ = weak.update(cx, |app, cx| {
                app.pending_actions = app.pending_actions.saturating_sub(1);
                app.busy = app.pending_actions > 0;
                match result {
                    Ok(value) => on_ok(app, cx, value),
                    Err(err) => app.error = Some(err),
                }
                cx.notify();
            });
        })
        .detach();
    }
}
