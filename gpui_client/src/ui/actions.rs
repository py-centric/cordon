//! User actions and asynchronous control-plane work.

use std::time::{Duration, Instant};

use gpui::Context;
use serde_json::Value;

use crate::api::{ApiClient, ImageInfo, Metrics, Profile, SnapshotInfo, Template};
use crate::model::SandboxRecord;

use super::CordonApp;
use super::operations::EventScope;

struct RefreshData {
    sandboxes: Result<Vec<SandboxRecord>, String>,
    health: Result<Value, String>,
    readiness: Result<Value, String>,
    metrics: Result<Metrics, String>,
    profiles: Result<Vec<Profile>, String>,
    templates: Result<Vec<Template>, String>,
    snapshots: Result<Vec<SnapshotInfo>, String>,
    images: Result<Vec<ImageInfo>, String>,
    events: Option<Result<Vec<Value>, String>>,
    jobs: Result<Vec<crate::api::Job>, String>,
    meta: Result<Value, String>,
}

impl RefreshData {
    fn load(api: &ApiClient, scope: &EventScope, paused: bool) -> Self {
        // Bounded fan-out keeps an unavailable resource from serially delaying
        // every panel. These workers finish before the refresh completes.
        std::thread::scope(|threads| {
            let inventory =
                threads.spawn(|| (api.list_sandboxes(), api.profiles(), api.templates()));
            let health =
                threads.spawn(|| (api.health(), api.readiness(), api.metrics(), api.meta()));
            let assets = threads.spawn(|| (api.snapshots(), api.images(), api.jobs()));
            let events = (!paused).then(|| match scope {
                EventScope::Global => api.events(),
                EventScope::Sandbox(id) => api.sandbox_events(id),
            });
            let failed = || "refresh worker failed".to_owned();
            let (sandboxes, profiles, templates) = inventory
                .join()
                .unwrap_or_else(|_| (Err(failed()), Err(failed()), Err(failed())));
            let (health, readiness, metrics, meta) = health
                .join()
                .unwrap_or_else(|_| (Err(failed()), Err(failed()), Err(failed()), Err(failed())));
            let (snapshots, images, jobs) = assets
                .join()
                .unwrap_or_else(|_| (Err(failed()), Err(failed()), Err(failed())));
            Self {
                sandboxes,
                health,
                readiness,
                metrics,
                profiles,
                templates,
                snapshots,
                images,
                events,
                jobs,
                meta,
            }
        })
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
        let epoch = self.operations.connection_epoch;
        let scope = self.operations.event_scope.clone();
        let paused = self.operations.events_paused;
        let request_scope = scope.clone();
        cx.spawn(async move |weak, cx| {
            let data = cx
                .background_executor()
                .spawn(async move { RefreshData::load(&api, &request_scope, paused) })
                .await;
            let _ = weak.update(cx, |app, cx| {
                if app.refresh_seq != seq || app.operations.connection_epoch != epoch {
                    return;
                }
                app.refreshing = false;
                let data = if app.operations.event_scope != scope || app.operations.events_paused {
                    RefreshData {
                        events: None,
                        ..data
                    }
                } else {
                    data
                };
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
            Err(err) => {
                self.health = None;
                errors.push(err);
            }
        }
        match data.readiness {
            Ok(value) => self.readiness = Some(value),
            Err(err) => {
                self.readiness = None;
                errors.push(err);
            }
        }
        match data.metrics {
            Ok(value) => self.metrics = Some(value),
            Err(err) => errors.push(err),
        }
        match data.profiles {
            Ok(value) => {
                self.profiles = value;
                self.operations.profiles.loaded = true;
                self.operations.profiles.error = None;
            }
            Err(err) => {
                self.operations.profiles.loaded = true;
                self.operations.profiles.error = Some(err.clone());
                errors.push(err);
            }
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
            Some(Ok(value)) => {
                self.events = value;
                self.operations.events.loaded = true;
                self.operations.events.error = None;
            }
            Some(Err(err)) => {
                self.operations.events.loaded = true;
                self.operations.events.error = Some(err.clone());
                errors.push(err);
            }
            None => {}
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
            if user {
                self.error = None;
            }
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
        let epoch = self.operations.connection_epoch;
        let selected_job = self.operations.selected_job.clone();
        let requested_job = selected_job.clone();
        let paused = self.operations.logs_paused;
        let id = id.to_owned();
        let task_id = id.clone();
        cx.spawn(async move |weak, cx| {
            let (job, logs) = cx
                .background_executor()
                .spawn(async move {
                    let job = match requested_job.as_deref() {
                        Some(job_id) => api.job(job_id),
                        None => api.sandbox_job(&task_id),
                    };
                    let logs = if paused {
                        Ok(Vec::new())
                    } else {
                        match requested_job.as_deref() {
                            Some(job_id) => api.job_logs(job_id, 400),
                            None => api.sandbox_logs(&task_id, 400),
                        }
                    };
                    (job, logs)
                })
                .await;
            let _ = weak.update(cx, |app, cx| {
                if app.operations.connection_epoch != epoch {
                    return;
                }
                app.job_refreshing = false;
                if app.selected_id.as_deref() != Some(id.as_str())
                    || app.operations.selected_job != selected_job
                {
                    return;
                }
                match job {
                    Ok(Some(job)) => app.job = Some(job),
                    Ok(None) => app.job = None,
                    Err(error) => app.error = Some(error),
                }
                if let Ok(logs) = logs
                    && !paused
                    && !app.operations.logs_paused
                {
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
        self.spawn_action_with_error(cx, action, on_ok, |app, error| {
            app.error = Some(error);
        });
    }

    pub(super) fn spawn_action_with_error<T, F, G, E>(
        &mut self,
        cx: &mut Context<Self>,
        action: F,
        on_ok: G,
        on_error: E,
    ) where
        T: Send + 'static,
        F: FnOnce(ApiClient) -> Result<T, String> + Send + 'static,
        G: FnOnce(&mut Self, &mut Context<Self>, T) + 'static,
        E: FnOnce(&mut Self, String) + 'static,
    {
        if self.pending_actions > 0 {
            self.error = Some(self.t("status.operation_in_progress").to_owned());
            return;
        }
        self.pending_actions = self.pending_actions.saturating_add(1);
        self.busy = true;
        self.error = None;
        let api = self.api.clone();
        let epoch = self.operations.connection_epoch;
        cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { action(api) })
                .await;
            let _ = weak.update(cx, |app, cx| {
                if app.operations.connection_epoch != epoch {
                    return;
                }
                app.pending_actions = app.pending_actions.saturating_sub(1);
                app.busy = app.pending_actions > 0;
                match result {
                    Ok(value) => on_ok(app, cx, value),
                    Err(error) => on_error(app, error),
                }
                cx.notify();
            });
        })
        .detach();
    }
}
