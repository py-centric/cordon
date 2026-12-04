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
        }
    }
}

impl CordonApp {
    /// Starts the 5 second background refresh loop.
    pub(super) fn start_polling(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(5)).await;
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
    pub(crate) fn refresh_async(&mut self, cx: &mut Context<Self>, user: bool) {
        if user {
            self.busy = true;
            self.error = None;
        }
        let api = self.api.clone();
        cx.spawn(async move |weak, cx| {
            let data = cx
                .background_executor()
                .spawn(async move { RefreshData::load(&api) })
                .await;
            let _ = weak.update(cx, |app, cx| {
                app.busy = false;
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
        self.last_refresh = Instant::now();
        if errors.is_empty() {
            if user {
                self.status = self.t("status.refreshed").to_owned();
            }
            self.error = None;
        } else {
            self.error = errors.into_iter().next();
        }
    }

    /// Refreshes the selected sandbox job and log tail.
    pub(crate) fn refresh_job_async(&mut self, cx: &mut Context<Self>, id: &str) {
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
                if app.selected_id.as_deref() != Some(id.as_str()) {
                    return;
                }
                if let Ok(Some(job)) = job {
                    app.job = Some(job);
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
        self.busy = true;
        self.error = None;
        let api = self.api.clone();
        cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { action(api) })
                .await;
            let _ = weak.update(cx, |app, cx| {
                app.busy = false;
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
