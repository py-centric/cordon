//! In-memory sandbox job runner for the control plane.
//!
//! A job spawns the operator CLI (`cordon run`) in its own process group, captures
//! stdout/stderr into a bounded ring buffer, and tracks lifecycle state. The API stays
//! responsive because the child is managed by background threads.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::CordonEnvironmentConfig;
use crate::error::CordonError;

use super::sandbox_models::SandboxRecord;

/// Maximum log lines retained per job.
pub const MAX_JOB_LOG_LINES: usize = 5000;

/// Lifecycle state of a sandbox job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// The process has been spawned and is starting.
    Running,
    /// The process exited successfully.
    Exited,
    /// The process exited non-zero or could not be spawned.
    Failed,
    /// The process was stopped by an operator.
    Stopped,
}

/// Public job view returned by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxJob {
    /// Stable job UUID.
    pub job_id: String,
    /// Sandbox this job belongs to.
    pub sandbox_id: String,
    /// Lifecycle state.
    pub status: JobStatus,
    /// Process group leader PID, when running.
    pub pid: Option<u32>,
    /// Exit code, when finished.
    pub exit_code: Option<i32>,
    /// Start timestamp.
    pub started_at: String,
    /// End timestamp.
    pub ended_at: Option<String>,
    /// Command line used to launch the job.
    pub command: Vec<String>,
}

#[derive(Debug, Clone)]
struct JobState {
    job: SandboxJob,
    log: Arc<Mutex<VecDeque<String>>>,
    stop_requested: Arc<AtomicBool>,
    config_path: Option<PathBuf>,
}

#[derive(Debug, Default)]
struct Inner {
    jobs: BTreeMap<String, JobState>,
    latest: BTreeMap<String, String>,
    active: BTreeMap<String, String>,
}

/// Thread-safe job registry shared by the control plane and HTTP handlers.
#[derive(Debug, Clone, Default)]
pub struct JobManager {
    inner: Arc<Mutex<Inner>>,
}

impl JobManager {
    /// Starts a sandbox job. Returns the initial job view.
    pub fn start(
        &self,
        record: &SandboxRecord,
        snapshot: Option<&str>,
        on_exit: Option<Arc<dyn Fn(SandboxJob) + Send + Sync>>,
    ) -> Result<SandboxJob, CordonError> {
        let (command, config_path) = build_launch(record, snapshot)?;
        self.spawn_command(record.id.clone(), command, config_path, on_exit)
    }

    fn spawn_command(
        &self,
        sandbox_id: String,
        mut command: Command,
        config_path: Option<PathBuf>,
        on_exit: Option<Arc<dyn Fn(SandboxJob) + Send + Sync>>,
    ) -> Result<SandboxJob, CordonError> {
        let job_id = Uuid::new_v4().to_string();
        {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.active.contains_key(&sandbox_id) {
                return Err(CordonError::InvalidInput(
                    "sandbox already has a running job".to_owned(),
                ));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }

        let child = command.spawn().map_err(|e| {
            if let Some(path) = &config_path {
                let _ = std::fs::remove_file(path);
            }
            CordonError::InvalidInput(format!("start sandbox job: {e}"))
        })?;
        let pid = child.id();
        let job = SandboxJob {
            job_id: job_id.clone(),
            sandbox_id: sandbox_id.clone(),
            status: JobStatus::Running,
            pid: Some(pid),
            exit_code: None,
            started_at: Utc::now().to_rfc3339(),
            ended_at: None,
            command: std::iter::once(command.get_program().to_string_lossy().into_owned())
                .chain(
                    command
                        .get_args()
                        .map(|arg| arg.to_string_lossy().into_owned()),
                )
                .collect(),
        };
        let state = JobState {
            job: job.clone(),
            log: Arc::new(Mutex::new(VecDeque::new())),
            stop_requested: Arc::new(AtomicBool::new(false)),
            config_path,
        };
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.latest.insert(sandbox_id.clone(), job_id.clone());
            guard.active.insert(sandbox_id, job_id.clone());
            guard.jobs.insert(job_id, state.clone());
        }

        capture(child, state, self.inner.clone(), on_exit);
        Ok(job)
    }

    /// Requests termination of the sandbox's active job.
    pub fn stop(&self, sandbox_id: &str) -> Result<SandboxJob, CordonError> {
        let state = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(job_id) = guard.active.get(sandbox_id) else {
                return Err(CordonError::InvalidInput(
                    "sandbox has no running job".to_owned(),
                ));
            };
            guard
                .jobs
                .get(job_id)
                .cloned()
                .ok_or_else(|| CordonError::InvalidInput("job disappeared".to_owned()))?
        };
        state.stop_requested.store(true, Ordering::SeqCst);
        if let Some(pid) = state.job.pid.and_then(|pid| i32::try_from(pid).ok()) {
            let _ = kill(Pid::from_raw(-pid), Signal::SIGTERM);
        }
        Ok(state.job)
    }

    /// Returns the latest job for a sandbox.
    pub fn status(&self, sandbox_id: &str) -> Option<SandboxJob> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let job_id = guard.latest.get(sandbox_id)?;
        guard.jobs.get(job_id).map(|state| state.job.clone())
    }

    /// Returns the last `limit` log lines for a sandbox's latest job.
    pub fn logs(&self, sandbox_id: &str, limit: usize) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(job_id) = guard.latest.get(sandbox_id) else {
            return Vec::new();
        };
        let Some(state) = guard.jobs.get(job_id) else {
            return Vec::new();
        };
        let log = state
            .log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.iter()
            .rev()
            .take(limit)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
    }

    /// Returns all known job views.
    pub fn list(&self) -> Vec<SandboxJob> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.jobs.values().map(|state| state.job.clone()).collect()
    }

    /// Number of active jobs.
    pub fn running_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .len()
    }
}

fn capture(
    mut child: Child,
    state: JobState,
    inner: Arc<Mutex<Inner>>,
    on_exit: Option<Arc<dyn Fn(SandboxJob) + Send + Sync>>,
) {
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(spawn_reader(stdout, state.log.clone(), ""));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(spawn_reader(stderr, state.log.clone(), "[stderr] "));
    }
    std::thread::spawn(move || {
        let status = child.wait();
        for reader in readers {
            let _ = reader.join();
        }
        let stopped = state.stop_requested.load(Ordering::SeqCst);
        let exit_code = status.ok().and_then(|status| status.code());
        let job_status = if stopped {
            JobStatus::Stopped
        } else if exit_code == Some(0) {
            JobStatus::Exited
        } else {
            JobStatus::Failed
        };
        let finished = {
            let mut guard = inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active.remove(&state.job.sandbox_id);
            if let Some(job) = guard.jobs.get_mut(&state.job.job_id) {
                job.job.status = job_status;
                job.job.exit_code = exit_code;
                job.job.ended_at = Some(Utc::now().to_rfc3339());
                job.job.clone()
            } else {
                state.job.clone()
            }
        };
        if let Some(path) = &state.config_path {
            let _ = std::fs::remove_file(path);
        }
        if let Some(callback) = on_exit {
            callback(finished);
        }
    });
}

fn spawn_reader(
    pipe: impl std::io::Read + Send + 'static,
    log: Arc<Mutex<VecDeque<String>>>,
    prefix: &'static str,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let Ok(line) = line else { break };
            let mut guard = log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= MAX_JOB_LOG_LINES {
                guard.pop_front();
            }
            guard.push_back(format!("{prefix}{line}"));
        }
    })
}

fn config_extension(record: &SandboxRecord) -> &'static str {
    if record.config_content.is_none() {
        return "toml";
    }
    match record.config_format.as_deref() {
        Some("json") => "json",
        Some("toml") => "toml",
        _ => "cordonfile",
    }
}

fn build_launch(
    record: &SandboxRecord,
    snapshot: Option<&str>,
) -> Result<(Command, Option<PathBuf>), CordonError> {
    let dir = std::env::temp_dir().join("cordon-jobs");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let config_path = dir.join(format!("{}.{}", Uuid::new_v4(), config_extension(record)));
    let content = if let Some(content) = &record.config_content {
        content.clone()
    } else {
        CordonEnvironmentConfig {
            name: record.name.clone(),
            base_profile: record.profile.clone(),
            workspace: record.workspace.clone(),
            command: record.command.clone(),
            memory_limit_mb: record.memory_limit_mb,
            cpu_quota_percent: record.cpu_quota_percent,
            pids_max: record.pids_max,
            vm: record.microvm.clone(),
            ..CordonEnvironmentConfig::default()
        }
        .to_toml_string()
    };
    let mut config_file = std::fs::OpenOptions::new();
    config_file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        config_file.mode(0o600);
    }
    let mut config_file = config_file.open(&config_path)?;
    config_file.write_all(content.as_bytes())?;

    let mut command = Command::new(std::env::current_exe()?);
    command.arg("run").arg("--config").arg(&config_path);
    if let Some(name) = snapshot {
        command
            .arg("-e")
            .arg(format!("CORDON_VM_SNAPSHOT_CREATE={name}"));
    }
    command.arg("--");
    if snapshot.is_some() {
        command.arg("/bin/true");
    } else if record.config_content.is_none() {
        command.args(&record.command);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    Ok((command, Some(config_path)))
}

#[cfg(test)]
#[path = "jobs_tests.rs"]
mod tests;
