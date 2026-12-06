//! Sandbox runtime lifecycle: run, stop, logs, and snapshot jobs.

use std::sync::Arc;

use crate::domain::{IsolationBackend, SnapshotName, VmDiskMode};
use crate::error::CordonError;

use super::CordonControlPlane;
use super::jobs::{JobStatus, SandboxJob};
use super::sandbox_models::SandboxStatus;
use super::snapshots::{self, SnapshotInfo};

impl CordonControlPlane {
    /// Compiles the definition, starts it as a managed job, and marks the sandbox running.
    pub fn start_sandbox(&self, id: &str) -> Result<SandboxJob, CordonError> {
        let record = self.get_sandbox(id)?;
        self.compile_sandbox(id)?;
        let callback = self.job_callback(id.to_owned());
        let job = self.jobs.start(&record, None, Some(callback))?;
        self.set_sandbox_runtime_status(id, SandboxStatus::Running, None)?;
        Ok(job)
    }

    /// Stops the active job and marks the sandbox stopped.
    pub fn stop_sandbox(&self, id: &str) -> Result<SandboxJob, CordonError> {
        let job = self.jobs.stop(id)?;
        self.set_sandbox_runtime_status(id, SandboxStatus::Stopped, None)?;
        Ok(job)
    }

    /// Returns the latest job for a sandbox.
    #[must_use]
    pub fn sandbox_job(&self, id: &str) -> Option<SandboxJob> {
        self.jobs.status(id)
    }

    /// Returns the latest job log lines for a sandbox.
    #[must_use]
    pub fn sandbox_logs(&self, id: &str, limit: usize) -> Vec<String> {
        self.jobs.logs(id, limit)
    }

    /// Returns every known job.
    #[must_use]
    pub fn all_jobs(&self) -> Vec<SandboxJob> {
        self.jobs.list()
    }

    /// Number of currently running jobs.
    #[must_use]
    pub fn running_jobs(&self) -> usize {
        self.jobs.running_count()
    }

    /// Creates a named Firecracker snapshot from a sandbox definition.
    pub fn create_snapshot(&self, id: &str, name: &str) -> Result<SandboxJob, CordonError> {
        let record = self.get_sandbox(id)?;
        let config = super::configuration::effective(&record)?;
        let Some(microvm) = config.vm.as_ref() else {
            return Err(CordonError::InvalidInput(
                "snapshot creation requires a MicroVM definition".to_owned(),
            ));
        };
        if microvm.backend != IsolationBackend::Firecracker {
            return Err(CordonError::UnsupportedVmOption(
                "snapshots require the firecracker backend".to_owned(),
            ));
        }
        if microvm.disk_mode == Some(VmDiskMode::SnapshotRestore) {
            return Err(CordonError::UnsupportedVmOption(
                "cannot snapshot a sandbox that restores from a snapshot".to_owned(),
            ));
        }
        let snapshot = SnapshotName::new(name)?;
        self.compile_sandbox(id)?;
        snapshots::prepare(snapshot.as_str())?;
        let callback = self.job_callback(id.to_owned());
        let job = match self
            .jobs
            .start(&record, Some(snapshot.as_str()), Some(callback))
        {
            Ok(job) => job,
            Err(err) => {
                let _ = snapshots::remove(snapshot.as_str());
                return Err(err);
            }
        };
        self.set_sandbox_runtime_status(id, SandboxStatus::Running, None)?;
        Ok(job)
    }

    /// Lists named snapshots.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, CordonError> {
        snapshots::list()
    }

    /// Deletes a named snapshot.
    pub fn delete_snapshot(&self, name: &str) -> Result<(), CordonError> {
        snapshots::remove(name)
    }

    fn job_callback(&self, sandbox_id: String) -> Arc<dyn Fn(SandboxJob) + Send + Sync> {
        let plane = self.clone();
        Arc::new(move |job| {
            let (status, error) = match job.status {
                JobStatus::Running => (SandboxStatus::Running, None),
                JobStatus::Exited | JobStatus::Stopped => (SandboxStatus::Stopped, None),
                JobStatus::Failed => (
                    SandboxStatus::Error,
                    Some(format!(
                        "job '{}' failed with exit code {:?}",
                        job.job_id, job.exit_code
                    )),
                ),
            };
            let _ = plane.set_sandbox_runtime_status(&sandbox_id, status, error);
        })
    }
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
