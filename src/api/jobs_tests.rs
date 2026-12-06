use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::*;

fn record(dir: &std::path::Path) -> SandboxRecord {
    SandboxRecord {
        id: "sandbox-1".to_owned(),
        name: "job-test".to_owned(),
        profile: "ai-agent".to_owned(),
        workspace: dir.to_string_lossy().into_owned(),
        config_content: None,
        config_format: None,
        command: vec!["/bin/true".to_owned()],
        memory_limit_mb: Some(128),
        cpu_quota_percent: Some(50),
        pids_max: Some(32),
        microvm: None,
        status: super::super::sandbox_models::SandboxStatus::Configured,
        last_error: None,
        created_at: "now".to_owned(),
        updated_at: "now".to_owned(),
    }
}

#[test]
fn launch_builds_a_config_file_with_quota_and_microvm_fields() {
    let dir = std::env::temp_dir().join(format!("cordon-job-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let mut record = record(&dir);
    record.microvm = Some(
        serde_json::from_value(serde_json::json!({
            "backend": "firecracker",
            "vcpus": 1,
            "memory_mib": 256,
            "disk_mode": "ephemeral-tmpfs",
            "kernel_image": "/boot/vmlinux",
            "rootfs_image": "/var/lib/cordon/images/root.ext4"
        }))
        .unwrap_or_else(|e| panic!("vm: {e}")),
    );
    let (command, path) = build_launch(&record, None).unwrap_or_else(|e| panic!("launch: {e}"));
    let path = path.unwrap_or_else(|| panic!("config path"));
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read: {e}"));
    assert!(body.contains("job-test"));
    assert!(body.contains("memory_limit_mb = 128"));
    assert!(body.contains("backend = \"firecracker\""));
    assert_eq!(
        command.get_program().to_string_lossy(),
        std::env::current_exe()
            .unwrap_or_default()
            .to_string_lossy()
    );
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert_eq!(args[0], "run");
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--config" && w[1] == path.to_string_lossy())
    );
    assert_eq!(args.last().map(String::as_str), Some("/bin/true"));
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn config_extension_matches_the_stored_format() {
    let dir = std::env::temp_dir();
    let mut record = record(&dir);
    assert_eq!(config_extension(&record), "toml");
    record.config_content = Some("FROM ai-agent".to_owned());
    record.config_format = Some("cordonfile".to_owned());
    assert_eq!(config_extension(&record), "cordonfile");
    record.config_format = Some("json".to_owned());
    assert_eq!(config_extension(&record), "json");
    record.config_format = Some("toml".to_owned());
    assert_eq!(config_extension(&record), "toml");
}

#[test]
fn stored_config_does_not_override_its_own_command() {
    let dir = std::env::temp_dir().join(format!("cordon-job-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let mut record = record(&dir);
    record.config_content = Some("FROM ai-agent\nCMD [\"/bin/echo\", \"from-config\"]".to_owned());
    record.config_format = Some("cordonfile".to_owned());
    record.command = vec!["/bin/false".to_owned()];
    let (command, path) = build_launch(&record, None).unwrap_or_else(|e| panic!("launch: {e}"));
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert_eq!(args.last().map(String::as_str), Some("--"));
    assert!(!args.iter().any(|arg| arg == "/bin/false"));
    let path = path.unwrap_or_else(|| panic!("config path"));
    assert_eq!(
        path.extension().and_then(std::ffi::OsStr::to_str),
        Some("cordonfile")
    );
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn job_lifecycle_captures_logs_and_reports_failure() {
    let dir = std::env::temp_dir().join(format!("cordon-job-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let manager = JobManager::default();
    let (tx, rx) = mpsc::channel();
    let callback: Arc<dyn Fn(SandboxJob) + Send + Sync> = Arc::new(move |job| {
        let _ = tx.send(job);
    });
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("echo hello; echo oops >&2; exit 3")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let job = manager
        .spawn_command("sandbox-1".to_owned(), command, None, Some(callback))
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    assert_eq!(job.status, JobStatus::Running);
    assert_eq!(manager.running_count(), 1);
    let finished = rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("callback: {e}"));
    assert_eq!(finished.status, JobStatus::Failed);
    assert_eq!(finished.exit_code, Some(3));
    assert_eq!(manager.running_count(), 0);
    let logs = manager.logs("sandbox-1", 10);
    assert!(logs.iter().any(|line| line == "hello"));
    assert!(logs.iter().any(|line| line == "[stderr] oops"));
    assert_eq!(manager.list().len(), 1);
    assert!(manager.status("sandbox-1").is_some());
    assert!(manager.stop("missing").is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn duplicate_active_jobs_are_rejected_and_stop_terminates_a_sleeper() {
    let manager = JobManager::default();
    let mut first = Command::new("/bin/sh");
    first
        .arg("-c")
        .arg("sleep 30")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    manager
        .spawn_command("sandbox-2".to_owned(), first, None, None)
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    let mut second = Command::new("/bin/true");
    second
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    assert!(
        manager
            .spawn_command("sandbox-2".to_owned(), second, None, None)
            .is_err()
    );
    let stopped = manager
        .stop("sandbox-2")
        .unwrap_or_else(|e| panic!("stop: {e}"));
    assert_eq!(stopped.status, JobStatus::Running);
    let deadline = Instant::now() + Duration::from_secs(5);
    while manager.running_count() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(manager.running_count(), 0);
    let status = manager
        .status("sandbox-2")
        .unwrap_or_else(|| panic!("status"));
    assert_eq!(status.status, JobStatus::Stopped);
}
