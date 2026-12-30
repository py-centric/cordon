//! Tests for query filtering logic in the control plane.

use cordon::api::jobs::{JobKind, JobStatus, SandboxJob};
use cordon::api::{CordonControlPlane, EventsQuery, JobsQuery};
use cordon::domain::{Severity, Verdict};

#[test]
fn jobs_query_apply_empty_no_filter() {
    let jobs = vec![
        job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run),
        job(
            "job-2",
            "sandbox-2",
            JobStatus::Exited,
            JobKind::SnapshotCreate,
        ),
    ];
    let query = JobsQuery::default();
    let result = query.apply(jobs.clone());
    assert_eq!(result.len(), 2);
}

#[test]
fn jobs_query_filter_by_sandbox_id() {
    let jobs = vec![
        job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run),
        job("job-2", "sandbox-2", JobStatus::Running, JobKind::Run),
    ];
    let query = JobsQuery {
        sandbox_id: Some("sandbox-1".to_owned()),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].sandbox_id, "sandbox-1");
}

#[test]
fn jobs_query_filter_by_status() {
    let jobs = vec![
        job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run),
        job("job-2", "sandbox-1", JobStatus::Exited, JobKind::Run),
        job("job-3", "sandbox-1", JobStatus::Failed, JobKind::Run),
    ];
    let query = JobsQuery {
        status: Some("running".to_owned()),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].status, JobStatus::Running);
}

#[test]
fn jobs_query_filter_by_kind() {
    let jobs = vec![
        job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run),
        job(
            "job-2",
            "sandbox-1",
            JobStatus::Running,
            JobKind::SnapshotCreate,
        ),
    ];
    let query = JobsQuery {
        kind: Some("snapshot_create".to_owned()),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].kind, JobKind::SnapshotCreate);
}

#[test]
fn jobs_query_filter_by_text_search() {
    let jobs = vec![
        job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run),
        job("job-2", "sandbox-2", JobStatus::Running, JobKind::Run),
    ];
    let query = JobsQuery {
        q: Some("sandbox-1".to_owned()),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 1);
    assert!(result[0].sandbox_id.contains("sandbox-1"));
}

#[test]
fn jobs_query_limit_results() {
    let jobs: Vec<_> = (0..10)
        .map(|i| {
            job(
                &format!("job-{i}"),
                "sandbox-1",
                JobStatus::Running,
                JobKind::Run,
            )
        })
        .collect();
    let query = JobsQuery {
        limit: Some(3),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 3);
}

#[test]
fn jobs_query_limit_clamped_to_max() {
    let jobs: Vec<_> = (0..6000)
        .map(|i| {
            job(
                &format!("job-{i}"),
                "sandbox-1",
                JobStatus::Running,
                JobKind::Run,
            )
        })
        .collect();
    let query = JobsQuery {
        limit: Some(10000),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 5000); // max clamp
}

#[test]
fn jobs_query_combined_filters() {
    let jobs = vec![
        job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run),
        job("job-2", "sandbox-1", JobStatus::Exited, JobKind::Run),
        job("job-3", "sandbox-2", JobStatus::Running, JobKind::Run),
    ];
    let query = JobsQuery {
        sandbox_id: Some("sandbox-1".to_owned()),
        status: Some("running".to_owned()),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].job_id, "job-1");
}

#[test]
fn jobs_query_case_insensitive_status() {
    let jobs = vec![job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run)];
    let query = JobsQuery {
        status: Some("RUNNING".to_owned()),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 1);
}

#[test]
fn jobs_query_case_insensitive_kind() {
    let jobs = vec![job(
        "job-1",
        "sandbox-1",
        JobStatus::Running,
        JobKind::SnapshotCreate,
    )];
    let query = JobsQuery {
        kind: Some("SNAPSHOT_CREATE".to_owned()),
        ..Default::default()
    };
    let result = query.apply(jobs);
    assert_eq!(result.len(), 1);
}

#[test]
fn jobs_query_sorts_by_started_at_desc() {
    let mut jobs = vec![
        job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run),
        job("job-2", "sandbox-1", JobStatus::Running, JobKind::Run),
        job("job-3", "sandbox-1", JobStatus::Running, JobKind::Run),
    ];
    // Manually set different timestamps
    jobs[0].started_at = "2024-01-01T10:00:00Z".to_owned();
    jobs[1].started_at = "2024-01-01T12:00:00Z".to_owned();
    jobs[2].started_at = "2024-01-01T08:00:00Z".to_owned();

    let query = JobsQuery::default();
    let result = query.apply(jobs);
    assert_eq!(result[0].job_id, "job-2"); // newest first
    assert_eq!(result[1].job_id, "job-1");
    assert_eq!(result[2].job_id, "job-3");
}

#[test]
fn matches_enum_exact_match() {
    let result = cordon::api::queries::matches_enum(Some("running"), &JobStatus::Running);
    assert!(result);
}

#[test]
fn matches_enum_case_insensitive() {
    let result = cordon::api::queries::matches_enum(Some("RUNNING"), &JobStatus::Running);
    assert!(result);
}

#[test]
fn matches_enum_none_matches() {
    let result = cordon::api::queries::matches_enum(None, &JobStatus::Running);
    assert!(result);
}

#[test]
fn matches_enum_mismatch() {
    let result = cordon::api::queries::matches_enum(Some("exited"), &JobStatus::Running);
    assert!(!result);
}

#[test]
fn text_matches_empty_query() {
    let job = job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run);
    assert!(cordon::api::queries::text_matches(None, &job));
}

#[test]
fn text_matches_substring() {
    let job = job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run);
    assert!(cordon::api::queries::text_matches(Some("sandbox"), &job));
    assert!(cordon::api::queries::text_matches(Some("JOB-1"), &job));
}

#[test]
fn text_matches_case_insensitive() {
    let job = job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run);
    assert!(cordon::api::queries::text_matches(Some("SANDBOX"), &job));
    assert!(cordon::api::queries::text_matches(Some("Job"), &job));
}

#[test]
fn text_matches_no_match() {
    let job = job("job-1", "sandbox-1", JobStatus::Running, JobKind::Run);
    assert!(!cordon::api::queries::text_matches(
        Some("nonexistent"),
        &job
    ));
}

// Helper to create test jobs
fn job(id: &str, sandbox_id: &str, status: JobStatus, kind: JobKind) -> SandboxJob {
    SandboxJob {
        job_id: id.to_owned(),
        sandbox_id: sandbox_id.to_owned(),
        status,
        pid: Some(1234),
        exit_code: None,
        started_at: "2024-01-01T10:00:00Z".to_owned(),
        ended_at: None,
        command: vec!["cargo".to_owned(), "build".to_owned()],
        kind,
        snapshot_name: None,
    }
}

// Tests for filtered_events
#[test]
fn filtered_events_no_filter() {
    let plane = CordonControlPlane::new();
    let query = EventsQuery {
        limit: 50,
        q: None,
        severity: None,
        verdict: None,
        profile: None,
    };
    let events = plane.filtered_events(&query, None);
    // Should return some events (at least the startup event)
    assert_ne!(events, Vec::new());
}

#[test]
fn filtered_events_filter_by_profile() {
    let plane = CordonControlPlane::new();
    let query = EventsQuery {
        profile: Some("ai-agent".to_owned()),
        limit: 50,
        q: None,
        severity: None,
        verdict: None,
    };
    let events = plane.filtered_events(&query, None);
    for ev in events {
        assert_eq!(ev.profile, "ai-agent");
    }
}

#[test]
fn filtered_events_filter_by_sandbox_id() {
    let plane = CordonControlPlane::new();
    let query = EventsQuery {
        profile: Some("ai-agent".to_owned()),
        limit: 50,
        q: None,
        severity: None,
        verdict: None,
    };
    let events = plane.filtered_events(&query, Some("test-sandbox"));
    for ev in events {
        let sandbox_id = ev.details.get("sandbox_id").map(String::as_str);
        assert_eq!(sandbox_id, Some("test-sandbox"));
    }
}

#[test]
fn filtered_events_filter_by_severity() {
    let plane = CordonControlPlane::new();
    let query = EventsQuery {
        severity: Some("info".to_owned()),
        limit: 50,
        q: None,
        verdict: None,
        profile: None,
    };
    let events = plane.filtered_events(&query, None);
    for ev in events {
        assert_eq!(ev.severity, Severity::Info);
    }
}

#[test]
fn filtered_events_filter_by_verdict() {
    let plane = CordonControlPlane::new();
    let query = EventsQuery {
        verdict: Some("allow".to_owned()),
        limit: 50,
        q: None,
        severity: None,
        profile: None,
    };
    let events = plane.filtered_events(&query, None);
    for ev in events {
        assert_eq!(ev.verdict, Verdict::Allow);
    }
}

#[test]
fn filtered_events_text_search() {
    let plane = CordonControlPlane::new();
    // Use a term that should match the initialization event
    let query = EventsQuery {
        q: Some("Cordon".to_owned()),
        limit: 50,
        severity: None,
        verdict: None,
        profile: None,
    };
    let events = plane.filtered_events(&query, None);
    // Should find at least the initialization event which mentions "Cordon"
    assert_ne!(events, Vec::new());
}

#[test]
fn filtered_events_limit() {
    let plane = CordonControlPlane::new();
    let query = EventsQuery {
        limit: 2,
        q: None,
        severity: None,
        verdict: None,
        profile: None,
    };
    let events = plane.filtered_events(&query, None);
    assert!(events.len() <= 2);
}
