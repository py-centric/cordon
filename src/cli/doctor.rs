//! CLI exit policy for `cordon doctor`.

use crate::domain::DoctorReport;

fn full_five_gate_ready(report: &DoctorReport) -> bool {
    report
        .checks
        .iter()
        .any(|check| check.name == "full_five_gate_ready" && check.passed)
}

pub(crate) fn doctor_exit_code(report: &DoctorReport, strict: bool) -> i32 {
    i32::from(strict && !full_five_gate_ready(report))
}
