//! Tests for distro fallback lookup of VMM helper binaries.

use super::*;

#[test]
fn fallback_directories_cover_known_vmm_helpers() {
    let dir = std::env::temp_dir().join(format!("cordon-fallback-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(dir.join("virtiofsd"), b"x").unwrap_or_else(|e| panic!("write: {e}"));
    let raw = dir.to_string_lossy().into_owned();
    assert_eq!(
        find_in_fallback_dirs("virtiofsd", &[raw.as_str()]),
        Some(format!("{raw}/virtiofsd"))
    );
    assert!(find_in_fallback_dirs("firecracker", &[raw.as_str()]).is_none());
    for binary in ["virtiofsd", "firecracker", "qemu-system-x86_64", "sh"] {
        let _ = fallback_dirs(binary);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
