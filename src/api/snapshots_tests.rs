use super::*;

fn temp_root() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("cordon-snapshots-{}", uuid::Uuid::new_v4()))
}

#[test]
fn snapshot_inventory_prepares_lists_and_removes_named_entries() {
    let root = temp_root();
    std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir: {e}"));
    assert_eq!(list_in(&root).unwrap_or_default(), Vec::new());

    let directory = prepare_in(&root, "warm-01").unwrap_or_else(|e| panic!("prepare: {e}"));
    std::fs::write(directory.join("vm.snap"), b"state").unwrap_or_else(|e| panic!("snap: {e}"));
    std::fs::write(directory.join("vm.mem"), b"memory").unwrap_or_else(|e| panic!("mem: {e}"));
    let listed = list_in(&root).unwrap_or_else(|e| panic!("list: {e}"));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "warm-01");
    assert_eq!(listed[0].vm_state_bytes, 5);
    assert_eq!(listed[0].memory_bytes, 6);
    assert!(listed[0].modified_at.is_some());

    assert!(prepare_in(&root, "warm-01").is_err());
    assert!(prepare_in(&root, "Invalid Name").is_err());

    std::fs::create_dir_all(root.join("incomplete")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    assert_eq!(list_in(&root).unwrap_or_default().len(), 1);

    remove_in(&root, "warm-01").unwrap_or_else(|e| panic!("remove: {e}"));
    assert_eq!(list_in(&root).unwrap_or_default(), Vec::new());
    assert!(remove_in(&root, "warm-01").is_err());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn missing_snapshot_root_lists_as_empty() {
    let root = temp_root();
    assert_eq!(list_in(&root).unwrap_or_default(), Vec::new());
}
