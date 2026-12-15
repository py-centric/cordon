use super::*;

#[test]
fn image_inventory_lists_regular_files_and_ignores_missing_roots() {
    let root = std::env::temp_dir().join(format!("cordon-images-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(root.join("vmlinux"), b"kernel").unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::create_dir_all(root.join("nested")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let images = list_root(&root, VmImageKind::Kernel).unwrap_or_else(|e| panic!("list: {e}"));
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].name, "vmlinux");
    assert_eq!(images[0].kind, "kernel");
    assert_eq!(images[0].size_bytes, 6);

    let missing = root.join("missing");
    assert_eq!(
        list_root(&missing, VmImageKind::Rootfs).unwrap_or_default(),
        Vec::new()
    );
    let _ = std::fs::remove_dir_all(root);
}
