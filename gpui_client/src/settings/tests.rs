use super::*;

fn unique_root(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "cordon-gpui-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ))
}

#[test]
fn defaults_are_bounded_and_roundtrip() {
    let settings = WorkbenchSettings {
        font_size: 200.0,
        tab_size: 99,
        panes: PaneRatios {
            list: 0.01,
            monitor: 0.99,
        },
        ..WorkbenchSettings::default()
    }
    .normalized();
    assert_eq!(settings.font_size, 24.0);
    assert_eq!(settings.tab_size, 8);
    assert_eq!(settings.panes.list, PaneRatios::MIN_LIST);
    assert_eq!(settings.panes.monitor, PaneRatios::MAX_MONITOR);
    let encoded = serde_json::to_string(&settings).unwrap_or_default();
    let decoded: WorkbenchSettings = serde_json::from_str(&encoded).unwrap_or_default();
    assert_eq!(decoded, settings);
}

#[test]
fn pane_bounds_reserve_form_space_and_reject_non_finite_values() {
    for list in [f32::NAN, f32::INFINITY, -2., 0.12, 0.4, 12.] {
        for monitor in [f32::NAN, f32::NEG_INFINITY, -2., 0.18, 0.5, 12.] {
            let ratios = PaneRatios { list, monitor }.normalized();
            assert!(ratios.list.is_finite() && ratios.monitor.is_finite());
            assert!(ratios.list >= PaneRatios::MIN_LIST - f32::EPSILON);
            assert!(ratios.monitor >= PaneRatios::MIN_MONITOR - f32::EPSILON);
            assert!(ratios.list + ratios.monitor <= 1.0 - PaneRatios::MIN_FORM + f32::EPSILON);
        }
    }
    assert_eq!(
        WorkbenchSettings {
            font_size: f32::NAN,
            ..WorkbenchSettings::default()
        }
        .normalized()
        .font_size,
        14.
    );
}

#[test]
fn malformed_and_unsupported_files_fall_back() -> std::io::Result<()> {
    let root = unique_root("settings");
    std::fs::create_dir_all(&root)?;
    let path = root.join("gpui.json");
    for body in [
        "{ not json",
        "{\"version\":2,\"font_size\":20}",
        "{\"version\":0}",
    ] {
        std::fs::write(&path, body)?;
        assert_eq!(WorkbenchSettings::load(&path), WorkbenchSettings::default());
    }
    std::fs::write(&path, "{\"font_size\":20}")?;
    assert_eq!(WorkbenchSettings::load(&path).font_size, 20.);
    assert!(
        WorkbenchSettings {
            version: 2,
            ..WorkbenchSettings::default()
        }
        .save(&path)
        .is_err()
    );
    std::fs::remove_dir_all(root)
}

#[test]
fn save_creates_parent_directories_and_replaces_atomically() -> std::io::Result<()> {
    let root = unique_root("save");
    let path = root.join("nested").join("gpui.json");
    let settings = WorkbenchSettings {
        theme: ThemePreset::Light,
        locale: Locale::Af,
        ..WorkbenchSettings::default()
    };
    settings.save(&path).map_err(std::io::Error::other)?;
    assert_eq!(WorkbenchSettings::load(&path), settings);
    WorkbenchSettings::default()
        .save(&path)
        .map_err(std::io::Error::other)?;
    assert_eq!(WorkbenchSettings::load(&path), WorkbenchSettings::default());
    assert_eq!(
        std::fs::read_dir(path.parent().unwrap_or(&root))?.count(),
        1
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::remove_dir_all(root)
}

#[cfg(unix)]
#[test]
fn symlinks_and_legacy_temporary_files_are_never_truncated() -> std::io::Result<()> {
    use std::os::unix::fs::symlink;
    let root = unique_root("symlink");
    std::fs::create_dir_all(&root)?;
    let target = root.join("target");
    std::fs::write(&target, "untouched")?;
    let path = root.join("gpui.json");
    symlink(&target, &path)?;
    assert!(WorkbenchSettings::default().save(&path).is_err());
    assert_eq!(WorkbenchSettings::load(&path), WorkbenchSettings::default());
    std::fs::remove_file(&path)?;
    symlink(&target, path.with_extension("json.tmp"))?;
    WorkbenchSettings::default()
        .save(&path)
        .map_err(std::io::Error::other)?;
    assert_eq!(std::fs::read_to_string(&target)?, "untouched");
    std::fs::remove_dir_all(root)
}
