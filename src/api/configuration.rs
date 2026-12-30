//! Configuration parsing and effective saved-definition precedence, without launching policy.

use crate::config::CordonEnvironmentConfig;
use crate::error::CordonError;

use super::sandbox_models::SandboxRecord;

/// Parses the shared API formats. An omitted format means Cordonfile everywhere.
pub fn parse(content: &str, format: &str) -> Result<CordonEnvironmentConfig, CordonError> {
    match format.trim().to_ascii_lowercase().as_str() {
        "cordonfile" | "dockerfile" => CordonEnvironmentConfig::from_cordonfile_str(content),
        "toml" => CordonEnvironmentConfig::from_toml_str(content),
        "json" => CordonEnvironmentConfig::from_json_str(content),
        _ => Err(CordonError::InvalidInput(
            "unsupported configuration format".to_owned(),
        )),
    }
}

/// Saved workspace and nonempty command override config; optional quotas and VM override
/// only when present. Other config policy fields remain intact. An empty command inherits
/// the config command, then falls back to the standard shell.
pub fn effective(record: &SandboxRecord) -> Result<CordonEnvironmentConfig, CordonError> {
    let mut cfg = if let Some(content) = &record.config_content {
        parse(
            content,
            record.config_format.as_deref().unwrap_or("cordonfile"),
        )?
    } else {
        CordonEnvironmentConfig {
            name: record.name.clone(),
            base_profile: record.profile.clone(),
            ..CordonEnvironmentConfig::default()
        }
    };
    cfg.workspace.clone_from(&record.workspace);
    if !record.command.is_empty() {
        cfg.command.clone_from(&record.command);
    }
    if cfg.command.is_empty() {
        cfg.command = vec!["/bin/bash".to_owned(), "--norc".to_owned()];
    }
    cfg.memory_limit_mb = record.memory_limit_mb.or(cfg.memory_limit_mb);
    cfg.cpu_quota_percent = record.cpu_quota_percent.or(cfg.cpu_quota_percent);
    cfg.pids_max = record.pids_max.or(cfg.pids_max);
    if let Some(vm) = &record.microvm {
        cfg.vm = Some(vm.clone());
    }
    Ok(cfg)
}

/// Validates declarative semantics without compiling mounts, applying policy or starting a VM.
pub fn validate(cfg: &CordonEnvironmentConfig) -> Result<(), CordonError> {
    if cfg.name.trim().is_empty() || cfg.workspace.trim().is_empty() {
        return Err(CordonError::InvalidInput(
            "name and workspace must not be empty".to_owned(),
        ));
    }
    if cfg
        .env
        .keys()
        .any(|key| crate::config::RESERVED_ENV_KEYS.contains(&key.as_str()))
    {
        return Err(CordonError::InvalidInput(
            "reserved environment variable".to_owned(),
        ));
    }
    let profile = cfg.build_profile()?;
    if let Some(vm) = cfg.microvm_spec()? {
        vm.validate_for_profile(&profile)?;
    }
    Ok(())
}

/// Serializes using existing serializers and rejects lossy conversions rather than discarding
/// security settings or edits. JSON always preserves the complete configuration.
pub fn serialize(cfg: &CordonEnvironmentConfig, format: &str) -> Result<String, CordonError> {
    let content = match format.trim().to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(cfg)?,
        "toml" => cfg.to_toml_string(),
        "cordonfile" | "dockerfile" => cfg.to_cordonfile_string(),
        _ => {
            return Err(CordonError::InvalidInput(
                "unsupported output format".to_owned(),
            ));
        }
    };
    if parse(&content, format)? != *cfg {
        return Err(CordonError::InvalidInput(
            "requested serializer cannot preserve all fields; use JSON".to_owned(),
        ));
    }
    Ok(content)
}
