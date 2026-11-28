//! Persisted runtime settings that can be edited from the admin UI.
//!
//! The values live in the `settings` table under the `system` key. They are
//! layered over the file/environment configuration at process start, so a
//! restart is required for changes that affect listeners, the proxy data plane
//! or authentication.

use std::net::IpAddr;

use anyhow::{Context, bail};
use serde_json::{Value, json};

use crate::{AppConfig, DeploymentMode};

pub const SYSTEM_SETTINGS_KEY: &str = "system";

pub fn system_settings_json(config: &AppConfig) -> Value {
    json!({
        "deployment_mode": config.deployment.mode.as_str(),
        "proxy_answer_ip": config.deployment.proxy_answer_ip.map(|ip| ip.to_string()),
        "egress_ip": config.deployment.egress_ip.map(|ip| ip.to_string()),
        "capture_max_bytes": config.body.capture_max_bytes,
        "binary_capture_max_bytes": config.body.binary_capture_max_bytes,
        "binary_prefix_bytes": config.body.binary_prefix_bytes,
        "binary_full_capture_types": config.body.binary_full_capture_types,
        "inspect_max_bytes": config.body.inspect_max_bytes,
        "rewrite_max_bytes": config.body.rewrite_max_bytes,
        "stream_capture_max_bytes": config.body.stream_capture_max_bytes,
        "stream_preview_bytes": config.body.stream_preview_bytes,
        "preview_bytes": config.body.preview_bytes,
        "max_decoded_bytes": config.body.max_decoded_bytes,
        "max_compression_ratio": config.body.max_compression_ratio,
        "buffer_budget_bytes": config.body.buffer_budget_bytes,
        "daily_quota_bytes": config.body.daily_quota_bytes,
        "session_days": config.auth.session_days,
        "cookie_secure": config.auth.cookie_secure,
    })
}

/// Applies a partial `system` settings document to `config`. Unknown keys are
/// ignored; malformed values are rejected so a bad write cannot silently
/// weaken validation.
pub fn apply_system_settings(config: &mut AppConfig, value: &Value) -> anyhow::Result<()> {
    if let Some(mode) = value.get("deployment_mode").and_then(Value::as_str) {
        config.deployment.mode = match mode {
            "on_demand_proxy" => DeploymentMode::OnDemandProxy,
            "unified_egress" => DeploymentMode::UnifiedEgress,
            other => {
                bail!("deployment_mode must be on_demand_proxy or unified_egress, got {other}")
            }
        };
    }
    if value.get("proxy_answer_ip").is_some() {
        config.deployment.proxy_answer_ip = parse_optional_ip(value, "proxy_answer_ip")?;
    }
    if value.get("egress_ip").is_some() {
        config.deployment.egress_ip = parse_optional_ip(value, "egress_ip")?;
    }
    if let Some(bytes) = optional_u64(value, "capture_max_bytes")? {
        if bytes == 0 {
            bail!("capture_max_bytes must be > 0");
        }
        config.body.capture_max_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "binary_capture_max_bytes")? {
        config.body.binary_capture_max_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "binary_prefix_bytes")? {
        config.body.binary_prefix_bytes = bytes;
    }
    if let Some(types) = value.get("binary_full_capture_types") {
        let Some(types) = types.as_array() else {
            bail!("binary_full_capture_types must be an array of strings");
        };
        let mut parsed = Vec::with_capacity(types.len());
        for value in types {
            let Some(value) = value.as_str() else {
                bail!("binary_full_capture_types must be an array of strings");
            };
            let value = value.trim().to_ascii_lowercase();
            if !value.is_empty() && !parsed.contains(&value) {
                parsed.push(value);
            }
        }
        config.body.binary_full_capture_types = parsed;
    }
    if let Some(bytes) = optional_u64(value, "inspect_max_bytes")? {
        if bytes == 0 {
            bail!("inspect_max_bytes must be > 0");
        }
        config.body.inspect_max_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "rewrite_max_bytes")? {
        if bytes == 0 {
            bail!("rewrite_max_bytes must be > 0");
        }
        config.body.rewrite_max_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "stream_capture_max_bytes")? {
        if bytes == 0 {
            bail!("stream_capture_max_bytes must be > 0");
        }
        config.body.stream_capture_max_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "preview_bytes")? {
        if bytes == 0 {
            bail!("preview_bytes must be > 0");
        }
        config.body.preview_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "stream_preview_bytes")? {
        if bytes == 0 {
            bail!("stream_preview_bytes must be > 0");
        }
        config.body.stream_preview_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "max_decoded_bytes")? {
        if bytes == 0 {
            bail!("max_decoded_bytes must be > 0");
        }
        config.body.max_decoded_bytes = bytes;
    }
    if let Some(value) = optional_u64(value, "max_compression_ratio")? {
        if value == 0 {
            bail!("max_compression_ratio must be > 0");
        }
        config.body.max_compression_ratio = value;
    }
    if let Some(bytes) = optional_u64(value, "buffer_budget_bytes")? {
        if bytes == 0 {
            bail!("buffer_budget_bytes must be > 0");
        }
        config.body.buffer_budget_bytes = bytes;
    }
    if let Some(bytes) = optional_u64(value, "daily_quota_bytes")? {
        config.body.daily_quota_bytes = bytes;
    }
    if let Some(days) = optional_u64(value, "session_days")? {
        if !(1..=3650).contains(&days) {
            bail!("session_days must be between 1 and 3650");
        }
        config.auth.session_days = days as u32;
    }
    if let Some(secure) = value.get("cookie_secure").and_then(Value::as_bool) {
        config.auth.cookie_secure = secure;
    }
    Ok(())
}

fn parse_optional_ip(value: &Value, key: &str) -> anyhow::Result<Option<IpAddr>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
        Some(Value::String(text)) => text
            .trim()
            .parse::<IpAddr>()
            .map(Some)
            .with_context(|| format!("{key} is not a valid IP address")),
        Some(_) => bail!("{key} must be a string or null"),
    }
}

fn optional_u64(value: &Value, key: &str) -> anyhow::Result<Option<u64>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("{key} must be a non-negative integer")),
    }
}

/// True when a stored settings document changes nothing relative to `config`.
pub fn system_settings_equal(config: &AppConfig, value: &Value) -> bool {
    let mut candidate = config.clone();
    if apply_system_settings(&mut candidate, value).is_err() {
        return false;
    }
    system_settings_json(&candidate) == system_settings_json(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_valid_settings_and_rejects_bad_ip() {
        let mut config = AppConfig::default();
        apply_system_settings(
            &mut config,
            &json!({
                "deployment_mode": "unified_egress",
                "egress_ip": "192.0.2.10",
                "capture_max_bytes": 1024,
                "binary_capture_max_bytes": 512,
                "binary_prefix_bytes": 64,
                "binary_full_capture_types": ["application/pdf", "APPLICATION/ZIP*"],
                "session_days": 7,
                "cookie_secure": true,
            }),
        )
        .expect("valid settings");
        assert_eq!(config.deployment.mode, DeploymentMode::UnifiedEgress);
        assert_eq!(
            config.deployment.egress_ip.unwrap().to_string(),
            "192.0.2.10"
        );
        assert_eq!(config.body.capture_max_bytes, 1024);
        assert_eq!(config.body.binary_capture_max_bytes, 512);
        assert_eq!(config.body.binary_prefix_bytes, 64);
        assert_eq!(
            config.body.binary_full_capture_types,
            vec!["application/pdf", "application/zip*"]
        );
        assert_eq!(config.auth.session_days, 7);
        assert!(config.auth.cookie_secure);

        assert!(apply_system_settings(&mut config, &json!({"egress_ip": "not-an-ip"})).is_err());
        assert!(apply_system_settings(&mut config, &json!({"capture_max_bytes": 0})).is_err());
    }

    #[test]
    fn round_trips_system_settings() {
        let config = AppConfig::default();
        let value = system_settings_json(&config);
        let mut restored = AppConfig::default();
        apply_system_settings(&mut restored, &value).expect("round trip");
        assert_eq!(system_settings_json(&restored), value);
        assert!(system_settings_equal(&config, &value));
    }
}
