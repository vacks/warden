use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscapeMode {
    #[default]
    Normal,
    Direct,
    Relay,
}

impl EscapeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Direct => "direct",
            Self::Relay => "relay",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "normal" => Some(Self::Normal),
            "direct" => Some(Self::Direct),
            "relay" => Some(Self::Relay),
            _ => None,
        }
    }
}

/// Shared escape state. The CLI writes `escape.json`; the running process polls
/// the file and the management API updates both memory and the file.
pub struct EscapeState {
    path: PathBuf,
    mode: RwLock<EscapeMode>,
}

impl EscapeState {
    pub fn load(data_dir: &Path) -> anyhow::Result<Self> {
        let path = data_dir.join("escape.json");
        let mode = read_mode(&path).unwrap_or_default();
        if mode != EscapeMode::Normal {
            tracing::warn!(mode = mode.as_str(), "escape mode is persisted");
        }
        Ok(Self {
            path,
            mode: RwLock::new(mode),
        })
    }

    pub fn current(&self) -> EscapeMode {
        self.mode
            .read()
            .map(|value| *value)
            .unwrap_or(EscapeMode::Normal)
    }

    pub fn reload_from_disk(&self) {
        let mode = read_mode(&self.path).unwrap_or_default();
        if let Ok(mut current) = self.mode.write() {
            if *current != mode {
                tracing::warn!(mode = mode.as_str(), "escape mode changed on disk");
                *current = mode;
            }
        }
    }

    pub fn set(&self, mode: EscapeMode) -> anyhow::Result<()> {
        if mode == EscapeMode::Normal {
            match std::fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        } else {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let payload = serde_json::json!({
                "mode": mode.as_str(),
                "requested_at": chrono::Utc::now().to_rfc3339(),
            });
            std::fs::write(&self.path, serde_json::to_vec_pretty(&payload)?)?;
        }
        if let Ok(mut current) = self.mode.write() {
            *current = mode;
        }
        tracing::warn!(mode = mode.as_str(), "escape mode changed");
        Ok(())
    }
}

fn read_mode(path: &Path) -> Option<EscapeMode> {
    let bytes = std::fs::read(path).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    match value.get("mode").and_then(|mode| mode.as_str()) {
        Some("direct") => Some(EscapeMode::Direct),
        Some("relay") => Some(EscapeMode::Relay),
        Some("normal") => Some(EscapeMode::Normal),
        _ => None,
    }
}
