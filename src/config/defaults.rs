use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tracing::{debug, info, warn};

use super::schema::AegisConfig;

/// Search order for the configuration file:
/// 1. Explicit path (from CLI --config)
/// 2. ./aegis.toml
/// 3. /etc/aegis/aegis.toml
/// 4. ~/.config/aegis/aegis.toml
pub fn find_config_path(explicit: Option<&PathBuf>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.exists().then(|| p.clone());
    }
    first_existing(&config_candidates())
}

/// Search order without `-c`: the system config first, then the per-user
/// one, and `./aegis.toml` only as a last resort. (Before 4.1.1 the current
/// directory came first, so `sudo aegis ...` run from a source checkout
/// silently used the example config shipped in the repo.)
fn config_candidates() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/etc/aegis/aegis.toml"),
        dirs::config_dir()
            .map(|d| d.join("aegis").join("aegis.toml"))
            .unwrap_or_default(),
        PathBuf::from("./aegis.toml"),
    ]
}

fn first_existing(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|p| !p.as_os_str().is_empty() && p.exists())
        .cloned()
}

/// Find the system configuration file for write operations (config-upgrade,
/// whitelist changes, fi toggle, etc.).  Skips `./aegis.toml` to avoid
/// accidentally modifying a development copy in the current working directory.
pub fn find_system_config_path() -> Option<PathBuf> {
    let candidates = vec![
        PathBuf::from("/etc/aegis/aegis.toml"),
        dirs::config_dir()
            .map(|d| d.join("aegis").join("aegis.toml"))
            .unwrap_or_default(),
    ];

    candidates.into_iter().find(|p| p.exists())
}

/// Return a fully-populated default configuration.
pub fn default_config() -> AegisConfig {
    AegisConfig::default()
}

/// Serialize the default configuration to a TOML string suitable for writing
/// to an aegis.toml file. Uses the embedded default config if available,
/// otherwise serializes the programmatic defaults.
pub fn generate_default_toml() -> String {
    // Try the embedded config first for the best formatting with comments.
    let embedded = include_str!("../../aegis.toml");
    if !embedded.is_empty() {
        return embedded.to_string();
    }
    // Fallback: serialize programmatic defaults.
    toml::to_string_pretty(&default_config())
        .expect("Default config should always serialize cleanly")
}

/// Load and parse an AegisConfig from a TOML file at the given path.
///
/// Missing keys are filled from the Default impl so that old config files
/// keep working after new options are added.  After deserialization the
/// config is validated; warnings are logged but do not prevent loading.
pub fn load_config(path: &Path) -> Result<AegisConfig> {
    debug!("Loading configuration from {}", path.display());
    let contents =
        std::fs::read_to_string(path) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;

    let config: AegisConfig = toml::from_str(&contents)
        .with_context(|| format!("Failed to parse config file: {}", path.display()))?;

    // Validate after loading — log issues but don't fail for backward compat.
    let validation = super::validate::validate_config(&config);
    for w in &validation.warnings {
        warn!("Config warning: {}", w);
    }
    for e in &validation.errors {
        warn!("Config error: {}", e);
    }

    info!("Loaded configuration from {}", path.display());
    Ok(config)
}

/// Load config with automatic discovery. Searches standard locations
/// if no explicit path is provided.
pub fn load_or_default(explicit: Option<&PathBuf>) -> Result<AegisConfig> {
    if let Some(p) = explicit {
        // An explicit -c that does not exist is an error, never a silent
        // fallback to some other file.
        anyhow::ensure!(p.exists(), "config file {} not found", p.display());
    }
    match find_config_path(explicit) {
        Some(path) => load_config(&path),
        None => {
            warn!("No config file found, using defaults. Run 'aegis init' to generate one.");
            Ok(default_config())
        }
    }
}

/// Resolve a path string, expanding a leading `~` to the user's home directory.
///
/// If the path does not start with `~`, it is returned as-is (converted to PathBuf).
pub fn resolve_path(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    } else if path == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
    }
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_system_config_wins_over_current_directory() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path().join("etc.toml");
        let cwd = dir.path().join("cwd.toml");
        std::fs::write(&sys, "").unwrap();
        std::fs::write(&cwd, "").unwrap();
        let missing = dir.path().join("missing.toml");
        assert_eq!(
            first_existing(&[sys.clone(), missing.clone(), cwd.clone()]),
            Some(sys)
        );
        assert_eq!(
            first_existing(&[missing, PathBuf::new(), cwd.clone()]),
            Some(cwd)
        );
        let order = config_candidates();
        assert_eq!(order[0], PathBuf::from("/etc/aegis/aegis.toml"));
        assert_eq!(order.last().unwrap(), &PathBuf::from("./aegis.toml"));
    }

    #[test]
    fn test_explicit_missing_config_is_an_error() {
        let p = PathBuf::from("/nonexistent/aegis-test.toml");
        let e = load_or_default(Some(&p)).unwrap_err().to_string();
        assert!(e.contains("not found"), "{e}");
        assert_eq!(find_config_path(Some(&p)), None);
    }

    #[test]
    fn test_default_config_is_valid() {
        let config = default_config();
        assert!(config.general.modules.contains(&"network".to_string()));
        assert_eq!(config.general.log_level, "info");
    }

    #[test]
    fn test_generate_default_toml_parses() {
        let toml_str = generate_default_toml();
        let _config: AegisConfig = toml::from_str(&toml_str).unwrap();
    }

    #[test]
    fn test_load_config_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.toml");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(
            f,
            r#"
[general]
log_level = "debug"
data_dir = "/tmp/aegis-test"
modules = ["network"]

[network]
enabled = true
syn_flood_threshold = 100
"#
        )
        .unwrap();

        let config = load_config(&path).unwrap();
        assert_eq!(config.general.log_level, "debug");
        assert_eq!(config.network.syn_flood_threshold, 100);
        // Defaults should still fill in missing sections
        assert!(config.process.enabled);
    }

    #[test]
    fn test_load_config_missing_file() {
        let result = load_config(Path::new("/nonexistent/path/aegis.toml"));
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_path_tilde() {
        let resolved = resolve_path("~/.aegis/data");
        assert!(!resolved.to_string_lossy().starts_with('~'));
        assert!(resolved.to_string_lossy().ends_with(".aegis/data"));
    }

    #[test]
    fn test_resolve_path_absolute() {
        let resolved = resolve_path("/etc/aegis.toml");
        assert_eq!(resolved, PathBuf::from("/etc/aegis.toml"));
    }

    #[test]
    fn test_resolve_path_relative() {
        let resolved = resolve_path("relative/path");
        assert_eq!(resolved, PathBuf::from("relative/path"));
    }

    #[test]
    fn test_resolve_path_bare_tilde() {
        let resolved = resolve_path("~");
        assert!(!resolved.to_string_lossy().starts_with('~'));
    }
}
