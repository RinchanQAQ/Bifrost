//! TOML configuration file loader and environment-variable secret resolver.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::config::validator::{ValidationErrors, validate_config};
use crate::config::{SecretString, SyncConfig};

/// Errors returned while loading, resolving, or validating a Bifrost configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read the configuration file from disk.
    #[error("failed to read configuration file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse TOML syntax or deserialize into [`SyncConfig`].
    #[error("failed to parse TOML configuration")]
    TomlParse { offset: Option<usize> },

    /// A node referenced `password_env`, but the environment variable was unset or empty.
    #[error("node '{node}' requires non-empty environment variable '{var}' for {field}")]
    MissingEnvVar {
        node: String,
        field: &'static str,
        var: String,
    },

    /// Static semantic validation failed with one or more errors.
    #[error("configuration validation failed:\n{0}")]
    Validation(#[from] ValidationErrors),
}

/// Parses TOML text directly into [`SyncConfig`] without running env resolution
/// or semantic validation. Unknown enum values, including unsupported conflict
/// policies at either scope, are rejected without retaining the TOML input.
pub fn parse_from_str(input: &str) -> Result<SyncConfig, ConfigError> {
    // A TOML deserialization error may retain the entire input, including passwords.
    toml::from_str(input).map_err(|error: toml::de::Error| ConfigError::TomlParse {
        offset: error.span().map(|span| span.start),
    })
}

/// Parses TOML text, resolves any `password_env` references using the process
/// environment, and validates the resulting [`SyncConfig`].
pub fn load_from_str(input: &str) -> Result<SyncConfig, ConfigError> {
    load_from_str_with_env(input, |key| env::var(key).ok())
}

/// Parses TOML text, resolves any `password_env` references through a custom
/// lookup function (ideal for isolated unit tests), and validates the config.
pub fn load_from_str_with_env<F>(input: &str, mut env_lookup: F) -> Result<SyncConfig, ConfigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut config = parse_from_str(input)?;
    resolve_env_secrets(&mut config, &mut env_lookup)?;
    validate_config(&config)?;
    Ok(config)
}

/// Loads, resolves env-backed secrets, and validates a TOML configuration file.
pub fn load_from_file(path: impl AsRef<Path>) -> Result<SyncConfig, ConfigError> {
    let path_ref = path.as_ref();
    let content = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
        path: path_ref.to_path_buf(),
        source,
    })?;
    load_from_str(&content)
}

fn resolve_env_secrets<F>(config: &mut SyncConfig, env_lookup: &mut F) -> Result<(), ConfigError>
where
    F: FnMut(&str) -> Option<String>,
{
    for (node_name, node) in &mut config.nodes {
        if node.password.is_none()
            && let Some(env_var) = node.password_env.as_deref()
        {
            let trimmed = env_var.trim();
            if !trimmed.is_empty() {
                let value = env_lookup(trimmed)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| ConfigError::MissingEnvVar {
                        node: node_name.clone(),
                        field: "password",
                        var: trimmed.to_owned(),
                    })?;
                node.password = Some(SecretString::new(value));
            }
        }

        if let Some(install_creds) = &mut node.install_credentials
            && install_creds.password.is_none()
            && let Some(env_var) = install_creds.password_env.as_deref()
        {
            let trimmed = env_var.trim();
            if !trimmed.is_empty() {
                let value = env_lookup(trimmed)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| ConfigError::MissingEnvVar {
                        node: node_name.clone(),
                        field: "install_credentials.password",
                        var: trimmed.to_owned(),
                    })?;
                install_creds.password = Some(SecretString::new(value));
            }
        }
    }

    Ok(())
}
