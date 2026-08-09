//! Environment-driven configuration. Single binary, no config file in R1.

use anyhow::{bail, Result};

#[derive(Debug, Clone)]
pub struct Config {
    /// TCP listen address, e.g. `127.0.0.1:8420`.
    pub listen: String,
    /// SQLite database path. `:memory:` is allowed for tests.
    pub db_path: String,
    /// Bearer token guarding /admin/v1/* and the echo test API. Required —
    /// The connector refuses to start without it so the enrollment-minting surface is
    /// never accidentally open.
    pub admin_token: String,
    /// Optional static bearer accepted on /relay/provision. Unset ⇒ the
    /// provision endpoint is disabled (self-hosted deployments enroll instead).
    /// R1 stand-in for real OIDC identity introspection (conformance/matrix.md).
    pub provision_token: Option<String>,
    /// Tenant every enrollment/provision resolves to. Single-tenant in R1;
    /// multi-tenant identity resolution is post-gate roadmap.
    pub tenant: String,
    /// Minimum seconds between wake pokes to one instance (contract §3.3:
    /// one poke per cooldown window, not per event).
    pub wake_cooldown_secs: u64,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let admin_token = std::env::var("HRC_ADMIN_TOKEN").unwrap_or_default();
        if admin_token.trim().is_empty() {
            bail!(
                "HRC_ADMIN_TOKEN is required (it guards the admin API that \
                 mints enrollment tokens). Generate one: openssl rand -hex 32"
            );
        }
        Ok(Self {
            listen: std::env::var("HRC_LISTEN").unwrap_or_else(|_| "127.0.0.1:8420".into()),
            db_path: std::env::var("HRC_DB").unwrap_or_else(|_| "hrc.db".into()),
            admin_token: admin_token.trim().to_string(),
            provision_token: std::env::var("HRC_PROVISION_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            tenant: std::env::var("HRC_TENANT").unwrap_or_else(|_| "default".into()),
            wake_cooldown_secs: std::env::var("HRC_WAKE_COOLDOWN_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(60),
        })
    }
}
