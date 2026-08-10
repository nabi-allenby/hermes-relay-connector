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
    /// Discord bot token (R3). `HRC_DISCORD_TOKEN_FILE` (preferred — the token
    /// never appears in a process environment) or `HRC_DISCORD_TOKEN`. Unset ⇒
    /// the Discord adapter is disabled and only the echo platform runs.
    pub discord_token: Option<String>,
    /// Gateway that receives Discord chats with no explicit route binding
    /// (`HRC_DEFAULT_GATEWAY`). Unset ⇒ fall back to the single connected
    /// gateway, else drop (fail-closed, logged).
    pub default_gateway: Option<String>,
    /// Retention cap for undelivered buffered events in seconds
    /// (`HRC_BUFFER_MAX_AGE_SECS`). Entries older than this are purged
    /// periodically — bounding disk growth and the at-rest exposure window of
    /// message bodies for gateways that never reconnect. 0 disables the cap.
    pub buffer_max_age_secs: u64,
}

fn load_discord_token() -> Option<String> {
    if let Ok(path) = std::env::var("HRC_DISCORD_TOKEN_FILE") {
        let path = shellexpand_home(path.trim());
        match std::fs::read_to_string(&path) {
            Ok(tok) if !tok.trim().is_empty() => return Some(tok.trim().to_string()),
            Ok(_) => tracing::warn!(%path, "HRC_DISCORD_TOKEN_FILE is empty; discord disabled"),
            Err(err) => {
                tracing::warn!(%path, %err, "cannot read HRC_DISCORD_TOKEN_FILE; discord disabled")
            }
        }
        return None;
    }
    std::env::var("HRC_DISCORD_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Expand a leading `~/` (the token file default lives under the home dir).
fn shellexpand_home(path: &str) -> String {
    match (path.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => path.to_string(),
    }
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
            discord_token: load_discord_token(),
            default_gateway: std::env::var("HRC_DEFAULT_GATEWAY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            buffer_max_age_secs: std::env::var("HRC_BUFFER_MAX_AGE_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(14 * 24 * 3600),
        })
    }
}
