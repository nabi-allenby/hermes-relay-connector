//! Environment-driven configuration. Single binary, no config file in R1.

use anyhow::{bail, Result};

#[derive(Debug, Clone)]
pub struct Config {
    /// TCP listen address, e.g. `127.0.0.1:8420`.
    pub listen: String,
    /// Optional second bind for the operator plane (#18): when set, the admin
    /// API, `/relay/provision`, and the echo test API move there, so network
    /// policy can firewall them separately from the gateway-facing listener.
    /// Unset ⇒ single-listener behavior (everything on `listen`).
    pub admin_listen: Option<String>,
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
    /// #19: when true, /relay/provision may CREATE gateway ids but not rotate
    /// existing ones (409) — a leaked provision token can no longer hijack
    /// live instances. Rotation stays available via enroll or admin delete.
    pub provision_new_only: bool,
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
    /// `HRC_DISABLE_THREAD_OPS` (#31 nice-to-have): when true, thread_create/
    /// thread_rename are neither advertised in the descriptor nor executed
    /// (structured decline) — for servers that don't want agent-created
    /// threads. Unset ⇒ thread ops enabled.
    pub disable_thread_ops: bool,
    /// Lifecycle-manager base URL (`HRC_LM_URL`, e.g. `http://hermes-hlm:8080`).
    /// Required when auto-provision is enabled; unused otherwise.
    pub lm_url: Option<String>,
    /// Optional bearer for the LM's `/v1/*` guard (`HRC_LM_TOKEN` /
    /// `HRC_LM_TOKEN_FILE`, matching the chart's `lifecycleManager.apiTokenSecret`).
    pub lm_token: Option<String>,
    /// `HRC_DISCORD_PROVISION`: enable the `/provision`, `/bind` and
    /// `/unbind` slash commands — allowlisted users create their own agent
    /// session (id `s-dc-<user>`) through the lifecycle-manager and bind
    /// chats to it. Also switches DM routing to STRICT binding-only: an
    /// unbound DM is dropped, never routed to another user's gateway.
    pub discord_provision: bool,
    /// Idle timeout handed to self-provisioned sessions (seconds).
    pub provision_idle_secs: u64,
    /// TTL handed to self-provisioned sessions (seconds; 0 = no TTL).
    pub provision_ttl_secs: u64,
    /// `HRC_ALLOWED_USERS`: comma-separated Discord user ids allowed to talk
    /// to the bot at all (messages from anyone else are dropped at ingress)
    /// and to use the provisioning commands. Empty ⇒ no author gate.
    pub allowed_users: Vec<String>,
    /// `HRC_DASHBOARD_URL_TEMPLATE`: per-session dashboard URL template for
    /// the `/dashboard` slash command, with the literal `{session}`
    /// placeholder (e.g. `https://{session}.agents.example.com`). Unset ⇒
    /// the command reports desktop access as not configured.
    pub dashboard_url_template: Option<String>,
}

/// Load a secret with file-first precedence (#13): `<VAR>_FILE` (the CSI /
/// mounted-secret shape — the value never appears in a process environment)
/// wins over `<VAR>` when set. An unreadable or empty file warns and reads as
/// unset, matching the Discord loader's long-standing behavior.
fn load_secret(var: &str) -> Option<String> {
    let file_var = format!("{var}_FILE");
    if let Ok(path) = std::env::var(&file_var) {
        let path = shellexpand_home(path.trim());
        match std::fs::read_to_string(&path) {
            Ok(tok) if !tok.trim().is_empty() => return Some(tok.trim().to_string()),
            Ok(_) => tracing::warn!(%path, "{file_var} is empty; treating as unset"),
            Err(err) => tracing::warn!(%path, %err, "cannot read {file_var}; treating as unset"),
        }
        return None;
    }
    std::env::var(var)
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
        let Some(admin_token) = load_secret("HRC_ADMIN_TOKEN") else {
            bail!(
                "HRC_ADMIN_TOKEN (or HRC_ADMIN_TOKEN_FILE) is required (it guards \
                 the admin API that mints enrollment tokens). Generate one: \
                 openssl rand -hex 32"
            );
        };
        let cfg = Self {
            listen: std::env::var("HRC_LISTEN").unwrap_or_else(|_| "127.0.0.1:8420".into()),
            admin_listen: std::env::var("HRC_ADMIN_LISTEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            db_path: std::env::var("HRC_DB").unwrap_or_else(|_| "hrc.db".into()),
            admin_token,
            provision_token: load_secret("HRC_PROVISION_TOKEN"),
            provision_new_only: std::env::var("HRC_PROVISION_NEW_ONLY")
                .map(|s| matches!(s.trim(), "1" | "true" | "yes"))
                .unwrap_or(false),
            tenant: std::env::var("HRC_TENANT").unwrap_or_else(|_| "default".into()),
            wake_cooldown_secs: std::env::var("HRC_WAKE_COOLDOWN_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(60),
            discord_token: load_secret("HRC_DISCORD_TOKEN"),
            default_gateway: std::env::var("HRC_DEFAULT_GATEWAY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            buffer_max_age_secs: std::env::var("HRC_BUFFER_MAX_AGE_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(14 * 24 * 3600),
            disable_thread_ops: std::env::var("HRC_DISABLE_THREAD_OPS")
                .map(|s| matches!(s.trim(), "1" | "true" | "yes"))
                .unwrap_or(false),
            lm_url: std::env::var("HRC_LM_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty()),
            lm_token: load_secret("HRC_LM_TOKEN"),
            discord_provision: std::env::var("HRC_DISCORD_PROVISION")
                .map(|s| matches!(s.trim(), "1" | "true" | "yes"))
                .unwrap_or(false),
            provision_idle_secs: std::env::var("HRC_PROVISION_IDLE_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1800),
            provision_ttl_secs: std::env::var("HRC_PROVISION_TTL_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            allowed_users: std::env::var("HRC_ALLOWED_USERS")
                .map(|s| {
                    s.split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            dashboard_url_template: std::env::var("HRC_DASHBOARD_URL_TEMPLATE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        };
        if cfg.discord_provision && cfg.lm_url.is_none() {
            bail!("HRC_DISCORD_PROVISION requires HRC_LM_URL (the lifecycle-manager base URL)");
        }
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The _FILE form (#13) wins over the plain var, trims content, and an
    /// empty/unreadable file reads as unset. One test mutates the process
    /// env, so all cases run serially inside it.
    #[test]
    fn file_first_secret_loading() {
        let dir = std::env::temp_dir().join(format!("hrc-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("tok");
        std::fs::write(&secret_path, "  from-file\n").unwrap();
        let empty_path = dir.join("empty");
        std::fs::write(&empty_path, "").unwrap();

        std::env::set_var("HRC_CFGTEST_TOKEN", "from-env");
        std::env::set_var("HRC_CFGTEST_TOKEN_FILE", &secret_path);
        assert_eq!(
            load_secret("HRC_CFGTEST_TOKEN").as_deref(),
            Some("from-file"),
            "file form wins and is trimmed"
        );

        std::env::set_var("HRC_CFGTEST_TOKEN_FILE", &empty_path);
        assert_eq!(
            load_secret("HRC_CFGTEST_TOKEN"),
            None,
            "empty file reads as unset (never falls back to env)"
        );

        std::env::set_var("HRC_CFGTEST_TOKEN_FILE", dir.join("missing"));
        assert_eq!(
            load_secret("HRC_CFGTEST_TOKEN"),
            None,
            "unreadable file reads as unset"
        );

        std::env::remove_var("HRC_CFGTEST_TOKEN_FILE");
        assert_eq!(
            load_secret("HRC_CFGTEST_TOKEN").as_deref(),
            Some("from-env"),
            "plain var used when no _FILE"
        );
        std::env::remove_var("HRC_CFGTEST_TOKEN");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `HRC_DASHBOARD_URL_TEMPLATE` (issue #2, hermes-private-cluster): the
    /// value is trimmed, and an empty/whitespace-only value reads as unset.
    /// Mutates the process env, so all cases run serially inside one test.
    #[test]
    fn dashboard_url_template_trims_and_treats_empty_as_unset() {
        std::env::set_var("HRC_ADMIN_TOKEN", "cfgtest-admin");

        std::env::remove_var("HRC_DASHBOARD_URL_TEMPLATE");
        assert_eq!(Config::from_env().unwrap().dashboard_url_template, None);

        std::env::set_var(
            "HRC_DASHBOARD_URL_TEMPLATE",
            "https://{session}.agents.example.com  \n",
        );
        assert_eq!(
            Config::from_env()
                .unwrap()
                .dashboard_url_template
                .as_deref(),
            Some("https://{session}.agents.example.com"),
            "whitespace is trimmed"
        );

        std::env::set_var("HRC_DASHBOARD_URL_TEMPLATE", "   ");
        assert_eq!(
            Config::from_env().unwrap().dashboard_url_template,
            None,
            "whitespace-only reads as unset"
        );

        std::env::remove_var("HRC_DASHBOARD_URL_TEMPLATE");
        std::env::remove_var("HRC_ADMIN_TOKEN");
    }
}
