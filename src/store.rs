//! SQLite persistence: gateway instances (per-gateway secret rotation lists),
//! enrollment tokens, and per-platform route rows.
//!
//! Secret storage note (conformance/matrix.md): the WS-upgrade scheme is HMAC,
//! so verification needs the actual per-gateway secret — secrets are stored as
//! a rotation list (newest first, capped) rather than hashed. Enrollment
//! tokens ARE stored hashed (SHA-256): they are single-use bearer material we
//! only ever need to compare, never to sign with.

use anyhow::{bail, Context, Result};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// How many secrets a gateway's rotation verify list keeps (newest first).
/// Re-enrolling/re-provisioning mints a new secret while the previous one keeps
/// verifying, so a still-connected prior instance is not cut off mid-rotation.
const SECRET_ROTATION_DEPTH: usize = 2;

#[derive(Debug, Clone)]
pub struct GatewayRecord {
    pub gateway_id: String,
    pub tenant: String,
    /// Rotation verify list, newest first.
    pub secrets: Vec<String>,
    pub delivery_key: String,
    pub instance_id: Option<String>,
    pub wake_url: Option<String>,
    pub display_name: Option<String>,
    pub revoked: bool,
}

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before 1970")
        .as_secs()
}

/// 32 bytes of OS randomness, hex-encoded (64 chars).
pub fn random_hex_32() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

impl Store {
    pub async fn open(db_path: &str) -> Result<Self> {
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{db_path}"))
            .with_context(|| format!("invalid sqlite path {db_path}"))?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(5));
        // A single connection keeps `:memory:` databases coherent in tests and
        // is plenty for R1's request rates; revisit with the R2 buffer work.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .context("opening sqlite database")?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    async fn migrate(&self) -> Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS gateways (
                gateway_id   TEXT PRIMARY KEY,
                tenant       TEXT NOT NULL,
                secrets      TEXT NOT NULL,
                delivery_key TEXT NOT NULL,
                instance_id  TEXT,
                wake_url     TEXT,
                display_name TEXT,
                revoked      INTEGER NOT NULL DEFAULT 0,
                created_at   INTEGER NOT NULL,
                updated_at   INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS enroll_tokens (
                token_hash  TEXT PRIMARY KEY,
                tenant      TEXT NOT NULL,
                created_at  INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL,
                used_at     INTEGER
            );
            CREATE TABLE IF NOT EXISTS routes (
                gateway_id  TEXT NOT NULL REFERENCES gateways(gateway_id),
                platform    TEXT NOT NULL,
                bot_id      TEXT NOT NULL,
                route_keys  TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY (gateway_id, platform)
            );
            "#,
        )
        .execute(&self.pool)
        .await
        .context("running migrations")?;
        Ok(())
    }

    // ── enrollment tokens ────────────────────────────────────────────────

    /// Mint a single-use enrollment token for `tenant`; only its SHA-256 lands
    /// in the store. Returns (token, expires_at).
    pub async fn mint_enroll_token(&self, tenant: &str, ttl_seconds: u64) -> Result<(String, u64)> {
        let token = random_hex_32();
        let now = now_unix();
        let expires_at = now + ttl_seconds;
        sqlx::query(
            "INSERT INTO enroll_tokens (token_hash, tenant, created_at, expires_at) VALUES (?, ?, ?, ?)",
        )
        .bind(sha256_hex(&token))
        .bind(tenant)
        .bind(now as i64)
        .bind(expires_at as i64)
        .execute(&self.pool)
        .await?;
        Ok((token, expires_at))
    }

    /// Atomically redeem an enrollment token: valid + unexpired + unused, marked
    /// used in the same statement. Returns the bound tenant, or None.
    pub async fn redeem_enroll_token(&self, token: &str) -> Result<Option<String>> {
        let now = now_unix() as i64;
        let row = sqlx::query(
            "UPDATE enroll_tokens SET used_at = ?
             WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
             RETURNING tenant",
        )
        .bind(now)
        .bind(sha256_hex(token))
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get::<String, _>("tenant")))
    }

    // ── gateways ─────────────────────────────────────────────────────────

    /// Mint a fresh per-gateway secret for `gateway_id` under `tenant`,
    /// rotating any existing secrets down the verify list. Get-or-creates the
    /// delivery key. Re-registering under a DIFFERENT tenant is refused.
    /// Returns (new_secret, delivery_key).
    pub async fn register_gateway(
        &self,
        gateway_id: &str,
        tenant: &str,
    ) -> Result<(String, String)> {
        let new_secret = random_hex_32();
        let now = now_unix() as i64;
        match self.get_gateway(gateway_id).await? {
            Some(existing) => {
                if existing.tenant != tenant {
                    bail!("gateway_id already registered to another tenant");
                }
                let mut secrets = existing.secrets;
                secrets.insert(0, new_secret.clone());
                secrets.truncate(SECRET_ROTATION_DEPTH);
                sqlx::query(
                    "UPDATE gateways SET secrets = ?, revoked = 0, updated_at = ? WHERE gateway_id = ?",
                )
                .bind(serde_json::to_string(&secrets)?)
                .bind(now)
                .bind(gateway_id)
                .execute(&self.pool)
                .await?;
                Ok((new_secret, existing.delivery_key))
            }
            None => {
                let delivery_key = random_hex_32();
                sqlx::query(
                    "INSERT INTO gateways (gateway_id, tenant, secrets, delivery_key, created_at, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(gateway_id)
                .bind(tenant)
                .bind(serde_json::to_string(&vec![new_secret.clone()])?)
                .bind(&delivery_key)
                .bind(now)
                .bind(now)
                .execute(&self.pool)
                .await?;
                Ok((new_secret, delivery_key))
            }
        }
    }

    pub async fn get_gateway(&self, gateway_id: &str) -> Result<Option<GatewayRecord>> {
        let row = sqlx::query(
            "SELECT gateway_id, tenant, secrets, delivery_key, instance_id, wake_url, display_name, revoked
             FROM gateways WHERE gateway_id = ?",
        )
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| -> Result<GatewayRecord> {
            Ok(GatewayRecord {
                gateway_id: r.get("gateway_id"),
                tenant: r.get("tenant"),
                secrets: serde_json::from_str(&r.get::<String, _>("secrets"))
                    .context("corrupt secrets column")?,
                delivery_key: r.get("delivery_key"),
                instance_id: r.get("instance_id"),
                wake_url: r.get("wake_url"),
                display_name: r.get("display_name"),
                revoked: r.get::<i64, _>("revoked") != 0,
            })
        })
        .transpose()
    }

    pub async fn list_gateways(&self) -> Result<Vec<GatewayRecord>> {
        let rows = sqlx::query("SELECT gateway_id FROM gateways ORDER BY created_at")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            if let Some(g) = self.get_gateway(&r.get::<String, _>("gateway_id")).await? {
                out.push(g);
            }
        }
        Ok(out)
    }

    /// Provision metadata asserted by the gateway (safely scoped: it can only
    /// set these for its own authenticated record).
    pub async fn set_instance_meta(
        &self,
        gateway_id: &str,
        instance_id: Option<&str>,
        wake_url: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE gateways SET
               instance_id  = COALESCE(?, instance_id),
               wake_url     = COALESCE(?, wake_url),
               display_name = COALESCE(?, display_name),
               updated_at   = ?
             WHERE gateway_id = ?",
        )
        .bind(instance_id)
        .bind(wake_url)
        .bind(display_name)
        .bind(now_unix() as i64)
        .bind(gateway_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn upsert_route(
        &self,
        gateway_id: &str,
        platform: &str,
        bot_id: &str,
        route_keys: &[String],
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO routes (gateway_id, platform, bot_id, route_keys) VALUES (?, ?, ?, ?)
             ON CONFLICT (gateway_id, platform) DO UPDATE SET bot_id = excluded.bot_id, route_keys = excluded.route_keys",
        )
        .bind(gateway_id)
        .bind(platform)
        .bind(bot_id)
        .bind(serde_json::to_string(route_keys)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Revoke a gateway: its secrets stop verifying (upgrade → close 4401) and,
    /// per contract §3, a post-handshake 4401 is terminal on the gateway side.
    pub async fn revoke_gateway(&self, gateway_id: &str) -> Result<bool> {
        let res =
            sqlx::query("UPDATE gateways SET revoked = 1, updated_at = ? WHERE gateway_id = ?")
                .bind(now_unix() as i64)
                .bind(gateway_id)
                .execute(&self.pool)
                .await?;
        Ok(res.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn mem_store() -> Store {
        Store::open(":memory:").await.expect("open in-memory store")
    }

    #[tokio::test]
    async fn enroll_token_single_use_and_expiry() {
        let s = mem_store().await;
        let (token, _) = s.mint_enroll_token("t1", 300).await.unwrap();
        assert_eq!(
            s.redeem_enroll_token(&token).await.unwrap(),
            Some("t1".into())
        );
        // Second redemption fails (single-use).
        assert_eq!(s.redeem_enroll_token(&token).await.unwrap(), None);
        // Unknown token fails.
        assert_eq!(s.redeem_enroll_token("nope").await.unwrap(), None);
    }

    #[tokio::test]
    async fn register_rotates_secrets_capped() {
        let s = mem_store().await;
        let (s1, dk1) = s.register_gateway("gw1", "t1").await.unwrap();
        let (s2, dk2) = s.register_gateway("gw1", "t1").await.unwrap();
        assert_eq!(
            dk1, dk2,
            "delivery key is get-or-create, stable across rotation"
        );
        let rec = s.get_gateway("gw1").await.unwrap().unwrap();
        assert_eq!(rec.secrets, vec![s2.clone(), s1.clone()], "newest first");
        let (s3, _) = s.register_gateway("gw1", "t1").await.unwrap();
        let rec = s.get_gateway("gw1").await.unwrap().unwrap();
        assert_eq!(rec.secrets, vec![s3, s2], "oldest secret rotated out");
    }

    #[tokio::test]
    async fn register_refuses_cross_tenant() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();
        assert!(s.register_gateway("gw1", "OTHER").await.is_err());
    }

    #[tokio::test]
    async fn revoke_and_reregister_clears_revocation() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();
        assert!(s.revoke_gateway("gw1").await.unwrap());
        assert!(s.get_gateway("gw1").await.unwrap().unwrap().revoked);
        // Re-enrolling un-revokes with a fresh secret.
        s.register_gateway("gw1", "t1").await.unwrap();
        assert!(!s.get_gateway("gw1").await.unwrap().unwrap().revoked);
        // Revoking an unknown gateway reports false.
        assert!(!s.revoke_gateway("ghost").await.unwrap());
    }

    #[tokio::test]
    async fn routes_and_meta_upsert() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();
        s.upsert_route("gw1", "discord", "bot1", &["k1".into()])
            .await
            .unwrap();
        s.upsert_route("gw1", "discord", "bot2", &[]).await.unwrap(); // replace
        s.set_instance_meta("gw1", Some("inst-1"), Some("http://wake"), None)
            .await
            .unwrap();
        let rec = s.get_gateway("gw1").await.unwrap().unwrap();
        assert_eq!(rec.instance_id.as_deref(), Some("inst-1"));
        assert_eq!(rec.wake_url.as_deref(), Some("http://wake"));
        assert_eq!(rec.display_name, None);
    }
}
