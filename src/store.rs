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
    /// Contract §3.2: live delivery is stopped and inbound buffers durably
    /// until the drain on the next handshake completes.
    pub buffered_only: bool,
}

/// Registration refused because the gateway id is revoked. Typed so the HTTP
/// layer can answer 409 (reclaim requires an explicit admin delete) instead of
/// the generic 403. Revocation is terminal: matching the client's 4401 latch,
/// no provisioning path may silently resurrect a revoked identity — doing so
/// would re-attach its old chat routes and undelivered buffer to the new
/// holder of the id.
#[derive(Debug)]
pub struct RevokedGateway;

impl std::fmt::Display for RevokedGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("gateway id is revoked; delete the instance to reuse it")
    }
}

impl std::error::Error for RevokedGateway {}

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
            CREATE TABLE IF NOT EXISTS buffer_entries (
                gateway_id  TEXT NOT NULL,
                seq         INTEGER NOT NULL,
                event       TEXT NOT NULL,
                created_at  INTEGER NOT NULL,
                PRIMARY KEY (gateway_id, seq)
            );
            CREATE TABLE IF NOT EXISTS chat_routes (
                platform    TEXT NOT NULL,
                chat_id     TEXT NOT NULL,
                gateway_id  TEXT NOT NULL,
                PRIMARY KEY (platform, chat_id)
            );
            CREATE TABLE IF NOT EXISTS relay_policies (
                gateway_id      TEXT NOT NULL,
                platform        TEXT NOT NULL,
                require_address INTEGER NOT NULL DEFAULT 1,
                free_scopes     TEXT NOT NULL DEFAULT '[]',
                allow_bots      INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (gateway_id, platform)
            );
            CREATE TABLE IF NOT EXISTS connector_threads (
                platform   TEXT NOT NULL,
                thread_id  TEXT NOT NULL,
                name       TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (platform, thread_id)
            );
            "#,
        )
        .execute(&self.pool)
        .await
        .context("running migrations")?;
        // Additive columns for pre-R2 databases; a duplicate-column error means
        // they already exist (SQLite has no ADD COLUMN IF NOT EXISTS).
        let _ =
            sqlx::query("ALTER TABLE gateways ADD COLUMN buffered_only INTEGER NOT NULL DEFAULT 0")
                .execute(&self.pool)
                .await;
        // next_seq is the monotonic bufferId source. It NEVER resets — deriving
        // seq from MAX(seq)+1 over live rows would reuse ids once the buffer
        // fully drains, and a stale duplicate ack could then delete a NEW
        // undelivered entry (found by the buffer property test). Backfill from
        // existing rows for databases created before the column existed.
        let _ = sqlx::query("ALTER TABLE gateways ADD COLUMN next_seq INTEGER NOT NULL DEFAULT 0")
            .execute(&self.pool)
            .await;
        sqlx::query(
            "UPDATE gateways SET next_seq = (
                 SELECT COALESCE(MAX(seq), 0) FROM buffer_entries
                 WHERE buffer_entries.gateway_id = gateways.gateway_id
             ) WHERE next_seq = 0",
        )
        .execute(&self.pool)
        .await
        .context("backfilling next_seq")?;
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
    /// delivery key. Re-registering under a DIFFERENT tenant is refused, and a
    /// REVOKED id is refused with [`RevokedGateway`] — revive requires an
    /// explicit `delete_gateway` first. Returns (new_secret, delivery_key).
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
                if existing.revoked {
                    return Err(RevokedGateway.into());
                }
                let mut secrets = existing.secrets;
                secrets.insert(0, new_secret.clone());
                secrets.truncate(SECRET_ROTATION_DEPTH);
                // `AND revoked = 0` re-checks under the write: a revoke racing
                // this rotation must win, not be silently overwritten.
                let res = sqlx::query(
                    "UPDATE gateways SET secrets = ?, updated_at = ? WHERE gateway_id = ? AND revoked = 0",
                )
                .bind(serde_json::to_string(&secrets)?)
                .bind(now)
                .bind(gateway_id)
                .execute(&self.pool)
                .await?;
                if res.rows_affected() == 0 {
                    return Err(RevokedGateway.into());
                }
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
            "SELECT gateway_id, tenant, secrets, delivery_key, instance_id, wake_url, display_name, revoked, buffered_only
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
                buffered_only: r.get::<i64, _>("buffered_only") != 0,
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

    // ── durable delivery-leg buffer (contract §3.2) ──────────────────────
    //
    // Ack-gated, in-order, exactly-once-observable across BOTH gateway and
    // connector restarts. An entry exists until the gateway's `inbound_ack`
    // for its seq lands; the unacked tail redelivers on the next handshake
    // (honest at-least-once on the ambiguous delivered-but-unacked case).
    // seq is per-gateway monotonic and doubles as the wire `bufferId`.

    /// Durably append an inbound event for a gateway. Returns
    /// `(seq, was_empty)` — `was_empty` is true when this is the FIRST pending
    /// entry, which is the wake-poke trigger (§3.3).
    pub async fn append_buffer(
        &self,
        gateway_id: &str,
        event: &serde_json::Value,
    ) -> Result<(i64, bool)> {
        let count: i64 = self.buffer_len(gateway_id).await?;
        // Atomically claim the next id from the never-resetting per-gateway
        // counter (NOT MAX(seq)+1 — draining would reuse ids and expose the
        // buffer to stale-ack deletion of new entries).
        let row = sqlx::query(
            "UPDATE gateways SET next_seq = next_seq + 1 WHERE gateway_id = ? RETURNING next_seq",
        )
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await?;
        let seq: i64 = row
            .map(|r| r.get("next_seq"))
            .context("append_buffer for unknown gateway")?;
        sqlx::query(
            "INSERT INTO buffer_entries (gateway_id, seq, event, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(gateway_id)
        .bind(seq)
        .bind(serde_json::to_string(event)?)
        .bind(now_unix() as i64)
        .execute(&self.pool)
        .await?;
        Ok((seq, count == 0))
    }

    /// The oldest pending entry (the replay cursor), or None when drained.
    pub async fn next_unacked(&self, gateway_id: &str) -> Result<Option<(i64, serde_json::Value)>> {
        let row = sqlx::query(
            "SELECT seq, event FROM buffer_entries WHERE gateway_id = ? ORDER BY seq LIMIT 1",
        )
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| -> Result<(i64, serde_json::Value)> {
            Ok((
                r.get("seq"),
                serde_json::from_str(&r.get::<String, _>("event"))
                    .context("corrupt buffer event")?,
            ))
        })
        .transpose()
    }

    /// Durably ack (delete) one entry. Returns false when the seq wasn't
    /// pending — a duplicate/stale ack, which is harmless and ignored.
    pub async fn ack_buffer(&self, gateway_id: &str, seq: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM buffer_entries WHERE gateway_id = ? AND seq = ?")
            .bind(gateway_id)
            .bind(seq)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn buffer_len(&self, gateway_id: &str) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM buffer_entries WHERE gateway_id = ?")
            .bind(gateway_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("n"))
    }

    /// Flip live delivery off (going_idle) or back on. The going_idle_ack MUST
    /// be sent only after this write returns — the flip is durable first.
    pub async fn set_buffered_only(&self, gateway_id: &str, flipped: bool) -> Result<()> {
        sqlx::query("UPDATE gateways SET buffered_only = ?, updated_at = ? WHERE gateway_id = ?")
            .bind(flipped as i64)
            .bind(now_unix() as i64)
            .bind(gateway_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Clear the buffered-only flip iff the buffer is fully drained, in one
    /// statement so a concurrent append can't be stranded behind a cleared
    /// flip. Returns true when the flip is now clear.
    pub async fn clear_flip_if_empty(&self, gateway_id: &str) -> Result<bool> {
        sqlx::query(
            "UPDATE gateways SET buffered_only = 0, updated_at = ?
             WHERE gateway_id = ?
               AND NOT EXISTS (SELECT 1 FROM buffer_entries WHERE gateway_id = ?)",
        )
        .bind(now_unix() as i64)
        .bind(gateway_id)
        .bind(gateway_id)
        .execute(&self.pool)
        .await?;
        Ok(self.buffer_len(gateway_id).await? == 0)
    }

    // ── chat routing (R3 multi-instance) ─────────────────────────────────

    /// Bind a platform chat to a gateway (admin-driven; G-AC #4 isolation).
    pub async fn set_chat_route(
        &self,
        platform: &str,
        chat_id: &str,
        gateway_id: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO chat_routes (platform, chat_id, gateway_id) VALUES (?, ?, ?)
             ON CONFLICT (platform, chat_id) DO UPDATE SET gateway_id = excluded.gateway_id",
        )
        .bind(platform)
        .bind(chat_id)
        .bind(gateway_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// All chat→gateway bindings, optionally filtered to one gateway (#12).
    /// A stateless external controller reconciles its worldview from this.
    pub async fn list_chat_routes(
        &self,
        gateway_id: Option<&str>,
    ) -> Result<Vec<(String, String, String)>> {
        let rows = match gateway_id {
            Some(gw) => {
                sqlx::query(
                    "SELECT platform, chat_id, gateway_id FROM chat_routes
                     WHERE gateway_id = ? ORDER BY platform, chat_id",
                )
                .bind(gw)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT platform, chat_id, gateway_id FROM chat_routes
                     ORDER BY platform, chat_id",
                )
                .fetch_all(&self.pool)
                .await?
            }
        };
        Ok(rows
            .into_iter()
            .map(|r| (r.get("platform"), r.get("chat_id"), r.get("gateway_id")))
            .collect())
    }

    /// Remove one chat binding; the chat falls back to default-gateway /
    /// fail-closed resolution. Returns false when no such binding exists.
    pub async fn delete_chat_route(&self, platform: &str, chat_id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM chat_routes WHERE platform = ? AND chat_id = ?")
            .bind(platform)
            .bind(chat_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn get_chat_route(&self, platform: &str, chat_id: &str) -> Result<Option<String>> {
        let row =
            sqlx::query("SELECT gateway_id FROM chat_routes WHERE platform = ? AND chat_id = ?")
                .bind(platform)
                .bind(chat_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| r.get("gateway_id")))
    }

    // ── thread memory (issue #31) ────────────────────────────────────────
    //
    // Threads the CONNECTOR created, with the name the connector last set.
    // This is what backs the `only_if_connector_created` rename guard: the
    // pinned gateway asks us to no-clobber from OUR memory because it cannot
    // reproduce the initial name byte-for-byte across normalization.

    /// Record a connector-created thread (or refresh its name after a rename
    /// we performed).
    pub async fn remember_thread(&self, platform: &str, thread_id: &str, name: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO connector_threads (platform, thread_id, name, created_at)
             VALUES (?, ?, ?, unixepoch())
             ON CONFLICT (platform, thread_id) DO UPDATE SET name = excluded.name",
        )
        .bind(platform)
        .bind(thread_id)
        .bind(name)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The name this connector last set on a thread it created; None ⇒ the
    /// thread is not connector-created (or predates this table).
    pub async fn thread_memory_name(
        &self,
        platform: &str,
        thread_id: &str,
    ) -> Result<Option<String>> {
        let row =
            sqlx::query("SELECT name FROM connector_threads WHERE platform = ? AND thread_id = ?")
                .bind(platform)
                .bind(thread_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| r.get("name")))
    }

    // ── relevance policy (contract §7.3) ─────────────────────────────────

    /// Full-replace upsert of a gateway's declared relevance policy — the
    /// gateway re-declares every boot, mirroring the routeKeys upsert.
    pub async fn set_relay_policy(
        &self,
        gateway_id: &str,
        platform: &str,
        require_address: bool,
        free_scopes: &[String],
        allow_bots: bool,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO relay_policies (gateway_id, platform, require_address, free_scopes, allow_bots)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (gateway_id, platform) DO UPDATE SET
               require_address = excluded.require_address,
               free_scopes = excluded.free_scopes,
               allow_bots = excluded.allow_bots",
        )
        .bind(gateway_id)
        .bind(platform)
        .bind(require_address as i64)
        .bind(serde_json::to_string(free_scopes)?)
        .bind(allow_bots as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// (require_address, free_scopes, allow_bots) for a gateway+platform. The
    /// absent-row default matches the native adapter's defaults: mention-gated
    /// multi-party chats, no free-response scopes, bot authors dropped.
    pub async fn get_relay_policy(
        &self,
        gateway_id: &str,
        platform: &str,
    ) -> Result<(bool, Vec<String>, bool)> {
        let row = sqlx::query(
            "SELECT require_address, free_scopes, allow_bots FROM relay_policies
             WHERE gateway_id = ? AND platform = ?",
        )
        .bind(gateway_id)
        .bind(platform)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok((
                r.get::<i64, _>("require_address") != 0,
                serde_json::from_str(&r.get::<String, _>("free_scopes")).unwrap_or_default(),
                r.get::<i64, _>("allow_bots") != 0,
            )),
            None => Ok((true, Vec::new(), false)),
        }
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

    /// Cascade-delete an instance in one transaction: buffered events, chat
    /// bindings, platform routes, relay policy, secrets, and the gateway row.
    /// Returns false when the id is unknown. Callers must close the instance's
    /// live sessions FIRST (the row's absence doesn't kick an open socket).
    ///
    /// Seq-reuse note: deleting the row resets `next_seq`, so a later
    /// re-registration under the same id restarts bufferIds at 1. That cannot
    /// trigger the stale-ack deletion hazard the never-resetting counter
    /// guards against: acks only advance the cursor when they match the
    /// in-flight seq of the CURRENT session (relay_ws), and every session of
    /// the old identity was closed before this ran.
    pub async fn delete_gateway(&self, gateway_id: &str) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        for sql in [
            "DELETE FROM buffer_entries WHERE gateway_id = ?",
            "DELETE FROM chat_routes WHERE gateway_id = ?",
            "DELETE FROM relay_policies WHERE gateway_id = ?",
            "DELETE FROM routes WHERE gateway_id = ?",
        ] {
            sqlx::query(sql).bind(gateway_id).execute(&mut *tx).await?;
        }
        let res = sqlx::query("DELETE FROM gateways WHERE gateway_id = ?")
            .bind(gateway_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Graceful shutdown (#11): close the pool so SQLite flushes/checkpoints
    /// cleanly instead of dying mid-write on SIGTERM.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Retention cap (HRC_BUFFER_MAX_AGE_SECS): drop buffered events created
    /// before `cutoff_unix`, across all gateways. Returns the purged count.
    /// Safe against an in-flight drain: a purged pending entry's ack is a
    /// no-op and the pump just fetches the next survivor.
    pub async fn purge_buffer_older_than(&self, cutoff_unix: u64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM buffer_entries WHERE created_at < ?")
            .bind(cutoff_unix as i64)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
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
    async fn revocation_is_terminal_until_delete() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();
        assert!(s.revoke_gateway("gw1").await.unwrap());
        assert!(s.get_gateway("gw1").await.unwrap().unwrap().revoked);
        // Re-registering a revoked id is refused with the typed error (#15) —
        // silently un-revoking would hand the old routes/buffer to the caller.
        let err = s.register_gateway("gw1", "t1").await.unwrap_err();
        assert!(err.downcast_ref::<RevokedGateway>().is_some());
        assert!(s.get_gateway("gw1").await.unwrap().unwrap().revoked);
        // Delete is the one reclaim path; after it the id registers fresh.
        assert!(s.delete_gateway("gw1").await.unwrap());
        s.register_gateway("gw1", "t1").await.unwrap();
        assert!(!s.get_gateway("gw1").await.unwrap().unwrap().revoked);
        // Revoking an unknown gateway reports false.
        assert!(!s.revoke_gateway("ghost").await.unwrap());
    }

    #[tokio::test]
    async fn delete_cascades_every_table_and_resets_seq() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();
        s.append_buffer("gw1", &serde_json::json!({"n": 1}))
            .await
            .unwrap();
        s.set_chat_route("discord", "chat1", "gw1").await.unwrap();
        s.upsert_route("gw1", "discord", "bot1", &[]).await.unwrap();
        // Non-default policy (require_address=false) so the cascade is visible.
        s.set_relay_policy("gw1", "discord", false, &[], true)
            .await
            .unwrap();

        assert!(s.delete_gateway("gw1").await.unwrap());
        assert!(s.get_gateway("gw1").await.unwrap().is_none());
        assert_eq!(s.buffer_len("gw1").await.unwrap(), 0);
        assert!(s
            .get_chat_route("discord", "chat1")
            .await
            .unwrap()
            .is_none());
        // Policy row gone ⇒ contract defaults come back.
        let (require_address, scopes, allow_bots) =
            s.get_relay_policy("gw1", "discord").await.unwrap();
        assert!(require_address && scopes.is_empty() && !allow_bots);
        // Unknown id → false.
        assert!(!s.delete_gateway("gw1").await.unwrap());

        // Re-registration starts a fresh identity: bufferIds restart at 1.
        s.register_gateway("gw1", "t1").await.unwrap();
        let (seq, _) = s
            .append_buffer("gw1", &serde_json::json!({"n": 2}))
            .await
            .unwrap();
        assert_eq!(seq, 1);
    }

    #[tokio::test]
    async fn purge_honors_cutoff() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();
        s.append_buffer("gw1", &serde_json::json!({"n": 1}))
            .await
            .unwrap();
        s.append_buffer("gw1", &serde_json::json!({"n": 2}))
            .await
            .unwrap();
        // Cutoff in the past purges nothing; the drain cursor is untouched.
        assert_eq!(
            s.purge_buffer_older_than(now_unix() - 100).await.unwrap(),
            0
        );
        assert_eq!(s.buffer_len("gw1").await.unwrap(), 2);
        // Cutoff in the future purges everything and reports the count.
        assert_eq!(s.purge_buffer_older_than(now_unix() + 10).await.unwrap(), 2);
        assert!(s.next_unacked("gw1").await.unwrap().is_none());
        // Seq stays monotonic across a purge (the counter never resets).
        let (seq, _) = s
            .append_buffer("gw1", &serde_json::json!({"n": 3}))
            .await
            .unwrap();
        assert_eq!(seq, 3);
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

    #[tokio::test]
    async fn buffer_append_drain_ack_cursor() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();

        let (s1, first) = s
            .append_buffer("gw1", &serde_json::json!({"n": 1}))
            .await
            .unwrap();
        let (s2, second) = s
            .append_buffer("gw1", &serde_json::json!({"n": 2}))
            .await
            .unwrap();
        assert_eq!((s1, s2), (1, 2), "per-gateway monotonic seq");
        assert!(first, "first append reports was_empty (wake trigger)");
        assert!(!second);

        // Cursor is the oldest pending entry; acking advances it.
        let (seq, ev) = s.next_unacked("gw1").await.unwrap().unwrap();
        assert_eq!((seq, ev["n"].as_i64().unwrap()), (1, 1));
        assert!(s.ack_buffer("gw1", 1).await.unwrap());
        let (seq, ev) = s.next_unacked("gw1").await.unwrap().unwrap();
        assert_eq!((seq, ev["n"].as_i64().unwrap()), (2, 2));

        // Duplicate/stale acks are harmless no-ops; acked entries never return.
        assert!(!s.ack_buffer("gw1", 1).await.unwrap());
        assert!(s.ack_buffer("gw1", 2).await.unwrap());
        assert!(s.next_unacked("gw1").await.unwrap().is_none());

        // Per-gateway isolation.
        s.register_gateway("gw2", "t1").await.unwrap();
        let (seq, _) = s
            .append_buffer("gw2", &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(seq, 1);
        assert_eq!(s.buffer_len("gw1").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn flip_semantics_and_guarded_clear() {
        let s = mem_store().await;
        s.register_gateway("gw1", "t1").await.unwrap();
        assert!(!s.get_gateway("gw1").await.unwrap().unwrap().buffered_only);

        s.set_buffered_only("gw1", true).await.unwrap();
        assert!(s.get_gateway("gw1").await.unwrap().unwrap().buffered_only);

        // A pending entry blocks the clear (drain isn't done).
        s.append_buffer("gw1", &serde_json::json!({}))
            .await
            .unwrap();
        assert!(!s.clear_flip_if_empty("gw1").await.unwrap());
        assert!(s.get_gateway("gw1").await.unwrap().unwrap().buffered_only);

        s.ack_buffer("gw1", 1).await.unwrap();
        assert!(s.clear_flip_if_empty("gw1").await.unwrap());
        assert!(!s.get_gateway("gw1").await.unwrap().unwrap().buffered_only);
    }

    #[tokio::test]
    async fn buffer_survives_reopen() {
        // The G-AC obligation: buffered messages survive a connector restart.
        let dir = std::env::temp_dir().join(format!("hrc-test-{}", random_hex_32()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("t.db").to_string_lossy().to_string();

        {
            let s = Store::open(&db).await.unwrap();
            s.register_gateway("gw1", "t1").await.unwrap();
            s.set_buffered_only("gw1", true).await.unwrap();
            for n in 1..=3 {
                s.append_buffer("gw1", &serde_json::json!({"n": n}))
                    .await
                    .unwrap();
            }
            s.ack_buffer("gw1", 1).await.unwrap();
        } // pool dropped = restart

        let s = Store::open(&db).await.unwrap();
        assert!(s.get_gateway("gw1").await.unwrap().unwrap().buffered_only);
        assert_eq!(s.buffer_len("gw1").await.unwrap(), 2);
        let (seq, ev) = s.next_unacked("gw1").await.unwrap().unwrap();
        assert_eq!(
            (seq, ev["n"].as_i64().unwrap()),
            (2, 2),
            "acked entry stays acked across restart"
        );
        // New appends continue the seq space (no reuse of acked ids).
        let (seq, _) = s
            .append_buffer("gw1", &serde_json::json!({"n": 4}))
            .await
            .unwrap();
        assert_eq!(seq, 4);
        std::fs::remove_dir_all(&dir).ok();
    }
}
