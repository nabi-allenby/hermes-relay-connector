//! Prometheus exposition (#14) with zero new dependencies: counters and
//! histograms are plain atomics, gauges are computed at scrape time from the
//! store and session registry. The text format is simple enough that hand
//! rendering beats pulling a metrics stack into a FROM-scratch binary.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Fixed-bucket histogram in seconds. Bounds chosen for network-ish
/// latencies: 5ms … 60s covers an outbound Discord call and a full
/// wake→reconnect cycle (measured ≈3.6s live).
pub struct Histogram {
    bounds: &'static [f64],
    counts: Vec<AtomicU64>,
    sum_micros: AtomicU64,
    total: AtomicU64,
}

const LATENCY_BOUNDS: &[f64] = &[0.005, 0.025, 0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0];

impl Histogram {
    fn new() -> Self {
        Self {
            bounds: LATENCY_BOUNDS,
            counts: LATENCY_BOUNDS.iter().map(|_| AtomicU64::new(0)).collect(),
            sum_micros: AtomicU64::new(0),
            total: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, seconds: f64) {
        for (i, bound) in self.bounds.iter().enumerate() {
            if seconds <= *bound {
                self.counts[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.sum_micros
            .fetch_add((seconds * 1e6) as u64, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, out: &mut String, name: &str) {
        for (i, bound) in self.bounds.iter().enumerate() {
            let cumulative = self.counts[i].load(Ordering::Relaxed);
            out.push_str(&format!("{name}_bucket{{le=\"{bound}\"}} {cumulative}\n"));
        }
        let total = self.total.load(Ordering::Relaxed);
        out.push_str(&format!("{name}_bucket{{le=\"+Inf\"}} {total}\n"));
        out.push_str(&format!(
            "{name}_sum {}\n",
            self.sum_micros.load(Ordering::Relaxed) as f64 / 1e6
        ));
        out.push_str(&format!("{name}_count {total}\n"));
    }
}

/// Wake-poke outcomes (`hrc_wake_pokes_total{outcome}`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum WakeOutcome {
    Sent,
    Failed,
    CooldownSuppressed,
}

impl WakeOutcome {
    fn as_str(self) -> &'static str {
        match self {
            WakeOutcome::Sent => "sent",
            WakeOutcome::Failed => "failed",
            WakeOutcome::CooldownSuppressed => "cooldown_suppressed",
        }
    }
}

/// Self-provisioning outcomes (`hrc_provisions_total{outcome}`).
#[derive(Clone, Copy)]
pub enum ProvisionOutcomeMetric {
    Created,
    Rebound,
    Deprovisioned,
    Restarted,
    Woken,
    Denied,
    Failed,
}

impl ProvisionOutcomeMetric {
    fn as_str(self) -> &'static str {
        match self {
            ProvisionOutcomeMetric::Created => "created",
            ProvisionOutcomeMetric::Rebound => "rebound",
            ProvisionOutcomeMetric::Deprovisioned => "deprovisioned",
            ProvisionOutcomeMetric::Restarted => "restarted",
            ProvisionOutcomeMetric::Woken => "woken",
            ProvisionOutcomeMetric::Denied => "denied",
            ProvisionOutcomeMetric::Failed => "failed",
        }
    }
}

#[derive(Default)]
pub struct Metrics {
    /// Inbound events accepted from platforms (live or buffered).
    pub inbound_events: AtomicU64,
    /// Outbound actions executed, keyed by op (`send`, `edit`, …).
    outbound_actions: Mutex<HashMap<String, u64>>,
    wake_pokes: Mutex<HashMap<&'static str, u64>>,
    /// `/provision` command outcomes.
    provisions: Mutex<HashMap<&'static str, u64>>,
    /// Failed static-bearer auth attempts (the audit/throttle planes).
    pub auth_failures: AtomicU64,
    /// Discord shard state: 1 after READY, 0 on shard errors / not configured.
    pub discord_up: AtomicU64,
    /// 4401 closes issued (bad upgrades + revocation closes).
    pub closes_4401: AtomicU64,
    /// Poke instants pending a reconnect, for the wake→reconnect histogram.
    wake_poked_at: Mutex<HashMap<String, Instant>>,
    outbound_latency: OnceHistogram,
    drain_duration: OnceHistogram,
    wake_to_reconnect: OnceHistogram,
}

/// Lazy holder so `Metrics::default()` stays derivable.
struct OnceHistogram(std::sync::OnceLock<Histogram>);

impl Default for OnceHistogram {
    fn default() -> Self {
        Self(std::sync::OnceLock::new())
    }
}

impl OnceHistogram {
    fn get(&self) -> &Histogram {
        self.0.get_or_init(Histogram::new)
    }
}

impl Metrics {
    pub fn note_outbound(&self, op: &str, seconds: f64) {
        *self
            .outbound_actions
            .lock()
            .expect("metrics lock")
            .entry(op.to_string())
            .or_default() += 1;
        self.outbound_latency.get().observe(seconds);
    }

    pub fn note_wake(&self, outcome: WakeOutcome) {
        *self
            .wake_pokes
            .lock()
            .expect("metrics lock")
            .entry(outcome.as_str())
            .or_default() += 1;
    }

    pub fn note_provision(&self, outcome: ProvisionOutcomeMetric) {
        *self
            .provisions
            .lock()
            .expect("metrics lock")
            .entry(outcome.as_str())
            .or_default() += 1;
    }

    /// A poke went out for `gateway_id`: arm the wake→reconnect timer.
    pub fn wake_poked(&self, gateway_id: &str) {
        self.wake_poked_at
            .lock()
            .expect("metrics lock")
            .insert(gateway_id.to_string(), Instant::now());
    }

    /// A session connected: if a poke was pending, observe the cycle time.
    pub fn session_connected(&self, gateway_id: &str) {
        if let Some(poked) = self
            .wake_poked_at
            .lock()
            .expect("metrics lock")
            .remove(gateway_id)
        {
            self.wake_to_reconnect
                .get()
                .observe(poked.elapsed().as_secs_f64());
        }
    }

    pub fn observe_drain(&self, seconds: f64) {
        self.drain_duration.get().observe(seconds);
    }

    /// Render everything counter/histogram-shaped. Gauges (connected count,
    /// buffer depths, discord state) are appended by the scrape handler,
    /// which has the state/store access this module deliberately lacks.
    pub fn render_base(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("# TYPE hrc_inbound_events_total counter\n");
        out.push_str(&format!(
            "hrc_inbound_events_total {}\n",
            self.inbound_events.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE hrc_outbound_actions_total counter\n");
        for (op, n) in self.outbound_actions.lock().expect("metrics lock").iter() {
            out.push_str(&format!(
                "hrc_outbound_actions_total{{action=\"{op}\"}} {n}\n"
            ));
        }
        out.push_str("# TYPE hrc_wake_pokes_total counter\n");
        for (outcome, n) in self.wake_pokes.lock().expect("metrics lock").iter() {
            out.push_str(&format!(
                "hrc_wake_pokes_total{{outcome=\"{outcome}\"}} {n}\n"
            ));
        }
        out.push_str("# TYPE hrc_provisions_total counter\n");
        for (outcome, n) in self.provisions.lock().expect("metrics lock").iter() {
            out.push_str(&format!(
                "hrc_provisions_total{{outcome=\"{outcome}\"}} {n}\n"
            ));
        }
        out.push_str("# TYPE hrc_auth_failures_total counter\n");
        out.push_str(&format!(
            "hrc_auth_failures_total {}\n",
            self.auth_failures.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE hrc_discord_gateway_up gauge\n");
        out.push_str(&format!(
            "hrc_discord_gateway_up {}\n",
            self.discord_up.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE hrc_closes_4401_total counter\n");
        out.push_str(&format!(
            "hrc_closes_4401_total {}\n",
            self.closes_4401.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE hrc_outbound_latency_seconds histogram\n");
        self.outbound_latency
            .get()
            .render(&mut out, "hrc_outbound_latency_seconds");
        out.push_str("# TYPE hrc_drain_duration_seconds histogram\n");
        self.drain_duration
            .get()
            .render(&mut out, "hrc_drain_duration_seconds");
        out.push_str("# TYPE hrc_wake_to_reconnect_seconds histogram\n");
        self.wake_to_reconnect
            .get()
            .render(&mut out, "hrc_wake_to_reconnect_seconds");
        out
    }
}
