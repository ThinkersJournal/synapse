// SPDX-License-Identifier: MIT OR Apache-2.0
//! `synapsed`: one daemon per user per machine, on loopback, serving the durable role mailbox
//! (M5a of the claude-peers replacement plan). Design:
//! `docs/superpowers/specs/2026-10-02-m5-synapsed-design.md`.
//!
//! **Security (PM conditions, 2026-10-02):**
//! - A session token is issued only by `/v1/claim`, and only after M3's claim verifies: an Ed25519
//!   signature by the role key over a domain-separated text with a fresh nonce, inside the
//!   freshness window, not replayed, on a certificate the account key signed.
//! - Every request's `Host` must be `127.0.0.1:<port>` or `localhost:<port>` (421 otherwise). No
//!   CORS headers are ever sent. POST bodies must be `application/json` (415), which forces a
//!   browser preflight that this daemon never answers. Every route except `/v1/health` and
//!   `/v1/claim` needs `Authorization: Bearer <token>` (401).
//! - `/v1/health?challenge=<hex>` proves this daemon holds the instance id from the owner-only
//!   announce file (#74): clients send no claim or token to a listener that cannot prove it, so a
//!   process that squats a stale announced port learns nothing.
//! - Tokens are kept only as SHA-256 hashes and looked up by hash: the secret is never compared
//!   byte-wise, stored, or logged.
//! - A message's sender is always the session's verified role; a client-supplied `from` is refused.
//! - Brute-force hardening (P5): every failed bearer or claim, and every over-budget challenged
//!   health, unknown recipient or bad ack, is written as one JSON line to the owner-only
//!   `<home>/security-events.jsonl` (never a token, nonce or signature), and the failure is
//!   answered *later*, never differently. Only the failed answer is delayed, never the attempt, so
//!   a legitimate caller is not slowed by anyone else's failures; there is no lockout anywhere.

#[cfg(feature = "sqlite-store")]
pub mod access;
mod migration;
mod room_outcome;

pub mod format_lint;
mod select;
pub mod settings;
mod state_api;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use access::Authorizer;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use synapse::certificate::{RevocationLookup, chain_from_pem};
use synapse::keystore::{Keystore, KeystoreError};
use synapse::mailbox::{
    Acked, Depth, DurabilityClass, Enqueued, Envelope, Exhausted, MailConfig, MailError, MailStore,
    MailTxn, Mailbox, Nacked, RedbStore, StoreError,
};
use synapse::roles::{ClaimRequest, Roles, RolesState};
use synapse::security_events::{
    Alert, AlertConfig, AlertPolicy, FailureLimiter, LimiterConfig, SecurityEvent,
    SecurityEventKind, SecuritySink, Verdict,
};
use synapse::time::Timestamp;
use synapse_security::{AlertSink, AlertTransport, FanoutSink, FileSink};

pub mod launch;
pub use launch::{LaunchSenders, LauncherConfig, SendersMode};
pub use select::{Selection, select_store};

/// Where and how the daemon runs.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// The Synapse home (M2): holds the keystore and `mailbox.redb`.
    pub home: PathBuf,
    /// Must be a loopback address.
    pub addr: SocketAddr,
    /// How often acked history is swept (an M4 obligation).
    pub sweep_every: std::time::Duration,
}

/// Which store serves the mailbox. redb is the default; SQLite through PersistAnt exists only when
/// built with the `sqlite-store` feature (board 229: declared `Machine`, so `Mailbox::open` accepts it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreKind {
    #[default]
    Redb,
    #[cfg(feature = "sqlite-store")]
    Sqlite,
}

impl StoreKind {
    /// The file under the home that holds this store.
    #[must_use]
    pub fn file_name(self) -> &'static str {
        match self {
            StoreKind::Redb => "mailbox.redb",
            #[cfg(feature = "sqlite-store")]
            StoreKind::Sqlite => "mailbox.sqlite",
        }
    }
}

/// The daemon's mailbox store: one of [`StoreKind`], chosen once at open.
pub enum DaemonStore {
    Redb(RedbStore),
    #[cfg(feature = "sqlite-store")]
    Sqlite(synapse_mailbox_persistant::SqliteMailStore),
    /// A PersistAnt provider the operator picked by id (`mailbox-store.json`).
    #[cfg(feature = "sqlite-store")]
    Named(synapse_mailbox_persistant::needs::RegistryMailStore),
}

impl MailStore for DaemonStore {
    fn durability(&self) -> DurabilityClass {
        match self {
            DaemonStore::Redb(s) => s.durability(),
            #[cfg(feature = "sqlite-store")]
            DaemonStore::Sqlite(s) => s.durability(),
            #[cfg(feature = "sqlite-store")]
            DaemonStore::Named(s) => s.durability(),
        }
    }

    fn write(
        &self,
        f: &mut dyn FnMut(&mut dyn MailTxn) -> Result<(), MailError>,
    ) -> Result<(), MailError> {
        match self {
            DaemonStore::Redb(s) => s.write(f),
            #[cfg(feature = "sqlite-store")]
            DaemonStore::Sqlite(s) => s.write(f),
            #[cfg(feature = "sqlite-store")]
            DaemonStore::Named(s) => s.write(f),
        }
    }

    fn read(
        &self,
        f: &mut dyn FnMut(&mut dyn MailTxn) -> Result<(), MailError>,
    ) -> Result<(), MailError> {
        match self {
            DaemonStore::Redb(s) => s.read(f),
            #[cfg(feature = "sqlite-store")]
            DaemonStore::Sqlite(s) => s.read(f),
            #[cfg(feature = "sqlite-store")]
            DaemonStore::Named(s) => s.read(f),
        }
    }
}

#[derive(Debug)]
pub enum DaemonError {
    /// The configured address is not loopback.
    NotLoopback,
    /// The system random source failed.
    NoRandomness,
    Keystore(KeystoreError),
    Store(StoreError),
    Mail(MailError),
    /// The security event file could not be opened safely.
    Security(String),
    /// The redb mailbox could not be moved to the SQLite store, or it is not known which holds the mail.
    Migration(String),
    /// `access.json` could not be read or written.
    Access(String),
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DaemonError::NotLoopback => write!(f, "synapsed listens on loopback addresses only"),
            DaemonError::NoRandomness => write!(f, "the system random source failed"),
            DaemonError::Keystore(e @ KeystoreError::PermissionsTooOpen(_)) => {
                write!(f, "keystore: permissions_too_open: {e}")
            }
            DaemonError::Keystore(e) => write!(f, "keystore: {e}"),
            DaemonError::Store(e) => write!(f, "{e}"),
            DaemonError::Mail(e) => write!(f, "{e}"),
            DaemonError::Security(e) => write!(f, "security event file: {e}"),
            DaemonError::Migration(e) => write!(f, "mailbox migration: {e}"),
            DaemonError::Access(e) => write!(f, "access control: {e}"),
        }
    }
}

impl std::error::Error for DaemonError {}

/// The shared-state store under the home.
const STATE_FILE: &str = "state.redb";
/// The `/v1/stats` counters, kept across restarts: written when they change (at most every
/// `STATS_FLUSH`) and at a clean shutdown, so a kill loses at most the last interval.
const STATS_FILE: &str = "stats.json";
/// How often exhausted messages are looked for (the default of `redelivery_check`).
const REDELIVERY_CHECK: std::time::Duration = std::time::Duration::from_secs(30);
/// The sender of the daemon's own notices (`[UNACKED]`); a notice about one of these is never sent,
/// so a notice that itself goes unacked cannot start a loop.
const NOTICE_SENDER: &str = "synapsed";
const STATS_FLUSH: std::time::Duration = std::time::Duration::from_secs(2);

/// How often the daemon publishes its request latency for clients to read.
const LATENCY_PUBLISH: std::time::Duration = std::time::Duration::from_secs(5);
/// How recently a role must have been heard from to count as online.
const ONLINE_WINDOW: synapse::time::SignedDuration = synapse::time::SignedDuration::from_secs(90);
/// Longer role and redelivery settings are cut to this (1000 years): a timestamp ends at year 9999.
const MAX_DAYS: u32 = 365_000;

/// A role idle this many days is retired (hidden from `list`, kept) unless `synapsed.toml` says
/// otherwise: docs/ROLE_LIVENESS_DESIGN.md, the PM's ruling of 2026-10-24.
const DEFAULT_ROLE_TTL_DAYS: i64 = 30;
/// A session unused this many hours expires (PM ruling 2026-10-25, ROADMAP row 37b): every
/// authenticated call renews it, and an expired one answers 401 `session_expired`, after which the
/// client claims the role again. `[session] ttl_hours` in `synapsed.toml` changes it.
const DEFAULT_SESSION_TTL_HOURS: i64 = 24;
const MAX_FETCH: usize = 100;
/// The longest client-chosen message id; the stored id is `<sender>/<client id>` (review I1).
const MAX_CLIENT_ID: usize = 100;
const MAX_SUMMARY: usize = 500;
/// The most ids a fetch may exclude, and the longest one (a global id is at most 129 bytes and a
/// client id at most [`MAX_CLIENT_ID`]).
const MAX_EXCLUDE: usize = 100;
const MAX_EXCLUDE_ID: usize = 256;
/// How many superseded sessions per role still answer `superseded` instead of `unauthorized`.
const KEEP_SUPERSEDED: u64 = 8;
/// A cached revocation list is trusted only when its directory has not changed for this long.
const REVOCATION_CACHE_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Clone)]
struct Session {
    global_id: String,
    epoch: u64,
    /// The verified leaf certificate's grants at claim time.
    permissions: Vec<synapse::certificate::Permission>,
    /// The leaf certificate's Ed25519 signing key, which the claim proved: what a signed state write
    /// is checked against.
    signing_key: [u8; 32],
    /// The serial of every certificate in the claimed chain: a call is refused once the account
    /// holder has revoked any of them (`synapse id revoke`), so a revocation ends an open session.
    serials: Vec<[u8; 16]>,
    /// When a call last used this session (the claim, until the first call): the sliding window the
    /// session ttl is measured from.
    last_used: Timestamp,
}

struct Presence {
    last_seen: Timestamp,
    summary: Option<String>,
    /// Self-reported by the session on heartbeat: untrusted, display and filtering only.
    cwd: Option<String>,
    repo: Option<String>,
}

struct Shared {
    /// Never held across an `.await`.
    mailbox: Mutex<Mailbox<DaemonStore>>,
    /// SHA-256(token) -> session.
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    /// Shared state between lanes (`state.redb`); interior-locked, so no `Mutex` here.
    state: synapse::state::StateEngine<synapse::state::RedbBackend>,
    /// Woken after a state write, so its notices go out at once rather than on the retry tick.
    state_nudge: tokio::sync::Notify,
    /// Nonces of signed state writes accepted inside the freshness window, so one signed write is
    /// accepted once. In memory: after a restart the window and `started_at` cover it, as for claims.
    write_nonces: Mutex<HashMap<String, Timestamp>>,
    presence: Mutex<HashMap<String, Presence>>,
    /// Cumulative per-role counters for `/v1/stats`, loaded from and flushed to `stats.json` in the
    /// home, so a restart keeps them (`since` is when counting began, `daemon_started` this run).
    stats: Mutex<HashMap<String, RoleCounters>>,
    stats_since: Timestamp,
    /// Set by `count`, cleared by the flusher that writes the file.
    stats_dirty: std::sync::atomic::AtomicBool,
    /// This daemon's account name: it serves `<role>@<account>` only.
    account: String,
    /// Roles (on this account) every NEW lane may see and message, and be seen and messaged by, from
    /// its first claim (`access.default_peers`). Empty: a new lane is deny-all, as the access design says.
    default_peers: Vec<String>,
    account_key_id: String,
    account_key: [u8; 32],
    /// The revocation list as last read, with the `revocations/` directory's mtime it was read at
    /// (`None`: the directory was absent). Reused while that mtime is unchanged and older than
    /// [`REVOCATION_CACHE_SETTLE`], so a revocation written in the same clock tick is never missed.
    revocation_cache: Mutex<
        Option<(
            Option<std::time::SystemTime>,
            Arc<synapse::keystore::AccountRevocations>,
        )>,
    >,
    /// Random per daemon start, hex. Claims must be signed for it (review I3); it is published only
    /// in the owner-only announce file, never over HTTP. Its raw bytes key the health proof (#74).
    instance_id: String,
    proof_key: ring::hmac::Key,
    home: PathBuf,
    /// How long this daemon's own request handling has been taking (a running average, published to
    /// `synapsed-latency.json` for short-lived callers; `docs/CLIENT_TIMEOUTS_DESIGN.md` R4).
    latency: Mutex<synapsed_client::timeout::Estimator>,
    started_at: Timestamp,
    sweep_every: std::time::Duration,
    /// How often to look for messages whose redeliveries ran out (see `Mailbox::dead_exhausted`).
    redelivery_check: std::time::Duration,
    security: Security,
    /// Where the per-lease debug line goes (off by default; see [`FetchLog`]).
    fetch_log: FetchLog,
    pause: Pause,
    /// Fired by `/v1/daemon/shutdown`; `serve` stops gracefully when it does.
    stop: tokio::sync::Notify,
    /// Who may read launch signals, and their timing (feature off while `roles` is empty).
    launcher: LauncherConfig,
    /// Authenticated senders whose pending mail counts toward a launch signal; read on every poll.
    /// Empty counts nothing (fail closed), so launch needs both this and `launcher.roles`.
    launch_senders: LaunchSenders,
    /// Per-role launch state; in memory.
    launches: Mutex<launch::Table>,
    /// Who may see and message whom; `<home>/access.json`.
    access: access::Access,
    /// How recently a role must have been heard from to count as online.
    online_window: synapse::time::SignedDuration,
    /// Size and rate ceilings for a post to a room (docs/ROOMS_DESIGN.md section 10).
    room_limits: RoomLimits,
    /// Recent accepted posts per `room|sender` and per `room`, for the rate limits; in memory.
    room_rate: Mutex<HashMap<String, std::collections::VecDeque<Timestamp>>>,
    /// Room copies that ran out of deliveries, waiting out [`ROOM_NOTICE_GRACE`] so one post
    /// earns its sender one notice, not one per member; in memory.
    room_unacked: Mutex<RoomUnacked>,
    /// Room posts sent `room_any` / `room_all`, waiting for their acks; in memory.
    room_posts: Mutex<room_outcome::Tracker>,
    /// How long such a post waits before its sender is told it timed out.
    room_outcome_timeout: synapse::time::SignedDuration,
    /// A role idle longer than this is retired by the sweep.
    role_ttl: synapse::time::SignedDuration,
    /// Mail waits this long for an offline role before its senders are told (`[STALLED]`).
    stall_after: synapse::time::SignedDuration,
    /// A role that stays stalled is announced again no sooner than this.
    stall_realert: synapse::time::SignedDuration,
    /// The alert roles, who also get one `[STALLED]` digest per announcement.
    stall_digest_roles: Vec<String>,
    /// When each role was last announced as stalled; in memory, so a restart may announce once more.
    stalled_at: Mutex<HashMap<String, Timestamp>>,
    /// A session unused longer than this is expired (401 `session_expired`).
    session_ttl: synapse::time::SignedDuration,
}

/// Ceilings for a post to a room (docs/ROOMS_DESIGN.md section 10): a room is chat, and every
/// member pays tokens to read each post.
#[derive(Debug, Clone, Copy)]
pub struct RoomLimits {
    /// The largest post body, in bytes.
    pub max_body_bytes: usize,
    /// Posts one sender may make to one room per minute.
    pub per_sender_per_min: usize,
    /// Posts one room takes per minute, from everyone.
    pub per_room_per_min: usize,
}

impl Default for RoomLimits {
    fn default() -> Self {
        RoomLimits {
            max_body_bytes: 4096,
            per_sender_per_min: 6,
            per_room_per_min: 30,
        }
    }
}

/// Copies of a room post that ran out of deliveries, per (sender, sender/client id, room): how
/// many, and when the first did.
type RoomUnacked = BTreeMap<(String, String, String), (u32, Timestamp)>;

/// How long copies of one room post may keep running out of deliveries before the sender is told,
/// once, how many did.
const ROOM_NOTICE_GRACE: synapse::time::SignedDuration =
    synapse::time::SignedDuration::from_secs(2);

/// How the daemon waits out an owed failure delay before answering. The default sleeps on the tokio
/// clock; tests inject one that records the delay instead, so they assert *which* answers were held
/// back without measuring wall time (a shared CI runner can be slow for reasons of its own).
/// A pause that returns at once disables the brute-force delay, so production never replaces it.
pub type Pause = Arc<
    dyn Fn(std::time::Duration) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync,
>;

fn sleep_pause() -> Pause {
    Arc::new(|delay| Box::pin(tokio::time::sleep(delay)))
}

/// The size at which the event file rotates to `<file>.1`.
const SECURITY_EVENTS_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// How the failure budgets and the event file are kept. No limiter ever locks (see [`Security::new`]).
struct Security {
    bearer: FailureLimiter,
    claim: FailureLimiter,
    health: FailureLimiter,
    misuse: FailureLimiter,
    sink: Arc<dyn SecuritySink>,
    event_interval: std::time::Duration,
    /// Per (kind, surface): when a line was last written, and how many were held back since.
    gate: Mutex<HashMap<(SecurityEventKind, &'static str), Gate>>,
}

#[derive(Default)]
struct Gate {
    last_written: Option<std::time::Instant>,
    held_back: u32,
}

impl Security {
    /// Every limiter's `lockout_after` is forced to `u32::MAX`: a global key that could lock would
    /// let any local user lock the owner out.
    fn new(config: SecurityConfig, sink: Arc<dyn SecuritySink>) -> Security {
        let limiter = |mut c: LimiterConfig| {
            c.lockout_after = u32::MAX;
            FailureLimiter::new(c)
        };
        Security {
            bearer: limiter(config.bearer),
            claim: limiter(config.claim),
            health: limiter(config.health),
            misuse: limiter(config.misuse),
            sink,
            event_interval: config.event_interval,
            gate: Mutex::new(HashMap::new()),
        }
    }

    /// Records a failure on `key` and returns how long its answer must wait, if at all. Never
    /// calls `record_success`: on a global key that would reset an attacker's count.
    fn fail(limiter: &FailureLimiter, key: &str) -> Option<std::time::Duration> {
        match limiter.record_failure(key, Timestamp::now()).0 {
            Verdict::Delay(d) => std::time::Duration::try_from(d)
                .ok()
                .filter(|d| !d.is_zero()),
            // `Refuse` needs a lockout, which no limiter here has.
            Verdict::Allow | Verdict::Refuse { .. } => None,
        }
    }

    /// Writes one event, unless one of the same (kind, surface) was written within
    /// `event_interval`: then it is counted, and the count rides on the next line written. The gate
    /// keys on the surface, not the subject, because a claimed subject is attacker-chosen.
    fn emit(&self, kind: SecurityEventKind, surface: &'static str, subject: &str, detail: &str) {
        let mut detail = detail.to_string();
        {
            let mut gate = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = gate.entry((kind, surface)).or_default();
            let now = std::time::Instant::now();
            if !self.event_interval.is_zero()
                && entry
                    .last_written
                    .is_some_and(|at| now.duration_since(at) < self.event_interval)
            {
                entry.held_back = entry.held_back.saturating_add(1);
                return;
            }
            if entry.held_back > 0 {
                detail = format!("{detail}; {} similar events held back", entry.held_back);
            }
            entry.held_back = 0;
            entry.last_written = Some(now);
        }
        self.sink.record(&SecurityEvent::new(
            Timestamp::now(),
            kind,
            surface,
            subject,
            None,
            &detail,
        ));
    }

    /// Counts one failure against `limiter`'s `key`, and writes a `RateLimited` event only when the
    /// answer is now delayed (an occasional failure is ordinary).
    fn over_budget(
        &self,
        limiter: &FailureLimiter,
        key: &str,
        surface: &'static str,
        subject: &str,
        detail: &str,
    ) -> Option<std::time::Duration> {
        let delay = Security::fail(limiter, key);
        if delay.is_some() {
            self.emit(SecurityEventKind::RateLimited, surface, subject, detail);
        }
        delay
    }
}

/// The owner-only file in the home where a daemon announces its address and instance id. Only the
/// same user can read it, so only that user's clients learn which daemon is real (review I3).
pub const ANNOUNCE_FILE: &str = "synapsed.json";

/// The file in the home where the daemon records security events, one JSON line each.
pub const SECURITY_EVENTS_FILE: &str = "security-events.jsonl";

/// Tuning for the daemon's limiters and its event file. `Default` is what `synapsed` runs with.
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    /// Row 1, global key `bearer`.
    pub bearer: LimiterConfig,
    /// Row 2, keys: the claimed global id, and `claim` as a backstop.
    pub claim: LimiterConfig,
    /// Row 3, global key `health`; counts every challenged request.
    pub health: LimiterConfig,
    /// Rows 4 and 5, key: the session's global id.
    pub misuse: LimiterConfig,
    /// At most one event line per (kind, surface) per interval; later ones are counted and the
    /// count rides on the next line written. Zero writes every event.
    pub event_interval: std::time::Duration,
}

/// A non-locking limiter over a 5-minute window.
fn budget(free_failures: u32, base_ms: i64, max_ms: i64, max_keys: usize) -> LimiterConfig {
    LimiterConfig {
        free_failures,
        window: synapse::time::SignedDuration::from_mins(5),
        base_delay: synapse::time::SignedDuration::from_millis(base_ms),
        max_delay: synapse::time::SignedDuration::from_millis(max_ms),
        lockout_after: u32::MAX,
        lockout: synapse::time::SignedDuration::ZERO,
        max_keys,
    }
}

impl Default for SecurityConfig {
    /// Health's budget is generous because every CLI command proves the daemon first: 300
    /// challenges in 5 minutes are free, and only then do answers slow, by at most 2 s.
    fn default() -> Self {
        SecurityConfig {
            bearer: budget(10, 250, 10_000, 16),
            claim: budget(5, 500, 30_000, 10_000),
            health: budget(300, 10, 2_000, 4),
            misuse: budget(20, 250, 10_000, 10_000),
            event_interval: std::time::Duration::from_secs(1),
        }
    }
}

/// The sender of the daemon's own alert mail. `:` is not valid in a role name, so no role can claim it.
const ALERT_SENDER: &str = "daemon:alerts";

/// How many raised alerts may wait for the delivery task. A full queue is a failed send, recorded
/// as `AlertFailed` and never retried through the same transport.
const ALERT_QUEUE: usize = 256;

/// How often the delivery task asks the policy for digests that are due.
const ALERT_FLUSH_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Hands an alert to the delivery task. It never touches the mailbox itself: the sink can be called
/// while the mailbox lock is held, and `send` must never block or lock.
struct QueueTransport(tokio::sync::mpsc::Sender<Alert>);

impl AlertTransport for QueueTransport {
    fn send(&self, alert: &Alert) -> Result<(), String> {
        self.0
            .try_send(alert.clone())
            .map_err(|_| "the alert queue is full or closed".to_string())
    }
}

/// Alert delivery by mail (ROADMAP row 9): off unless [`Daemon::with_alert_roles`] named a role.
struct AlertDelivery {
    sink: Arc<AlertSink<QueueTransport>>,
    rx: tokio::sync::mpsc::Receiver<Alert>,
    roles: Vec<String>,
    /// Where a failed delivery is recorded: the event file, not the alert sink.
    fallback: Arc<dyn SecuritySink>,
}

/// The mail body for an alert. Every field came from a [`SecurityEvent`], which sanitizes its text,
/// but a reader still treats the body as untrusted like any other.
fn alert_text(alert: &Alert) -> String {
    format!(
        "SECURITY ALERT ({:?}): {:?} on {}, {} event(s). First at {}: subject {}, detail {}",
        alert.reason,
        alert.kind,
        alert.surface,
        alert.count,
        alert.first.at.to_rfc3339(),
        alert.first.subject,
        alert.first.detail
    )
}

/// Queues `alert` for every alert role. A role that has not claimed yet gets it when it does (the
/// operator chose the recipients, so the unknown-recipient rule for senders does not apply). A
/// failure becomes an `AlertFailed` line in the event file.
fn queue_alert(shared: &Shared, roles: &[String], fallback: &Arc<dyn SecuritySink>, alert: &Alert) {
    let body = alert_text(alert).into_bytes();
    let now = Timestamp::now();
    for role in roles {
        let envelope = Envelope {
            message_id: format!("{ALERT_SENDER}/{}", uuid::Uuid::new_v4()),
            to: format!("{role}@{}", shared.account),
            from: format!("{ALERT_SENDER}@{}", shared.account),
            body: body.clone(),
            mode: None,
            fire_and_forget: false,
        };
        let result = match shared.mailbox.lock() {
            Ok(mut mailbox) => mailbox.enqueue(envelope, now).map(|_| ()),
            Err(_) => Err(MailError::Store(StoreError(
                "mailbox lock poisoned".to_string(),
            ))),
        };
        if let Err(error) = result {
            fallback.record(&SecurityEvent::new(
                now,
                SecurityEventKind::AlertFailed,
                "synapsed/alert",
                role,
                None,
                &format!("alert mail not queued: {error}"),
            ));
        }
    }
}

/// The sender of shared-state change notices (see [`synapse::state::Notice`]). Like
/// [`ALERT_SENDER`], not a valid role name, so no role can claim it.
const STATE_SENDER: &str = "daemon:state";
/// Notices handed to the mailbox per pass.
const NOTICE_BATCH: usize = 100;
/// How often derived changes (a fact flipped, a record went stale) are looked for.
const DERIVED_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// How long an undelivered notice (a full queue, say) waits before the next pass.
const NOTICE_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

/// One pass over the undelivered notices: each becomes mail from `daemon:state@<account>` and is
/// then marked delivered. The message id is fixed per (record, revision, party), so a crash between
/// the two steps re-enqueues the same message, which the mailbox drops as a duplicate. A notice that
/// cannot be queued stays, and does not hold up the ones behind it. True if the pass was full and
/// clean, so another may be waiting.
fn deliver_state_notices_once(shared: &Shared) -> bool {
    use synapse::state::StateStore;
    let Ok(notices) = shared.state.pending_notices(NOTICE_BATCH) else {
        return false;
    };
    let mut clean = true;
    let full = notices.len() == NOTICE_BATCH;
    for notice in notices {
        let envelope = Envelope {
            message_id: notice.message_id(),
            to: format!("{}@{}", notice.to, shared.account),
            from: format!("{STATE_SENDER}@{}", shared.account),
            body: notice.body().into_bytes(),
            mode: None,
            fire_and_forget: false,
        };
        let queued = match shared.mailbox.lock() {
            Ok(mut mailbox) => mailbox.enqueue(envelope, Timestamp::now()).is_ok(),
            Err(_) => false,
        };
        if queued && shared.state.notice_delivered(notice.seq).is_ok() {
            continue;
        }
        clean = false;
    }
    clean && full
}

async fn deliver_state_notices(shared: Arc<Shared>) {
    let mut tick = tokio::time::interval(NOTICE_RETRY);
    let mut refreshed = tokio::time::Instant::now();
    loop {
        // What is derived about a record (a fact flipped, it went stale) changes with time and
        // with the checker's reports; look for changes once a minute and after each report.
        if refreshed.elapsed() >= DERIVED_EVERY {
            use synapse::state::StateStore;
            let _ = shared.state.refresh_derived(Timestamp::now());
            refreshed = tokio::time::Instant::now();
        }
        if deliver_state_notices_once(&shared) {
            continue;
        }
        tokio::select! {
            () = shared.state_nudge.notified() => {}
            _ = tick.tick() => {}
        }
    }
}

async fn deliver_alerts(shared: Arc<Shared>, mut delivery: AlertDelivery) {
    let mut tick = tokio::time::interval(ALERT_FLUSH_EVERY);
    loop {
        tokio::select! {
            Some(alert) = delivery.rx.recv() => {
                queue_alert(&shared, &delivery.roles, &delivery.fallback, &alert);
            }
            _ = tick.tick() => delivery.sink.flush(Timestamp::now()),
        }
    }
}

/// An opened daemon, ready to serve.
pub struct Daemon {
    shared: Shared,
    alerts: Option<AlertDelivery>,
}

impl Daemon {
    /// Open the keystore and the store under `cfg.home`. Refuses a non-loopback address, and a
    /// second daemon on the same home (redb's file lock).
    pub fn open(cfg: &DaemonConfig) -> Result<Daemon, DaemonError> {
        Self::open_with(cfg, StoreKind::default())
    }

    /// As [`Daemon::open`], serving the mailbox from what [`select_store`] chose.
    pub fn open_selected(cfg: &DaemonConfig, selection: &Selection) -> Result<Daemon, DaemonError> {
        match selection {
            Selection::Kind(kind) => Self::open_with(cfg, *kind),
            #[cfg(feature = "sqlite-store")]
            Selection::Named(choice) => Self::open_named(cfg, choice),
        }
    }

    /// As [`Daemon::open`], serving the mailbox from `kind`.
    pub fn open_with(cfg: &DaemonConfig, kind: StoreKind) -> Result<Daemon, DaemonError> {
        Self::open_store(cfg, || {
            let path = cfg.home.join(kind.file_name());
            Ok(match kind {
                StoreKind::Redb => {
                    DaemonStore::Redb(RedbStore::open(&path).map_err(DaemonError::Store)?)
                }
                #[cfg(feature = "sqlite-store")]
                StoreKind::Sqlite => {
                    migration::prepare(&cfg.home)?;
                    DaemonStore::Sqlite(
                        synapse_mailbox_persistant::SqliteMailStore::open(&path)
                            .map_err(DaemonError::Store)?,
                    )
                }
            })
        })
    }

    /// As [`Daemon::open`], serving the mailbox from the PersistAnt provider the operator recorded
    /// (`synapsectl storage use`). PersistAnt checks the provider against the mailbox's needs again
    /// at open, with every call bounded; an id that no longer meets them stops the start.
    #[cfg(feature = "sqlite-store")]
    pub fn open_named(
        cfg: &DaemonConfig,
        choice: &synapse_mailbox_persistant::needs::StoreChoice,
    ) -> Result<Daemon, DaemonError> {
        Self::open_store(cfg, || {
            synapse_mailbox_persistant::needs::RegistryMailStore::open_choice(
                choice,
                &cfg.home,
                &synapse::mailbox::MailboxNeeds::MAILBOX,
                std::time::Duration::from_secs(30),
            )
            .map(DaemonStore::Named)
            .map_err(DaemonError::Store)
        })
    }

    fn open_store(
        cfg: &DaemonConfig,
        open: impl FnOnce() -> Result<DaemonStore, DaemonError>,
    ) -> Result<Daemon, DaemonError> {
        if !cfg.addr.ip().is_loopback() {
            return Err(DaemonError::NotLoopback);
        }
        let keystore = Keystore::open(&cfg.home).map_err(DaemonError::Keystore)?;
        let store = open()?;
        let sink = FileSink::open(
            cfg.home.join(SECURITY_EVENTS_FILE),
            SECURITY_EVENTS_MAX_BYTES,
        )
        .map_err(|e| DaemonError::Security(e.to_string()))?;
        let started_at = Timestamp::now();
        let mut mailbox =
            Mailbox::open(store, MailConfig::default(), started_at).map_err(DaemonError::Mail)?;
        // The daemon's own notices are delivered once (a stale `[UNACKED]` must not come back).
        mailbox
            .set_single_delivery_sender(format!("{NOTICE_SENDER}@{}", keystore.account().account));
        let instance = random_bytes::<16>().ok_or(DaemonError::NoRandomness)?;
        let instance_id = hex(&instance);
        let summary = keystore.account();
        let loaded = load_stats(&cfg.home, started_at);
        // Slice A1: the roles in the table at the first start with this file are the ones that get
        // the one-time `legacy` grants; every role first claimed later starts with none.
        let existing: Vec<String> = mailbox.roles_snapshot().roles.keys().cloned().collect();
        let access =
            access::Access::open(&cfg.home, &existing, started_at).map_err(DaemonError::Access)?;
        Ok(Daemon {
            alerts: None,
            shared: Shared {
                mailbox: Mutex::new(mailbox),
                state: synapse::state::StateEngine::new(
                    synapse::state::RedbBackend::open(&cfg.home.join(STATE_FILE))
                        .map_err(|e| DaemonError::Store(StoreError(e.to_string())))?,
                ),
                state_nudge: tokio::sync::Notify::new(),
                write_nonces: Mutex::new(HashMap::new()),
                sessions: Mutex::new(HashMap::new()),
                presence: Mutex::new(HashMap::new()),
                stats: Mutex::new(loaded.0),
                stats_since: loaded.1,
                stats_dirty: std::sync::atomic::AtomicBool::new(false),
                account: summary.account,
                default_peers: Vec::new(),
                account_key_id: summary.key_id,
                account_key: keystore.account_public_key(),
                revocation_cache: Mutex::new(None),
                instance_id,
                proof_key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &instance),
                home: cfg.home.clone(),
                latency: Mutex::new(synapsed_client::timeout::Estimator::new()),
                started_at,
                sweep_every: cfg.sweep_every,
                redelivery_check: REDELIVERY_CHECK,
                security: Security::new(SecurityConfig::default(), Arc::new(sink)),
                fetch_log: FetchLog::Off,
                pause: sleep_pause(),
                stop: tokio::sync::Notify::new(),
                launcher: LauncherConfig::default(),
                launch_senders: LaunchSenders::default(),
                launches: Mutex::new(launch::Table::new(started_at)),
                access,
                online_window: ONLINE_WINDOW,
                room_limits: RoomLimits::default(),
                room_rate: Mutex::new(HashMap::new()),
                room_unacked: Mutex::new(BTreeMap::new()),
                room_posts: Mutex::new(room_outcome::Tracker::default()),
                room_outcome_timeout: synapse::time::SignedDuration::from_mins(10),
                role_ttl: synapse::time::SignedDuration::from_hours(24 * DEFAULT_ROLE_TTL_DAYS),
                stall_after: synapse::time::SignedDuration::from_mins(15),
                stall_realert: synapse::time::SignedDuration::from_hours(6),
                stall_digest_roles: Vec::new(),
                stalled_at: Mutex::new(HashMap::new()),
                session_ttl: synapse::time::SignedDuration::from_hours(DEFAULT_SESSION_TTL_HOURS),
            },
        })
    }

    /// Replaces the default tuning. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_security(mut self, config: SecurityConfig) -> Daemon {
        let sink = self.shared.security.sink.clone();
        self.shared.security = Security::new(config, sink);
        self
    }

    /// Delivers security alerts as mail to these roles on this account (ROADMAP row 9): what the alert
    /// policy raises (a threshold crossed, a digest due) is queued from `daemon:alerts@<account>`,
    /// and a role that has not claimed yet receives it when it does. An empty list changes nothing,
    /// which is the default. This is an internal transport only; which external channel carries
    /// alerts to a person is board 131's. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_alert_roles(mut self, roles: Vec<String>) -> Daemon {
        if roles.is_empty() {
            return self;
        }
        self.shared.stall_digest_roles = roles.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(ALERT_QUEUE);
        let fallback = self.shared.security.sink.clone();
        let sink = Arc::new(AlertSink::new(
            AlertPolicy::new(AlertConfig::default()),
            QueueTransport(tx),
            fallback.clone(),
        ));
        self.shared.security.sink = Arc::new(FanoutSink(vec![fallback.clone(), sink.clone()]));
        self.alerts = Some(AlertDelivery {
            sink,
            rx,
            roles,
            fallback,
        });
        self
    }

    /// Roles a new lane gets see+send with, both ways, at its first claim (the operator's
    /// `access.default_peers`; the ruling is the PM role only). Roles that already claimed are not
    /// touched. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_default_peers(mut self, peers: Vec<String>) -> Daemon {
        self.shared.default_peers = peers;
        self
    }

    /// Replaces how an owed failure delay is waited out (default: `tokio::time::sleep`). Call after
    /// `open`, before `serve`.
    #[must_use]
    pub fn with_pause(mut self, pause: Pause) -> Daemon {
        self.shared.pause = pause;
        self
    }

    /// Sets who may read launch signals (`GET /v1/waiting`) and the launch timing. The default has
    /// no launcher roles, which leaves the three launch routes answering 403. Call after `open`,
    /// before `serve`.
    #[must_use]
    pub fn with_launcher(mut self, launcher: LauncherConfig) -> Daemon {
        self.shared.launcher = launcher;
        self
    }

    /// Sets which senders' mail may raise a launch signal: each entry is `role` (this account) or
    /// `role@account`. Empty, the default, raises none. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_launch_senders(self, senders: Vec<String>) -> Daemon {
        self.shared.launch_senders.set(senders);
        self
    }

    /// Sets who may raise a launch signal: `List` (the default) or `Any` (every authenticated
    /// sender). Call after `open`, before `serve`.
    #[must_use]
    pub fn with_launch_senders_mode(self, mode: SendersMode) -> Daemon {
        self.shared.launch_senders.set_mode(mode);
        self
    }

    /// A handle on the sender allowlist, so a caller can change it while the daemon runs; the next
    /// `GET /v1/waiting` poll sees the change.
    #[must_use]
    pub fn launch_senders(&self) -> LaunchSenders {
        self.shared.launch_senders.clone()
    }

    /// Sets how long a session may go unused before it expires (default 24 hours). Tests use a short
    /// one; `with_session_ttl_hours` is the configured form. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_session_ttl(mut self, ttl: synapse::time::SignedDuration) -> Daemon {
        self.shared.session_ttl = ttl;
        self
    }

    /// [`Daemon::with_session_ttl`] in whole hours (at least 1). Call after `open`, before `serve`.
    #[must_use]
    pub fn with_session_ttl_hours(self, hours: u32) -> Daemon {
        self.with_session_ttl(synapse::time::SignedDuration::from_hours(i64::from(
            hours.max(1),
        )))
    }

    /// How long an unread message may sit in a queue before it is set aside as expired and its
    /// sender told (`[EXPIRED]`); none by default. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_queue_ttl(mut self, ttl: Option<synapse::time::SignedDuration>) -> Daemon {
        self.shared
            .mailbox
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_ttl(ttl);
        self
    }

    /// Sets the redelivery back-off: how long an unacked message stays hidden after each delivery.
    /// The count of gaps is also how many deliveries it gets before it is set aside as dead and its
    /// sender is told; empty turns the back-off off. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_redelivery_gaps(mut self, gaps: Vec<synapse::time::SignedDuration>) -> Daemon {
        self.shared
            .mailbox
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_redelivery_gaps(
                gaps.into_iter()
                    .map(|gap| {
                        gap.min(synapse::time::SignedDuration::from_hours(
                            24 * i64::from(MAX_DAYS),
                        ))
                    })
                    .collect(),
            );
        self
    }

    /// Turns the per-lease debug line on or off (default off; `synapsed` turns it on with
    /// `SYNAPSE_FETCH_LOG=1`). Call after `open`, before `serve`.
    #[must_use]
    pub fn with_fetch_log(mut self, log: FetchLog) -> Daemon {
        self.shared.fetch_log = log;
        self
    }

    /// How often exhausted messages are looked for and their senders told (default 30 s). Call after
    /// `open`, before `serve`.
    #[must_use]
    pub fn with_redelivery_check(mut self, every: std::time::Duration) -> Daemon {
        self.shared.redelivery_check = every;
        self
    }

    /// Sets how long mail may wait for an offline role before its senders and the alert roles are
    /// told with one `[STALLED]` notice (default 15 minutes), and how long before a role that stays
    /// stalled is announced again (default 6 hours). Call after `open`, before `serve`.
    #[must_use]
    pub fn with_stall(
        mut self,
        after: std::time::Duration,
        realert: std::time::Duration,
    ) -> Daemon {
        self.shared.stall_after =
            synapse::time::SignedDuration::try_from(after).unwrap_or(self.shared.stall_after);
        self.shared.stall_realert =
            synapse::time::SignedDuration::try_from(realert).unwrap_or(self.shared.stall_realert);
        self
    }

    /// Sets how many days idle retires a role (default 30, at least 1). Call after `open`, before
    /// `serve`.
    #[must_use]
    pub fn with_role_ttl_days(mut self, days: u32) -> Daemon {
        self.shared.role_ttl =
            synapse::time::SignedDuration::from_hours(24 * i64::from(days.clamp(1, MAX_DAYS)));
        self
    }

    /// Replaces how recently a role must have been heard from to count as online (default 90 s).
    /// Tests shorten it; production keeps the default. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_online_window(mut self, window: synapse::time::SignedDuration) -> Daemon {
        self.shared.online_window = window;
        self
    }

    /// Replaces the size and rate ceilings for room posts. Tests shrink them; production keeps
    /// the defaults. Call after `open`, before `serve`.
    #[must_use]
    pub fn with_room_limits(mut self, limits: RoomLimits) -> Daemon {
        self.shared.room_limits = limits;
        self
    }

    /// How long a `room_any` / `room_all` post waits for its acks before its sender is told it
    /// timed out (default 10 minutes). Call after `open`, before `serve`.
    #[must_use]
    pub fn with_room_outcome_timeout(mut self, wait: synapse::time::SignedDuration) -> Daemon {
        self.shared.room_outcome_timeout = wait;
        self
    }

    /// When the daemon opened its role table. Claims must be signed after this (M3), so clients
    /// read it from `/v1/health`.
    #[must_use]
    pub fn started_at(&self) -> Timestamp {
        self.shared.started_at
    }

    /// Serve on `listener` until `shutdown` resolves.
    pub async fn serve(
        self,
        listener: tokio::net::TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let bound = listener.local_addr()?;
        if !bound.ip().is_loopback() {
            // Review M2: whatever the config said, never serve off loopback.
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "synapsed serves on loopback addresses only",
            ));
        }
        let alerts = self.alerts;
        let shared = Arc::new(self.shared);
        let pause = shared.pause.clone();
        let stop_shared = shared.clone();
        let shutdown = async move {
            tokio::select! {
                () = shutdown => {}
                () = stop_shared.stop.notified() => {}
            }
        };
        write_announce(&shared.home, bound, &shared.instance_id)?;
        // Removed however `serve` ends: shutdown, error or unwind (#74). A kill runs no code, which
        // is why clients rely on the health proof, not on the file's absence.
        let _announced = Announced {
            home: shared.home.clone(),
            instance_id: shared.instance_id.clone(),
        };
        let sweeper = {
            let shared = shared.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(shared.sweep_every);
                tick.tick().await; // the first tick is immediate
                loop {
                    tick.tick().await;
                    let now = Timestamp::now();
                    // Presence lives in memory; copy what the table needs out before taking the
                    // mailbox lock, so the two locks are never held together.
                    let seen: Vec<(String, Timestamp)> = shared
                        .presence
                        .lock()
                        .map(|p| p.iter().map(|(id, p)| (id.clone(), p.last_seen)).collect())
                        .unwrap_or_default();
                    if let Ok(mut mb) = shared.mailbox.lock() {
                        let _ = mb.sweep(now);
                        match mb.maintain_roles(&seen, now, shared.role_ttl) {
                            Ok(retired) => {
                                for role in retired {
                                    eprintln!(
                                        "synapsed: retired {role}: idle for more than {} days",
                                        shared.role_ttl.as_hours() / 24
                                    );
                                }
                            }
                            Err(e) => eprintln!("synapsed: role liveness not written: {e}"),
                        }
                    }
                    stall_sweep(&shared, now);
                }
            })
        };
        let alert_task =
            alerts.map(|delivery| tokio::spawn(deliver_alerts(shared.clone(), delivery)));
        let notice_task = tokio::spawn(deliver_state_notices(shared.clone()));
        let redelivery_task = {
            let shared = shared.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(shared.redelivery_check);
                loop {
                    tick.tick().await;
                    report_exhausted(&shared);
                }
            })
        };
        let stats_task = {
            let shared = shared.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(STATS_FLUSH);
                loop {
                    tick.tick().await;
                    flush_stats(&shared);
                }
            })
        };
        let latency_task = {
            let shared = shared.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(LATENCY_PUBLISH);
                loop {
                    tick.tick().await;
                    publish_latency(&shared);
                }
            })
        };
        let measured = shared.clone();
        let app = Router::new()
            .route(
                "/v1/health",
                get(move |state: State<Arc<Shared>>, uri: Uri| health(state, bound, uri)),
            )
            .route("/v1/claim", post(claim))
            .route("/v1/send", post(send))
            .route("/v1/fetch", post(fetch))
            .route("/v1/ack", post(ack))
            .route("/v1/nack", post(nack))
            .route("/v1/dead", get(dead))
            .route("/v1/requeue", post(requeue))
            .route("/v1/heartbeat", post(heartbeat))
            .route("/v1/list", get(list))
            .route("/v1/stats", get(stats))
            .route("/v1/waiting", get(waiting))
            .route("/v1/launch-result", post(launch_result))
            .route("/v1/launch-clear", post(launch_clear))
            .route("/v1/daemon/shutdown", post(daemon_shutdown))
            .route("/v1/roles/retire", post(role_retire))
            .route("/v1/roles/revive", post(role_revive))
            .route("/v1/rooms", get(rooms_list))
            .route("/v1/rooms/create", post(room_create))
            .route("/v1/rooms/delete", post(room_delete))
            .route("/v1/rooms/policy", post(room_policy))
            .route("/v1/rooms/invite", post(room_invite))
            .route("/v1/rooms/join", post(room_join))
            .route("/v1/rooms/leave", post(room_leave))
            .route("/v1/rooms/remove", post(room_remove))
            .route("/v1/rooms/ban", post(room_ban))
            .route("/v1/rooms/members", get(room_members))
            .route("/v1/access/grant", post(grant_create))
            .route("/v1/access/revoke", post(grant_revoke))
            .route("/v1/access/grants", get(grants_list))
            .route("/v1/state/create", post(state_api::create))
            .route("/v1/state/get", get(state_api::get))
            .route("/v1/state/list", get(state_api::list))
            .route("/v1/state/patch", post(state_api::patch))
            .route("/v1/state/history", get(state_api::history))
            .route("/v1/state/facts", post(state_api::facts))
            .route("/v1/state/wanted", get(state_api::wanted))
            // Inside `host_guard`, so a 421 is neither counted nor delayed.
            .layer(middleware::from_fn(move |req: Request, next: Next| {
                delay_failures(pause.clone(), req, next)
            }))
            .layer(middleware::from_fn(move |req: Request, next: Next| {
                measure_latency(measured.clone(), req, next)
            }))
            .layer(middleware::from_fn(move |req: Request, next: Next| {
                host_guard(bound, req, next)
            }))
            .with_state(shared.clone());
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await;
        sweeper.abort();
        notice_task.abort();
        redelivery_task.abort();
        stats_task.abort();
        latency_task.abort();
        flush_stats(&shared);
        if let Some(task) = alert_task {
            task.abort();
        }
        result
    }
}

/// Time each request's handling into the running average. A long poll (`wait` in the query) takes as long
/// as it was asked to and says nothing about load, so it is not counted.
async fn measure_latency(shared: Arc<Shared>, req: Request, next: Next) -> Response {
    let long_poll = req.uri().query().is_some_and(|q| q.contains("wait"));
    let started = std::time::Instant::now();
    let response = next.run(req).await;
    if !long_poll && let Ok(mut latency) = shared.latency.lock() {
        latency.sample(started.elapsed());
    }
    response
}

/// Write `<home>/synapsed-latency.json` (smoothed and deviation, in ms, and when) atomically and owner-only,
/// for a short-lived client to start its timeout from. Advisory: a client clamps whatever it reads.
fn publish_latency(shared: &Shared) {
    let Ok(latency) = shared.latency.lock().map(|l| *l) else {
        return;
    };
    let Some(smoothed) = latency.smoothed() else {
        return;
    };
    let body = json!({
        "smoothed_ms": u64::try_from(smoothed.as_millis()).unwrap_or(u64::MAX),
        "deviation_ms": u64::try_from(latency.deviation().as_millis()).unwrap_or(u64::MAX),
        "at": Timestamp::now().to_rfc3339(),
    })
    .to_string();
    let temp = shared
        .home
        .join(format!(".tmp-latency-{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = (|| {
        use std::io::Write;
        options.open(&temp)?.write_all(body.as_bytes())?;
        std::fs::rename(&temp, shared.home.join(synapsed_client::LATENCY_FILE))
    })();
    if let Err(e) = written {
        eprintln!(
            "synapsed: {} not written: {e}",
            synapsed_client::LATENCY_FILE
        );
    }
}

/// DNS-rebinding and drive-by protection: exactly one `Host`, naming the address we are bound to
/// (or `localhost` on its port). Duplicate Host headers are refused outright (review M3).
async fn host_guard(bound: SocketAddr, req: Request, next: Next) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (Some(only), None) => only.to_str().unwrap_or(""),
        _ => "",
    };
    let port = bound.port();
    let ours = host == bound.to_string() || host == format!("localhost:{port}");
    if !ours {
        return ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "wrong_host",
            "unknown host",
        )
        .into_response();
    }
    next.run(req).await
}

/// A response extension: how long [`delay_failures`] holds the answer back before sending it.
#[derive(Clone, Copy)]
struct FailureDelay(std::time::Duration);

/// Holds a response that carries a [`FailureDelay`] back before it is sent. The request has already
/// been evaluated at full speed, so only the answer is late. This is the only `sleep` in the daemon.
async fn delay_failures(pause: Pause, req: Request, next: Next) -> Response {
    let response = next.run(req).await;
    if let Some(FailureDelay(delay)) = response.extensions().get::<FailureDelay>().copied() {
        pause(delay).await;
    }
    response
}

/// Marks `response` to be sent late, if a delay is owed.
fn delayed(mut response: Response, delay: Option<std::time::Duration>) -> Response {
    if let Some(delay) = delay {
        response.extensions_mut().insert(FailureDelay(delay));
    }
    response
}

struct ApiError {
    status: StatusCode,
    body: Value,
    delay: Option<std::time::Duration>,
}

impl ApiError {
    fn new(status: StatusCode, kind: &str, message: impl fmt::Display) -> Self {
        ApiError {
            status,
            body: json!({"error": kind, "message": message.to_string()}),
            delay: None,
        }
    }

    /// Answer this error `delay` late.
    fn after(mut self, delay: Option<std::time::Duration>) -> Self {
        self.delay = delay;
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let delay = self.delay;
        delayed((self.status, axum::Json(self.body)).into_response(), delay)
    }
}

impl From<MailError> for ApiError {
    fn from(e: MailError) -> Self {
        match &e {
            MailError::Superseded(s) => ApiError {
                status: StatusCode::CONFLICT,
                body: json!({"error": "superseded", "current": s.current, "message": e.to_string()}),
                delay: None,
            },
            MailError::MailboxFull => {
                ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "mailbox_full", e)
            }
            MailError::Malformed => ApiError::new(StatusCode::BAD_REQUEST, "malformed", e),
            MailError::LeaseOutOfRange => {
                ApiError::new(StatusCode::BAD_REQUEST, "lease_out_of_range", e)
            }
            MailError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "not_found", e),
            MailError::NotYourLease => ApiError::new(StatusCode::FORBIDDEN, "not_your_lease", e),
            MailError::Claim(c) => ApiError::new(StatusCode::FORBIDDEN, "claim_refused", c),
            MailError::Room(r) => match r {
                synapse::rooms::RoomError::BadName => {
                    ApiError::new(StatusCode::BAD_REQUEST, "malformed", e)
                }
                synapse::rooms::RoomError::NameTaken => {
                    ApiError::new(StatusCode::CONFLICT, "name_taken", e)
                }
                synapse::rooms::RoomError::RoomCap => {
                    ApiError::new(StatusCode::TOO_MANY_REQUESTS, "room_cap", e)
                }
                synapse::rooms::RoomError::Unknown => {
                    ApiError::new(StatusCode::NOT_FOUND, "unknown_room", e)
                }
                synapse::rooms::RoomError::NotModerator => {
                    ApiError::new(StatusCode::FORBIDDEN, "not_moderator", e)
                }
                synapse::rooms::RoomError::JoinRefused => {
                    ApiError::new(StatusCode::FORBIDDEN, "join_refused", e)
                }
                synapse::rooms::RoomError::RoomFull => {
                    ApiError::new(StatusCode::TOO_MANY_REQUESTS, "room_full", e)
                }
                synapse::rooms::RoomError::NotMember => {
                    ApiError::new(StatusCode::FORBIDDEN, "not_a_member", e)
                }
            },
            MailError::InvalidState(_)
            | MailError::Store(_)
            | MailError::Poisoned
            | MailError::DurabilityTooWeak { .. } => {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable", e)
            }
        }
    }
}

fn malformed(what: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "malformed", what)
}

fn locked<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, ApiError> {
    m.lock().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "lock poisoned",
        )
    })
}

/// A JSON body: `application/json` only (415 otherwise), unknown fields refused (400).
fn parse<T: DeserializeOwned>(headers: &HeaderMap, body: &Bytes) -> Result<T, ApiError> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        });
    if !json {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "bodies must be application/json",
        ));
    }
    serde_json::from_slice(body).map_err(|e| malformed(&format!("invalid body: {e}")))
}

fn token_hash(token: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, token);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_bytes<const N: usize>() -> Option<[u8; N]> {
    use ring::rand::SecureRandom;
    let mut out = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut out).ok()?;
    Some(out)
}

/// Write `<home>/synapsed.json` (address and instance id) atomically and owner-only: a temp file
/// created `0600` on Unix (on Windows it inherits the user-profile ACL of the home), then renamed.
fn write_announce(
    home: &std::path::Path,
    bound: SocketAddr,
    instance_id: &str,
) -> std::io::Result<()> {
    let body = json!({
        "addr": bound.to_string(),
        "instance_id": instance_id,
        "pid": std::process::id(),
    })
    .to_string();
    let temp = home.join(format!(".tmp-synapsed-{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    {
        use std::io::Write;
        let mut file = options.open(&temp)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&temp, home.join(ANNOUNCE_FILE))
}

/// The announce file's owner: removes it when dropped, but only while it still names this daemon
/// instance, so a newer daemon's announcement is never deleted.
struct Announced {
    home: PathBuf,
    instance_id: String,
}

impl Drop for Announced {
    fn drop(&mut self) {
        let path = self.home.join(ANNOUNCE_FILE);
        let ours = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .is_some_and(|v| v["instance_id"] == self.instance_id.as_str());
        if ours {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// What the health proof signs (#74): a domain tag, the address this daemon is bound to, and the
/// client's challenge. The address makes a relayed proof useless: a squatter on a stale port that
/// forwards the challenge to a live daemon elsewhere gets back a MAC over the wrong address.
/// `synapsectl` builds the same bytes; its tests run against this daemon, so the two must agree.
#[must_use]
pub fn health_proof_message(bound: SocketAddr, challenge: &[u8; 16]) -> Vec<u8> {
    let mut msg = format!("synapsed-health-v1\n{bound}\n").into_bytes();
    msg.extend_from_slice(challenge);
    msg
}

/// Strict lowercase-or-uppercase hex only: `u8::from_str_radix` alone would also accept `+a`,
/// giving tokens and nonces alternative encodings (review M8).
fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(N);
    for chunk in s.as_bytes().chunks(2) {
        out.push(u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?);
    }
    out.try_into().ok()
}

/// The caller's session: Bearer token, looked up by its hash, then checked against the role's
/// current epoch. Every authenticated call also counts as presence.
/// The caller as the access rules see it. TEMPORARY: a session holding `role-admin` counts as the
/// account holder, because nothing else marks one yet. Remove when grants carry that authority
/// (docs/ACCESS_CONTROL_DESIGN.md 3.3, slice A2).
fn principal_of(session: &Session) -> access::Principal<'_> {
    access::Principal {
        id: &session.global_id,
        account_holder: session
            .permissions
            .contains(&synapse::certificate::Permission::RoleAdmin),
    }
}

/// The account holder's revocations: re-read when `revocations/` changes, otherwise reused.
fn revocations(shared: &Shared) -> Result<Arc<synapse::keystore::AccountRevocations>, ()> {
    let mtime = std::fs::metadata(shared.home.join("revocations"))
        .and_then(|m| m.modified())
        .ok();
    let mut cache = shared.revocation_cache.lock().map_err(|_| ())?;
    if let Some((seen, list)) = cache.as_ref()
        && *seen == mtime
        && mtime.is_none_or(|m| m.elapsed().is_ok_and(|age| age > REVOCATION_CACHE_SETTLE))
    {
        return Ok(list.clone());
    }
    let list = Arc::new(
        synapse::keystore::load_revocations(&shared.home, &shared.account_key).map_err(|_| ())?,
    );
    *cache = Some((mtime, list.clone()));
    Ok(list)
}

fn authed(shared: &Shared, headers: &HeaderMap) -> Result<Session, ApiError> {
    // Row 1: every 401 is counted and recorded before it is sent. A 409 `superseded` is not.
    let unauthorized = || {
        let delay = Security::fail(&shared.security.bearer, "bearer");
        shared.security.emit(
            SecurityEventKind::AuthFailure,
            "synapsed/bearer",
            "bearer",
            "unauthorized",
        );
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "a valid session is required",
        )
        .after(delay)
    };
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(unhex::<32>)
        .ok_or_else(unauthorized)?;
    let hash = token_hash(&token);
    let session = locked(&shared.sessions)?
        .get(&hash)
        .cloned()
        .ok_or_else(unauthorized)?;
    // Superseded outranks expired: a holder that lost the role must be told so (409), not invited
    // to claim it back. Only a current-epoch session can be merely expired.
    locked(&shared.mailbox)?.check(&session.global_id, session.epoch)?;
    let now = Timestamp::now();
    if now - session.last_used > shared.session_ttl {
        // Not counted as a bearer failure and not an event: an idle session is not an attack.
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "session_expired",
            "this session was idle longer than the session ttl: claim the role again",
        ));
    }
    // A revoked certificate ends the session it opened (ROADMAP row 67). An unreadable list refuses
    // the call, never passes it.
    let revoked = revocations(shared).map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "revocations_unavailable",
            "the revocation list could not be read, so the call was refused",
        )
    })?;
    if session
        .serials
        .iter()
        .any(|s| revoked.is_revoked(&shared.account_key_id, s))
    {
        locked(&shared.sessions)?.remove(&hash);
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "certificate_revoked",
            "this role's certificate was revoked: it cannot claim or call again",
        ));
    }
    if let Some(live) = locked(&shared.sessions)?.get_mut(&hash) {
        live.last_used = now;
    }
    let mut presence = locked(&shared.presence)?;
    let entry = presence
        .entry(session.global_id.clone())
        .or_insert(Presence {
            last_seen: now,
            summary: None,
            cwd: None,
            repo: None,
        });
    entry.last_seen = now;
    Ok(session)
}

/// Liveness, and with `?challenge=<32 hex>` proof that this daemon holds the announced instance id:
/// `proof` = HMAC-SHA256(instance id, [`health_proof_message`]). Any other query is malformed.
async fn health(
    State(shared): State<Arc<Shared>>,
    bound: SocketAddr,
    uri: Uri,
) -> Result<Response, ApiError> {
    // `ok` answers "is a synapsed here"; a non-ok reply reads as a squat to clients, which then start
    // another daemon. The mailbox's own state is a separate field (ROADMAP row 37c).
    let mut reply = json!({
        "ok": true,
        "mailbox": mailbox_state(&shared.mailbox),
        "version": env!("CARGO_PKG_VERSION"),
        "started_at": shared.started_at.to_rfc3339(),
    });
    if let Some(query) = uri.query() {
        let challenge = query
            .strip_prefix("challenge=")
            .and_then(unhex::<16>)
            .ok_or_else(|| malformed("challenge"))?;
        let tag = ring::hmac::sign(&shared.proof_key, &health_proof_message(bound, &challenge));
        reply["proof"] = Value::String(hex(tag.as_ref()));
        // Row 3: a budget, not a failure count. Over it the proof is still sent (a non-ok reply
        // would read as a squat to the client), only later.
        let delay = shared.security.over_budget(
            &shared.security.health,
            "health",
            "synapsed/health",
            "health",
            "challenged health over budget",
        );
        return Ok(delayed(axum::Json(reply).into_response(), delay));
    }
    Ok(axum::Json(reply).into_response())
}

/// The mailbox as `/v1/health` reports it: `ok`; `poisoned` (a failed write left memory and store
/// disagreeing, every call refuses until a restart); `unavailable` (the lock itself is poisoned);
/// `busy` (a handler holds it right now). Never waits for the lock: a health check that hangs behind
/// a stuck store write would read as a dead daemon.
fn mailbox_state<S: MailStore>(mailbox: &Mutex<Mailbox<S>>) -> &'static str {
    match mailbox.try_lock() {
        Ok(mb) if mb.is_poisoned() => "poisoned",
        Ok(_) => "ok",
        Err(std::sync::TryLockError::WouldBlock) => "busy",
        Err(std::sync::TryLockError::Poisoned(_)) => "unavailable",
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBody {
    #[serde(default)]
    audience: Option<String>,
    chain_pem: String,
    nonce_hex: String,
    signed_at: Timestamp,
    signature_b64: String,
    /// Set by a client claiming because it has no session, not because it was told to: refused
    /// with 409 `role_held` while a live session holds the role (#409).
    #[serde(default)]
    implicit: bool,
}

/// Row 2: a failed claim (400 `malformed` or 403 `claim_refused`; a 415 never read a body) is
/// counted against the claimed global id and against `claim`, and answered after the larger delay.
async fn claim(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let mut claimed = None;
    match claim_inner(&shared, &headers, &body, &mut claimed) {
        Err(error) if is_failed_claim(&error) => {
            let by_id = claimed.as_deref().and_then(|id| {
                let key = format!("id:{}", id.chars().take(256).collect::<String>());
                Security::fail(&shared.security.claim, &key)
            });
            let backstop = Security::fail(&shared.security.claim, "claim");
            let kind = error.body["error"].as_str().unwrap_or("claim").to_string();
            shared.security.emit(
                SecurityEventKind::AuthFailure,
                "synapsed/claim",
                claimed.as_deref().unwrap_or("claim"),
                &kind,
            );
            Err(error.after(by_id.max(backstop)))
        }
        other => other,
    }
}

fn is_failed_claim(error: &ApiError) -> bool {
    matches!(
        (error.status, error.body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("malformed"))
            | (StatusCode::FORBIDDEN, Some("claim_refused"))
    )
}

/// The claim itself. `claimed` is set as soon as the chain parses, so a later failure can be
/// counted against the global id the caller claimed (attacker-supplied: `Security::emit` sanitizes it).
fn claim_inner(
    shared: &Shared,
    headers: &HeaderMap,
    body: &Bytes,
    claimed: &mut Option<String>,
) -> Result<Response, ApiError> {
    let body: ClaimBody = parse(headers, body)?;
    let chain = chain_from_pem(&body.chain_pem).map_err(|_| malformed("chain_pem"))?;
    *claimed = chain.first().map(|cert| cert.subject_global_id.clone());
    let req = ClaimRequest {
        chain,
        nonce: unhex::<16>(&body.nonce_hex).ok_or_else(|| malformed("nonce_hex"))?,
        signed_at: body.signed_at,
        signature: B64
            .decode(&body.signature_b64)
            .map_err(|_| malformed("signature_b64"))?,
        audience: body.audience,
    };
    // Review I3: the claim must be signed for THIS daemon instance. Checked before the claim is
    // verified, so a claim for another audience never consumes its nonce here.
    if req.audience.as_deref() != Some(shared.instance_id.as_str()) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "claim_refused",
            "the claim is not addressed to this daemon",
        ));
    }
    let (key_id, key) = (shared.account_key_id.clone(), shared.account_key);
    let lookup = move |kid: &str| (kid == key_id).then_some(key);
    // The account holder's signed revocations (`synapse id revoke`), read on every claim so a new one
    // takes effect without a restart. An unreadable list refuses the claim: never "no revocations".
    let revoked = synapse::keystore::load_revocations(&shared.home, &key).map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "revocations_unavailable",
            "the revocation list could not be read, so the claim was refused",
        )
    })?;
    // Held from the check to the insert below, so two first claims cannot both find the role free.
    // Nothing else holds this lock while taking another.
    let mut sessions = locked(&shared.sessions)?;
    if body.implicit {
        // Proven first: only the role's own key learns whether it is held.
        let now = Timestamp::now();
        let id = Roles::claimant(&req, &lookup, &revoked, now).map_err(MailError::Claim)?;
        let mailbox = locked(&shared.mailbox)?;
        let held = sessions.values().any(|s| {
            s.global_id == id
                && now - s.last_used <= shared.session_ttl
                && mailbox.check(&id, s.epoch).is_ok()
        });
        if held {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "role_held",
                "another session holds this role: run `synapse claim` to take it over",
            ));
        }
    }
    let grant = locked(&shared.mailbox)?.claim(&req, &lookup, &revoked, Timestamp::now())?;

    // Board 388: a sub-agent first claimed with a parent in its chain is visible to that parent and
    // the account holder only. The leaf's direct issuer is chain[1]; a chain of one was issued by
    // the account key itself (provisioned directly) and has no creator. Not recorded on a failed
    // write: no creator means no extra visibility, so this fails closed.
    if grant.superseded.is_none()
        && req.chain.len() >= 2
        && let Err(e) = shared
            .access
            .record_creator(&grant.global_id, &req.chain[1].subject_global_id)
    {
        eprintln!("synapsed: creator of {} not recorded: {e}", grant.global_id);
    }

    // A role's very first claim (epoch 1) writes its default rights; a later claim never does, so an
    // account holder's revoke of one sticks. Not written on failure: the lane is deny-all, as before.
    if grant.epoch == 1 {
        let now = Timestamp::now();
        for peer in &shared.default_peers {
            let peer = format!("{peer}@{}", shared.account);
            if let Err(e) = shared.access.add_default_pair(&grant.global_id, &peer, now) {
                // No role or account name in the line: both are caller-supplied text.
                eprintln!("synapsed: a new lane's default rights were not written: {e}");
            }
        }
    }

    let token = random_bytes::<32>().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "no randomness",
        )
    })?;
    {
        // Superseded sessions are kept so their calls answer 409 `superseded` (telling the old
        // holder what happened) rather than 401, but only the most recent few per role.
        let floor = grant.epoch.saturating_sub(KEEP_SUPERSEDED);
        sessions.retain(|_, s| s.global_id != grant.global_id || s.epoch > floor);
        sessions.insert(
            token_hash(&token),
            Session {
                global_id: grant.global_id.clone(),
                epoch: grant.epoch,
                permissions: req
                    .chain
                    .first()
                    .map(|c| c.permissions.clone())
                    .unwrap_or_default(),
                signing_key: req
                    .chain
                    .first()
                    .map(|c| c.subject_signing_key)
                    .unwrap_or_default(),
                serials: req.chain.iter().map(|c| c.serial).collect(),
                last_used: Timestamp::now(),
            },
        );
    }
    Ok(axum::Json(json!({
        "global_id": grant.global_id,
        "epoch": grant.epoch,
        "session": hex(&token),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendBody {
    to: String,
    #[serde(default)]
    message_id: Option<String>,
    body_b64: String,
    /// How the body is written: `L0` (prose) or `L1:message-formats/1`. Absent keeps today's
    /// behaviour (the soft lint); see `synapse::message_format::Mode`.
    #[serde(default)]
    mode: Option<String>,
    /// Delivery mode (docs/MESSAGING_SEMANTICS_DESIGN.md section 3): `reliable` (the default) or
    /// `fire_and_forget`. Anything else is refused, never ignored.
    #[serde(default)]
    delivery: Option<DeliveryRequest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryRequest {
    #[serde(default)]
    mode: Option<String>,
}

async fn send(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let body: SendBody = parse(&headers, &body)?;
    // Review I1: ids are scoped by the verified sender, so no role can take another's id first.
    // A client id stays useful for its own idempotent resends.
    let client_id = match body.message_id {
        Some(id) => {
            if id.is_empty()
                || id.len() > MAX_CLIENT_ID
                || id.contains('/')
                // `#` marks a room copy's id (`<sender>/<id>#<room>`): a direct message cannot
                // claim to come from a room.
                || id.contains('#')
                || id.chars().any(char::is_control)
            {
                return Err(malformed("message_id"));
            }
            id
        }
        None => uuid::Uuid::new_v4().to_string(),
    };
    let message_id = format!("{}/{client_id}", session.global_id);
    let body_bytes = B64
        .decode(&body.body_b64)
        .map_err(|_| malformed("body_b64"))?;
    // A declared L1 body is decoded strictly and refused when it is not that format; a declared L0
    // body is prose and is not linted; with no mode the soft lint runs as before.
    let lint = match body
        .mode
        .as_deref()
        .map(synapse::message_format::Mode::parse)
    {
        None => format_lint::warning(&body_bytes),
        Some(Err(e)) => return Err(malformed(&e.to_string())),
        Some(Ok(synapse::message_format::Mode::L0)) => None,
        Some(Ok(synapse::message_format::Mode::L1MessageFormats1)) => {
            let text = std::str::from_utf8(&body_bytes)
                .map_err(|_| malformed("mode L1:message-formats/1 needs a UTF-8 text body"))?;
            if let Err(e) = synapse::message_format::decode(text) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "not_message_format",
                    format!("declared L1:message-formats/1 but {e}"),
                ));
            }
            None
        }
    };
    let declared_mode = body.mode.clone();
    let delivery_mode = body.delivery.as_ref().and_then(|d| d.mode.as_deref());
    let fire_and_forget = match delivery_mode {
        None | Some("reliable") => false,
        // A room post to everyone, no ack required: each copy is fire and forget.
        Some("fire_and_forget" | "room_broadcast") => true,
        Some("room_any" | "room_all") => false,
        Some(_) => {
            return Err(malformed(
                "delivery.mode must be reliable, fire_and_forget, room_broadcast, room_any or room_all",
            ));
        }
    };
    let need = match delivery_mode {
        Some("room_any") => Some(room_outcome::Need::Any),
        Some("room_all") => Some(room_outcome::Need::All),
        _ => None,
    };
    let envelope = Envelope {
        message_id: message_id.clone(),
        to: body.to,
        from: session.global_id.clone(),
        body: body_bytes,
        mode: declared_mode,
        fire_and_forget,
    };
    // A post to a room fans out to its members (docs/ROOMS_DESIGN.md section 9). Presence is read
    // before the mailbox lock is taken, so the two locks are never held in the other order.
    let is_room = locked(&shared.mailbox)?
        .rooms_snapshot()
        .rooms
        .contains_key(&envelope.to);
    if (delivery_mode == Some("room_broadcast") || need.is_some()) && !is_room {
        return Err(malformed(
            "delivery.mode room_broadcast, room_any and room_all are for a room",
        ));
    }
    if is_room {
        let seen: HashMap<String, Timestamp> = locked(&shared.presence)?
            .iter()
            .map(|(id, p)| (id.clone(), p.last_seen))
            .collect();
        let mut mailbox = locked(&shared.mailbox)?;
        mailbox.check(&session.global_id, session.epoch)?;
        if let Some(mut reply) =
            post_to_room(&shared, &session, &mut mailbox, &envelope, &seen, need)?
        {
            drop(mailbox);
            if let Some(warning) = lint {
                reply["warning"] = Value::String(warning);
            }
            return Ok(axum::Json(reply).into_response());
        }
    }
    let (to, outcome) = {
        let mut mailbox = locked(&shared.mailbox)?;
        // Review M5: re-check the sender's epoch under the same lock as the enqueue.
        mailbox.check(&session.global_id, session.epoch)?;
        // Review I2: serve this daemon's account and roles that have claimed at least once, so no
        // role can fill the disk with queues for recipients that can never read them.
        let roles = mailbox.roles_snapshot();
        let in_account = envelope
            .to
            .split_once('@')
            .is_some_and(|(_, account)| account == shared.account);
        // A role the sender may not see is answered exactly as an absent one (no existence oracle),
        // so this runs before the retired check below and before the unknown-recipient budget.
        let principal = principal_of(&session);
        let target = access::agent_object(&envelope.to);
        let sees = |shared: &Shared| {
            shared
                .access
                .decide(
                    principal,
                    access::Action::See,
                    &target,
                    access::Freshness::Cached,
                )
                .allowed()
        };
        let record = roles
            .roles
            .get(&envelope.to)
            .filter(|_| in_account && sees(&shared));
        // A retired role is known, not abused: refuse with its own error and no budget charge.
        // Mail already queued for it is kept (docs/ROLE_LIVENESS_DESIGN.md).
        if record.is_some_and(|r| r.retired_at.is_some()) {
            return Err(ApiError::new(
                StatusCode::GONE,
                "recipient_retired",
                format!(
                    "{} is retired: it comes back when it claims its role, or when a role-admin revives it",
                    shown_role(&envelope.to)
                ),
            ));
        }
        if record.is_none() {
            // Row 4: counted per sending role; recorded only once over budget.
            let delay = shared.security.over_budget(
                &shared.security.misuse,
                &session.global_id,
                "synapsed/recipient",
                &session.global_id,
                "unknown_recipient",
            );
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_recipient",
                format!(
                    "no such role on this daemon: {} (give role@account)",
                    shown_role(&envelope.to)
                ),
            )
            .after(delay));
        }
        // Seen but not sendable: the sender already knows the role exists, so say what is missing.
        if !shared
            .access
            .decide(
                principal,
                access::Action::Send,
                &target,
                access::Freshness::Cached,
            )
            .allowed()
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!(
                    "{} may not message {}: it lacks {}",
                    shown_role(&session.global_id),
                    shown_role(&envelope.to),
                    access::Action::Send.name()
                ),
            ));
        }
        let to = envelope.to.clone();
        let outcome = mailbox.enqueue(envelope, Timestamp::now())?;
        (to, outcome)
    };
    if outcome == Enqueued::Queued {
        count(&shared, &to, |c| c.sent += 1);
        count(&shared, &session.global_id, |c| {
            c.submitted += 1;
            c.lint_warnings += u64::from(lint.is_some());
        });
    }
    let mut reply = json!({
        "message_id": message_id,
        "outcome": match outcome { Enqueued::Queued => "queued", Enqueued::Duplicate => "duplicate" },
    });
    // Whether anyone is there to read it: the sender already passed the `send` (and so `see`) check
    // above, so this tells it nothing it could not see in `list`. Additive; `queued` stays true either way.
    {
        let now = Timestamp::now();
        let last_seen = locked(&shared.presence)?.get(&to).map(|p| p.last_seen);
        reply["recipient"] = json!({
            "online": last_seen.is_some_and(|at| now - at <= shared.online_window),
            "last_seen": last_seen,
        });
    }
    if let Some(warning) = lint {
        reply["warning"] = Value::String(warning);
    }
    Ok(axum::Json(reply).into_response())
}

/// One post to a room, under the mailbox lock: who may post, who receives, one copy each.
/// `Ok(None)` when `envelope.to` is not a room after all. A member posts unless muted; anyone
/// else needs the `synapse:post` grant and is not made a member by it. The copy goes to every
/// other member that is claimed, not retired and online now; the reply says how many were
/// reached and how many were not, by reason, never which (docs/ROOMS_DESIGN.md sections 6a, 9).
fn post_to_room(
    shared: &Shared,
    session: &Session,
    mailbox: &mut Mailbox<DaemonStore>,
    envelope: &Envelope,
    seen: &HashMap<String, Timestamp>,
    need: Option<room_outcome::Need>,
) -> Result<Option<Value>, ApiError> {
    let rooms = mailbox.rooms_snapshot();
    let Some(room) = rooms.rooms.get(&envelope.to) else {
        return Ok(None);
    };
    let me = session.global_id.as_str();
    let object = format!("room:{}", envelope.to);
    match room.members.get(me) {
        Some(member) if !member.can_send => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "muted",
                format!(
                    "{} is muted in {}",
                    shown_role(me),
                    shown_role(&envelope.to)
                ),
            ));
        }
        Some(_) => {}
        None => {
            let may_post = shared
                .access
                .decide(
                    principal_of(session),
                    access::Action::Post,
                    &object,
                    access::Freshness::Cached,
                )
                .allowed();
            if !may_post {
                if see_room(shared, session, &envelope.to, room) {
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "not_a_member",
                        format!(
                            "{} is not a member of {} and lacks {}",
                            shown_role(me),
                            shown_role(&envelope.to),
                            access::Action::Post.name()
                        ),
                    ));
                }
                // A room the sender may not see is answered as an absent role, same budget.
                let delay = shared.security.over_budget(
                    &shared.security.misuse,
                    me,
                    "synapsed/recipient",
                    me,
                    "unknown_recipient",
                );
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "unknown_recipient",
                    format!(
                        "no such role on this daemon: {} (give role@account)",
                        shown_role(&envelope.to)
                    ),
                )
                .after(delay));
            }
        }
    }
    // A room is chat: a bounded body, and a bounded rate per sender and per room.
    let limits = shared.room_limits;
    if envelope.body.len() > limits.max_body_bytes {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "room_body_too_large",
            format!("a room post is at most {} bytes", limits.max_body_bytes),
        ));
    }
    room_rate_check(shared, &envelope.to, me, Timestamp::now())?;
    // One id per post and room, so a resend of the same client id dedupes per member.
    let copy_id = format!("{}#{}", envelope.message_id, envelope.to);
    if copy_id.len() > synapse::mailbox::MAX_ADDRESS_LEN {
        return Err(malformed("message_id"));
    }
    let roles = mailbox.roles_snapshot();
    let now = Timestamp::now();
    let (mut offline, mut retired, mut quiet) = (0u32, 0u32, 0u32);
    let mut copies = Vec::new();
    for member in room.members.keys().filter(|m| m.as_str() != me) {
        // Membership is the consent (PM, option A): no per-pair `send` check on the agent.
        if !deliverable_to(member) {
            continue;
        }
        match roles.roles.get(member) {
            Some(record) if record.retired_at.is_none() => {}
            _ => {
                retired += 1;
                continue;
            }
        }
        if !seen
            .get(member)
            .is_some_and(|at| now - *at <= shared.online_window)
        {
            offline += 1;
            continue;
        }
        // A member that asked for mentions only gets a post that names it.
        let local = member
            .split_once('@')
            .map_or(member.as_str(), |(role, _)| role);
        if room.members.get(member).is_some_and(|m| m.mention_only)
            && !mentions(&envelope.body, local)
        {
            quiet += 1;
            continue;
        }
        copies.push(Envelope {
            message_id: copy_id.clone(),
            to: member.clone(),
            from: me.to_string(),
            body: envelope.body.clone(),
            mode: envelope.mode.clone(),
            fire_and_forget: envelope.fire_and_forget,
        });
    }
    let outcomes = mailbox.enqueue_many(&copies, now)?;
    let delivered = outcomes
        .iter()
        .filter(|o| **o == synapse::mailbox::Fanout::Queued)
        .count();
    let full = outcomes
        .iter()
        .filter(|o| **o == synapse::mailbox::Fanout::Full)
        .count();
    for (copy, outcome) in copies.iter().zip(&outcomes) {
        if *outcome == synapse::mailbox::Fanout::Queued {
            count(shared, &copy.to, |c| c.sent += 1);
        }
    }
    if let Some(need) = need {
        let members: std::collections::BTreeSet<String> = copies
            .iter()
            .zip(&outcomes)
            .filter(|(_, o)| **o == synapse::mailbox::Fanout::Queued)
            .map(|(c, _)| c.to.clone())
            .collect();
        if !members.is_empty()
            && let Ok(mut tracker) = shared.room_posts.lock()
        {
            let id = envelope
                .message_id
                .split_once('/')
                .map_or(envelope.message_id.as_str(), |(_, id)| id)
                .to_string();
            tracker.register(
                copy_id.clone(),
                room_outcome::Post::new(
                    need,
                    me.to_string(),
                    id,
                    envelope.to.clone(),
                    members,
                    now + shared.room_outcome_timeout,
                ),
            );
        }
    }
    count(shared, me, |c| c.submitted += 1);
    Ok(Some(json!({
        "message_id": envelope.message_id,
        "outcome": "queued",
        "room": {
            "room": envelope.to,
            "joined": room.members.len(),
            "delivered": delivered,
            "refused": { "offline": offline, "full": full, "retired": retired, "mention_only": quiet },
        },
    })))
}

/// Whether `body` names the role `local` as an `@role` token: the `@` starts a word and the name
/// ends at a character that cannot be in a role name, so `@devops` does not name `dev`.
fn mentions(body: &[u8], local: &str) -> bool {
    let text = String::from_utf8_lossy(body);
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    text.match_indices('@').any(|(at, _)| {
        let starts_word = text[..at].chars().next_back().is_none_or(|c| !name_char(c));
        let after = &text[at + 1..];
        starts_word
            && after.starts_with(local)
            && after[local.len()..]
                .chars()
                .next()
                .is_none_or(|c| !name_char(c))
    })
}

/// Record one accepted post against its sender's and its room's minute, or refuse with
/// `429 room_rate` and how long to wait. Only accepted posts count.
fn room_rate_check(
    shared: &Shared,
    room: &str,
    sender: &str,
    now: Timestamp,
) -> Result<(), ApiError> {
    let window = synapse::time::SignedDuration::from_secs(60);
    let limits = shared.room_limits;
    let Ok(mut recent) = shared.room_rate.lock() else {
        return Ok(()); // a poisoned counter loses a count, never the post
    };
    let keys = [
        (
            format!("{room}|{sender}"),
            limits.per_sender_per_min,
            "from you",
        ),
        (room.to_string(), limits.per_room_per_min, "to this room"),
    ];
    for (key, limit, who) in &keys {
        let queue = recent.entry(key.clone()).or_default();
        while queue.front().is_some_and(|at| now - *at >= window) {
            queue.pop_front();
        }
        if queue.len() >= *limit {
            let wait = queue
                .front()
                .map_or(1, |at| (*at + window - now).as_secs().max(1));
            return Err(ApiError {
                status: StatusCode::TOO_MANY_REQUESTS,
                body: json!({
                    "error": "room_rate",
                    "message": format!("too many posts {who} this minute ({limit}); try again in {wait} s"),
                    "retry_after_secs": wait,
                }),
                delay: None,
            });
        }
    }
    for (key, _, _) in keys {
        recent.entry(key).or_default().push_back(now);
    }
    recent.retain(|_, queue| !queue.is_empty());
    Ok(())
}

/// The hook for per-recipient consent on a fan-out copy. Membership is the consent: the member
/// joined by its own act (CireSnave's join/post ruling, 2026-11-06), so no agent-level
/// `synapse:send` is re-checked per (sender, member) (PM ruling, 2026-11-07, option A).
/// A later rule that must veto a copy goes here, and counts the member as refused.
fn deliverable_to(_member: &str) -> bool {
    true
}

/// A recipient as an error message shows it: at most a global id's length, control characters
/// escaped, so a refusal never echoes a megabyte or a terminal escape back.
fn shown_role(to: &str) -> String {
    to.chars()
        .take(129)
        .flat_map(char::escape_default)
        .collect()
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FetchBody {
    #[serde(default)]
    max: Option<usize>,
    #[serde(default)]
    lease_secs: Option<i64>,
    /// Message ids to pass over: not leased, not counted. At most [`MAX_EXCLUDE`], each at most
    /// [`MAX_EXCLUDE_ID`] bytes.
    #[serde(default)]
    exclude: Vec<String>,
}

/// Where `fetch` writes one debug line per message it leases (ROADMAP row 56: the probe for the lost
/// first delivery needs the lease time). The line names the role, the message id, the delivery
/// attempt and the lease start and end, and never the body or any note text.
#[derive(Clone, Default)]
pub enum FetchLog {
    /// No line (the default).
    #[default]
    Off,
    /// One line per lease on the daemon's stderr, where its other `synapsed:` lines go.
    Stderr,
    /// Lines collected in memory (tests).
    Capture(Arc<Mutex<Vec<String>>>),
}

impl FetchLog {
    fn write(&self, line: &str) {
        match self {
            FetchLog::Off => {}
            FetchLog::Stderr => eprintln!("synapsed: {line}"),
            FetchLog::Capture(lines) => lines
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(line.to_string()),
        }
    }
}

/// The environment variable `synapsed` reads to turn on [`FetchLog::Stderr`].
pub const FETCH_LOG_ENV: &str = "SYNAPSE_FETCH_LOG";

async fn fetch(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let body: FetchBody = parse(&headers, &body)?;
    let max = body.max.unwrap_or(10).min(MAX_FETCH);
    // Review M1: an absurd lease is a 400 (the mailbox's range check), never a panic.
    let lease = body
        .lease_secs
        .map(synapse::time::SignedDuration::from_secs);
    if body.exclude.len() > MAX_EXCLUDE || body.exclude.iter().any(|id| id.len() > MAX_EXCLUDE_ID) {
        return Err(malformed("exclude"));
    }
    let deliveries = locked(&shared.mailbox)?.fetch_excluding(
        &session.global_id,
        session.epoch,
        max,
        lease,
        Timestamp::now(),
        &body.exclude,
    )?;
    if !matches!(shared.fetch_log, FetchLog::Off) {
        let leased_at = Timestamp::now();
        for d in &deliveries {
            shared.fetch_log.write(&format!(
                "fetch-lease role={} message_id={} attempts={} leased_at={} lease_until={}",
                session.global_id,
                d.envelope.message_id,
                d.attempts,
                leased_at.to_rfc3339(),
                d.lease_until.to_rfc3339()
            ));
        }
    }
    // Counted after the fetch committed, never from the request: a refused fetch moves nothing.
    let redelivered = deliveries.iter().filter(|d| d.attempts > 1).count();
    let expired = deliveries.iter().filter(|d| d.prior_lease_lapsed).count();
    // The sender's current self-reported presence, untrusted display text (null when the sender
    // has no live session). One lock hold for the whole batch.
    let senders = locked(&shared.presence)?;
    let messages: Vec<Value> = deliveries
        .into_iter()
        .map(|d| {
            let seen = senders.get(&d.envelope.from);
            let mut message = json!({
                "message_id": d.envelope.message_id,
                "from": d.envelope.from,
                "from_summary": seen.and_then(|p| p.summary.clone()),
                "from_cwd": seen.and_then(|p| p.cwd.clone()),
                "body_b64": B64.encode(&d.envelope.body),
                "enqueued_at": d.enqueued_at.to_rfc3339(),
                "lease_until": d.lease_until.to_rfc3339(),
                "attempts": d.attempts,
            });
            if let Some(mode) = &d.envelope.mode {
                message["mode"] = Value::String(mode.clone());
            }
            message
        })
        .collect();
    drop(senders);
    if !messages.is_empty() {
        let now = Timestamp::now();
        count(&shared, &session.global_id, |c| c.last_fetch_at = Some(now));
    }
    if redelivered > 0 {
        count(&shared, &session.global_id, |c| {
            c.redelivered += redelivered as u64;
            c.expired += expired as u64;
        });
    }
    Ok(axum::Json(json!({ "messages": messages })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckBody {
    message_id: String,
}

async fn ack(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let body: AckBody = parse(&headers, &body)?;
    let result = locked(&shared.mailbox)?.ack(
        &session.global_id,
        session.epoch,
        &body.message_id,
        Timestamp::now(),
    );
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(e @ (MailError::NotFound | MailError::NotYourLease)) => {
            // Row 5: counted per role; recorded only once over budget.
            let delay = shared.security.over_budget(
                &shared.security.misuse,
                &session.global_id,
                "synapsed/ack",
                &session.global_id,
                if matches!(e, MailError::NotFound) {
                    "not_found"
                } else {
                    "not_your_lease"
                },
            );
            return Err(ApiError::from(e).after(delay));
        }
        Err(e) => return Err(e.into()),
    };
    if outcome == Acked::Removed {
        let now = Timestamp::now();
        count(&shared, &session.global_id, |c| {
            c.acked += 1;
            c.last_ack_at = Some(now);
        });
        let told = shared
            .room_posts
            .lock()
            .ok()
            .and_then(|mut t| t.acked(&body.message_id, &session.global_id, now));
        send_room_outcomes(&shared, told, now);
    }
    Ok(axum::Json(json!({
        "outcome": match outcome { Acked::Removed => "removed", Acked::AlreadyAcked => "already_acked" },
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NackBody {
    message_id: String,
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /v1/nack`: decline a message the caller holds ("cannot handle this, pass it on"). It leaves
/// the caller's queue for good and the sender gets one `[DECLINED]` notice carrying the reason, so
/// the sender can fail over (docs/MESSAGING_SEMANTICS_DESIGN.md section 2). Idempotent.
async fn nack(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let body: NackBody = parse(&headers, &body)?;
    if body
        .reason
        .as_ref()
        .is_some_and(|r| r.len() > MAX_NACK_REASON)
    {
        return Err(malformed("reason"));
    }
    let now = Timestamp::now();
    let result =
        locked(&shared.mailbox)?.nack(&session.global_id, session.epoch, &body.message_id, now);
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(e @ (MailError::NotFound | MailError::NotYourLease)) => {
            // Counted per role, like a bad ack: recorded only once over budget.
            let delay = shared.security.over_budget(
                &shared.security.misuse,
                &session.global_id,
                "synapsed/nack",
                &session.global_id,
                if matches!(e, MailError::NotFound) {
                    "not_found"
                } else {
                    "not_your_lease"
                },
            );
            return Err(ApiError::from(e).after(delay));
        }
        Err(e) => return Err(e.into()),
    };
    let word = match outcome {
        Nacked::Declined { .. } => "declined",
        Nacked::AlreadyHandled => "already_handled",
    };
    if let Nacked::Declined {
        to,
        from,
        message_id,
    } = outcome
    {
        count(&shared, &session.global_id, |c| c.nacked += 1);
        // A post waiting for acks (`room_any` / `room_all`) reports through its one `[ROOM-OUTCOME]`;
        // any other copy of a room post is told to its sender like a direct decline (review of #375).
        let (tracked, told) = shared
            .room_posts
            .lock()
            .ok()
            .map_or((false, None), |mut t| {
                let tracked = t.tracked(&message_id);
                (tracked, t.declined(&message_id, &session.global_id, now))
            });
        send_room_outcomes(&shared, told, now);
        let notice_from = format!("{NOTICE_SENDER}@{}", shared.account);
        // Never a notice about a notice.
        if from != notice_from && !tracked {
            let reason = body.reason.as_deref().map(reason_word);
            let notice =
                declined_notice(&to, &from, &message_id, reason.as_deref(), &shared.account);
            if let Err(e) = locked(&shared.mailbox)?.enqueue(notice, now) {
                eprintln!("synapsed: a [DECLINED] notice was not queued: {e}");
            }
        }
    }
    Ok(axum::Json(json!({ "outcome": word })).into_response())
}

/// The longest `reason` a nack may carry, in bytes.
const MAX_NACK_REASON: usize = 200;

/// The reason as one header value: no spaces (the header format forbids them), at most 60 bytes.
fn reason_word(reason: &str) -> String {
    let word: String = reason
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .take(60)
        .collect();
    word.trim_matches('_').to_string()
}

/// `[DECLINED] to=<role> id=<message_id> reason=<word>`: the one mail that tells a sender its
/// message was declined, from the daemon. `reason=-` when the receiver gave none.
fn declined_notice(
    to: &str,
    from: &str,
    message_id: &str,
    reason: Option<&str>,
    account: &str,
) -> Envelope {
    let notice_from = format!("{NOTICE_SENDER}@{account}");
    let role = to.split_once('@').map_or(to, |(r, _)| r);
    let reason = reason.filter(|r| !r.is_empty()).unwrap_or("-");
    Envelope {
        message_id: format!("{notice_from}/declined-{}", uuid::Uuid::new_v4()),
        to: from.to_string(),
        from: notice_from,
        body: format!("[DECLINED] to={role} id={message_id} reason={reason}").into_bytes(),
        mode: None,
        fire_and_forget: false,
    }
}

/// The caller's dead set (messages leased `max_deliveries` times and never acked), oldest first,
/// bodies included. Changes nothing.
async fn dead(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let stored = locked(&shared.mailbox)?.dead_letters(&session.global_id, session.epoch)?;
    let messages: Vec<Value> = stored
        .into_iter()
        .map(|s| {
            json!({
                "message_id": s.envelope.message_id,
                "from": s.envelope.from,
                "body_b64": B64.encode(&s.envelope.body),
                "enqueued_at": s.enqueued_at.to_rfc3339(),
                "attempts": s.attempts,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "messages": messages })).into_response())
}

/// Put one of the caller's dead messages back in its queue with the delivery count reset. A full
/// queue refuses (`mailbox_full`) and the message stays dead.
async fn requeue(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let body: AckBody = parse(&headers, &body)?;
    locked(&shared.mailbox)?.requeue_dead(&session.global_id, session.epoch, &body.message_id)?;
    Ok(axum::Json(json!({ "outcome": "requeued" })).into_response())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HeartbeatBody {
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

/// A self-reported presence text: bounded, no control characters.
fn presence_text_ok(text: &str) -> bool {
    text.len() <= MAX_SUMMARY && !text.chars().any(char::is_control)
}

/// The value of `key` in a query string, percent-decoded; the first occurrence wins.
fn query_param(uri: &Uri, key: &str) -> Option<String> {
    uri.query()?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match bytes[i] {
            b'%' if i + 2 < bytes.len()
                && hex(bytes[i + 1]).is_some()
                && hex(bytes[i + 2]).is_some() =>
            {
                out.push(
                    (hex(bytes[i + 1]).unwrap_or(0) * 16 + hex(bytes[i + 2]).unwrap_or(0)) as u8,
                );
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn heartbeat(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let body: HeartbeatBody = parse(&headers, &body)?;
    for (name, value) in [
        ("summary", &body.summary),
        ("cwd", &body.cwd),
        ("repo", &body.repo),
    ] {
        if value.as_deref().is_some_and(|v| !presence_text_ok(v)) {
            return Err(malformed(name));
        }
    }
    if let Some(p) = locked(&shared.presence)?.get_mut(&session.global_id) {
        if body.summary.is_some() {
            p.summary = body.summary;
        }
        if body.cwd.is_some() {
            p.cwd = body.cwd;
        }
        if body.repo.is_some() {
            p.repo = body.repo;
        }
    }
    Ok(axum::Json(json!({})).into_response())
}

/// `GET /v1/list[?cwd=<exact>][&repo=<exact>]`: filters match the self-reported presence fields
/// exactly, so a role with no live presence never matches a filter.
async fn list(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let cwd = query_param(&uri, "cwd");
    let repo = query_param(&uri, "repo");
    let include_retired =
        query_param(&uri, "include_retired").is_some_and(|v| v == "true" || v == "1");
    let now = Timestamp::now();
    // One lock hold, so every depth is counted against the epoch listed beside it.
    let (roles, depths) = {
        let mailbox = locked(&shared.mailbox)?;
        (mailbox.roles_snapshot(), mailbox.depths(now).ok())
    };
    let presence = locked(&shared.presence)?;
    let launches = locked(&shared.launches)?;
    let mut out = list_entries(
        &roles,
        &presence,
        depths.as_ref(),
        &launches,
        shared.online_window,
        now,
        include_retired,
    );
    // Only the roles the caller may see; `include_retired` follows the same filter.
    let principal = principal_of(&session);
    out.retain(|entry| {
        entry["global_id"].as_str().is_some_and(|id| {
            shared
                .access
                .decide(
                    principal,
                    access::Action::See,
                    &access::agent_object(id),
                    access::Freshness::Cached,
                )
                .allowed()
        })
    });
    for (key, want) in [("cwd", &cwd), ("repo", &repo)] {
        if let Some(want) = want {
            out.retain(|entry| entry[key].as_str() == Some(want.as_str()));
        }
    }
    // Delivery evidence from the daemon's own counters (null until the role has fetched or acked).
    if let Ok(counters) = shared.stats.lock() {
        for entry in &mut out {
            let c = entry["global_id"]
                .as_str()
                .and_then(|id| counters.get(id))
                .copied()
                .unwrap_or_default();
            entry["last_fetch_at"] = json!(c.last_fetch_at.map(|at| at.to_rfc3339()));
            entry["last_ack_at"] = json!(c.last_ack_at.map(|at| at.to_rfc3339()));
        }
    }
    Ok(axum::Json(json!({ "roles": out })).into_response())
}

/// What one role has been through since the daemon started. Message counts only, never content.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
struct RoleCounters {
    /// New messages queued for the role (a duplicate send is not one).
    sent: u64,
    /// New messages the role itself sent (the per-sender side of `sent`; same rule for duplicates).
    submitted: u64,
    /// Messages the role acked (an idempotent repeat is not one).
    acked: u64,
    /// Deliveries after a message's first: its lease ran out, or a takeover voided it.
    redelivered: u64,
    /// The subset of `redelivered` whose previous lease had run out; the rest are takeovers.
    expired: u64,
    /// When a fetch last handed the role at least one message (the adapter received it). An empty
    /// poll does not move it.
    last_fetch_at: Option<Timestamp>,
    /// When the role last acked a message (an idempotent repeat does not move it).
    last_ack_at: Option<Timestamp>,
    /// Messages for the role set aside as dead after their deliveries ran out without an ack.
    dead_lettered: u64,
    /// Messages the role declined with a nack.
    nacked: u64,
    /// New messages the role sent whose first line was not a `MESSAGE-FORMATS` v1 header (a soft lint
    /// that never rejects). Compare with `submitted` for the rate.
    lint_warnings: u64,
}

/// Set aside the messages whose deliveries ran out, count them against the role they were for, and
/// tell each sender with one short mail: `[UNACKED] to=<role> id=<message_id> age=<time>
/// attempts=<n>`. The message is not dropped: it waits in the dead set and comes back when the role
/// next claims. A message the daemon itself sent (an earlier notice) is set aside quietly, so
/// there is never a notice about a notice.
fn report_exhausted(shared: &Shared) {
    let now = Timestamp::now();
    let exhausted = match shared.mailbox.lock() {
        Ok(mut mailbox) => match mailbox.dead_exhausted(now) {
            Ok(list) => list,
            Err(e) => {
                eprintln!("synapsed: redeliveries not checked: {e}");
                return;
            }
        },
        Err(_) => return,
    };
    let notice_from = format!("{NOTICE_SENDER}@{}", shared.account);
    for gone in exhausted {
        count(shared, &gone.to, |c| c.dead_lettered += 1);
        // Fire and forget: the sender asked not to be told, so nobody is.
        if gone.quiet {
            continue;
        }
        // A room copy is not told one by one: its sender hears once per post, after the grace.
        if let Some((base, room)) = room_copy(&gone.message_id) {
            // A post waiting for acks reports through its own outcome, not the per-post count.
            let told = shared.room_posts.lock().ok().and_then(|mut t| {
                t.tracked(&gone.message_id)
                    .then(|| t.dead(&gone.message_id, &gone.to, now))
            });
            if let Some(told) = told {
                send_room_outcomes(shared, told, now);
                continue;
            }
            if gone.from != notice_from
                && let Ok(mut pending) = shared.room_unacked.lock()
            {
                let entry = pending
                    .entry((gone.from.clone(), base.to_string(), room.to_string()))
                    .or_insert((0, now));
                entry.0 += 1;
            }
            continue;
        }
        let Some(notice) = unacked_notice(&gone, &shared.account, now) else {
            continue;
        };
        let Ok(mut mailbox) = shared.mailbox.lock() else {
            return;
        };
        if let Err(e) = mailbox.enqueue(notice, now) {
            eprintln!("synapsed: an [UNACKED] notice was not queued: {e}");
        }
        // The recipient hears too: a lane whose ack tool is missing (a compaction can drop its
        // schema) otherwise never learns the mail was set aside. Delivered once, like the sender's.
        if let Some(own) = unacked_recipient_notice(&gone, &shared.account, now)
            && let Err(e) = mailbox.enqueue(own, now)
        {
            eprintln!("synapsed: an [UNACKED-YOURS] notice was not queued: {e}");
        }
    }
    flush_room_notices(shared, &notice_from, now);
    let timed_out = shared
        .room_posts
        .lock()
        .map(|mut t| t.expire(now))
        .unwrap_or_default();
    for told in timed_out {
        send_room_outcomes(shared, Some(told), now);
    }
}

/// Mail a room post's outcome to its sender, once.
fn send_room_outcomes(shared: &Shared, told: Option<room_outcome::Outcome>, now: Timestamp) {
    let Some(told) = told else {
        return;
    };
    let notice_from = format!("{NOTICE_SENDER}@{}", shared.account);
    let notice = Envelope {
        message_id: format!("{notice_from}/room-outcome-{}", uuid::Uuid::new_v4()),
        to: told.sender,
        from: notice_from,
        body: told.body.into_bytes(),
        mode: None,
        fire_and_forget: false,
    };
    let Ok(mut mailbox) = shared.mailbox.lock() else {
        return;
    };
    if let Err(e) = mailbox.enqueue(notice, now) {
        eprintln!("synapsed: a [ROOM-OUTCOME] notice was not queued: {e}");
    }
}

/// A short age: seconds under two minutes, minutes under two hours, else hours.
fn age_text(age: synapse::time::SignedDuration) -> String {
    let age = age.max(synapse::time::SignedDuration::ZERO);
    if age < synapse::time::SignedDuration::from_mins(2) {
        format!("{}s", age.as_secs())
    } else if age < synapse::time::SignedDuration::from_hours(2) {
        format!("{}m", age.as_mins())
    } else {
        format!("{}h", age.as_hours())
    }
}

/// One stalled role to announce: its id, each sender with how many of its messages wait, and the
/// oldest arrival.
type StalledRole = (String, Vec<(String, usize)>, Timestamp);

/// Tell people when mail waits for a role that is not there (ROADMAP row 31, liveness part 2). A role
/// is stalled when it is offline, has queued mail, and both its silence and its oldest waiting message
/// are older than `stall_after`. Each stalled role is announced once, then again no sooner than
/// `stall_realert`: one `[STALLED] role=<r> waiting=<n> oldest=<age> online=false` to each sender
/// of the waiting mail, and one digest to the alert roles. The daemon's own notices are not counted as
/// waiting mail, so there is never a notice about a notice.
fn stall_sweep(shared: &Shared, now: Timestamp) {
    // Before the daemon has been up for the online window every presence is empty.
    if now - shared.started_at < shared.online_window {
        return;
    }
    let seen: HashMap<String, Timestamp> = match shared.presence.lock() {
        Ok(p) => p.iter().map(|(id, p)| (id.clone(), p.last_seen)).collect(),
        Err(_) => return,
    };
    let (roles, waiting) = {
        let Ok(mailbox) = shared.mailbox.lock() else {
            return;
        };
        let roles = mailbox.roles_snapshot();
        let any = match mailbox.depths(now) {
            Ok(depths) => depths.values().any(|d| d.queued > 0),
            Err(_) => return,
        };
        if !any {
            return;
        }
        match mailbox.waiting_senders(now) {
            Ok(waiting) => (roles, waiting),
            Err(e) => {
                eprintln!("synapsed: waiting mail not read for stall notices: {e}");
                return;
            }
        }
    };
    let notice_from = format!("{NOTICE_SENDER}@{}", shared.account);
    let daemon_senders = [
        notice_from.clone(),
        format!("{ALERT_SENDER}@{}", shared.account),
        format!("{STATE_SENDER}@{}", shared.account),
    ];
    let mut announce: Vec<StalledRole> = Vec::new();
    for (role_id, senders) in &waiting {
        let Some(record) = roles.roles.get(role_id) else {
            continue;
        };
        let senders: Vec<(&String, &(usize, Timestamp))> = senders
            .iter()
            .filter(|(from, _)| !daemon_senders.contains(*from))
            .collect();
        let Some(oldest) = senders.iter().map(|(_, (_, at))| *at).min() else {
            continue;
        };
        let last_heard = [
            Some(record.claimed_at),
            record.last_seen,
            seen.get(role_id).copied(),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(record.claimed_at);
        if now - last_heard <= shared.online_window
            || now - last_heard < shared.stall_after
            || now - oldest < shared.stall_after
        {
            continue;
        }
        let Ok(mut announced) = shared.stalled_at.lock() else {
            return;
        };
        if announced
            .get(role_id)
            .is_some_and(|at| now - *at < shared.stall_realert)
        {
            continue;
        }
        announced.insert(role_id.clone(), now);
        announce.push((
            role_id.clone(),
            senders
                .iter()
                .map(|(from, (n, _))| ((*from).clone(), *n))
                .collect(),
            oldest,
        ));
    }
    if announce.is_empty() {
        return;
    }
    let short = |id: &str| {
        id.split_once('@')
            .map_or(id.to_string(), |(r, _)| r.to_string())
    };
    let mut notices = Vec::new();
    for (role_id, senders, oldest) in &announce {
        for (from, n) in senders {
            notices.push((
                from.clone(),
                format!(
                    "[STALLED] role={} waiting={n} oldest={} online=false",
                    short(role_id),
                    age_text(now - *oldest)
                ),
            ));
        }
    }
    let list = announce
        .iter()
        .map(|(role_id, senders, oldest)| {
            format!(
                "{}:{}:{}",
                short(role_id),
                senders.iter().map(|(_, n)| n).sum::<usize>(),
                age_text(now - *oldest)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    for role in &shared.stall_digest_roles {
        notices.push((
            format!("{role}@{}", shared.account),
            format!("[STALLED] digest roles={} list={list}", announce.len()),
        ));
    }
    let Ok(mut mailbox) = shared.mailbox.lock() else {
        return;
    };
    for (to, body) in notices {
        let envelope = Envelope {
            message_id: format!("{notice_from}/stalled-{}", uuid::Uuid::new_v4()),
            to,
            from: notice_from.clone(),
            body: body.into_bytes(),
            mode: None,
            fire_and_forget: false,
        };
        if let Err(e) = mailbox.enqueue(envelope, now) {
            eprintln!("synapsed: a [STALLED] notice was not queued: {e}");
        }
    }
}

/// `(sender/client id, room)` of a room copy's id `<sender>/<id>#<room>`.
fn room_copy(message_id: &str) -> Option<(&str, &str)> {
    let (base, room) = message_id.rsplit_once('#')?;
    synapse::rooms::valid_room_id(room).then_some((base, room))
}

/// Send the one `[ROOM-UNACKED]` notice for each post whose copies stopped running out.
fn flush_room_notices(shared: &Shared, notice_from: &str, now: Timestamp) {
    let due: Vec<((String, String, String), u32)> = {
        let Ok(mut pending) = shared.room_unacked.lock() else {
            return;
        };
        let keys: Vec<_> = pending
            .iter()
            .filter(|(_, (_, first))| now - *first >= ROOM_NOTICE_GRACE)
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter()
            .filter_map(|k| pending.remove(&k).map(|(n, _)| (k, n)))
            .collect()
    };
    for ((from, base, room), unacked) in due {
        let id = base.split_once('/').map_or(base.as_str(), |(_, id)| id);
        let notice = Envelope {
            message_id: format!("{notice_from}/room-unacked-{}", uuid::Uuid::new_v4()),
            to: from,
            from: notice_from.to_string(),
            body: format!("[ROOM-UNACKED] room={room} id={id} unacked={unacked}").into_bytes(),
            mode: None,
            fire_and_forget: false,
        };
        let Ok(mut mailbox) = shared.mailbox.lock() else {
            return;
        };
        if let Err(e) = mailbox.enqueue(notice, now) {
            eprintln!("synapsed: a [ROOM-UNACKED] notice was not queued: {e}");
        }
    }
}

/// The `[UNACKED]` mail for `gone`'s sender, or `None` when `gone` was itself a notice from the
/// daemon: a notice that goes unacked is set aside quietly, never reported, so there is no loop.
fn unacked_notice(gone: &Exhausted, account: &str, now: Timestamp) -> Option<Envelope> {
    let notice_from = format!("{NOTICE_SENDER}@{account}");
    if gone.from == notice_from {
        return None;
    }
    let age = (now - gone.enqueued_at).max(synapse::time::SignedDuration::ZERO);
    let age = if age < synapse::time::SignedDuration::from_mins(2) {
        format!("{}s", age.as_secs())
    } else {
        format!("{}m", age.as_mins())
    };
    let role = gone.to.split_once('@').map_or(gone.to.as_str(), |(r, _)| r);
    Some(Envelope {
        message_id: format!("{notice_from}/unacked-{}", uuid::Uuid::new_v4()),
        to: gone.from.clone(),
        from: notice_from,
        body: if gone.expired {
            format!("[EXPIRED] to={role} id={} age={age}", gone.message_id)
        } else {
            format!(
                "[UNACKED] to={role} id={} age={age} attempts={}",
                gone.message_id, gone.attempts
            )
        }
        .into_bytes(),
        mode: None,
        fire_and_forget: false,
    })
}

/// The `[UNACKED-YOURS]` mail for the role `gone` was meant for: the message went unacked and is
/// set aside, still in its dead set. Not for an expiry (nothing was owed), not for a notice from
/// the daemon itself (no notice about a notice). The CLI named here acts as the caller's own role
/// and refuses another role's message id.
fn unacked_recipient_notice(gone: &Exhausted, account: &str, now: Timestamp) -> Option<Envelope> {
    let notice_from = format!("{NOTICE_SENDER}@{account}");
    if gone.from == notice_from || gone.expired {
        return None;
    }
    let age = (now - gone.enqueued_at).max(synapse::time::SignedDuration::ZERO);
    let age = if age < synapse::time::SignedDuration::from_mins(2) {
        format!("{}s", age.as_secs())
    } else {
        format!("{}m", age.as_mins())
    };
    let from = gone
        .from
        .split_once('@')
        .map_or(gone.from.as_str(), |(r, _)| r);
    Some(Envelope {
        message_id: format!("{notice_from}/unacked-yours-{}", uuid::Uuid::new_v4()),
        to: gone.to.clone(),
        from: notice_from,
        body: format!(
            "[UNACKED-YOURS] from={from} id={} age={age} attempts={} set aside, not dropped: `synapse dead` lists it, `synapse ack {}` discards it",
            gone.message_id, gone.attempts, gone.message_id
        )
        .into_bytes(),
        mode: None,
        fire_and_forget: false,
    })
}

fn count(shared: &Shared, role: &str, bump: impl FnOnce(&mut RoleCounters)) {
    // A poisoned counter table loses a count, never the request it was riding on.
    if let Ok(mut stats) = shared.stats.lock() {
        bump(stats.entry(role.to_string()).or_default());
        shared
            .stats_dirty
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Serialize, Deserialize)]
struct StatsFile {
    since: Timestamp,
    roles: HashMap<String, RoleCounters>,
}

/// The counters a previous run left in `<home>/stats.json` and when counting began. A missing file
/// starts fresh from `now`; one that is there but unreadable does too, and says so on stderr.
fn load_stats(
    home: &std::path::Path,
    now: Timestamp,
) -> (HashMap<String, RoleCounters>, Timestamp) {
    let path = home.join(STATS_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<StatsFile>(&text) {
            Ok(file) => (file.roles, file.since),
            Err(e) => {
                eprintln!("synapsed: {STATS_FILE} is unreadable ({e}); counting from zero");
                (HashMap::new(), now)
            }
        },
        Err(_) => (HashMap::new(), now),
    }
}

/// Write the counters if any changed since the last write: temp file then rename, owner-only on
/// Unix (on Windows it inherits the home's ACL). A failed write leaves the flag set to retry.
fn flush_stats(shared: &Shared) {
    use std::sync::atomic::Ordering;
    if !shared.stats_dirty.swap(false, Ordering::AcqRel) {
        return;
    }
    let Ok(snapshot) = shared.stats.lock().map(|s| s.clone()) else {
        return;
    };
    let Ok(body) = serde_json::to_vec(&StatsFile {
        since: shared.stats_since,
        roles: snapshot,
    }) else {
        return;
    };
    let temp = shared
        .home
        .join(format!(".tmp-stats-{}", std::process::id()));
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(&body)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, shared.home.join(STATS_FILE))
    })();
    if let Err(e) = written {
        eprintln!("synapsed: {STATS_FILE} not written: {e}");
        shared.stats_dirty.store(true, Ordering::Release);
    }
}

/// `GET /v1/stats`: the soak's cumulative counters, per role. They survive a restart (`stats.json` in
/// the home): `since` is when counting began, `daemon_started` when this run did. `sent` is mail
/// queued FOR the role, `submitted` mail the role itself sent. A kill loses at most `STATS_FLUSH`.
async fn stats(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let principal = principal_of(&session);
    let roles = locked(&shared.mailbox)?.roles_snapshot();
    let counters = locked(&shared.stats)?;
    let out: Vec<Value> = roles
        .roles
        .keys()
        .filter(|id| {
            shared
                .access
                .decide(
                    principal,
                    access::Action::See,
                    &access::agent_object(id),
                    access::Freshness::Cached,
                )
                .allowed()
        })
        .map(|global_id| {
            let c = counters.get(global_id).copied().unwrap_or_default();
            json!({
                "global_id": global_id,
                "sent": c.sent,
                "submitted": c.submitted,
                "acked": c.acked,
                "redelivered": c.redelivered,
                "expired": c.expired,
                "last_fetch_at": c.last_fetch_at.map(|at| at.to_rfc3339()),
                "last_ack_at": c.last_ack_at.map(|at| at.to_rfc3339()),
                "dead_lettered": c.dead_lettered,
                "nacked": c.nacked,
                "lint_warnings": c.lint_warnings,
            })
        })
        .collect();
    Ok(axum::Json(json!({
        "scope": "home",
        "since": shared.stats_since.to_rfc3339(),
        "daemon_started": shared.started_at.to_rfc3339(),
        "launch_senders_set": !shared.launch_senders.is_empty(),
        "roles": out,
    }))
    .into_response())
}

/// The caller must be one of the configured launcher roles; with none configured, nobody is.
fn require_launcher(shared: &Shared, session: &Session) -> Result<(), ApiError> {
    let allowed = shared
        .launcher
        .roles
        .iter()
        .any(|role| format!("{role}@{}", shared.account) == session.global_id);
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this role may not use the launch routes",
        ))
    }
}

/// Roles with mail waiting and no live session, as of `now`: queued mail, offline, the oldest
/// pending message older than the grace, and the daemon up for at least the online window (before
/// that, every presence is empty and every role would look offline).
fn launch_candidates(shared: &Shared, now: Timestamp) -> Result<Vec<launch::Candidate>, ApiError> {
    if now - shared.started_at < shared.online_window {
        return Ok(Vec::new());
    }
    let (roles, depths) = {
        let mailbox = locked(&shared.mailbox)?;
        let roles = mailbox.roles_snapshot();
        let depths = mailbox.depths(now)?;
        if shared.launch_senders.is_empty() {
            return Ok(Vec::new());
        }
        let account = shared.account.as_str();
        let allowed = |from: &str| shared.launch_senders.allows(from, account);
        // Count only the allowed senders' mail; the per-message read happens only if some role has mail.
        let depths = if depths.values().any(|d| d.queued > 0) {
            let by_sender = mailbox.depths_from(now, &allowed)?;
            depths
                .into_iter()
                .map(|(id, d)| {
                    let d = by_sender.get(&id).map_or(d, |q| Depth {
                        queued: q.queued,
                        leased: q.leased,
                        oldest_enqueued_at: q.oldest_enqueued_at,
                        ..d
                    });
                    (id, d)
                })
                .collect()
        } else {
            depths
        };
        (roles, depths)
    };
    let presence = locked(&shared.presence)?;
    let mut out = Vec::new();
    for global_id in roles.roles.keys() {
        let Some(depth) = depths.get(global_id) else {
            continue;
        };
        let Some(oldest) = depth.oldest_enqueued_at else {
            continue;
        };
        let online = presence
            .get(global_id)
            .is_some_and(|p| now - p.last_seen <= shared.online_window);
        if depth.queued == 0 || online || now - oldest < shared.launcher.grace {
            continue;
        }
        out.push(launch::Candidate {
            global_id: global_id.clone(),
            queued: depth.queued,
            oldest_enqueued_at: oldest,
        });
    }
    Ok(out)
}

/// The longest `?wait=` a poll may hold the request.
const MAX_WAIT_SECS: u64 = 30;

/// `GET /v1/waiting[?wait=<secs>]`: the launcher's view of roles with mail and no live session.
/// Level-triggered: it is recomputed on every read. Changes no mail. Only configured launcher roles.
async fn waiting(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    require_launcher(&shared, &session)?;
    let wait = match uri.query() {
        None | Some("") => 0,
        Some(q) => q
            .strip_prefix("wait=")
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| malformed("query"))?
            .min(MAX_WAIT_SECS),
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait);
    loop {
        let now = Timestamp::now();
        let candidates = launch_candidates(&shared, now)?;
        let signals = locked(&shared.launches)?.evaluate(&shared.launcher, &candidates, now);
        if !signals.is_empty() || tokio::time::Instant::now() >= deadline {
            return Ok(axum::Json(json!({ "roles": signals })).into_response());
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchResultBody {
    signal_id: String,
    epoch: String,
    attempt: u32,
    role: String,
    outcome: String,
    #[serde(default)]
    reason: Option<String>,
}

/// A short code, never free text: letters, digits and `-_.:`.
fn reason_ok(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= 64
        && reason
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// `POST /v1/launch-result`: the launcher's answer to one signal. An answer for a signal that is
/// not open (another id, epoch or attempt, or already answered) is 409 `stale_signal`.
async fn launch_result(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    require_launcher(&shared, &session)?;
    let body: LaunchResultBody = parse(&headers, &body)?;
    if !synapse::keystore::valid_name(&body.role) {
        return Err(malformed("role"));
    }
    let outcome = launch::Outcome::parse(&body.outcome).ok_or_else(|| malformed("outcome"))?;
    if body.reason.as_deref().is_some_and(|r| !reason_ok(r)) {
        return Err(malformed("reason"));
    }
    let global_id = format!("{}@{}", body.role, shared.account);
    let answer = launch::Answer {
        signal_id: body.signal_id,
        epoch: body.epoch,
        attempt: body.attempt,
        outcome,
        reason: body.reason,
    };
    locked(&shared.launches)?
        .result(&shared.launcher, &global_id, answer, Timestamp::now())
        .map_err(|_| {
            ApiError::new(
                StatusCode::CONFLICT,
                "stale_signal",
                "no open signal matches that id, epoch and attempt",
            )
        })?;
    Ok(axum::Json(json!({})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchClearBody {
    role: String,
}

/// `POST /v1/launch-clear {role}`: forget a role's launch state (a `refused` or `unreachable`
/// verdict included) and start a new epoch.
async fn launch_clear(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    require_launcher(&shared, &session)?;
    let body: LaunchClearBody = parse(&headers, &body)?;
    if !synapse::keystore::valid_name(&body.role) {
        return Err(malformed("role"));
    }
    let global_id = format!("{}@{}", body.role, shared.account);
    let epoch = locked(&shared.launches)?.clear(&global_id);
    Ok(axum::Json(json!({ "epoch": epoch })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleBody {
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShutdownBody {}

/// `POST /v1/daemon/shutdown {}`: stop serving cleanly, so the process exits 0 (a scheduled task
/// that restarts on failure then leaves it stopped). Needs `daemon-admin`. In-flight requests,
/// this reply included, finish first.
async fn daemon_shutdown(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = authed(&state.0, &headers)?;
    if !session
        .permissions
        .contains(&synapse::certificate::Permission::DaemonAdmin)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this role may not stop the daemon",
        ));
    }
    let _: ShutdownBody = parse(&headers, &body)?;
    eprintln!("synapsed: stopping on a daemon-admin request");
    state.0.stop.notify_one();
    Ok(axum::Json(json!({ "stopping": true })).into_response())
}

/// `POST /v1/roles/retire {role}`: retire a role now (hidden from `list`, kept). Needs
/// `role-admin`. Retiring a retired role succeeds; an unknown role is 404.
async fn role_retire(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    set_role_retired(state.0, headers, body, true)
}

/// `POST /v1/roles/revive {role}`: bring a retired role back. Needs `role-admin`.
async fn role_revive(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    set_role_retired(state.0, headers, body, false)
}

fn set_role_retired(
    shared: Arc<Shared>,
    headers: HeaderMap,
    body: Bytes,
    retire: bool,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    if !session
        .permissions
        .contains(&synapse::certificate::Permission::RoleAdmin)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this role may not retire or revive roles",
        ));
    }
    let body: RoleBody = parse(&headers, &body)?;
    if !synapse::keystore::valid_name(&body.role) {
        return Err(malformed("role"));
    }
    let global_id = format!("{}@{}", body.role, shared.account);
    let found = locked(&shared.mailbox)?.set_role_retired(&global_id, retire, Timestamp::now())?;
    if !found {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such role",
        ));
    }
    // The role name only, as the request gave it: the account name stays out of the log (CodeQL
    // rust/cleartext-logging flags it as sensitive).
    eprintln!(
        "synapsed: role {} {} by a role-admin session",
        body.role,
        if retire { "retired" } else { "revived" },
    );
    Ok(axum::Json(json!({ "role": global_id, "retired": retire })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomBody {
    room: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomJoinBody {
    room: String,
    /// Receive only the posts that name this role (`@role`). Joining again changes it.
    #[serde(default)]
    mention_only: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomPolicyBody {
    room: String,
    join_policy: synapse::rooms::JoinPolicy,
    #[serde(default)]
    default_send: synapse::rooms::DefaultSend,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomInviteBody {
    room: String,
    /// `role@account`; a foreign account's role is allowed (it joins through the room's policy).
    invitee: String,
}

/// `(room global id, access object)` for the bare room name in a request.
fn room_ids(shared: &Shared, room: &str) -> Result<(String, String), ApiError> {
    if !synapse::keystore::valid_name(room) {
        return Err(malformed("room"));
    }
    let global_id = format!("{room}@{}", shared.account);
    let object = format!("room:{global_id}");
    Ok((global_id, object))
}

/// May this session moderate any room? The account holder, or a `room-admin` certificate.
fn room_admin(session: &Session) -> bool {
    principal_of(session).account_holder
        || session
            .permissions
            .contains(&synapse::certificate::Permission::RoomAdmin)
}

/// A refused room operation. A caller that may not see a room hears the same `404` as for a room
/// that does not exist (board 388), never a `403` that confirms it.
fn room_refusal(shared: &Shared, global_id: &str, session: &Session, e: MailError) -> ApiError {
    if matches!(e, MailError::Room(synapse::rooms::RoomError::NotModerator))
        && !room_visible_to(shared, session, global_id)
    {
        return unknown_room();
    }
    e.into()
}

fn room_allowed(
    shared: &Shared,
    session: &Session,
    action: access::Action,
    object: &str,
) -> Result<(), ApiError> {
    if shared
        .access
        .decide(
            principal_of(session),
            action,
            object,
            access::Freshness::Live,
        )
        .allowed()
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("this role lacks {}", action.name()),
        ))
    }
}

/// `POST /v1/rooms/create {room}`: create `room@account`. Needs `room-create` or `room-admin` on
/// the certificate, or the account holder. The creator alone (and the account holder) sees it.
async fn room_create(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: RoomBody = parse(&headers, &body)?;
    let (global_id, object) = room_ids(&shared, &body.room)?;
    let may = room_admin(&session)
        || session
            .permissions
            .contains(&synapse::certificate::Permission::RoomCreate);
    if !may {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this role may not create rooms",
        ));
    }
    room_allowed(&shared, &session, access::Action::CreateRoom, &object)?;
    let mut mailbox = locked(&shared.mailbox)?;
    mailbox.create_room(&global_id, &session.global_id, Timestamp::now())?;
    if let Err(e) = shared
        .access
        .record_object_creator(&object, &session.global_id)
    {
        // Fail closed: a room nobody could see is not left behind.
        eprintln!("synapsed: room creator not recorded: {e}");
        let _ = mailbox.delete_room(&global_id, &session.global_id, true);
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "the room's creator could not be recorded",
        ));
    }
    Ok(axum::Json(json!({ "room": global_id, "created": true })).into_response())
}

/// `POST /v1/rooms/delete {room}`: the creator, a moderator or an admin.
async fn room_delete(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: RoomBody = parse(&headers, &body)?;
    let (global_id, object) = room_ids(&shared, &body.room)?;
    room_allowed(&shared, &session, access::Action::ManageRoom, &object)?;
    let result =
        locked(&shared.mailbox)?.delete_room(&global_id, &session.global_id, room_admin(&session));
    result.map_err(|e| room_refusal(&shared, &global_id, &session, e))?;
    shared.access.forget_object(&object);
    Ok(axum::Json(json!({ "room": global_id, "deleted": true })).into_response())
}

/// `POST /v1/rooms/policy {room, join_policy, default_send?}`.
async fn room_policy(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: RoomPolicyBody = parse(&headers, &body)?;
    let (global_id, object) = room_ids(&shared, &body.room)?;
    room_allowed(&shared, &session, access::Action::ManageRoom, &object)?;
    let result = locked(&shared.mailbox)?.set_room_policy(
        &global_id,
        &session.global_id,
        room_admin(&session),
        body.join_policy,
        body.default_send,
    );
    result.map_err(|e| room_refusal(&shared, &global_id, &session, e))?;
    Ok(axum::Json(json!({ "room": global_id, "updated": true })).into_response())
}

/// `POST /v1/rooms/invite {room, invitee}`.
async fn room_invite(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: RoomInviteBody = parse(&headers, &body)?;
    let (global_id, object) = room_ids(&shared, &body.room)?;
    if !synapse::rooms::valid_room_id(&body.invitee) {
        return Err(malformed("invitee"));
    }
    room_allowed(&shared, &session, access::Action::ManageRoom, &object)?;
    let result = locked(&shared.mailbox)?.invite_to_room(
        &global_id,
        &session.global_id,
        room_admin(&session),
        &body.invitee,
    );
    result.map_err(|e| room_refusal(&shared, &global_id, &session, e))?;
    Ok(axum::Json(json!({ "room": global_id, "invited": body.invitee })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomMemberBody {
    room: String,
    /// `role@account`.
    member: String,
}

/// May `session` see room `global_id` (held as `room`): `synapse:see` on it, or it is a member,
/// banned, moderator, creator, invited or on its allow-list? What it may not see answers as
/// unknown. Does not lock the mailbox.
fn see_room(
    shared: &Shared,
    session: &Session,
    global_id: &str,
    room: &synapse::rooms::Room,
) -> bool {
    let object = format!("room:{global_id}");
    if shared
        .access
        .decide(
            principal_of(session),
            access::Action::See,
            &object,
            access::Freshness::Cached,
        )
        .allowed()
    {
        return true;
    }
    let me = session.global_id.as_str();
    room.members.contains_key(me)
        || room.banned.contains(me)
        || room.moderators.contains(me)
        || room.creator == me
        || room.invites.contains(me)
        || matches!(&room.join_policy, synapse::rooms::JoinPolicy::AllowList(l) if l.contains(me))
}

fn room_visible_to(shared: &Shared, session: &Session, global_id: &str) -> bool {
    shared.mailbox.lock().is_ok_and(|m| {
        m.rooms_snapshot()
            .rooms
            .get(global_id)
            .is_some_and(|r| see_room(shared, session, global_id, r))
    })
}

fn unknown_room() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_room",
        synapse::rooms::RoomError::Unknown,
    )
}

/// `POST /v1/rooms/join {room}`: the caller joins, and only the caller: the joiner is the
/// session, never a field of the request. The room's join policy decides; a role that may not see
/// the room hears the same `404` as for an absent one.
async fn room_join(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: RoomJoinBody = parse(&headers, &body)?;
    let (global_id, object) = room_ids(&shared, &body.room)?;
    room_allowed(&shared, &session, access::Action::Join, &object)?;
    // Board 388 A: a room is visible to its creator and the account holder until a rule says
    // otherwise, so even an Open room is joined only by what may see it; anyone else is told what
    // it is told for a room that is not there.
    if !room_visible_to(&shared, &session, &global_id) {
        return Err(unknown_room());
    }
    let result = {
        let mut mailbox = locked(&shared.mailbox)?;
        mailbox
            .join_room(&global_id, &session.global_id, Timestamp::now())
            .and_then(|can_send| {
                if let Some(flag) = body.mention_only {
                    mailbox.set_room_mention_only(&global_id, &session.global_id, flag)?;
                }
                Ok(can_send)
            })
    };
    match result {
        Ok(can_send) => Ok(axum::Json(
            json!({ "room": global_id, "joined": true, "muted": !can_send }),
        )
        .into_response()),
        Err(MailError::Room(synapse::rooms::RoomError::JoinRefused))
            if !room_visible_to(&shared, &session, &global_id) =>
        {
            Err(unknown_room())
        }
        Err(e) => Err(e.into()),
    }
}

/// `POST /v1/rooms/leave {room}`: the caller leaves (a no-op if it was not in).
async fn room_leave(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: RoomBody = parse(&headers, &body)?;
    let (global_id, _) = room_ids(&shared, &body.room)?;
    if !room_visible_to(&shared, &session, &global_id) {
        return Err(unknown_room());
    }
    locked(&shared.mailbox)?.leave_room(&global_id, &session.global_id)?;
    Ok(axum::Json(json!({ "room": global_id, "left": true })).into_response())
}

/// `POST /v1/rooms/remove {room, member}` and `/ban`: the creator, a moderator or an admin.
async fn room_remove(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    room_moderate(state.0, headers, body, false)
}

async fn room_ban(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    room_moderate(state.0, headers, body, true)
}

fn room_moderate(
    shared: Arc<Shared>,
    headers: HeaderMap,
    body: Bytes,
    ban: bool,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let body: RoomMemberBody = parse(&headers, &body)?;
    let (global_id, object) = room_ids(&shared, &body.room)?;
    if !synapse::rooms::valid_room_id(&body.member) {
        return Err(malformed("member"));
    }
    room_allowed(&shared, &session, access::Action::ManageRoom, &object)?;
    let admin = room_admin(&session);
    let result = {
        let mut mailbox = locked(&shared.mailbox)?;
        if ban {
            mailbox.ban_from_room(&global_id, &session.global_id, admin, &body.member)
        } else {
            mailbox.remove_from_room(&global_id, &session.global_id, admin, &body.member)
        }
    };
    result.map_err(|e| room_refusal(&shared, &global_id, &session, e))?;
    Ok(
        axum::Json(json!({ "room": global_id, "member": body.member, "banned": ban }))
            .into_response(),
    )
}

/// `GET /v1/rooms/members?room=name`: who is in the room and who would be delivered to now
/// (claimed, not retired, online). Visible to what may see the room, else `404`.
async fn room_members(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let name = query_param(&uri, "room").ok_or_else(|| malformed("room"))?;
    let (global_id, _) = room_ids(&shared, &name)?;
    if !room_visible_to(&shared, &session, &global_id) {
        return Err(unknown_room());
    }
    let (rooms, roles) = {
        let mailbox = locked(&shared.mailbox)?;
        (mailbox.rooms_snapshot(), mailbox.roles_snapshot())
    };
    let room = rooms.rooms.get(&global_id).ok_or_else(unknown_room)?;
    let presence = locked(&shared.presence)?;
    let now = Timestamp::now();
    let members: Vec<Value> = room
        .members
        .iter()
        .map(|(id, m)| {
            let online = presence
                .get(id)
                .is_some_and(|p| now - p.last_seen <= shared.online_window);
            let record = roles.roles.get(id);
            let retired = record.is_some_and(|r| r.retired_at.is_some());
            json!({
                "member": id,
                "can_send": m.can_send,
                "online": online,
                "retired": retired,
                "deliverable": online && record.is_some() && !retired,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "room": global_id, "members": members })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBody {
    /// `role@account`, or `*` (the account holder only).
    principal: String,
    actions: Vec<access::Action>,
    /// `agent:<role>@<account>` or `room:<name>@<account>` (`agent:*` for the account holder).
    objects: Vec<String>,
    /// The grant lapses after this many seconds; leave out for none.
    #[serde(default)]
    expires_secs: Option<i64>,
    /// Ask that decisions resting on this grant be checked live.
    #[serde(default)]
    sensitive: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantIdBody {
    id: String,
}

/// `agent:<id>` or `room:<id>` with a well-formed id (`agent:*` only when `wildcard`).
fn valid_object(object: &str, wildcard: bool) -> bool {
    if wildcard && object == "agent:*" {
        return true;
    }
    object
        .strip_prefix("agent:")
        .or_else(|| object.strip_prefix("room:"))
        .is_some_and(synapse::rooms::valid_room_id)
}

/// Which actions mean something for an object: agents are seen, messaged and administered; rooms
/// are seen, joined, posted to, managed and administered.
fn action_fits(action: access::Action, object: &str) -> bool {
    use access::Action::{EditRule, Grant, Join, ManageRoom, Post, See, Send};
    if object.starts_with("room:") {
        matches!(action, See | Join | Post | ManageRoom | EditRule | Grant)
    } else {
        matches!(action, See | Send | EditRule | Grant)
    }
}

fn asks(shared: &Shared, session: &Session, action: access::Action, object: &str) -> bool {
    shared
        .access
        .decide(
            principal_of(session),
            action,
            object,
            access::Freshness::Live,
        )
        .allowed()
}

fn access_event(shared: &Shared, session: &Session, what: &str, detail: String) {
    eprintln!(
        "synapsed: access {what} by {}: {detail}",
        shown_role(&session.global_id)
    );
    shared.security.emit(
        SecurityEventKind::Config,
        "synapsed/access",
        &session.global_id,
        &format!("{what} {detail}"),
    );
}

/// `POST /v1/access/grant`: give a role rights over agents or rooms. The account holder may give
/// anything. Anyone else may give rights about an object only as its owner (it holds `edit-rule`
/// there: the creator of a room or sub-agent does) or by sharing a subset of what it holds
/// (it holds `grant` there and each action it gives); a grant can only narrow, and it lasts only
/// as long as its issuer's own right (docs/ACCESS_CONTROL_DESIGN.md 3.4). An object the issuer
/// cannot see is answered as absent.
async fn grant_create(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: GrantBody = parse(&headers, &body)?;
    let holder = principal_of(&session).account_holder;
    if body.actions.is_empty()
        || body.actions.len() > 8
        || body.objects.is_empty()
        || body.objects.len() > 16
    {
        return Err(malformed(
            "actions and objects: one to eight, one to sixteen",
        ));
    }
    let principal_ok =
        synapse::rooms::valid_room_id(&body.principal) || (holder && body.principal == "*");
    if !principal_ok {
        return Err(malformed("principal"));
    }
    if body.objects.iter().any(|o| !valid_object(o, holder)) {
        return Err(malformed("objects"));
    }
    for object in &body.objects {
        if body.actions.iter().any(|a| !action_fits(*a, object)) {
            return Err(malformed("an action that does not fit its object"));
        }
    }
    let expires_at = match body.expires_secs {
        None => None,
        Some(secs) if (1..=315_360_000).contains(&secs) => {
            Some(Timestamp::now() + synapse::time::SignedDuration::from_secs(secs))
        }
        Some(_) => return Err(malformed("expires_secs")),
    };
    let mut owner_edit = false;
    if !holder {
        // What the issuer cannot see is answered as absent: no oracle through the grant API.
        if body
            .objects
            .iter()
            .any(|o| !asks(&shared, &session, access::Action::See, o))
        {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_object",
                "no such agent or room",
            ));
        }
        owner_edit = body
            .objects
            .iter()
            .all(|o| asks(&shared, &session, access::Action::EditRule, o));
        let shares = || {
            body.objects.iter().all(|o| {
                asks(&shared, &session, access::Action::Grant, o)
                    && body.actions.iter().all(|a| asks(&shared, &session, *a, o))
            })
        };
        if !owner_edit && !shares() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!(
                    "{} may give rights over these only with {} (as their owner), or {} and each action it gives (sharing a subset)",
                    shown_role(&session.global_id),
                    access::Action::EditRule.name(),
                    access::Action::Grant.name()
                ),
            ));
        }
    }
    let now = Timestamp::now();
    let grant = access::Grant {
        principal: body.principal.clone(),
        actions: body.actions.clone(),
        objects: body.objects.clone(),
        legacy: false,
        provisioned: false,
        id: String::new(),
        issued_by: (!holder).then(|| session.global_id.clone()),
        owner_edit,
        issued_at: Some(now),
        expires_at,
        sensitive: body.sensitive,
    };
    let id = shared
        .access
        .add_grant(grant)
        .map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable", e))?;
    access_event(
        &shared,
        &session,
        "grant",
        format!(
            "{id} to {} over {:?}",
            shown_role(&body.principal),
            body.objects
        ),
    );
    Ok(
        axum::Json(json!({ "id": id, "issued_by": (!holder).then(|| session.global_id.clone()) }))
            .into_response(),
    )
}

/// `POST /v1/access/revoke {id}`: the account holder, the role that issued the grant, or a role
/// that owns every object it covers. What was delegated from the grant stops with it. A grant the
/// caller has no hand in is answered as absent.
async fn grant_revoke(
    state: State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let shared = state.0;
    let session = authed(&shared, &headers)?;
    let body: GrantIdBody = parse(&headers, &body)?;
    let unknown = || ApiError::new(StatusCode::NOT_FOUND, "unknown_grant", "no such grant");
    let grant = shared.access.grant(&body.id).ok_or_else(unknown)?;
    let mine = principal_of(&session).account_holder
        || grant.issued_by.as_deref() == Some(session.global_id.as_str())
        || grant
            .objects
            .iter()
            .all(|o| asks(&shared, &session, access::Action::EditRule, o));
    if !mine {
        return Err(unknown());
    }
    shared
        .access
        .remove_grant(&body.id)
        .map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable", e))?;
    access_event(&shared, &session, "revoke", body.id.clone());
    Ok(axum::Json(json!({ "id": body.id, "revoked": true })).into_response())
}

/// `GET /v1/access/grants`: the grants the caller issued or holds; the account holder sees all.
async fn grants_list(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let holder = principal_of(&session).account_holder;
    let me = session.global_id.as_str();
    let grants: Vec<Value> = shared
        .access
        .snapshot()
        .grants
        .into_iter()
        .filter(|g| holder || g.issued_by.as_deref() == Some(me) || g.principal == me)
        .map(|g| {
            json!({
                "id": g.id,
                "principal": g.principal,
                "actions": g.actions.iter().map(|a| a.name()).collect::<Vec<_>>(),
                "objects": g.objects,
                "issued_by": g.issued_by,
                "owner_edit": g.owner_edit,
                "legacy": g.legacy,
                "sensitive": g.sensitive,
                "expires_at": g.expires_at.map(|at| at.to_rfc3339()),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "grants": grants })).into_response())
}

/// `GET /v1/rooms`: the rooms the caller may see (`synapse:see` on the room).
async fn rooms_list(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = authed(&shared, &headers)?;
    let rooms = locked(&shared.mailbox)?.rooms_snapshot();
    let principal = principal_of(&session);
    let out: Vec<serde_json::Value> = rooms
        .rooms
        .iter()
        .filter(|(id, _)| {
            shared
                .access
                .decide(
                    principal,
                    access::Action::See,
                    &format!("room:{id}"),
                    access::Freshness::Cached,
                )
                .allowed()
        })
        .map(|(id, r)| {
            json!({
                "room": id,
                "creator": r.creator,
                "join_policy": r.join_policy,
                "default_send": r.default_send,
                "members": r.members.len(),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "rooms": out })).into_response())
}

/// `list`'s entries. When the depths could not be read (a poisoned mailbox or a failed store),
/// every `pending` is `null` and the rest is still served: presence lives in memory and is still
/// right, and a watcher that also reads `online` here must not lose it to one unreadable field
/// (S-1, PM amendment). Consumers treat `null` as unknown.
fn list_entries(
    roles: &RolesState,
    presence: &HashMap<String, Presence>,
    depths: Option<&BTreeMap<String, Depth>>,
    launches: &launch::Table,
    online_window: synapse::time::SignedDuration,
    now: Timestamp,
    include_retired: bool,
) -> Vec<Value> {
    roles
        .roles
        .iter()
        .filter(|(_, record)| include_retired || record.retired_at.is_none())
        .map(|(global_id, record)| {
            let seen = presence.get(global_id);
            let pending = depths.map(|all| {
                let depth = all.get(global_id).copied().unwrap_or_default();
                json!({
                    "queued": depth.queued,
                    "leased": depth.leased,
                    "dead": depth.dead,
                    "oldest_enqueued_at": depth.oldest_enqueued_at.map(|at| at.to_rfc3339()),
                })
            });
            json!({
                "global_id": global_id,
                "epoch": record.epoch,
                "retired_at": record.retired_at.map(|at| at.to_rfc3339()),
                "online": seen.is_some_and(|p| now - p.last_seen <= online_window),
                "last_seen": seen.map(|p| p.last_seen.to_rfc3339()),
                "summary": seen.and_then(|p| p.summary.clone()),
                "cwd": seen.and_then(|p| p.cwd.clone()),
                "repo": seen.and_then(|p| p.repo.clone()),
                "pending": pending,
                "launch": launches.view(global_id),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use synapse::roles::RoleRecord;

    fn gone(from: &str) -> Exhausted {
        Exhausted {
            to: "b@acct".into(),
            from: from.into(),
            message_id: "a@acct/m1".into(),
            enqueued_at: Timestamp::now() - synapse::time::SignedDuration::from_mins(31),
            attempts: 4,
            quiet: false,
            expired: false,
        }
    }

    /// A lost message earns its sender one notice in the documented shape; a lost NOTICE earns
    /// none. Sabotage: dropping the `NOTICE_SENDER` check makes the second assertion fail.
    #[test]
    fn a_lost_message_is_reported_to_its_sender_and_a_lost_notice_is_not() {
        let notice = unacked_notice(&gone("a@acct"), "acct", Timestamp::now()).expect("a notice");
        assert_eq!(
            (notice.to.as_str(), notice.from.as_str()),
            ("a@acct", "synapsed@acct")
        );
        assert_eq!(
            String::from_utf8(notice.body).unwrap(),
            "[UNACKED] to=b id=a@acct/m1 age=31m attempts=4"
        );
        assert!(unacked_notice(&gone("synapsed@acct"), "acct", Timestamp::now()).is_none());
    }

    /// S-1: with depths, each entry carries them; without (the mailbox could not be read), every
    /// `pending` is `null` and presence is still served.
    #[test]
    fn list_entries_carry_pending_or_null() {
        let now = Timestamp::now();
        let mut roles = RolesState::default();
        for role in ["alpha@acct", "beta@acct"] {
            roles.roles.insert(
                role.to_string(),
                RoleRecord {
                    epoch: 4,
                    claimed_at: now,
                    last_seen: None,
                    retired_at: None,
                },
            );
        }
        let mut presence = HashMap::new();
        presence.insert(
            "alpha@acct".to_string(),
            Presence {
                last_seen: now,
                summary: Some("busy".into()),
                cwd: None,
                repo: None,
            },
        );
        let mut depths = BTreeMap::new();
        depths.insert(
            "alpha@acct".to_string(),
            Depth {
                queued: 2,
                leased: 1,
                dead: 3,
                oldest_enqueued_at: Some(now),
            },
        );

        let with = list_entries(
            &roles,
            &presence,
            Some(&depths),
            &launch::Table::new(now),
            ONLINE_WINDOW,
            now,
            false,
        );
        assert_eq!(with[0]["pending"]["queued"], 2);
        assert_eq!(with[0]["pending"]["leased"], 1);
        assert_eq!(with[0]["pending"]["dead"], 3);
        assert_eq!(with[0]["pending"]["oldest_enqueued_at"], now.to_rfc3339());
        assert_eq!(
            with[1]["pending"],
            json!({"queued": 0, "leased": 0, "dead": 0, "oldest_enqueued_at": null}),
            "a role with no mail"
        );

        let without = list_entries(
            &roles,
            &presence,
            None,
            &launch::Table::new(now),
            ONLINE_WINDOW,
            now,
            false,
        );
        for entry in &without {
            assert!(entry["pending"].is_null(), "{entry}");
            assert_eq!(entry["epoch"], 4);
        }
        assert_eq!(without[0]["online"], true, "presence survives");
        assert_eq!(without[0]["summary"], "busy");
    }

    /// L1: a retired role is left out of `list` unless asked for, and then carries `retired_at`.
    #[test]
    fn retired_roles_are_hidden_unless_asked() {
        let now = Timestamp::now();
        let mut roles = RolesState::default();
        for (role, retired_at) in [("alpha@acct", None), ("gone@acct", Some(now))] {
            roles.roles.insert(
                role.to_string(),
                RoleRecord {
                    epoch: 1,
                    claimed_at: now,
                    last_seen: None,
                    retired_at,
                },
            );
        }
        let entries = |include_retired| {
            list_entries(
                &roles,
                &HashMap::new(),
                None,
                &launch::Table::new(now),
                ONLINE_WINDOW,
                now,
                include_retired,
            )
        };
        let shown = entries(false);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0]["global_id"], "alpha@acct");
        assert!(shown[0]["retired_at"].is_null());
        let all = entries(true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[1]["global_id"], "gone@acct");
        assert_eq!(all[1]["retired_at"], now.to_rfc3339());
    }

    /// P5: the defaults `synapsed` runs with are the plan's table, not `LimiterConfig::default()`
    /// (5 free, 1 s to 60 s), which would slow the 6th CLI command in 5 minutes.
    #[test]
    fn the_default_budgets_are_the_planned_ones() {
        let c = SecurityConfig::default();
        let row = |l: &LimiterConfig| {
            (
                l.free_failures,
                l.base_delay.as_millis(),
                l.max_delay.as_millis(),
                l.max_keys,
                l.lockout_after,
            )
        };
        assert_eq!(row(&c.bearer), (10, 250, 10_000, 16, u32::MAX));
        assert_eq!(row(&c.claim), (5, 500, 30_000, 10_000, u32::MAX));
        assert_eq!(row(&c.health), (300, 10, 2_000, 4, u32::MAX));
        assert_eq!(row(&c.misuse), (20, 250, 10_000, 10_000, u32::MAX));
        assert_eq!(c.event_interval, std::time::Duration::from_secs(1));
    }

    /// ROADMAP row 37c: `/v1/health` says what state the mailbox is in without ever failing the probe
    /// (a non-ok reply reads as a squat to clients). It never waits on the lock either.
    #[test]
    fn mailbox_state_reads_the_lock_without_waiting() {
        use synapse::mailbox::MemoryStore;
        let mailbox = Mutex::new(
            Mailbox::open_volatile(MemoryStore::new(), MailConfig::default(), Timestamp::now())
                .unwrap(),
        );
        assert_eq!(mailbox_state(&mailbox), "ok");
        {
            let _held = mailbox.lock().unwrap();
            assert_eq!(
                mailbox_state(&mailbox),
                "busy",
                "held by a handler: reported, not waited for"
            );
        }
        let poisoned = Arc::new(mailbox);
        let holder = Arc::clone(&poisoned);
        let _ = std::thread::spawn(move || {
            let _guard = holder.lock().unwrap();
            panic!("poison the mutex on purpose");
        })
        .join();
        assert_eq!(mailbox_state(&poisoned), "unavailable");
    }

    /// #77 D2: `locked` on a poisoned mutex is 503 `store_unavailable`; on a healthy one it yields
    /// the guard. A poisoned lock is unreachable over HTTP without a test hook, so it is poisoned
    /// directly here: a thread panics while holding the guard.
    #[test]
    fn locked_maps_a_poisoned_mutex_to_503_store_unavailable() {
        let healthy = Mutex::new(1u8);
        let Ok(guard) = locked(&healthy) else {
            panic!("a healthy mutex must lock");
        };
        assert_eq!(*guard, 1);
        drop(guard);

        let poisoned = Arc::new(Mutex::new(1u8));
        let holder = Arc::clone(&poisoned);
        let joined = std::thread::spawn(move || {
            let _guard = holder.lock().unwrap();
            panic!("poison the mutex on purpose");
        })
        .join();
        assert!(joined.is_err(), "precondition: the thread panicked");
        assert!(
            poisoned.is_poisoned(),
            "precondition: the mutex is poisoned"
        );

        let Err(error) = locked(&poisoned) else {
            panic!("a poisoned mutex must not lock");
        };
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.body["error"], "store_unavailable");
    }
}
