// SPDX-License-Identifier: MIT OR Apache-2.0
//! The daemon's settings through ConfigurAnt: `SYNAPSE_ADDR`, `SYNAPSE_MAILBOX_STORE`,
//! `SYNAPSE_LAUNCHER_ROLES` and `SYNAPSE_ALERT_ROLES` as they always were, plus the same four in an
//! optional `<home>/synapsed.toml` ([`FILE_NAME`]). The environment wins over the file, the file over
//! the defaults. The schema is `synapsed.schema.toml`, compiled in. Pure: the environment and the
//! file's text come in as data, so every rule here is tested without a process.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use configurant::modules::ports::Ports;
use configurant::{Loader, Modules, Origin, Schema};

/// The file in the home that may set the same values.
pub const FILE_NAME: &str = "synapsed.toml";

const SCHEMA: &str = include_str!("../synapsed.schema.toml");

/// What `synapsed` reads at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Where to listen (default `127.0.0.1:7920`).
    pub addr: SocketAddr,
    /// A pinned mailbox store id (`redb`, `sqlite`), or `None` to follow the recorded choice.
    pub store_pin: Option<String>,
    /// Whether the pin came from `SYNAPSE_MAILBOX_STORE` (the deprecated route) and not the file.
    pub store_pin_from_env: bool,
    /// Roles that may read launch signals; empty means launch is off.
    pub launcher_roles: Vec<String>,
    /// Senders (`role` or `role@account`) whose pending mail counts toward a launch signal; empty
    /// means no signal at all.
    pub launch_senders: Vec<String>,
    /// Whether that list is consulted (`list`, the default) or every authenticated sender may raise
    /// a signal (`any`).
    pub launch_senders_mode: crate::launch::SendersMode,
    /// Roles that receive security alerts as mail.
    pub alert_roles: Vec<String>,
    /// Roles a new lane may see and message, and be seen and messaged by, from its first claim
    /// (default `pm`; empty means a new lane is deny-all).
    pub default_peers: Vec<String>,
    /// A role idle this many days is retired (file only; default 30).
    pub role_ttl_days: u32,
    /// Mail waits this many seconds for an offline role before its senders are told.
    pub stall_after_secs: u64,
    /// A role that stays stalled is announced again after this many seconds.
    pub stall_realert_secs: u64,
    /// A session unused this many hours expires (file only; default 24).
    pub session_ttl_hours: u32,
    /// Seconds an unacked message stays hidden after each delivery (see `MailConfig::redelivery_gaps`);
    /// empty means no back-off.
    pub redelivery_gaps_secs: Vec<u64>,
}

/// Resolve the settings from `env` (the whole process environment is fine) and the text of
/// `<home>/synapsed.toml`, if there is one.
///
/// # Errors
/// A message for the operator: a file that does not parse, a key it does not know, an address that
/// is not one, or a role that is not a valid name. An empty `SYNAPSE_MAILBOX_STORE` counts as unset,
/// as it always did.
pub fn load(env: &BTreeMap<String, String>, file: Option<&str>) -> Result<Settings, String> {
    let schema = Schema::parse(SCHEMA).map_err(|e| format!("the built-in schema: {e}"))?;
    let env: BTreeMap<String, String> = env
        .iter()
        .filter(|(name, value)| !(name.as_str() == "SYNAPSE_MAILBOX_STORE" && value.is_empty()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // Port 0 ("any free port") stays accepted: the tests and `synapsectl` start daemons that way.
    let mut modules = Modules::new();
    modules
        .register(Box::new(Ports::new().allow_zero()))
        .map_err(|e| format!("the ports module: {e}"))?;
    let mut loader = Loader::new(&schema).modules(&modules).env(env);
    if let Some(text) = file {
        loader = loader.file(FILE_NAME, text);
    }
    let config = loader.build().map_err(|e| e.to_string())?;

    let raw: String = config.get("listen.addr").map_err(|e| e.to_string())?;
    let addr: SocketAddr = raw.parse().map_err(|_| {
        format!("listen.addr {raw:?} is not an address (set SYNAPSE_ADDR, or listen.addr in {FILE_NAME})")
    })?;
    let roles = |key: &str| -> Result<Vec<String>, String> {
        let list: Vec<String> = config.get(key).map_err(|e| e.to_string())?;
        let list: Vec<String> = list.into_iter().filter(|r| !r.is_empty()).collect();
        match list.iter().find(|r| !synapse::keystore::valid_name(r)) {
            Some(bad) => Err(format!("{key}: {bad:?} is not a role name")),
            None => Ok(list),
        }
    };
    let senders: Vec<String> = config.get("launch.senders").map_err(|e| e.to_string())?;
    let launch_senders: Vec<String> = senders.into_iter().filter(|r| !r.is_empty()).collect();
    if let Some(bad) = launch_senders.iter().find(|entry| {
        let (role, account) = entry.split_once('@').unwrap_or((entry, "x"));
        !synapse::keystore::valid_name(role) || !synapse::keystore::valid_name(account)
    }) {
        return Err(format!(
            "launch.senders: {bad:?} is not a role or role@account"
        ));
    }
    let mode_text: String = config
        .get("launch.senders_mode")
        .map_err(|e| e.to_string())?;
    let launch_senders_mode = crate::launch::SendersMode::parse(&mode_text)?;
    let days: i64 = config
        .get("liveness.role_ttl_days")
        .map_err(|e| e.to_string())?;
    let role_ttl_days = u32::try_from(days)
        .ok()
        .filter(|d| *d >= 1)
        .ok_or_else(|| format!("liveness.role_ttl_days is {days}: it must be at least 1"))?;
    let secs = |key: &str| -> Result<u64, String> {
        let n: i64 = config.get(key).map_err(|e| e.to_string())?;
        u64::try_from(n)
            .ok()
            .filter(|s| *s >= 1)
            .ok_or_else(|| format!("{key} is {n}: it must be at least 1"))
    };
    let stall_after_secs = secs("liveness.stall_after_secs")?;
    let stall_realert_secs = secs("liveness.stall_realert_secs")?;
    let hours: i64 = config.get("session.ttl_hours").map_err(|e| e.to_string())?;
    let session_ttl_hours = u32::try_from(hours)
        .ok()
        .filter(|h| *h >= 1)
        .ok_or_else(|| format!("session.ttl_hours is {hours}: it must be at least 1"))?;
    let gaps: Vec<String> = config
        .get("delivery.gaps_secs")
        .map_err(|e| e.to_string())?;
    let redelivery_gaps_secs = gaps
        .iter()
        .map(|g| g.trim())
        .filter(|g| !g.is_empty())
        .map(|g| {
            g.parse::<u64>()
                .ok()
                .filter(|s| (1..=86_400).contains(s))
                .ok_or_else(|| {
                    format!(
                        "delivery.gaps_secs: {g:?} is not a whole number of seconds from 1 to 86400"
                    )
                })
        })
        .collect::<Result<Vec<u64>, String>>()?;
    if redelivery_gaps_secs.len() > 16 {
        return Err("delivery.gaps_secs: at most 16 gaps".to_string());
    }
    let store_pin: Option<String> = config.get("storage.id").ok();
    let store_pin_from_env = store_pin.is_some()
        && config.explain("storage.id").is_ok_and(|e| {
            e.chain
                .iter()
                .any(|line| line.wins && matches!(line.origin, Origin::Env(_)))
        });
    Ok(Settings {
        addr,
        store_pin,
        store_pin_from_env,
        launcher_roles: roles("launch.roles")?,
        launch_senders,
        launch_senders_mode,
        stall_after_secs,
        stall_realert_secs,
        alert_roles: roles("alert.roles")?,
        default_peers: roles("access.default_peers")?,
        role_ttl_days,
        session_ttl_hours,
        redelivery_gaps_secs,
    })
}
