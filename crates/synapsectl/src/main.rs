// SPDX-License-Identifier: MIT OR Apache-2.0
//! `synapse`: the plain command line adapter (plan adapter (c)). M2 adds the identity commands:
//! `synapse id init --account <name>` and `synapse id show [--role <role>]`.
//!
//! Output carries names, key ids and validity windows only: never key material, never the
//! keystore's path (spec `docs/superpowers/specs/2026-10-01-m2-keystore-design.md` §3.3).
//!
//! M5b adds the mail commands over `synapsed`, which they start if it is not running:
//! `synapse claim|send|inbox|ack|dead|requeue|list|stats --role <role>` (or `SYNAPSE_ROLE`).
//! `inbox`, `dead`, `list` and `stats` print one JSON object per line. Session tokens are never printed.

use std::io::{IsTerminal, Read, Write};
use std::process::ExitCode;

mod checker;

use clap::{Parser, Subcommand};
use serde_json::json;
use synapse::certificate::Permission;
use synapse::keystore::{
    Keystore, KeystoreError, RolePublicKeys, account_name, default_home, valid_name,
};
use synapse::security_events::SecurityEventKind;

use synapsed_client::{Daemon, MailError, encode_body, events, inbox_line, printable};

#[derive(Parser)]
#[command(name = "synapse", about = "Synapse command line", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Identity: the account key and per-role keys kept in the keystore.
    #[command(subcommand)]
    Id(IdCommand),
    /// Which store holds the mailbox: list what this build offers, record the one to use.
    #[cfg(feature = "storage")]
    #[command(subcommand)]
    Storage(StorageCommand),
    /// Shared state between lanes: one record per cross-lane thread, written by compare-and-set.
    #[command(subcommand)]
    State(StateCommand),
    /// Rooms: a shared channel whose joined, online members receive what is posted. Post with
    /// `send --to <room>`; sending never joins.
    #[command(subcommand)]
    Room(RoomCommand),
    /// Who may see, message, join and post: give a role rights over an agent or a room, take a
    /// grant back, list the grants you issued or hold. The account holder may give anything; a
    /// room's creator gives rights about its own room; anyone may pass on a subset of what it
    /// holds (and a grant lasts only while its issuer still holds what it gave).
    #[command(subcommand)]
    Access(AccessCommand),
    /// Which other accounts this node believes: list the knocks (first contacts from accounts nobody
    /// pinned, which grant nothing), and pin an account key from one. Adding an account is the
    /// holder's act, never a message's.
    #[command(subcommand)]
    Trust(TrustCommand),
    /// Claim a role on the daemon (taking it over if another holder has it).
    ///
    /// The session is cached per role in this home, so every `synapse` command for the role here
    /// uses the new claim: one holder per (home, role).
    Claim {
        #[command(flatten)]
        role: RoleArg,
    },
    /// Send a message: the MESSAGE argument, else standard input.
    Send {
        #[command(flatten)]
        role: RoleArg,
        /// The recipient: `<role>` on this account, or `<role>@<account>`.
        #[arg(long)]
        to: String,
        /// A message id of your own, for idempotent resends (default: a fresh UUID).
        #[arg(long)]
        id: Option<String>,
        /// How the body is written: `L0` (free prose) or `L1:message-formats/1` (the daemon checks
        /// it and refuses a message that is not one). Default: undeclared, the soft lint.
        #[arg(long)]
        mode: Option<String>,
        message: Option<String>,
    },
    /// Fetch waiting messages, one JSON object per line. Each stays leased until acked.
    Inbox {
        #[command(flatten)]
        role: RoleArg,
        #[arg(long)]
        max: Option<usize>,
        #[arg(long)]
        lease_secs: Option<i64>,
    },
    /// Acknowledge a fetched message, removing it from the inbox.
    Ack {
        #[command(flatten)]
        role: RoleArg,
        message_id: String,
    },
    /// List the role's dead set: messages leased the daemon's delivery cap of times and never
    /// acked, set aside (not dropped), one JSON object per line. `ack` one to discard it.
    Dead {
        #[command(flatten)]
        role: RoleArg,
    },
    /// Put a dead message back in the role's inbox with its delivery count reset.
    Requeue {
        #[command(flatten)]
        role: RoleArg,
        message_id: String,
    },
    /// Retire a role now: it leaves `list` unless `--include-retired`, and keeps its epoch and its
    /// queued mail. Needs the `role-admin` grant. A claim by the role itself brings it back.
    Retire {
        #[command(flatten)]
        role: RoleArg,
        /// The role to retire (a name, not `name@account`).
        target: String,
    },
    /// Bring a retired role back and restart its idle clock. Needs the `role-admin` grant.
    Revive {
        #[command(flatten)]
        role: RoleArg,
        /// The role to revive (a name, not `name@account`).
        target: String,
    },
    /// List the launch signals: roles with mail and no live session, as the daemon's JSON reply.
    /// Only the configured launcher role may call it.
    Waiting {
        #[command(flatten)]
        role: RoleArg,
        /// Hold the request up to this many seconds for a signal (0 answers at once).
        #[arg(long, default_value_t = 0)]
        wait: u64,
    },
    /// Answer one launch signal. Only the configured launcher role may call it; a signal that is
    /// no longer open answers `stale_signal`.
    LaunchResult {
        #[command(flatten)]
        role: RoleArg,
        /// The role the signal is for (a name, not `name@account`).
        target: String,
        /// The signal id, as `waiting` printed it.
        #[arg(long)]
        signal_id: String,
        /// The epoch, as `waiting` printed it.
        #[arg(long)]
        epoch: String,
        /// Which attempt this answers, as `waiting` printed it.
        #[arg(long)]
        attempt: u32,
        /// started, already-running, refused or failed.
        #[arg(long)]
        outcome: String,
        /// A short reason code.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Forget a role's launch state (a `refused` or `unreachable` verdict included) and start a
    /// new epoch, so the launcher tries it again. Only the configured launcher role may do this.
    LaunchClear {
        #[command(flatten)]
        role: RoleArg,
        /// The role whose launch state to clear (a name, not `name@account`).
        target: String,
    },
    /// Stop the daemon cleanly (it exits 0, so the scheduled task does not retry). Needs the
    /// `daemon-admin` grant. Start it again afterwards the way you started it.
    Shutdown {
        #[command(flatten)]
        role: RoleArg,
    },
    /// Per-role message counters since this daemon started (a restart begins again from zero):
    /// `sent`, `acked`, `redelivered`, `expired`, one JSON object per line, each with the
    /// daemon's `scope` and `since`. With `--daemon`: instead one object about the daemon itself,
    /// `scope`, `since` and `launch_senders_set` (whether `SYNAPSE_LAUNCH_SENDERS` lists anyone;
    /// false means launch signals are off).
    Stats {
        #[command(flatten)]
        role: RoleArg,
        #[arg(long)]
        daemon: bool,
    },
    /// List every role the daemon knows, with presence, one JSON object per line. `--cwd` and
    /// `--repo` keep only roles whose self-reported presence matches exactly (a role that reports
    /// none never matches).
    List {
        #[command(flatten)]
        role: RoleArg,
        /// Only roles whose reported working directory is exactly this.
        #[arg(long)]
        cwd: Option<String>,
        /// Only roles whose reported repo is exactly this.
        #[arg(long)]
        repo: Option<String>,
        /// Also list roles retired for being idle past the ttl (each carries `retired_at`).
        #[arg(long)]
        include_retired: bool,
    },
}

/// A condition is `FACT,OP,VALUE` (`crate_version:synapse,ge,6.0.0`; `exists` and `absent` take no
/// value). A blocker is a record id (`T-12`) or a condition.
#[derive(Subcommand)]
enum StateCommand {
    /// Create a record; prints it as one JSON object.
    New {
        #[command(flatten)]
        role: RoleArg,
        #[arg(long)]
        title: String,
        /// A party (repeatable). The creator must be one.
        #[arg(long = "party", required = true)]
        parties: Vec<String>,
        #[arg(long)]
        owner: String,
        /// open (default), blocked, waiting, done or cancelled.
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        /// A fact that makes the record true or done (repeatable).
        #[arg(long = "verify")]
        verify: Vec<String>,
        /// What a blocked record waits on (repeatable).
        #[arg(long = "blocked-on")]
        blocked_on: Vec<String>,
    },
    /// Print one record as JSON.
    Show {
        #[command(flatten)]
        role: RoleArg,
        id: String,
    },
    /// Print the records you may see, one JSON object per line.
    List {
        #[command(flatten)]
        role: RoleArg,
        /// Comma-separated states.
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        party: Option<String>,
    },
    /// Change a record, if it is still at --rev. A stale --rev changes nothing and says so.
    Set {
        #[command(flatten)]
        role: RoleArg,
        id: String,
        /// The revision you read.
        #[arg(long)]
        rev: u64,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        /// Replace the parties (repeatable).
        #[arg(long = "party")]
        parties: Vec<String>,
        /// Replace the verify list (repeatable).
        #[arg(long = "verify")]
        verify: Vec<String>,
        #[arg(long)]
        clear_verify: bool,
        /// Replace what the record is blocked on (repeatable).
        #[arg(long = "blocked-on")]
        blocked_on: Vec<String>,
        #[arg(long)]
        clear_blocked_on: bool,
    },
    /// Render the board: every record you may read, as one Markdown table (default) or JSON, with
    /// what the checker observed beside each claim, and STALE / NEVER VERIFIED marked.
    Export {
        #[command(flatten)]
        role: RoleArg,
        /// `md` (default) or `json`.
        #[arg(long, default_value = "md")]
        format: String,
        /// Comma-separated states.
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        party: Option<String>,
    },
    /// Print a record's history, one JSON entry per line.
    History {
        #[command(flatten)]
        role: RoleArg,
        id: String,
    },
    /// Run the checker: look up the facts open records name (crates.io, GitHub) and report them.
    /// Needs the `state-derive` grant (`synapse id grant --role <role> state-derive`); run it as
    /// the checker role. Nothing else may write a fact.
    Check {
        #[command(flatten)]
        role: RoleArg,
        /// One pass, then exit (default: repeat).
        #[arg(long)]
        once: bool,
        /// Seconds between passes.
        #[arg(long, default_value_t = 300)]
        interval: u64,
        /// The environment variable holding a GitHub token (none: GitHub's unauthenticated limits).
        #[arg(long, default_value = "SYNAPSE_CHECKER_GITHUB_TOKEN")]
        github_token_env: String,
        #[arg(long, default_value = "https://crates.io")]
        crates_url: String,
        #[arg(long, default_value = "https://api.github.com")]
        github_url: String,
    },
}

fn condition_json(text: &str) -> Result<serde_json::Value, MailError> {
    let bad = || {
        MailError::Usage(format!(
            "`{}` is not FACT,OP,VALUE (OP: eq, ge, exists, absent)",
            printable(text)
        ))
    };
    let mut parts = text.splitn(3, ',');
    let fact = parts.next().filter(|f| !f.is_empty()).ok_or_else(bad)?;
    let op = parts.next().ok_or_else(bad)?;
    let value = parts.next().unwrap_or("");
    Ok(json!({ "fact": fact, "op": op, "value": value }))
}

fn blocker_json(text: &str) -> Result<serde_json::Value, MailError> {
    if text.starts_with("T-") {
        Ok(json!({ "record": text }))
    } else {
        Ok(json!({ "condition": condition_json(text)? }))
    }
}

fn state_command(home: &std::path::Path, command: StateCommand) -> Result<(), MailError> {
    let conditions = |v: &[String]| {
        v.iter()
            .map(|c| condition_json(c))
            .collect::<Result<Vec<_>, _>>()
    };
    let blockers = |v: &[String]| {
        v.iter()
            .map(|c| blocker_json(c))
            .collect::<Result<Vec<_>, _>>()
    };
    let query = |id: &str| id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    // The record is the command's output, written as data rather than formatted into a log line.
    let print_record = |reply: &serde_json::Value| -> Result<(), MailError> {
        let mut out = std::io::stdout().lock();
        out.write_all(reply["record"].to_string().as_bytes())?;
        out.write_all(b"\n")?;
        Ok(())
    };
    match command {
        StateCommand::New {
            role,
            title,
            parties,
            owner,
            state,
            notes,
            verify,
            blocked_on,
        } => {
            let mut body = json!({
                "title": title,
                "parties": parties,
                "owner": owner,
                "verify": conditions(&verify)?,
                "blocked_on": blockers(&blocked_on)?,
            });
            if let Some(state) = state {
                body["state"] = json!(state);
            }
            if let Some(notes) = notes {
                body["notes"] = json!(notes);
            }
            let daemon = connect(home, &role)?;
            print_record(&daemon.state_create_signed(&role.role, &body)?)?;
        }
        StateCommand::Show { role, id } => {
            if !query(&id) {
                return Err(MailError::Usage("not a record id".into()));
            }
            let daemon = connect(home, &role)?;
            print_record(&daemon.call(&role.role, &format!("/v1/state/get?id={id}"), None)?)?;
        }
        StateCommand::List { role, state, party } => {
            let mut path = String::from("/v1/state/list?");
            if let Some(state) = state {
                if !state.bytes().all(|b| b.is_ascii_lowercase() || b == b',') {
                    return Err(MailError::Usage(
                        "--state is comma-separated state names".into(),
                    ));
                }
                path.push_str(&format!("state={state}&"));
            }
            if let Some(party) = party {
                if !valid_name(&party) {
                    return Err(MailError::Usage("--party is a role name".into()));
                }
                path.push_str(&format!("party={party}&"));
            }
            let daemon = connect(home, &role)?;
            let reply = daemon.call(&role.role, path.trim_end_matches(['?', '&']), None)?;
            for record in reply["records"].as_array().into_iter().flatten() {
                println!("{record}");
            }
        }
        StateCommand::Set {
            role,
            id,
            rev,
            title,
            owner,
            state,
            notes,
            parties,
            verify,
            clear_verify,
            blocked_on,
            clear_blocked_on,
        } => {
            let mut patch = serde_json::Map::new();
            let mut put = |k: &str, v: serde_json::Value| {
                patch.insert(k.to_string(), v);
            };
            if let Some(v) = title {
                put("title", json!(v));
            }
            if let Some(v) = owner {
                put("owner", json!(v));
            }
            if let Some(v) = state {
                put("state", json!(v));
            }
            if let Some(v) = notes {
                put("notes", json!(v));
            }
            if !parties.is_empty() {
                put("parties", json!(parties));
            }
            if !verify.is_empty() || clear_verify {
                put("verify", json!(conditions(&verify)?));
            }
            if !blocked_on.is_empty() || clear_blocked_on {
                put("blocked_on", json!(blockers(&blocked_on)?));
            }
            let daemon = connect(home, &role)?;
            print_record(&daemon.state_patch_signed(&role.role, &id, rev, &json!(patch))?)?;
        }
        StateCommand::Export {
            role,
            format,
            state,
            party,
        } => {
            if format != "md" && format != "json" {
                return Err(MailError::Usage("--format is md or json".into()));
            }
            let mut path = String::from("/v1/state/list?");
            if let Some(state) = state {
                if !state.bytes().all(|b| b.is_ascii_lowercase() || b == b',') {
                    return Err(MailError::Usage(
                        "--state is comma-separated state names".into(),
                    ));
                }
                path.push_str(&format!("state={state}&"));
            }
            if let Some(party) = party {
                if !valid_name(&party) {
                    return Err(MailError::Usage("--party is a role name".into()));
                }
                path.push_str(&format!("party={party}&"));
            }
            let daemon = connect(home, &role)?;
            let reply = daemon.call(&role.role, path.trim_end_matches(['?', '&']), None)?;
            // The daemon already applied the access rule; each row is a record with `derived` beside it.
            let views = reply["records"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|row| {
                    let record = serde_json::from_value(row.clone())?;
                    let derived = serde_json::from_value(row["derived"].clone())?;
                    Ok((record, derived))
                })
                .collect::<Result<Vec<synapse::state::View>, serde_json::Error>>()
                .map_err(|e| {
                    MailError::Usage(format!(
                        "the daemon sent a record this build cannot read: {e}"
                    ))
                })?;
            let now = synapse::time::Timestamp::now();
            let mut out = std::io::stdout().lock();
            if format == "json" {
                writeln!(out, "{}", synapse::state::render_json(&views, now))?;
            } else {
                out.write_all(synapse::state::render_markdown(&views, now).as_bytes())?;
            }
        }
        StateCommand::Check {
            role,
            once,
            interval,
            github_token_env,
            crates_url,
            github_url,
        } => {
            let forge = checker::Forge::new(
                &crates_url,
                &github_url,
                Box::new(checker::EnvToken(github_token_env)),
            )?;
            loop {
                // Connect afresh each pass: a daemon that restarted is a new instance.
                let pass = connect(home, &role)
                    .and_then(|daemon| checker::check_once(&daemon, &role.role, &forge));
                match pass {
                    Ok(p) => println!(
                        "checked {} facts: {} found, {} absent, {} failed",
                        p.found + p.absent + p.failed,
                        p.found,
                        p.absent,
                        p.failed
                    ),
                    Err(e) if once => return Err(e),
                    Err(e) => eprintln!("error: {e}"),
                }
                if once {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_secs(interval.max(1)));
            }
        }
        StateCommand::History { role, id } => {
            if !query(&id) {
                return Err(MailError::Usage("not a record id".into()));
            }
            let daemon = connect(home, &role)?;
            let reply = daemon.call(&role.role, &format!("/v1/state/history?id={id}"), None)?;
            for entry in reply["entries"].as_array().into_iter().flatten() {
                println!("{entry}");
            }
        }
    }
    Ok(())
}

/// `synapse room ...`: thin calls on the daemon's `/v1/rooms*` routes. A room is `name` or
/// `name@account`. Each prints the daemon's reply as one JSON line.
#[derive(Subcommand)]
enum RoomCommand {
    /// Create a room (needs `room-create`). Only you and the account holder see it until a rule
    /// says otherwise.
    Create {
        #[command(flatten)]
        role: RoleArg,
        room: String,
    },
    /// Delete a room you created or moderate.
    Delete {
        #[command(flatten)]
        role: RoleArg,
        room: String,
    },
    /// Set who may join and whether new joiners may post.
    Policy {
        #[command(flatten)]
        role: RoleArg,
        room: String,
        /// `open`, `invite-only`, or `allow-list` (with one or more --allow).
        #[arg(long)]
        join: String,
        /// A role (`role@account`) the allow-list admits; repeat for several.
        #[arg(long)]
        allow: Vec<String>,
        /// New joiners are muted (they receive, but do not post).
        #[arg(long)]
        muted: bool,
    },
    /// Invite a role (`role@account`); the invitation is used by that role's own join.
    Invite {
        #[command(flatten)]
        role: RoleArg,
        room: String,
        invitee: String,
    },
    /// Join a room as this role.
    Join {
        #[command(flatten)]
        role: RoleArg,
        room: String,
        /// `true`: receive only the posts that name this role (`@role`); `false`: everything.
        /// Leave it out to keep the current choice.
        #[arg(long)]
        mention_only: Option<bool>,
    },
    /// Leave a room.
    Leave {
        #[command(flatten)]
        role: RoleArg,
        room: String,
    },
    /// Who is in a room, and whether each member is online, retired and deliverable.
    Members {
        #[command(flatten)]
        role: RoleArg,
        room: String,
    },
    /// The rooms this role may see.
    List {
        #[command(flatten)]
        role: RoleArg,
    },
    /// Remove a member (it may rejoin if the policy allows).
    Remove {
        #[command(flatten)]
        role: RoleArg,
        room: String,
        /// `role@account`.
        member: String,
    },
    /// Remove a member and refuse its rejoining.
    Ban {
        #[command(flatten)]
        role: RoleArg,
        room: String,
        /// `role@account`.
        member: String,
    },
}

/// `synapse access ...`: thin calls on the daemon's `/v1/access/*` routes, each printing the
/// daemon's reply as one JSON line. An object is `agent:role@account` or `room:name@account`.
#[derive(Subcommand)]
enum AccessCommand {
    /// Give --to rights over one or more objects.
    Grant {
        #[command(flatten)]
        role: RoleArg,
        /// Who receives the rights: `role@account`.
        #[arg(long)]
        to: String,
        /// What it may do: see, send, join, post, manage-room, edit-rule or grant. Repeat.
        #[arg(long = "action", required = true)]
        actions: Vec<String>,
        /// What it is about: `agent:role@account`, `room:name@account`, or `agent:*` (the account
        /// holder only). Repeat.
        #[arg(long = "object", required = true)]
        objects: Vec<String>,
        /// The grant lapses after this many seconds.
        #[arg(long)]
        expires_secs: Option<i64>,
        /// Ask that decisions resting on this grant be checked live.
        #[arg(long)]
        sensitive: bool,
    },
    /// Take a grant back (what was passed on from it stops with it).
    Revoke {
        #[command(flatten)]
        role: RoleArg,
        /// The grant's id, from `grant` or `list`.
        id: String,
    },
    /// The grants this role issued or holds (the account holder sees all).
    List {
        #[command(flatten)]
        role: RoleArg,
    },
}

/// `synapse trust ...`: the trust book in the keystore home (`<home>/trust/`), one JSON line per row.
#[derive(Subcommand)]
enum TrustCommand {
    /// The knocks, most recent first: who claimed to be whom, and the account key id their chain
    /// named. A knock grants nothing.
    Knocks,
    /// The account keys pinned, oldest first.
    Pinned,
    /// Pin an account key that knocked. Get the account's public key from that account's holder (not
    /// from the knock, which carries only its hash), then type its key id back: there is no default
    /// and no yes flag. Refused unless the key hashes to the id typed and a knock names that id.
    Pin {
        /// Your name for the account; reporting only.
        #[arg(long)]
        label: String,
        /// The account's Ed25519 public key, 64 hex digits.
        #[arg(long, value_name = "HEX")]
        public_key: String,
        /// The key id (SHA-256 of the public key, hex) typed back as the confirmation.
        #[arg(long, value_name = "KEY_ID")]
        confirm_key_id: String,
    },
}

fn trust_command(home: &std::path::Path, command: TrustCommand) -> Result<(), MailError> {
    let book = synapse::keystore::trust_book::TrustBook::open(home);
    match command {
        TrustCommand::Knocks => {
            for knock in book.knocks()? {
                println!("{}", serde_json::to_string(&knock).map_err(json_err)?);
            }
        }
        TrustCommand::Pinned => {
            for pin in book.pinned()? {
                println!("{}", serde_json::to_string(&pin).map_err(json_err)?);
            }
        }
        TrustCommand::Pin {
            label,
            public_key,
            confirm_key_id,
        } => {
            let key = unhex32(&public_key, "--public-key")?;
            match book.pin(
                &label,
                key,
                &confirm_key_id,
                synapse::time::Timestamp::now(),
            ) {
                Ok(pinned) => println!("{}", serde_json::to_string(&pinned).map_err(json_err)?),
                Err(synapse::keystore::trust_book::PinError::Store(e)) => return Err(e.into()),
                Err(refused) => return Err(MailError::Usage(refused.to_string())),
            }
        }
    }
    Ok(())
}

fn json_err(e: serde_json::Error) -> MailError {
    MailError::Usage(format!("cannot print a row: {e}"))
}

/// The actions a grant can name; the daemon checks which fit which object.
const GRANT_ACTIONS: [&str; 7] = [
    "see",
    "send",
    "join",
    "post",
    "manage-room",
    "edit-rule",
    "grant",
];

/// `agent:*` passes: the daemon allows it to the account holder only.
fn valid_grant_object(object: &str) -> bool {
    if object == "agent:*" {
        return true;
    }
    object
        .strip_prefix("agent:")
        .or_else(|| object.strip_prefix("room:"))
        .is_some_and(synapse::rooms::valid_room_id)
}

fn access_command(home: &std::path::Path, command: AccessCommand) -> Result<(), MailError> {
    let (role, path, body): (RoleArg, &str, Option<serde_json::Value>) = match command {
        AccessCommand::Grant {
            role,
            to,
            actions,
            objects,
            expires_secs,
            sensitive,
        } => {
            if !synapse::rooms::valid_room_id(&to) {
                return Err(MailError::Usage(format!("--to `{to}` is not role@account")));
            }
            if let Some(bad) = actions
                .iter()
                .find(|a| !GRANT_ACTIONS.contains(&a.as_str()))
            {
                return Err(MailError::Usage(format!(
                    "--action `{bad}` is not one of {}",
                    GRANT_ACTIONS.join(", ")
                )));
            }
            if let Some(bad) = objects.iter().find(|o| !valid_grant_object(o)) {
                return Err(MailError::Usage(format!(
                    "--object `{bad}` is not agent:role@account, room:name@account or agent:*"
                )));
            }
            let mut body = json!({
                "principal": to,
                "actions": actions,
                "objects": objects,
                "sensitive": sensitive,
            });
            if let Some(secs) = expires_secs {
                body["expires_secs"] = json!(secs);
            }
            (role, "/v1/access/grant", Some(body))
        }
        AccessCommand::Revoke { role, id } => (role, "/v1/access/revoke", Some(json!({"id": id}))),
        AccessCommand::List { role } => (role, "/v1/access/grants", None),
    };
    let daemon = connect(home, &role)?;
    let reply = daemon.call(&role.role, path, body.as_ref())?;
    println!("{reply}");
    Ok(())
}

/// The bare room name the daemon's routes take, from `name` or `name@account`.
fn room_name(room: &str) -> Result<String, MailError> {
    let name = room.split_once('@').map_or(room, |(name, _)| name);
    if valid_name(name) {
        Ok(name.to_string())
    } else {
        Err(MailError::Usage(format!(
            "`{room}` is not a room name: use [A-Za-z0-9_-], at most 64 characters"
        )))
    }
}

/// The daemon's room-policy body for `--join` and `--allow`.
fn join_policy(join: &str, allow: &[String]) -> Result<serde_json::Value, MailError> {
    match (join, allow.is_empty()) {
        ("open", true) => Ok(json!("open")),
        ("invite-only", true) => Ok(json!("invite-only")),
        ("allow-list", false) => Ok(json!({"allow-list": allow})),
        ("allow-list", true) => Err(MailError::Usage(
            "--join allow-list needs at least one --allow role@account".to_string(),
        )),
        ("open" | "invite-only", false) => Err(MailError::Usage(
            "--allow only goes with --join allow-list".to_string(),
        )),
        _ => Err(MailError::Usage(
            "--join is open, invite-only or allow-list".to_string(),
        )),
    }
}

fn room_command(home: &std::path::Path, command: RoomCommand) -> Result<(), MailError> {
    let (role, path, body): (RoleArg, String, Option<serde_json::Value>) = match command {
        RoomCommand::Create { role, room } => (
            role,
            "/v1/rooms/create".into(),
            Some(json!({"room": room_name(&room)?})),
        ),
        RoomCommand::Delete { role, room } => (
            role,
            "/v1/rooms/delete".into(),
            Some(json!({"room": room_name(&room)?})),
        ),
        RoomCommand::Policy {
            role,
            room,
            join,
            allow,
            muted,
        } => (
            role,
            "/v1/rooms/policy".into(),
            Some(json!({
                "room": room_name(&room)?,
                "join_policy": join_policy(&join, &allow)?,
                "default_send": if muted { "muted" } else { "speak" },
            })),
        ),
        RoomCommand::Invite {
            role,
            room,
            invitee,
        } => (
            role,
            "/v1/rooms/invite".into(),
            Some(json!({"room": room_name(&room)?, "invitee": invitee})),
        ),
        RoomCommand::Join {
            role,
            room,
            mention_only,
        } => {
            let mut body = json!({"room": room_name(&room)?});
            if let Some(flag) = mention_only {
                body["mention_only"] = json!(flag);
            }
            (role, "/v1/rooms/join".into(), Some(body))
        }
        RoomCommand::Leave { role, room } => (
            role,
            "/v1/rooms/leave".into(),
            Some(json!({"room": room_name(&room)?})),
        ),
        RoomCommand::Members { role, room } => (
            role,
            format!("/v1/rooms/members?room={}", room_name(&room)?),
            None,
        ),
        RoomCommand::List { role } => (role, "/v1/rooms".into(), None),
        RoomCommand::Remove { role, room, member } => (
            role,
            "/v1/rooms/remove".into(),
            Some(json!({"room": room_name(&room)?, "member": member})),
        ),
        RoomCommand::Ban { role, room, member } => (
            role,
            "/v1/rooms/ban".into(),
            Some(json!({"room": room_name(&room)?, "member": member})),
        ),
    };
    let daemon = connect(home, &role)?;
    let reply = daemon.call(&role.role, &path, body.as_ref())?;
    println!("{reply}");
    Ok(())
}

#[derive(clap::Args)]
struct RoleArg {
    /// The role to act as.
    #[arg(long, env = "SYNAPSE_ROLE")]
    role: String,
}

#[cfg(feature = "storage")]
#[derive(Subcommand)]
enum StorageCommand {
    /// The stores that meet every need of the mailbox, best first, with why each ranks where it
    /// does. Nothing is changed.
    List,
    /// Record the store the daemon opens at its next start: an id from `list`. The id is checked
    /// against the mailbox's needs before it is written.
    Use {
        id: String,
        /// The file under the home that holds it (default `mailbox.<id>`; an existing
        /// `mailbox.sqlite` must be named to keep its mail).
        #[arg(long, conflicts_with = "url_env")]
        file: Option<String>,
        /// For a server provider: the NAME of the environment variable that holds the connection
        /// URL, set in the daemon's environment. The URL itself is never recorded.
        #[arg(long, value_name = "VAR")]
        url_env: Option<String>,
    },
    /// Read-only counts of a mailbox file, and with `--against` what differs from another one. Open a
    /// COPY, never a live file: opening a redb file creates its tables, and the running daemon holds
    /// the live one locked. Prints ids, senders and times; never a message body.
    Inspect {
        /// A `.redb` or `.sqlite` mailbox file (an existing file; nothing is created).
        file: std::path::PathBuf,
        /// A second mailbox file to compare with: roles and queued message ids on one side only.
        #[arg(long)]
        against: Option<std::path::PathBuf>,
    },
    /// Fold an older `.redb` mailbox into the `.sqlite` one that stays: roles keep the higher epoch,
    /// messages the target neither holds nor acked are added in a fresh sequence, acked history is
    /// the union, a message the source acked is dropped from the target, rooms only the source has
    /// are added. A DRY RUN unless `--apply`. Use COPIES of both files, and never open the live
    /// redb file: opening it creates its tables.
    Import {
        /// The `.redb` file to read (a copy).
        #[arg(long)]
        from: std::path::PathBuf,
        /// The `.sqlite` file to write.
        #[arg(long)]
        into: std::path::PathBuf,
        /// Write the plan. Without it nothing changes and the plan is only printed.
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand)]
enum IdCommand {
    /// Create the account key. Refuses if an account already exists.
    Init {
        #[arg(long)]
        account: String,
    },
    /// Make a role's keys in a home that does NOT hold the account key (a sandbox that must not be
    /// able to mint roles), and print their public halves for the account holder to `issue`.
    InitRole {
        #[arg(long)]
        account: String,
        #[arg(long)]
        role: String,
    },
    /// With the account key: certify a role's public keys (from `init-role`) and print the
    /// certificate. The certificate is public; the role's private keys never reach this home.
    Issue {
        #[arg(long)]
        role: String,
        #[arg(long, value_name = "HEX")]
        signing_pub: String,
        #[arg(long, value_name = "HEX")]
        sealing_pub: String,
        /// Validity in days (1 to 30).
        #[arg(long, default_value_t = 8)]
        days: i64,
    },
    /// With the account key: revoke a role's certificate. A daemon on this home then refuses any
    /// claim presenting it (a session already open lasts until it goes idle). Name the certificate by
    /// `--role` (its certificate file in this home), or by `--serial` (32 hex digits, for a
    /// certificate issued to another home). The role's keys are untouched: issue it new ones to
    /// give it back.
    Revoke {
        #[arg(long, conflicts_with = "serial")]
        role: Option<String>,
        #[arg(long, value_name = "HEX")]
        serial: Option<String>,
        #[arg(long, default_value = "revoked by the account holder")]
        reason: String,
    },
    /// With the account key: have `--role`, which must hold role-admin, issue the sub-agent
    /// `--label` (so `worker` under `pm` is `worker.pm@account`) a certificate for its public keys
    /// (from `init-role`), and print the chain: the sub-agent's certificate, then the role's own.
    /// The sub-agent never holds more than `--permission` (default: send, request-ack, ack,
    /// state-write), nor more than the role holds, and never outlasts the role's certificate.
    Delegate {
        #[arg(long)]
        role: String,
        #[arg(long)]
        label: String,
        #[arg(long, value_name = "HEX")]
        signing_pub: String,
        #[arg(long, value_name = "HEX")]
        sealing_pub: String,
        /// A permission the sub-agent holds; repeat for several.
        #[arg(long = "permission", value_name = "NAME")]
        permissions: Vec<String>,
        /// Validity in days (1 to 30); it is cut to the role's own certificate.
        #[arg(long, default_value_t = 1)]
        days: i64,
    },
    /// With the account key: give every role in --roles-file its own home under --lane-home-root
    /// (`<root>/<role>`), holding that role's keys and a current certificate and NOT the account key.
    /// A dry run unless --apply. Idempotent: a role whose certificate is current is `ok` and
    /// untouched. Prints one line per role, `<role> <status>`, and never a key, certificate or path.
    /// Exit 2 if any role was refused. Certificates last --days; a role within --renew-below-days of
    /// expiry is reissued, so run this on a schedule shorter than that. Roles in one lane's home are
    /// not hidden from other lanes of the same OS user.
    Provision {
        /// One role name per line; blank lines and `#` comments are skipped.
        #[arg(long, value_name = "FILE")]
        roles_file: std::path::PathBuf,
        /// The directory that holds the per-role homes.
        #[arg(long, value_name = "DIR")]
        lane_home_root: std::path::PathBuf,
        /// Write. Without it nothing on disk changes.
        #[arg(long)]
        apply: bool,
        /// Certificate validity in days (1 to 30).
        #[arg(long, default_value_t = 30)]
        days: i64,
        /// Reissue when this many days or fewer remain.
        #[arg(long, default_value_t = 14)]
        renew_below_days: i64,
    },
    /// In a role-only home: store the certificate read from standard input for --role, after
    /// checking that it certifies this home's keys.
    InstallCert {
        #[arg(long)]
        role: String,
    },
    /// With the account key: give --role an extra grant (state-read-all, state-admin,
    /// state-derive, role-admin, daemon-admin, room-create or room-admin). It takes effect when the role's certificate is next made.
    Grant {
        #[arg(long)]
        role: String,
        permission: String,
    },
    /// With the account key: take an extra grant back.
    Ungrant {
        #[arg(long)]
        role: String,
        permission: String,
    },
    /// Show the account, and with --role, that role's identity (creating its keys on first use; a
    /// role-only home creates nothing and never renews).
    Show {
        #[arg(long)]
        role: Option<String>,
    },
}

/// The role names in a `--roles-file`: one per line, blank lines and `#` comments skipped. Refuses
/// the whole file, before anything is written, on an invalid or repeated name.
fn parse_roles_file(text: &str) -> Result<Vec<String>, String> {
    let mut roles: Vec<String> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let name = line.split('#').next().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        if !synapse::keystore::valid_name(name) {
            return Err(format!("roles file line {}: not a role name", n + 1));
        }
        if roles.iter().any(|r| r == name) {
            return Err(format!("roles file line {}: role repeated", n + 1));
        }
        roles.push(name.to_string());
    }
    if roles.is_empty() {
        return Err("roles file names no role".to_string());
    }
    Ok(roles)
}

fn provision_word(p: synapse::keystore::Provision, apply: bool) -> &'static str {
    use synapse::keystore::Provision::{Created, Ok, Renewed};
    match (p, apply) {
        (Ok, _) => "ok",
        (Created, true) => "created",
        (Created, false) => "would-create",
        (Renewed, true) => "renewed",
        (Renewed, false) => "would-renew",
    }
}

fn print_identity(identity: &synapse::keystore::RoleIdentity) {
    println!("identity: {}", identity.chain[0].subject_global_id);
    println!("signing key id: {}", identity.signing_key_id);
    println!("sealing key id: {}", identity.sealing_key_id);
    println!(
        "certificate valid: {} to {}",
        identity.not_before.to_rfc3339(),
        identity.not_after.to_rfc3339()
    );
    let permissions: Vec<String> = identity
        .permissions
        .iter()
        .map(Permission::as_str)
        .collect();
    println!("permissions: {}", permissions.join(", "));
}

/// What a delegated sub-agent holds: the names given, or the four every role holds by default.
fn delegate_permissions(names: &[String]) -> Result<Vec<Permission>, MailError> {
    if names.is_empty() {
        return Ok(vec![
            Permission::Send,
            Permission::RequestAck,
            Permission::Ack,
            Permission::StateWrite,
        ]);
    }
    names
        .iter()
        .map(|name| {
            Permission::parse(name)
                .ok_or_else(|| MailError::Usage(format!("`{name}` is not a permission")))
        })
        .collect()
}

fn parse_grant(text: &str) -> Result<Permission, MailError> {
    match Permission::parse(text) {
        Some(
            p @ (Permission::StateReadAll
            | Permission::StateAdmin
            | Permission::StateDerive
            | Permission::RoleAdmin
            | Permission::DaemonAdmin
            | Permission::RoomCreate
            | Permission::RoomAdmin),
        ) => Ok(p),
        _ => Err(MailError::Usage(
            "a grant is state-read-all, state-admin, state-derive, role-admin, daemon-admin, room-create or room-admin"
                .to_string(),
        )),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(s: &str, flag: &str) -> Result<[u8; 32], MailError> {
    let bad = || MailError::Usage(format!("{flag} must be 64 hex digits"));
    if s.len() != 64 || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Hardening P8, rows 6 and 7: every owner-only check the CLI reaches, in the keystore
            // or in `mail`, propagates to here, so its refusal is recorded once, before exiting.
            if let MailError::Keystore(KeystoreError::PermissionsTooOpen(item)) = &e {
                events::record(
                    default_home().ok().as_deref(),
                    SecurityEventKind::PermissionsTooOpen,
                    "synapsectl/files",
                    item,
                    None,
                    "refused: accessible to more than its owner",
                );
            }
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<(), MailError> {
    let home = default_home()?;
    match cli.command {
        Command::Id(IdCommand::Init { account }) => {
            let summary = Keystore::init_account(&home, &account)?;
            println!("account: {}", summary.account);
            println!("account key id: {}", summary.key_id);
        }
        Command::Id(IdCommand::InitRole { account, role }) => {
            let keys = Keystore::init_role(&home, &account, &role)?;
            println!("role: {role}");
            println!("signing-pub: {}", hex(&keys.signing));
            println!("sealing-pub: {}", hex(&keys.sealing));
        }
        Command::Id(IdCommand::Issue {
            role,
            signing_pub,
            sealing_pub,
            days,
        }) => {
            let keys = RolePublicKeys {
                signing: unhex32(&signing_pub, "--signing-pub")?,
                sealing: unhex32(&sealing_pub, "--sealing-pub")?,
            };
            let pem = Keystore::open(&home)?.issue_role_certificate(
                &role,
                keys,
                synapse::time::Timestamp::now(),
                days_long(days),
            )?;
            std::io::stdout().write_all(pem.as_bytes())?;
        }
        Command::Id(IdCommand::Revoke {
            role,
            serial,
            reason,
        }) => {
            let store = Keystore::open(&home)?;
            let now = synapse::time::Timestamp::now();
            let done = match (role, serial) {
                (Some(role), None) => store.revoke_role(&role, &reason, now)?,
                (None, Some(serial)) => {
                    let bytes = unhex32_16(&serial, "--serial")?;
                    store.revoke_serial(bytes, &reason, now)?
                }
                _ => {
                    return Err(MailError::Usage(
                        "name the certificate with exactly one of --role or --serial".into(),
                    ));
                }
            };
            println!("revoked certificate: {done}");
        }
        Command::Id(IdCommand::Delegate {
            role,
            label,
            signing_pub,
            sealing_pub,
            permissions,
            days,
        }) => {
            let keys = RolePublicKeys {
                signing: unhex32(&signing_pub, "--signing-pub")?,
                sealing: unhex32(&sealing_pub, "--sealing-pub")?,
            };
            let permissions = delegate_permissions(&permissions)?;
            let pem = Keystore::open(&home)?.delegate(
                &role,
                &label,
                keys,
                &permissions,
                synapse::time::Timestamp::now(),
                days_long(days),
            )?;
            std::io::stdout().write_all(pem.as_bytes())?;
        }
        Command::Id(IdCommand::Provision {
            roles_file,
            lane_home_root,
            apply,
            days,
            renew_below_days,
        }) => {
            let text = std::fs::read_to_string(&roles_file)?;
            let roles = parse_roles_file(&text).map_err(MailError::Usage)?;
            let store = Keystore::open(&home)?;
            let now = synapse::time::Timestamp::now();
            let mut refused = 0usize;
            for role in &roles {
                let status = store.provision_role(
                    &lane_home_root.join(role),
                    role,
                    now,
                    days_long(days),
                    days_long(renew_below_days),
                    apply,
                );
                match status {
                    Ok(p) => println!("{role} {}", provision_word(p, apply)),
                    Err(e) => {
                        refused += 1;
                        println!("{role} refused: {e}");
                    }
                }
            }
            println!(
                "{} role(s), {} refused{}",
                roles.len(),
                refused,
                if apply {
                    ""
                } else {
                    " (dry run: nothing written)"
                }
            );
            if refused > 0 {
                std::io::stdout().flush()?;
                std::process::exit(2);
            }
        }
        Command::Id(IdCommand::InstallCert { role }) => {
            let mut pem = String::new();
            std::io::stdin().read_to_string(&mut pem)?;
            Keystore::install_role_certificate(&home, &role, &pem)?;
            println!("installed: {role}");
        }
        Command::Id(IdCommand::Grant { role, permission }) => {
            let permission = parse_grant(&permission)?;
            Keystore::open(&home)?.grant(&role, &permission)?;
            println!("granted: {} to {role}", permission.as_str());
        }
        Command::Id(IdCommand::Ungrant { role, permission }) => {
            let permission = parse_grant(&permission)?;
            Keystore::open(&home)?.ungrant(&role, &permission)?;
            println!("ungranted: {} from {role}", permission.as_str());
        }
        Command::Id(IdCommand::Show { role }) => {
            if let Some(role) = &role
                && !home.join("account").join("account.key.pem").exists()
            {
                // A role-only home: no account key to show, nothing created, nothing renewed.
                let store = Keystore::open_role_only(&home)?;
                print_identity(&store.role(role, synapse::time::Timestamp::now())?);
                return Ok(());
            }

            let store = Keystore::open(&home)?;
            let summary = store.account();
            println!("account: {}", summary.account);
            println!("account key id: {}", summary.key_id);
            if let Some(role) = role {
                // `store.role` makes or renews the role's keys and certificate; what is printed is
                // then read back through the public view, so no value that passed through the
                // account-key-holding store reaches the print.
                store.role(&role, synapse::time::Timestamp::now())?;
                let view = Keystore::open_public_view(&home)?;
                print_identity(&view.role(&role, synapse::time::Timestamp::now())?);
            }
        }
        Command::State(command) => state_command(&home, command)?,
        Command::Claim { role } => {
            let daemon = connect(&home, &role)?;
            let claimed = daemon.claim(&role.role)?;
            println!("identity: {}", printable(&claimed.global_id));
            println!("epoch: {}", claimed.epoch);
        }
        Command::Send {
            role,
            to,
            id,
            mode,
            message,
        } => {
            check_role(&role)?;
            let to = if to.contains('@') {
                to
            } else {
                format!("{to}@{}", account_name(&home)?)
            };
            let body = match message {
                Some(text) => text.into_bytes(),
                None if std::io::stdin().is_terminal() => {
                    return Err(MailError::Usage(
                        "give the message as an argument, or pipe it on standard input".into(),
                    ));
                }
                None => {
                    let mut bytes = Vec::new();
                    std::io::stdin().read_to_end(&mut bytes)?;
                    bytes
                }
            };
            // Chosen here, not by the daemon, so resending with `--id` is a duplicate, not a copy.
            let id = id.unwrap_or_else(synapsed_client::short_message_id);
            let daemon = connect(&home, &role)?;
            let mut request = json!({"to": to, "message_id": id, "body_b64": encode_body(&body)});
            if let Some(mode) = mode {
                request["mode"] = json!(mode);
            }
            let reply = daemon.call(&role.role, "/v1/send", Some(&request))?;
            let field = |name: &str| printable(reply[name].as_str().unwrap_or(""));
            println!("message id: {}", field("message_id"));
            println!("outcome: {}", field("outcome"));
            // Queued is true either way; say when nobody is there to read it right now.
            if reply["recipient"]["online"] == json!(false) {
                match reply["recipient"]["last_seen"].as_str() {
                    Some(at) => println!(
                        "recipient: offline (last seen {}); the message waits for it",
                        printable(at)
                    ),
                    None => println!(
                        "recipient: offline (not seen since the daemon started); the message waits for it"
                    ),
                }
            }
            if reply["warning"].is_string() {
                println!("warning: {}", field("warning"));
            }
        }
        Command::Inbox {
            role,
            max,
            lease_secs,
        } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(
                &role.role,
                "/v1/fetch",
                Some(&json!({"max": max, "lease_secs": lease_secs})),
            )?;
            for message in reply["messages"].as_array().into_iter().flatten() {
                println!("{}", inbox_line(message));
            }
        }
        Command::Ack { role, message_id } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(
                &role.role,
                "/v1/ack",
                Some(&json!({"message_id": message_id})),
            )?;
            println!(
                "outcome: {}",
                printable(reply["outcome"].as_str().unwrap_or(""))
            );
        }
        Command::Dead { role } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(&role.role, "/v1/dead", None)?;
            for message in reply["messages"].as_array().into_iter().flatten() {
                println!("{}", inbox_line(message));
            }
        }
        Command::Requeue { role, message_id } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(
                &role.role,
                "/v1/requeue",
                Some(&json!({"message_id": message_id})),
            )?;
            println!(
                "outcome: {}",
                printable(reply["outcome"].as_str().unwrap_or(""))
            );
        }
        Command::Room(command) => room_command(&home, command)?,
        Command::Access(command) => access_command(&home, command)?,
        Command::Trust(command) => trust_command(&home, command)?,
        Command::Retire { role, target } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(
                &role.role,
                "/v1/roles/retire",
                Some(&json!({"role": target})),
            )?;
            println!(
                "retired: {}",
                printable(reply["role"].as_str().unwrap_or(""))
            );
        }
        Command::Revive { role, target } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(
                &role.role,
                "/v1/roles/revive",
                Some(&json!({"role": target})),
            )?;
            println!(
                "revived: {}",
                printable(reply["role"].as_str().unwrap_or(""))
            );
        }
        Command::Waiting { role, wait } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.waiting(&role.role, wait)?;
            println!("{reply}");
        }
        Command::LaunchResult {
            role,
            target,
            signal_id,
            epoch,
            attempt,
            outcome,
            reason,
        } => {
            let outcome = synapsed_client::LaunchOutcome::ALL
                .into_iter()
                .find(|o| o.as_str() == outcome)
                .ok_or_else(|| {
                    MailError::Usage(
                        "outcome is started, already-running, refused or failed".into(),
                    )
                })?;
            let daemon = connect(&home, &role)?;
            daemon.launch_result(
                &role.role,
                &signal_id,
                &epoch,
                attempt,
                &target,
                outcome,
                reason.as_deref(),
            )?;
            println!("answered: {} {}", printable(&target), outcome.as_str());
        }
        Command::LaunchClear { role, target } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.launch_clear(&role.role, &target)?;
            println!(
                "cleared: {} (epoch {})",
                printable(&target),
                printable(reply["epoch"].as_str().unwrap_or(""))
            );
        }
        Command::Shutdown { role } => {
            let daemon = connect(&home, &role)?;
            daemon.call(&role.role, "/v1/daemon/shutdown", Some(&json!({})))?;
            println!("stopping");
        }
        Command::Stats {
            role,
            daemon: about_daemon,
        } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(&role.role, "/v1/stats", None)?;
            if about_daemon {
                println!(
                    "{}",
                    json!({
                        "scope": reply["scope"],
                        "since": reply["since"],
                        "launch_senders_set": reply["launch_senders_set"].as_bool().unwrap_or(false),
                    })
                );
                return Ok(());
            }
            for entry in reply["roles"].as_array().into_iter().flatten() {
                let mut entry = entry.clone();
                entry["scope"] = reply["scope"].clone();
                entry["since"] = reply["since"].clone();
                println!("{entry}");
            }
        }
        #[cfg(feature = "storage")]
        Command::Storage(command) => storage(&home, command)?,
        Command::List {
            role,
            cwd,
            repo,
            include_retired,
        } => {
            let daemon = connect(&home, &role)?;
            let reply = daemon.call(
                &role.role,
                &list_path(cwd.as_deref(), repo.as_deref(), include_retired),
                None,
            )?;
            for entry in reply["roles"].as_array().into_iter().flatten() {
                println!("{entry}");
            }
        }
    }
    Ok(())
}

#[cfg(feature = "storage")]
fn storage(home: &std::path::Path, command: StorageCommand) -> Result<(), MailError> {
    use synapse::mailbox::MailboxNeeds;
    use synapse_mailbox_persistant::needs::{StoreChoice, listing};
    let usage = |e: &dyn std::fmt::Display| MailError::Usage(e.to_string());
    if let StorageCommand::Inspect { file, against } = &command {
        return inspect_mailboxes(file, against.as_deref());
    }
    if let StorageCommand::Import { from, into, apply } = &command {
        return import_mailboxes(from, into, *apply);
    }
    let listed = listing(&MailboxNeeds::MAILBOX).map_err(|e| usage(&e))?;
    match command {
        StorageCommand::List => {
            let recorded = StoreChoice::read(home).map_err(|e| usage(&e))?;
            for l in &listed {
                let mark = recorded.as_ref().is_some_and(|c| c.id == l.id);
                println!(
                    "{}{}  {}",
                    l.id,
                    if mark { "  (recorded)" } else { "" },
                    l.title
                );
                for line in l.why() {
                    println!("    {line}");
                }
            }
            if recorded.is_none() {
                println!("no store recorded in this home; `synapse storage use <id>` records one");
            }
        }
        StorageCommand::Inspect { .. } | StorageCommand::Import { .. } => {
            unreachable!("handled before the listing")
        }
        StorageCommand::Use { id, file, url_env } => {
            if !listed.iter().any(|l| l.id == id) {
                let ids: Vec<_> = listed.iter().map(|l| l.id).collect();
                return Err(MailError::Usage(format!(
                    "`{id}` does not meet the mailbox's needs in this build; choose one of {ids:?}"
                )));
            }
            let wants_url = listed
                .iter()
                .find(|l| l.id == id)
                .is_some_and(synapse_mailbox_persistant::needs::wants_url);
            if wants_url != url_env.is_some() {
                return Err(MailError::Usage(if wants_url {
                    format!(
                        "`{id}` is a server: give --url-env <VAR> naming the variable that holds its URL"
                    )
                } else {
                    format!("`{id}` is a file: use --file (or neither), not --url-env")
                }));
            }
            let choice = match url_env.as_deref() {
                Some(var) => StoreChoice::server(&id, var),
                None => StoreChoice::new(&id, file.as_deref()),
            }
            .map_err(|e| usage(&e))?;
            choice.write(home).map_err(|e| usage(&e))?;
            println!(
                "recorded {} in {}; the daemon uses it at its next start",
                choice.id,
                choice.describe()
            );
        }
    }
    Ok(())
}

/// Read a mailbox file into a [`synapse::mailbox::migrate::Dump`]. The file must exist: opening a
/// missing sqlite or redb path would create one.
#[cfg(feature = "storage")]
fn load_dump(path: &std::path::Path) -> Result<synapse::mailbox::migrate::Dump, MailError> {
    use synapse::mailbox::migrate::dump;
    let usage = |e: &dyn std::fmt::Display| MailError::Usage(format!("{}: {e}", path.display()));
    if !path.is_file() {
        return Err(usage(&"no such file"));
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("redb") => {
            let store = synapse::mailbox::RedbStore::open(path).map_err(|e| usage(&e))?;
            dump(&store).map_err(|e| usage(&e))
        }
        Some("sqlite") => {
            let store =
                synapse_mailbox_persistant::SqliteMailStore::open(path).map_err(|e| usage(&e))?;
            dump(&store).map_err(|e| usage(&e))
        }
        _ => Err(usage(&"the file must end in .redb or .sqlite")),
    }
}

/// `synapse storage import`: plan (always) and write (with `--apply`) the fold of a redb mailbox into
/// a sqlite one. The write is one transaction and is read back and compared with the plan.
#[cfg(feature = "storage")]
fn import_mailboxes(
    from: &std::path::Path,
    into: &std::path::Path,
    apply: bool,
) -> Result<(), MailError> {
    use synapse::mailbox::migrate::{apply_import, dump, plan_import};
    let usage = |e: &dyn std::fmt::Display| MailError::Usage(e.to_string());
    if from.extension().and_then(|e| e.to_str()) != Some("redb")
        || into.extension().and_then(|e| e.to_str()) != Some("sqlite")
    {
        return Err(usage(
            &"--from must be a .redb file and --into a .sqlite file",
        ));
    }
    let source = load_dump(from)?;
    if !into.is_file() {
        return Err(usage(&format!("{}: no such file", into.display())));
    }
    let store = synapse_mailbox_persistant::SqliteMailStore::open(into)
        .map_err(|e| usage(&format!("{}: {e}", into.display())))?;
    let target = dump(&store).map_err(|e| usage(&e))?;
    let plan = plan_import(&target, &source);
    let r = &plan.report;
    println!("import {} -> {}", from.display(), into.display());
    println!(
        "roles: {} added, {} raised to the source's higher epoch",
        r.roles_added, r.roles_raised
    );
    println!(
        "messages: {} added ({} dead letters), {} already queued, {} left out as already acked, {} dropped as acked in the source",
        r.messages_added, r.dead_added, r.skipped_present, r.skipped_acked, r.messages_dropped
    );
    println!(
        "acked history: {} entries added; rooms: {} added",
        r.acks_added, r.rooms_added
    );
    println!("sequence counter: {} -> {}", r.seq_before, r.seq_after);
    if !apply {
        println!("dry run: nothing written (add --apply to write it)");
        return Ok(());
    }
    let after = apply_import(&store, &plan).map_err(|e| usage(&e))?;
    println!(
        "applied and read back equal to the plan: {} roles, {} queued messages, {} acked, seq {}",
        after.roles.roles.len(),
        after.messages(),
        after.acked.len(),
        after.seq
    );
    Ok(())
}

/// `synapse storage inspect`: counts of one mailbox file, then the differences from another.
#[cfg(feature = "storage")]
fn inspect_mailboxes(
    file: &std::path::Path,
    against: Option<&std::path::Path>,
) -> Result<(), MailError> {
    let a = load_dump(file)?;
    println!("== {}", file.display());
    let retired = a
        .roles
        .roles
        .values()
        .filter(|r| r.retired_at.is_some())
        .count();
    println!(
        "seq {}; roles {} ({} retired); rooms {}; acked {}; queued messages {} (dead included)",
        a.seq,
        a.roles.roles.len(),
        retired,
        a.rooms.rooms.len(),
        a.acked.len(),
        a.messages()
    );
    if let Some(newest) = a.roles.roles.values().map(|r| r.claimed_at).max() {
        println!("newest role claim {}", newest.to_rfc3339());
    }
    for (queue, rows) in &a.queues {
        let leased = rows.iter().filter(|m| m.lease.is_some()).count();
        let oldest = rows
            .iter()
            .map(|m| m.enqueued_at)
            .min()
            .map(|t| t.to_rfc3339());
        println!(
            "queue {}: {} message(s), {} leased, oldest {}",
            printable(queue),
            rows.len(),
            leased,
            oldest.unwrap_or_default()
        );
    }
    let Some(other) = against else {
        return Ok(());
    };
    let b = load_dump(other)?;
    println!(
        "== differences: {} (A) against {} (B)",
        file.display(),
        other.display()
    );
    for (role, rec) in &a.roles.roles {
        match b.roles.roles.get(role) {
            None => println!(
                "role only in A: {} epoch {} claimed {}",
                printable(role),
                rec.epoch,
                rec.claimed_at.to_rfc3339()
            ),
            Some(o) if o.epoch != rec.epoch => println!(
                "role epoch differs: {} A={} B={}",
                printable(role),
                rec.epoch,
                o.epoch
            ),
            Some(_) => {}
        }
    }
    for (role, rec) in &b.roles.roles {
        if !a.roles.roles.contains_key(role) {
            println!(
                "role only in B: {} epoch {} claimed {}",
                printable(role),
                rec.epoch,
                rec.claimed_at.to_rfc3339()
            );
        }
    }
    let ids = |d: &synapse::mailbox::migrate::Dump| {
        d.queues
            .iter()
            .flat_map(|(q, rows)| {
                rows.iter()
                    .map(move |m| (q.clone(), m.envelope.message_id.clone()))
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let (ia, ib) = (ids(&a), ids(&b));
    for (queue, id) in &ia {
        if !ib.contains(&(queue.clone(), id.clone())) {
            println!("queued only in A: {} {}", printable(queue), printable(id));
        }
    }
    for (queue, id) in &ib {
        if !ia.contains(&(queue.clone(), id.clone())) {
            println!("queued only in B: {} {}", printable(queue), printable(id));
        }
    }
    let acked_only = |x: &synapse::mailbox::migrate::Dump, y: &synapse::mailbox::migrate::Dump| {
        x.acked.keys().filter(|k| !y.acked.contains_key(*k)).count()
    };
    println!(
        "acked only in A: {}; acked only in B: {}",
        acked_only(&a, &b),
        acked_only(&b, &a)
    );
    Ok(())
}

/// `/v1/list` with the filters as percent-encoded query parameters (paths hold `\`, `:` and `&`).
fn list_path(cwd: Option<&str>, repo: Option<&str>, include_retired: bool) -> String {
    let mut pairs = Vec::new();
    for (key, value) in [("cwd", cwd), ("repo", repo)] {
        if let Some(value) = value {
            pairs.push(format!("{key}={}", percent_encode(value)));
        }
    }
    if include_retired {
        pairs.push("include_retired=true".to_string());
    }
    if pairs.is_empty() {
        "/v1/list".to_string()
    } else {
        format!("/v1/list?{}", pairs.join("&"))
    }
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Validate the role before it names a file or starts a daemon, then connect.
fn connect(home: &std::path::Path, role: &RoleArg) -> Result<Daemon, MailError> {
    check_role(role)?;
    Daemon::connect(home)
}

/// 32 hex digits as 16 bytes.
fn unhex32_16(text: &str, flag: &str) -> Result<[u8; 16], MailError> {
    let bad = || MailError::Usage(format!("{flag} must be 32 hex digits"));
    if text.len() != 32 || !text.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn check_role(role: &RoleArg) -> Result<(), MailError> {
    if valid_name(&role.role) {
        Ok(())
    } else {
        Err(MailError::Usage(format!(
            "`{}` is not a role name: use [A-Za-z0-9_-], at most 64 characters",
            role.role
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_path_encodes_filters() {
        assert_eq!(list_path(None, None, false), "/v1/list");
        assert_eq!(
            list_path(Some(r"C:\Projects\a b&c"), Some("r"), false),
            "/v1/list?cwd=C%3A%5CProjects%5Ca%20b%26c&repo=r"
        );
        assert_eq!(list_path(None, Some("é"), false), "/v1/list?repo=%C3%A9");
        assert_eq!(list_path(None, None, true), "/v1/list?include_retired=true");
        assert_eq!(
            list_path(None, Some("r"), true),
            "/v1/list?repo=r&include_retired=true"
        );
    }
}

/// `days` as a duration, saturating: an absurd count stays absurd (and is refused), never wraps.
fn days_long(days: i64) -> synapse::time::SignedDuration {
    synapse::time::SignedDuration::from_secs(days.saturating_mul(86_400))
}

#[cfg(test)]
mod days_long_tests {
    #[test]
    fn a_huge_day_count_does_not_wrap() {
        assert!(super::days_long(768_614_336_404_564_651).as_secs() > 86_400 * 30);
        assert_eq!(super::days_long(30).as_secs(), 86_400 * 30);
    }
}
