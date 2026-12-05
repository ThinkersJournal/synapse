// SPDX-License-Identifier: MIT OR Apache-2.0
//! The soft `MESSAGE-FORMATS` lint on send (ROADMAP row 41, PM 2026-10-31): a first line that is not a
//! v1 header earns a `warning` on the reply and a count in `stats`, and the message is still queued.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use synapse::certificate::{Permission, chain_to_pem};
use synapse::keystore::Keystore;
use synapse::roles::sign_claim_for;
use synapse::time::Timestamp;
use synapsed::{Daemon, DaemonConfig};

struct Running {
    addr: SocketAddr,
    home: tempfile::TempDir,
    started_at: Timestamp,
    /// Held so the test's own shutdown future never fires.
    _stop: tokio::sync::oneshot::Sender<()>,
    _task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl Running {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

/// A daemon whose account has granted `grants` (role, permission) before anyone claims.
async fn start(grants: &[(&str, Permission)]) -> Running {
    let home = tempfile::tempdir().unwrap();
    Keystore::init_account(home.path(), "acct").expect("init account");
    let store = Keystore::open(home.path()).unwrap();
    for (role, permission) in grants {
        store.grant(role, permission).unwrap();
    }
    let cfg = DaemonConfig {
        home: home.path().to_path_buf(),
        addr: "127.0.0.1:0".parse().unwrap(),
        sweep_every: Duration::from_secs(3600),
    };
    common::allow_all(&cfg.home);
    let daemon = Daemon::open(&cfg).expect("open daemon");
    let started_at = daemon.started_at();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(daemon.serve(listener, async move {
        let _ = rx.await;
    }));
    let announce = home.path().join("synapsed.json");
    for _ in 0..200 {
        if announce.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Running {
        addr,
        home,
        started_at,
        _stop: tx,
        _task: Some(task),
    }
}

fn instance_id(d: &Running) -> String {
    let text = std::fs::read_to_string(d.home.path().join("synapsed.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["instance_id"].as_str().unwrap().to_string()
}

async fn claim(d: &Running, role: &str) -> String {
    let store = Keystore::open(d.home.path()).unwrap();
    let identity = store.role(role, Timestamp::now()).unwrap();
    let signed_at =
        Timestamp::now().max(d.started_at + synapse::time::SignedDuration::from_secs(1));
    let nonce = *uuid::Uuid::new_v4().as_bytes();
    let req = sign_claim_for(&identity, &instance_id(d), nonce, signed_at).unwrap();
    let body = json!({
        "audience": req.audience,
        "chain_pem": chain_to_pem(&req.chain),
        "nonce_hex": req.nonce.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "signed_at": req.signed_at.to_rfc3339(),
        "signature_b64": B64.encode(&req.signature),
    });
    let reply = reqwest::Client::new()
        .post(d.url("/v1/claim"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 200);
    let reply: Value = reply.json().await.unwrap();
    reply["session"].as_str().unwrap().to_string()
}

async fn call(d: &Running, token: Option<&str>, path: &str, body: Option<Value>) -> (u16, Value) {
    let client = reqwest::Client::new();
    let mut req = match &body {
        Some(b) => client.post(d.url(path)).json(b),
        None => client.get(d.url(path)),
    };
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let value = resp.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn submit(d: &Running, token: &str, id: &str, text: &str) -> Value {
    let (status, reply) = call(
        d,
        Some(token),
        "/v1/send",
        Some(json!({"to": "b@acct", "message_id": id, "body_b64": B64.encode(text.as_bytes())})),
    )
    .await;
    assert_eq!(status, 200, "a lint never rejects: {reply}");
    assert_eq!(reply["outcome"], "queued", "{reply}");
    reply
}

async fn counters(d: &Running, token: &str, who: &str) -> (u64, u64) {
    let (_, stats) = call(d, Some(token), "/v1/stats", None).await;
    let r = stats["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["global_id"] == format!("{who}@acct"))
        .unwrap()
        .clone();
    (
        r["submitted"].as_u64().unwrap(),
        r["lint_warnings"].as_u64().unwrap(),
    )
}

#[tokio::test]
async fn a_message_that_is_not_a_v1_header_is_warned_counted_and_still_queued() {
    let d = start(&[]).await;
    let a = claim(&d, "a").await;
    let _b = claim(&d, "b").await;

    let ok = submit(
        &d,
        &a,
        "m1",
        "[READY] synapse#1 head=abc merge=CLEAN\nnote: free text here",
    )
    .await;
    assert!(ok.get("warning").is_none(), "{ok}");
    assert_eq!(counters(&d, &a, "a").await, (1, 0));

    let bad = submit(
        &d,
        &a,
        "m2",
        "[READY] synapse#1 head=abc all green and merged",
    )
    .await;
    let warning = bad["warning"].as_str().expect("a warning");
    assert!(warning.contains("has no key="), "{warning}");
    assert!(
        !warning.contains("merged"),
        "never echoes the message: {warning}"
    );
    // The reply says which rule was broken and shows the shape, so the sender can fix it at once.
    let ask = submit(
        &d,
        &a,
        "m4",
        "[ASK] topic=x to=pm options=a,b recommend=a blocks=-",
    )
    .await;
    let warning = ask["warning"].as_str().expect("a warning");
    assert!(
        warning.contains("needs a bare subject word right after the tag")
            && warning.contains("[ASK] <subject> to= options= recommend= blocks="),
        "{warning}"
    );
    let prose = submit(&d, &a, "m3", "hello there").await;
    assert!(prose["warning"].is_string(), "{prose}");
    assert_eq!(counters(&d, &a, "a").await, (4, 3));

    // A resend of the same id is a duplicate: not queued again, not counted again.
    let (status, again) = call(
        &d,
        Some(&a),
        "/v1/send",
        Some(json!({"to": "b@acct", "message_id": "m3", "body_b64": B64.encode(b"hello there")})),
    )
    .await;
    assert_eq!(
        (status, again["outcome"].as_str()),
        (200, Some("duplicate"))
    );
    assert_eq!(counters(&d, &a, "a").await, (4, 3));
}

async fn send_with_mode(
    d: &Running,
    token: &str,
    id: &str,
    text: &str,
    mode: &str,
) -> (u16, Value) {
    call(
        d,
        Some(token),
        "/v1/send",
        Some(json!({
            "to": "b@acct", "message_id": id, "mode": mode,
            "body_b64": B64.encode(text.as_bytes()),
        })),
    )
    .await
}

#[tokio::test]
async fn a_declared_mode_decides_how_the_body_is_checked() {
    let d = start(&[]).await;
    let a = claim(&d, "a").await;
    let _b = claim(&d, "b").await;

    // Declared L0: prose is accepted without a warning and without a count.
    let (status, reply) = send_with_mode(&d, &a, "d1", "hello there", "L0").await;
    assert_eq!((status, reply["outcome"].as_str()), (200, Some("queued")));
    assert!(reply.get("warning").is_none(), "{reply}");

    // Declared L1: a good message is queued, silently.
    let good = "[READY] synapse#1 head=abc merge=CLEAN checks=3/3 red=0 threads=0 codacy=- sourcery=- files=2";
    let (status, reply) = send_with_mode(&d, &a, "d2", good, "L1:message-formats/1").await;
    assert_eq!((status, reply["outcome"].as_str()), (200, Some("queued")));
    assert!(reply.get("warning").is_none(), "{reply}");
    assert_eq!(counters(&d, &a, "a").await, (2, 0));

    // Declared L1 and not that format: refused, names the rule, never echoes, and is not queued.
    for (id, text, needle) in [
        ("d3", "hello there", "must start with [TYPE]"),
        ("d4", "[READY] synapse#1 head=abc", "missing the key"),
        (
            "d5",
            "[READY] synapse#1 secret-word head=abc",
            "has no key=",
        ),
    ] {
        let (status, reply) = send_with_mode(&d, &a, id, text, "L1:message-formats/1").await;
        assert_eq!(status, 422, "{reply}");
        assert_eq!(reply["error"], "not_message_format", "{reply}");
        let why = reply["message"].as_str().unwrap_or("");
        assert!(why.contains(needle), "{needle}: {reply}");
        assert!(!why.contains("secret-word"), "{reply}");
    }
    assert_eq!(
        counters(&d, &a, "a").await,
        (2, 0),
        "refusals are not submissions"
    );

    // A mode the daemon does not know is refused, not guessed; no mode keeps the soft lint.
    let (status, reply) = send_with_mode(&d, &a, "d6", good, "L2").await;
    assert_eq!(status, 400, "{reply}");
    let none = submit(&d, &a, "d7", "hello there").await;
    assert!(none["warning"].is_string(), "{none}");
}

#[tokio::test]
async fn a_declared_mode_reaches_the_receiver_and_an_undeclared_one_leaves_no_trace() {
    let d = start(&[]).await;
    let a = claim(&d, "a").await;
    let b = claim(&d, "b").await;
    let good = "[READY] synapse#1 head=abc merge=CLEAN checks=3/3 red=0 threads=0 codacy=- sourcery=- files=2";
    let (status, reply) = send_with_mode(&d, &a, "p1", good, "L1:message-formats/1").await;
    assert_eq!(status, 200, "{reply}");
    let (status, reply) = send_with_mode(&d, &a, "p2", "free prose", "L0").await;
    assert_eq!(status, 200, "{reply}");
    submit(&d, &a, "p3", "no mode declared").await;
    let (status, got) = call(&d, Some(&b), "/v1/fetch", Some(json!({"max": 10}))).await;
    assert_eq!(status, 200, "{got}");
    let messages = got["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 3, "{got}");
    assert_eq!(messages[0]["mode"], "L1:message-formats/1", "{got}");
    assert_eq!(messages[1]["mode"], "L0", "{got}");
    assert!(
        messages[2].get("mode").is_none(),
        "no mode key when none was declared: {got}"
    );
}
