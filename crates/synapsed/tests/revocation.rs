// SPDX-License-Identifier: MIT OR Apache-2.0
//! The daemon reads the account holder's revocations when a role claims (`synapse id revoke`): a
//! revoked certificate's claim is refused, an unrevoked one is accepted, and a stray, forged or
//! unreadable list can neither revoke a role nor let a claim through.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use synapse::certificate::{Permission, Revocation, chain_to_pem};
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

async fn try_claim(d: &Running, role: &str) -> (u16, Value) {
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
    let status = reply.status().as_u16();
    (status, reply.json().await.unwrap_or(Value::Null))
}

fn account_key_id(d: &Running) -> String {
    Keystore::open(d.home.path()).unwrap().account().key_id
}

#[tokio::test]
async fn a_revoked_certificate_cannot_claim_and_an_unrevoked_one_can() {
    let d = start(&[]).await;
    // Control: before any revocation both roles claim.
    assert_eq!(try_claim(&d, "alpha").await.0, 200);
    assert_eq!(try_claim(&d, "beta").await.0, 200);

    let store = Keystore::open(d.home.path()).unwrap();
    let serial = store
        .revoke_role("alpha", "lost key", Timestamp::now())
        .expect("revoke");
    assert_eq!(serial.len(), 32);

    let (status, body) = try_claim(&d, "alpha").await;
    assert_ne!(
        status, 200,
        "a revoked certificate's claim is refused: {body}"
    );
    assert!(status == 401 || status == 403, "{status} {body}");
    // The unrevoked one is accepted, with the list present (scoping by serial).
    assert_eq!(try_claim(&d, "beta").await.0, 200);
}

#[tokio::test]
async fn a_forged_or_stray_revocation_file_revokes_nothing() {
    let d = start(&[]).await;
    assert_eq!(try_claim(&d, "alpha").await.0, 200);
    let store = Keystore::open(d.home.path()).unwrap();
    let identity = store.role("alpha", Timestamp::now()).unwrap();
    let serial = identity.chain[0].serial;

    let dir = d.home.path().join("revocations");
    std::fs::create_dir_all(&dir).unwrap();
    // Names the account as issuer, but signed by another key.
    let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let forged = Revocation::sign(
        Revocation {
            version: 1,
            serial,
            issuer_key_id: account_key_id(&d),
            issued_at: Timestamp::now(),
            reason: "forged".into(),
            signature: [0; 64],
        },
        &other,
    );
    std::fs::write(dir.join("forged.pem"), forged.to_pem()).unwrap();
    std::fs::write(dir.join("stray.pem"), "not a revocation").unwrap();
    std::fs::write(dir.join("notes.txt"), "ignored").unwrap();

    assert_eq!(
        try_claim(&d, "alpha").await.0,
        200,
        "forged and stray files revoke nothing"
    );
    // Positive control: a genuine revocation of the same serial does.
    store
        .revoke_serial(serial, "real", Timestamp::now())
        .unwrap();
    assert_ne!(try_claim(&d, "alpha").await.0, 200);
}

#[tokio::test]
async fn an_unreadable_revocation_list_refuses_the_claim_instead_of_passing_it() {
    let d = start(&[]).await;
    assert_eq!(
        try_claim(&d, "alpha").await.0,
        200,
        "control: no list, claim passes"
    );
    // A file where the directory should be: not "none", unreadable.
    std::fs::write(d.home.path().join("revocations"), "x").unwrap();
    let (status, body) = try_claim(&d, "alpha").await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "revocations_unavailable", "{body}");
}

#[tokio::test]
async fn revoking_a_role_ends_its_open_session_and_only_its_own() {
    let d = start(&[]).await;
    let (s1, a) = try_claim(&d, "alpha").await;
    let (s2, b) = try_claim(&d, "beta").await;
    assert_eq!((s1, s2), (200, 200));
    let (alpha, beta) = (
        a["session"].as_str().unwrap(),
        b["session"].as_str().unwrap(),
    );
    let whoami = |tok: &str| {
        reqwest::Client::new()
            .get(d.url("/v1/list"))
            .header("authorization", format!("Bearer {tok}"))
            .send()
    };
    // Control: both open sessions work before the revocation.
    assert_eq!(whoami(alpha).await.unwrap().status().as_u16(), 200);
    assert_eq!(whoami(beta).await.unwrap().status().as_u16(), 200);

    Keystore::open(d.home.path())
        .unwrap()
        .revoke_role("alpha", "lost key", Timestamp::now())
        .unwrap();

    let reply = whoami(alpha).await.unwrap();
    assert_eq!(reply.status().as_u16(), 401);
    let body: Value = reply.json().await.unwrap();
    assert_eq!(body["error"], "certificate_revoked", "{body}");
    assert_eq!(
        whoami(beta).await.unwrap().status().as_u16(),
        200,
        "beta is unaffected"
    );
}
