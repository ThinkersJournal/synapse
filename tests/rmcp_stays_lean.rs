// SPDX-License-Identifier: MIT OR Apache-2.0
//! rmcp is taken with `default-features = false` and only the features we use, so its optional `chrono` stays out
//! of the lock (RUSTSEC-2026-0543 needs an ignore for every crate that keeps chrono; PM ruling 2026-11-29). Both
//! halves are read from tracked files: each manifest line that names rmcp, and the `rmcp` package's own
//! dependency list in `Cargo.lock`.

use std::path::Path;
use std::process::Command;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn tracked(pathspec: &str) -> Vec<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root())
        .args(["ls-files", "--", pathspec])
        .output()
        .expect("git must be on PATH: this test enumerates from the index");
    assert!(
        out.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("non-UTF-8 path")
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_rmcp_dependency_turns_default_features_off() {
    let manifests = tracked("*Cargo.toml");
    assert!(
        !manifests.is_empty(),
        "control: the index lists manifests, got {manifests:?}"
    );
    let mut seen = 0;
    let mut loose = Vec::new();
    for m in &manifests {
        // The model-agnostic CI job deletes crates/: a tracked manifest that is gone is skipped, not an error.
        let Ok(text) = std::fs::read_to_string(root().join(m)) else {
            continue;
        };
        for line in text.lines().filter(|l| l.trim_start().starts_with("rmcp ")) {
            seen += 1;
            if !line.contains("default-features = false") {
                loose.push(format!("{m}: {}", line.trim()));
            }
        }
    }
    if crates_present() {
        assert!(
            seen >= 4,
            "control: expected the four rmcp lines, saw {seen}"
        );
    }
    assert!(
        loose.is_empty(),
        "rmcp must set default-features = false: {loose:#?}"
    );
}

fn crates_present() -> bool {
    root()
        .join("crates/synapse-mcp-server/Cargo.toml")
        .is_file()
}

#[test]
fn rmcp_does_not_pull_chrono_into_the_lock() {
    let lock = std::fs::read_to_string(root().join("Cargo.lock")).expect("Cargo.lock unreadable");
    let found = lock
        .split("[[package]]")
        .find(|b| b.lines().any(|l| l.trim() == "name = \"rmcp\""));
    if !crates_present() {
        // crates/ deleted (model-agnostic job): the regenerated lock may have no rmcp at all.
        return;
    }
    let block = found.expect("control: Cargo.lock has an rmcp package");
    assert!(
        block.contains("\"futures\","),
        "control: the block read is rmcp's dependency list"
    );
    assert!(
        !block.contains("\"chrono\""),
        "rmcp pulls chrono again:\n{block}"
    );
}
