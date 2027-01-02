//! The source revision a build records (#180): how `build.rs` finds it, and where `sigil` shows it.

// Runs git to make the checkouts, and the CLI binary (assert_cmd).
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

#[allow(dead_code)]
#[path = "../build.rs"]
mod build;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// SIGIL's layout under `root`, without git; returns the CLI package's directory.
fn source(root: &Path) -> PathBuf {
    let package = root.join("crates/sigil-cli");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("build.rs"), "fn main() {}\n").unwrap();
    fs::write(root.join("README.md"), "readme\n").unwrap();
    fs::write(root.join(".gitignore"), "target/\n").unwrap();
    package
}

fn commit_all(root: &Path) -> String {
    git(root, &["init", "-q"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "c"]);
    git(root, &["rev-parse", "HEAD"])
}

#[test]
fn a_clean_checkout_gives_the_full_commit_id() {
    let d = TempDir::new().unwrap();
    let package = source(d.path());
    let commit = commit_all(d.path());
    fs::create_dir(d.path().join("target")).unwrap();
    fs::write(d.path().join("target/ignored"), "x").unwrap();
    assert_eq!(commit.len(), 40);
    assert_eq!(build::git_rev(&package), Some(commit));
}

#[test]
fn a_changed_tracked_file_marks_the_revision() {
    let d = TempDir::new().unwrap();
    let package = source(d.path());
    let commit = commit_all(d.path());
    fs::write(d.path().join("README.md"), "changed\n").unwrap();
    assert_eq!(build::git_rev(&package), Some(format!("{commit}-dirty")));
    git(d.path(), &["add", "."]);
    assert_eq!(build::git_rev(&package), Some(format!("{commit}-dirty")));
}

#[test]
fn an_untracked_file_marks_the_revision_whatever_the_git_configuration() {
    let d = TempDir::new().unwrap();
    let package = source(d.path());
    let commit = commit_all(d.path());
    git(d.path(), &["config", "status.showUntrackedFiles", "no"]);
    fs::create_dir(d.path().join(".cargo")).unwrap();
    fs::write(d.path().join(".cargo/config.toml"), "[build]\n").unwrap();
    assert_eq!(build::git_rev(&package), Some(format!("{commit}-dirty")));
}

/// `cargo install --git` writes this file at the root of its checkout.
#[test]
fn cargos_own_marker_is_not_a_change() {
    let d = TempDir::new().unwrap();
    let package = source(d.path());
    let commit = commit_all(d.path());
    fs::write(d.path().join(".cargo-ok"), "{}").unwrap();
    assert_eq!(build::git_rev(&package), Some(commit));
}

#[test]
fn a_source_archive_gives_none() {
    let d = TempDir::new().unwrap();
    assert_eq!(build::git_rev(&source(d.path())), None);
}

/// Git looks for a repository in the parent directories too, and that one's commit says nothing
/// about these sources.
#[test]
fn an_archive_unpacked_in_another_repository_gives_none() {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("other"), "x").unwrap();
    commit_all(d.path());
    assert_eq!(build::git_rev(&source(d.path())), None, "at its root");

    let vendored = source(&d.path().join("vendor/sigil"));
    assert_eq!(build::git_rev(&vendored), None, "untracked below it");
    commit_all(d.path());
    assert_eq!(build::git_rev(&vendored), None, "committed below it");
}

#[test]
fn a_repository_without_a_commit_gives_none() {
    let d = TempDir::new().unwrap();
    let package = source(d.path());
    git(d.path(), &["init", "-q"]);
    git(d.path(), &["add", "."]);
    assert_eq!(build::git_rev(&package), None);
}

fn sigil(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// A saved session of this build, in `dir`.
fn session(dir: &Path) -> PathBuf {
    let input = dir.join("input");
    fs::write(&input, "x").unwrap();
    let out = dir.join("session.json");
    let (code, _, err) = sigil(&[
        "binary",
        "inspect",
        input.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "{err}");
    out
}

/// `from` with another `git_rev`, written next to it as `name`.
fn with_rev(from: &Path, name: &str, rev: &str) -> PathBuf {
    let mut s: serde_json::Value = serde_json::from_slice(&fs::read(from).unwrap()).unwrap();
    s["tool"]["git_rev"] = rev.into();
    let out = from.with_file_name(name);
    fs::write(&out, serde_json::to_vec(&s).unwrap()).unwrap();
    out
}

#[test]
fn the_version_the_session_and_its_markdown_name_this_build() {
    let rev = build::git_rev(Path::new(env!("CARGO_MANIFEST_DIR")));
    let version = env!("CARGO_PKG_VERSION");
    let label = match &rev {
        Some(rev) => format!("sigil {version} ({rev})"),
        None => format!("sigil {version}"),
    };
    assert_eq!(sigil(&["--version"]).1, format!("{label}\n"));

    let d = TempDir::new().unwrap();
    let out = session(d.path());
    let s: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(s["tool"]["git_rev"], serde_json::json!(rev));

    let out = out.to_str().unwrap();
    let (_, md, err) = sigil(&["session", "render", out]);
    let md = md.replace('\\', "");
    assert!(md.contains(&format!("| Tool | {label} |")), "{md}{err}");
    let (_, bom, err) = sigil(&["session", "render", out, "--format", "aibom"]);
    let bom: serde_json::Value = serde_json::from_str(&bom).expect(&err);
    assert_eq!(bom["tool"], s["tool"]);
}

#[test]
fn a_comparison_names_the_revision_of_each_side() {
    let d = TempDir::new().unwrap();
    let out = session(d.path());
    let (a, b) = ("a".repeat(40), "b".repeat(40));
    let old = with_rev(&out, "old.json", &a);
    let new = with_rev(&out, "new.json", &b);
    let (_, md, err) = sigil(&[
        "compare",
        "--baseline",
        old.to_str().unwrap(),
        "--current",
        new.to_str().unwrap(),
        "--format",
        "md",
    ]);
    assert!(md.contains(&a) && md.contains(&b), "{md}{err}");
}

/// Builds of one version differ by their revision, so a failed `session verify` names both.
#[test]
fn a_failed_verify_names_another_revision_of_the_same_version() {
    let d = TempDir::new().unwrap();
    let out = session(d.path());
    let other = "a".repeat(40);
    let old = with_rev(&out, "old.json", &other);
    let policy = d.path().join("policy.toml");
    let default = include_str!("../../sigil-engine/policies/default.toml");
    let renamed = default.replacen("name = \"default\"", "name = \"other\"", 1);
    fs::write(&policy, renamed).unwrap();
    let (code, _, err) = sigil(&[
        "session",
        "verify",
        old.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(1), "{err}");
    let made_by = format!(
        "the session was made by SIGIL {} ({other})",
        env!("CARGO_PKG_VERSION")
    );
    assert!(err.contains(&made_by), "{err}");
}
