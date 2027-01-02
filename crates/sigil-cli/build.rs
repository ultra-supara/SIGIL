//! Records the source revision of this build (#180). `sigil` reads it at compile time
//! (`SIGIL_GIT_REV`, empty when unknown), so no process is spawned at run time (C-1).

// ADR-002 §3a: C-1 covers the `sigil` program. This runs when it is built.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::Path;
use std::process::Command;

fn main() {
    // A missing path makes cargo run this at every build. A narrower trigger would miss a change
    // in another crate, and the build would pass for a clean one.
    println!("cargo::rerun-if-changed=always-rerun");
    let rev = git_rev(Path::new("."));
    let version = env!("CARGO_PKG_VERSION");
    let long = match &rev {
        Some(rev) => format!("{version} ({rev})"),
        None => version.to_string(),
    };
    // Set even when unknown, so that a variable of the caller's environment is never read instead.
    println!("cargo::rustc-env=SIGIL_GIT_REV={}", rev.unwrap_or_default());
    println!("cargo::rustc-env=SIGIL_VERSION={long}");
}

/// The commit `package` (`crates/sigil-cli`) is built from, with `-dirty` when the working tree
/// has changed or untracked files. `None` when git does not say, or when its repository does not
/// track this file at this path: an archive may be unpacked inside another repository.
pub fn git_rev(package: &Path) -> Option<String> {
    let tracked = git(
        package,
        &["ls-files", "--full-name", "--error-unmatch", "build.rs"],
    )?;
    if tracked != "crates/sigil-cli/build.rs" {
        return None;
    }
    let commit = git(package, &["rev-parse", "--verify", "HEAD"])?;
    let changes = git(
        package,
        &[
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--",
            ":/",
            // `cargo install --git` writes this in its own checkout.
            ":(top,exclude).cargo-ok",
        ],
    )?;
    Some(if changes.is_empty() {
        commit
    } else {
        format!("{commit}-dirty")
    })
}

/// The output of a git command that succeeded.
fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(dir)
        // A git hook sets these to the repository it runs for.
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    out.status.success().then(|| text.trim().to_string())
}
