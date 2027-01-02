//! The v2 command line, end to end (plan §4.8, §4.9): `inspect ollama`, `session render`,
//! `explain` (#21), and `rules`, with their outputs and exit codes.

// Runs the CLI binary (assert_cmd), and serves the API probe on loopback from this process.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use sha2::{Digest, Sha256};
use sigil_model::diff::{
    Cause, Change, ChangeKind, CompareAction, Diff, DiffCompleteness, Item, LicenseState, Side,
};
use sigil_model::render::code::{no_capability_imports_kept, NOT_ANALYZED, NO_CAPABILITY_IMPORTS};
use sigil_model::render::markdown::{render_session, CODE_CAVEAT, NOT_SCANNED, NO_SIGNATURES};
use sigil_model::{
    CallTarget, Completeness, ContainerFacts, CoverageState, Mode, ProbeResult, Session,
    UntrustedText, Verdict, BINARY_UNSUPPORTED, NAME_AND_HASH_ONLY_WHY,
};
use tempfile::TempDir;

const MODEL_MEDIA: &str = "application/vnd.ollama.image.model";
const LICENSE_MEDIA: &str = "application/vnd.ollama.image.license";
const LIB: &str = "registry.ollama.ai/library/m/latest";
const LICENSE_MISSING: &str =
    "finding:model.license_missing@model:models/registry.ollama.ai/library/m/latest";

fn blob(dir: &Path, bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::create_dir_all(dir.join("blobs")).unwrap();
    fs::write(dir.join("blobs").join(format!("sha256-{hex}")), bytes).unwrap();
    format!("sha256:{hex}")
}

fn manifest(dir: &Path, path: &str, layers: &[(&str, &str)]) {
    let layers: Vec<serde_json::Value> = layers
        .iter()
        .map(|(m, d)| serde_json::json!({"mediaType": m, "digest": d, "size": 1}))
        .collect();
    let file = dir.join("manifests").join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(
        file,
        serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "layers": layers})).unwrap(),
    )
    .unwrap();
}

/// A store with one model in `d`; with a license layer, or without one (a WARN).
fn fill_store(d: &Path, licensed: bool) {
    let weights = blob(d, b"weights");
    let license;
    let mut layers = vec![(MODEL_MEDIA, weights.as_str())];
    if licensed {
        license = blob(d, b"MIT");
        layers.push((LICENSE_MEDIA, license.as_str()));
    }
    manifest(d, LIB, &layers);
}

fn store(licensed: bool) -> TempDir {
    let d = TempDir::new().unwrap();
    fill_store(d.path(), licensed);
    d
}

fn sigil() -> Command {
    let mut cmd = Command::cargo_bin("sigil").unwrap();
    cmd.env_remove("OLLAMA_MODELS");
    cmd
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&dyn AsRef<std::ffi::OsStr>]) -> Run {
    let out = sigil().args(args).output().unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

fn inspect(models: &Path, extra: &[&dyn AsRef<std::ffi::OsStr>]) -> Run {
    let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> =
        vec![&"inspect", &"ollama", &"--models-dir", &models];
    args.extend_from_slice(extra);
    run(&args)
}

fn session_of(r: &Run) -> Session {
    let s: Session = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("stdout is not a session ({e}):\n{}\n{}", r.stdout, r.stderr));
    if let Err(errors) = s.validate() {
        panic!("invalid session: {errors:?}");
    }
    s
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).unwrap();
    path
}

#[test]
fn installation_code_flag_records_calls_and_uses_the_requested_budget() {
    let models = store(true);
    let install = TempDir::new().unwrap();
    fs::create_dir_all(install.path().join("bin")).unwrap();
    fs::create_dir_all(install.path().join("lib/ollama")).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/code/net-plt-gcc.so");
    fs::copy(fixture, install.path().join("bin/ollama")).unwrap();
    let run = inspect(
        models.path(),
        &[&"--install-dir", &install.path(), &"--code"],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    let session = session_of(&run);
    assert!(session.request.code);
    assert!(!session.code.is_empty());
    let markdown = render_session(&session);
    assert!(markdown.contains("direct call"), "{markdown}");
    let limited = inspect(
        models.path(),
        &[
            &"--install-dir",
            &install.path(),
            &"--code",
            &"--budget",
            &"binary_code_bytes=0",
        ],
    );
    assert_eq!(limited.code, 0, "{}", limited.stderr);
    assert_eq!(session_of(&limited).request.budgets["binary_code_bytes"], 0);
    assert_eq!(inspect(models.path(), &[&"--code"]).code, 2);
    assert_eq!(
        inspect(
            models.path(),
            &[
                &"--install-dir",
                &install.path(),
                &"--budget",
                &"binary_code_bytes=1"
            ]
        )
        .code,
        2
    );
}

// --- inspect ollama ---------------------------------------------------------------------------

#[test]
fn a_static_pass_writes_the_session_to_stdout_and_a_summary_to_stderr() {
    let d = store(true);
    let r = inspect(d.path(), &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.mode, Mode::Static);
    assert_eq!(
        (s.outcome.verdict, s.outcome.completeness.clone()),
        (Verdict::Pass, Completeness::Complete)
    );
    // Static mode reads nothing under /proc.
    assert_eq!(s.observation.boot_id, "");
    // The document is the canonical JSON.
    assert_eq!(r.stdout, s.to_canonical_json().unwrap());
    for expected in [
        "mode=static",
        "audit=model_store",
        "verdict: PASS",
        "completeness: COMPLETE",
        "note: model blob hashing is unbounded",
    ] {
        assert!(
            r.stderr.contains(expected),
            "{expected:?} missing:\n{}",
            r.stderr
        );
    }
}

#[test]
fn fail_on_compares_the_verdict() {
    let d = store(false);
    let r = inspect(d.path(), &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(session_of(&r).outcome.verdict, Verdict::Warn);
    assert!(r.stderr.contains("verdict: WARN"), "{}", r.stderr);
    assert_eq!(inspect(d.path(), &[&"--fail-on", &"warn"]).code, 3);
    assert_eq!(inspect(d.path(), &[&"--fail-on", &"fail"]).code, 0);
}

#[test]
fn fail_on_incomplete_is_separate_and_second() {
    let missing = TempDir::new().unwrap();
    let gone = missing.path().join("nothing-here");
    let r = inspect(&gone, &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.outcome.verdict, Verdict::Pass);
    assert!(matches!(
        s.outcome.completeness,
        Completeness::Incomplete { .. }
    ));
    assert!(
        r.stderr.contains("completeness: INCOMPLETE"),
        "{}",
        r.stderr
    );
    assert_eq!(inspect(&gone, &[&"--fail-on-incomplete"]).code, 4);
    assert_eq!(
        inspect(&gone, &[&"--fail-on", &"warn", &"--fail-on-incomplete"]).code,
        4
    );

    // WARN and INCOMPLETE: the verdict's code wins.
    let d = store(false);
    let p = TempDir::new().unwrap();
    let policy = write(
        p.path(),
        "p.toml",
        "schema = \"sigil-policy/1\"\nname = \"strict\"\n[scope]\naudit = [\"model_store\"]\nextra_required = [\"exposure.binds\"]\n",
    );
    let both: [&dyn AsRef<std::ffi::OsStr>; 5] = [
        &"--policy",
        &policy,
        &"--fail-on",
        &"warn",
        &"--fail-on-incomplete",
    ];
    assert_eq!(inspect(d.path(), &both).code, 3);
}

#[test]
fn markdown_goes_to_out_and_creates_its_directories() {
    let d = store(false);
    let o = TempDir::new().unwrap();
    let out = o.path().join("nested/deeper/report.md");
    let r = inspect(d.path(), &[&"--format", &"md", &"--out", &out]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    let md = fs::read_to_string(&out).unwrap();
    assert!(md.starts_with("# SIGIL session\n"), "{md}");
    assert!(md.contains("**Verdict:** WARN"), "{md}");
    assert!(r.stderr.contains("wrote "), "{}", r.stderr);
}

#[test]
fn out_inside_the_models_directory_is_a_usage_error() {
    let d = store(true);
    let out = d.path().join("report.json");
    let r = inspect(d.path(), &[&"--out", &out]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(!out.exists());
}

#[test]
fn out_reaching_the_models_directory_through_a_new_directory_and_dot_dot_is_refused() {
    // Review of #75: `fresh` does not exist, so `fresh/..` cannot be resolved before SIGIL
    // creates `fresh`; it then leads back into the store.
    let base = TempDir::new().unwrap();
    let models = base.path().join("models");
    fill_store(&models, true);
    let out = base.path().join("fresh/../models/report.json");
    let r = inspect(&models, &[&"--out", &out]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(!models.join("report.json").exists());
    assert!(!base.path().join("fresh").exists(), "nothing is created");
}

#[test]
fn out_through_a_symlink_into_the_models_directory_is_refused() {
    use std::os::unix::fs::symlink;
    let base = TempDir::new().unwrap();
    let models = base.path().join("models");
    fill_store(&models, true);
    // A symlink to the store.
    symlink(&models, base.path().join("link")).unwrap();
    let r = inspect(&models, &[&"--out", &base.path().join("link/report.json")]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(!models.join("report.json").exists());
    // A symlink whose target, in the store, does not exist yet.
    symlink(models.join("new.json"), base.path().join("dangling")).unwrap();
    let r = inspect(&models, &[&"--out", &base.path().join("dangling")]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(!models.join("new.json").exists());
}

#[test]
fn new_nested_directories_and_dot_dot_outside_the_store_are_allowed() {
    let d = store(true);
    let o = TempDir::new().unwrap();
    let out = o.path().join("a/b/../c/report.json");
    let r = inspect(d.path(), &[&"--out", &out]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(o.path().join("a/c/report.json").is_file());
}

/// PR-4b-2a spec §3.1 (review P1-1): an `--out` that is a hard link of a model blob is replaced,
/// never written through, so the blob keeps its content.
#[test]
fn an_out_that_is_a_hard_link_of_a_blob_leaves_the_blob_intact() {
    let d = store(true);
    let blob = fs::read_dir(d.path().join("blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let before = fs::read(&blob).unwrap();
    let o = TempDir::new().unwrap();
    let out = o.path().join("report.json");
    fs::hard_link(&blob, &out).unwrap();
    let r = inspect(d.path(), &[&"--out", &out]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        fs::read(&blob).unwrap(),
        before,
        "the blob was written through its hard link"
    );
    assert!(fs::read_to_string(&out)
        .unwrap()
        .contains("sigil-session/1"));
}

/// PR-4b-2a spec §3.1 (plan review P2): an existing symlink at `--out` is resolved when `--out`
/// is checked, as before: the file it leads to is replaced, and the link stays.
#[test]
fn an_out_that_is_a_symlink_replaces_the_file_it_leads_to() {
    use std::os::unix::fs::symlink;
    let d = store(true);
    let o = TempDir::new().unwrap();
    let actual = o.path().join("actual.json");
    fs::write(&actual, b"old").unwrap();
    let link = o.path().join("report.json");
    symlink(&actual, &link).unwrap();
    let r = inspect(d.path(), &[&"--out", &link]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(fs::read_to_string(&actual)
        .unwrap()
        .contains("sigil-session/1"));
}

#[test]
fn budgets_use_the_names_the_session_records() {
    let d = store(true);
    let r = inspect(d.path(), &[&"--budget", &"manifest_bytes=8"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.budgets["manifest_bytes"], 8);
    assert!(matches!(
        s.outcome.completeness,
        Completeness::Incomplete { .. }
    ));

    for bad in [
        "nope=1",
        "manifest_bytes=x",
        "manifest_bytes",
        "processes_listed=5",
    ] {
        let r = inspect(d.path(), &[&"--budget", &bad]);
        assert_eq!(r.code, 2, "{bad}: {}", r.stderr);
        assert!(r.stdout.is_empty());
    }
    // Observe-mode budgets are accepted in observe mode.
    let r = inspect(
        d.path(),
        &[
            &"--mode",
            &"observe",
            &"--budget",
            &"processes_listed=100000",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(session_of(&r).request.budgets["processes_listed"], 100000);
}

#[test]
fn a_policy_file_is_loaded_or_the_run_fails() {
    let d = store(false);
    let p = TempDir::new().unwrap();
    let policy = write(
        p.path(),
        "p.toml",
        "schema = \"sigil-policy/1\"\nname = \"internal\"\n[scope]\naudit = [\"model_store\"]\n[rules.\"model.license_missing\"]\naction = \"ignore\"\nreason = \"internal models\"\n",
    );
    let r = inspect(d.path(), &[&"--policy", &policy]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(session_of(&r).outcome.verdict, Verdict::Pass);

    let r = inspect(d.path(), &[&"--policy", &p.path().join("absent.toml")]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stdout.is_empty());
    let bad = write(p.path(), "bad.toml", "schema = \"sigil-policy/9\"\n");
    let r = inspect(d.path(), &[&"--policy", &bad]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stdout.is_empty());
}

#[test]
fn policy_time_is_now_or_a_given_instant() {
    let d = store(true);
    let r = inspect(d.path(), &[&"--policy-time", &"2027-01-02T03:04:05Z"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        session_of(&r).outcome.policy_time.as_str(),
        "2027-01-02T03:04:05Z"
    );
    let s = session_of(&inspect(d.path(), &[]));
    assert_eq!(s.outcome.policy_time, s.observation.started_at);
    assert_eq!(inspect(d.path(), &[&"--policy-time", &"yesterday"]).code, 2);
}

#[test]
fn a_model_filter_is_recorded() {
    let d = store(true);
    let r = inspect(d.path(), &[&"--model", &"m:latest"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.model_filter.as_deref(), Some("m:latest"));
    assert_eq!(s.models.len(), 1);
}

/// PR-4d-2: the budgets of the runtime processes' `maps`, and of the mappings kept (code review
/// of PR-4d-2, R-D), apply in observe mode only.
#[test]
fn proc_maps_budgets_are_observe_budgets() {
    let d = store(true);
    for key in [
        "proc_maps_bytes=1",
        "proc_maps_total_bytes=1",
        "proc_maps_entries=1",
    ] {
        let r = inspect(d.path(), &[&"--budget", &key]);
        assert_eq!(r.code, 2, "{key}: {}", r.stderr);
        assert!(
            r.stderr
                .contains("this budget applies to --mode observe only"),
            "{key}: {}",
            r.stderr
        );
        assert!(r.stdout.is_empty());
    }
    let r = inspect(
        d.path(),
        &[
            &"--mode",
            &"observe",
            &"--budget",
            &"proc_maps_bytes=4096",
            &"--budget",
            &"proc_maps_total_bytes=8192",
            &"--budget",
            &"proc_maps_entries=3",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.budgets["proc_maps_bytes"], 4096);
    assert_eq!(s.request.budgets["proc_maps_total_bytes"], 8192);
    assert_eq!(s.request.budgets["proc_maps_entries"], 3);
}

#[test]
fn observe_mode_reads_this_system() {
    let d = store(true);
    let r = inspect(d.path(), &[&"--mode", &"observe"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.mode, Mode::Observe);
    assert!(s
        .request
        .required_checks
        .iter()
        .any(|c| c.as_str() == "exposure.binds"));
    assert!(s.observation.net_ns.is_some());
    if Path::new("/proc/sys/kernel/random/boot_id").exists() {
        assert_eq!(
            s.observation.boot_id.len(),
            36,
            "{:?}",
            s.observation.boot_id
        );
    }
    assert!(r.stderr.contains("mode=observe"), "{}", r.stderr);
}

// --- session render, explain, rules -----------------------------------------------------------

/// A saved session with a WARN finding (no license layer).
fn saved_warn() -> (TempDir, PathBuf) {
    let d = store(false);
    let r = inspect(d.path(), &[]);
    let dir = TempDir::new().unwrap();
    let path = write(dir.path(), "s.json", &r.stdout);
    (dir, path)
}

#[test]
fn session_render_gives_the_markdown_of_the_saved_session() {
    let (_dir, path) = saved_warn();
    let r = run(&[&"session", &"render", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s: Session = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(r.stdout, render_session(&s));
}

/// Real sessions of the PR #75 CLI, without `request.active` and `probes` (see their README).
#[test]
fn sessions_written_before_pr76_are_rendered_and_explained() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sigil-model/tests/fixtures/pre-pr76");
    for name in ["pass-complete.json", "warn.json", "incomplete.json"] {
        let path = dir.join(name);
        let r = run(&[&"session", &"render", &path]);
        assert_eq!(r.code, 0, "{name}: {}", r.stderr);
        let s: Session = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(r.stdout, render_session(&s), "{name}");
        assert!(!r.stdout.contains("Runtime API"), "{name}");
        for question in ["--verdict", "--coverage"] {
            let r = run(&[&"explain", &path, &question]);
            assert_eq!(r.code, 0, "{name} {question}: {}", r.stderr);
        }
    }
}

#[test]
fn a_broken_session_file_is_an_execution_error() {
    let dir = TempDir::new().unwrap();
    for (name, text, says) in [
        ("garbage.json", "{not json", "not valid JSON"),
        (
            "future.json",
            "{\"schema\": \"sigil-session/2\"}",
            "sigil-session/2",
        ),
        (
            "aibom.json",
            "{\"schema_version\": \"1.1\", \"verdict\": \"PASS\"}",
            "not a SIGIL session",
        ),
    ] {
        let path = write(dir.path(), name, text);
        for args in [vec!["session", "render"], vec!["explain", "--verdict"]] {
            let mut all: Vec<&dyn AsRef<std::ffi::OsStr>> = args
                .iter()
                .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
                .collect();
            all.push(&path);
            let r = run(&all);
            assert_eq!(r.code, 1, "{name} {args:?}: {}", r.stderr);
            assert!(r.stderr.contains(says), "{name}: {}", r.stderr);
        }
    }
    let r = run(&[&"session", &"render", &dir.path().join("absent.json")]);
    assert_eq!(r.code, 1, "{}", r.stderr);
}

#[test]
fn a_session_that_fails_validation_is_refused() {
    // Well-formed JSON of the right schema, but its outcome no longer matches its findings.
    let (dir, path) = saved_warn();
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"confirmed_warnings\": 1"), "{text}");
    let edited = write(
        dir.path(),
        "edited.json",
        &text.replace("\"confirmed_warnings\": 1", "\"confirmed_warnings\": 7"),
    );
    for command in [&["session", "render"][..], &["explain", "--verdict"][..]] {
        let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = command
            .iter()
            .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
            .collect();
        args.push(&edited);
        let r = run(&args);
        assert_eq!(r.code, 1, "{command:?}: {}", r.stderr);
        assert!(r.stderr.contains("is not a valid session"), "{}", r.stderr);
        assert!(r.stdout.is_empty());
    }
}

/// #139: `session render` and `explain` never write the session they read. `--out` naming it, a
/// symlink to it, or a hard link of it is refused (exit 2) before anything is read, and the
/// session keeps its bytes.
#[test]
fn render_and_explain_refuse_an_out_that_is_the_session() {
    use std::os::unix::fs::symlink;
    let (dir, path) = saved_warn();
    let before = fs::read(&path).unwrap();
    let link = dir.path().join("symlink.json");
    symlink(&path, &link).unwrap();
    let hard = dir.path().join("hard.json");
    fs::hard_link(&path, &hard).unwrap();
    for command in [&["session", "render"][..], &["explain", "--verdict"][..]] {
        for out in [&path, &link, &hard] {
            let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = command
                .iter()
                .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
                .collect();
            args.push(&path);
            args.push(&"--out");
            args.push(out);
            let r = run(&args);
            assert_eq!(
                r.code,
                2,
                "{command:?} --out {}: {}",
                out.display(),
                r.stderr
            );
            assert!(
                r.stderr.contains("SIGIL never writes a session it reads"),
                "{command:?} --out {}: {}",
                out.display(),
                r.stderr
            );
            assert_eq!(
                fs::read(&path).unwrap(),
                before,
                "{command:?} --out {}",
                out.display()
            );
            assert!(r.stdout.is_empty());
        }
    }
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
}

/// #139: the check runs before the read: a session that is not even JSON, named by `--out`, is
/// refused as an `--out` (exit 2), not as an unreadable session (exit 1), and keeps its bytes.
#[test]
fn render_and_explain_refuse_an_out_that_is_an_unreadable_session() {
    let dir = tempfile::tempdir().unwrap();
    let bad = write(dir.path(), "bad.json", "{not json");
    for command in [&["session", "render"][..], &["explain", "--verdict"][..]] {
        let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = command
            .iter()
            .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
            .collect();
        args.push(&bad);
        args.push(&"--out");
        args.push(&bad);
        let r = run(&args);
        assert_eq!(r.code, 2, "{command:?}: {}", r.stderr);
        assert!(
            r.stderr.contains("SIGIL never writes a session it reads"),
            "{command:?}: {}",
            r.stderr
        );
        assert_eq!(
            fs::read_to_string(&bad).unwrap(),
            "{not json",
            "{command:?}"
        );
    }
}

/// #139: an `--out` that is not the session is written, with what the command prints without it.
#[test]
fn render_and_explain_write_an_out_that_is_not_the_session() {
    let (dir, path) = saved_warn();
    let before = fs::read(&path).unwrap();
    for (i, command) in [&["session", "render"][..], &["explain", "--verdict"][..]]
        .into_iter()
        .enumerate()
    {
        let out = dir.path().join(format!("out-{i}.md"));
        let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = command
            .iter()
            .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
            .collect();
        args.push(&path);
        let printed = run(&args);
        assert_eq!(printed.code, 0, "{command:?}: {}", printed.stderr);
        args.push(&"--out");
        args.push(&out);
        let r = run(&args);
        assert_eq!(r.code, 0, "{command:?}: {}", r.stderr);
        assert_eq!(
            fs::read_to_string(&out).unwrap(),
            printed.stdout,
            "{command:?}"
        );
    }
    assert_eq!(fs::read(&path).unwrap(), before);
}

/// #142, #143 review P2-2: `--out`'s help says that an input (the `--policy` file included) is
/// never replaced, and what becomes of another existing file: replaced, or refused on a file
/// system that cannot exchange files, where any protected input means no replacement.
#[test]
fn out_help_says_an_input_is_never_replaced() {
    let session =
        "Write here instead of stdout (not the session, which is never replaced; another \
         existing file is replaced, or refused on a file system that cannot exchange files)";
    for (command, text) in [
        (
            &["binary", "inspect"][..],
            "Write the document here instead of stdout (none of the inputs, the --policy file \
             included, which are never replaced; another existing file is replaced, or refused \
             on a file system that cannot exchange files)",
        ),
        (&["session", "render"][..], session),
        (&["explain"][..], session),
        (
            &["compare"][..],
            "Write here instead of stdout (none of the inputs, which are never replaced; another \
             existing file is replaced, or refused on a file system that cannot exchange files)",
        ),
        (
            &["inspect", "ollama"][..],
            "Write the document here instead of stdout (outside the models and install \
             directories, and not the --policy file, which is never replaced)",
        ),
    ] {
        let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = command
            .iter()
            .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
            .collect();
        args.push(&"--help");
        let r = run(&args);
        assert_eq!(r.code, 0, "{command:?}: {}", r.stderr);
        // Whatever the help's line breaks, the words come in order.
        let help = r.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains(text), "{command:?}:\n{}", r.stdout);
        assert!(
            !help.contains("an existing file is replaced"),
            "{command:?}:\n{}",
            r.stdout
        );
    }
}

#[test]
fn explain_a_known_finding() {
    // #21: the finding, its evidence, the rule that fired, and the remediation.
    let (_dir, path) = saved_warn();
    let r = run(&[&"explain", &path, &"--finding", &LICENSE_MISSING]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for expected in [
        LICENSE_MISSING,
        "model.license_missing",
        "default:model.license_missing",
        "Remediation",
        "m:latest",
    ] {
        assert!(
            r.stdout.contains(expected),
            "{expected:?} missing:\n{}",
            r.stdout
        );
    }
    let md = run(&[
        &"explain",
        &path,
        &"--finding",
        &LICENSE_MISSING,
        &"--format",
        &"md",
    ]);
    assert_eq!(md.code, 0, "{}", md.stderr);
    assert!(md.stdout.starts_with("# "), "{}", md.stdout);
}

#[test]
fn explain_an_unknown_finding_is_a_clean_error() {
    let (_dir, path) = saved_warn();
    let r = run(&[&"explain", &path, &"--finding", &"finding:nope"]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stdout.is_empty());
    assert!(r.stderr.contains(LICENSE_MISSING), "{}", r.stderr);
}

#[test]
fn explain_the_verdict_with_and_without_findings() {
    let (_dir, path) = saved_warn();
    let r = run(&[&"explain", &path, &"--verdict"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("WARN"), "{}", r.stdout);
    assert!(r.stdout.contains(LICENSE_MISSING), "{}", r.stdout);

    let d = store(true);
    let dir = TempDir::new().unwrap();
    let path = write(dir.path(), "s.json", &inspect(d.path(), &[]).stdout);
    let r = run(&[&"explain", &path, &"--verdict"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains("Nothing raises the verdict"),
        "{}",
        r.stdout
    );
    let r = run(&[&"explain", &path, &"--coverage"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("model_store.integrity"), "{}", r.stdout);
}

#[test]
fn explain_takes_exactly_one_question_and_shows_real_flags() {
    let (_dir, path) = saved_warn();
    assert_eq!(run(&[&"explain", &path]).code, 2);
    assert_eq!(
        run(&[&"explain", &path, &"--verdict", &"--coverage"]).code,
        2
    );
    let help = run(&[&"explain", &"--help"]);
    assert_eq!(help.code, 0);
    for flag in ["--finding", "--verdict", "--coverage", "--format", "--out"] {
        assert!(help.stdout.contains(flag), "{flag}:\n{}", help.stdout);
    }
}

#[test]
fn rules_lists_the_catalog() {
    let r = run(&[&"rules"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for id in [
        "model.blob_missing",
        "model.blob_digest_mismatch",
        "model.manifest_digest_malformed",
        "model.manifest_unparseable",
        "model.license_missing",
        "model.provenance_unknown",
        "model.not_found",
        "exposure.bind_public",
        "exposure.bind_lan",
    ] {
        assert!(r.stdout.contains(id), "{id}:\n{}", r.stdout);
    }
    // #51: and the capabilities a policy can deny.
    assert!(
        r.stdout.contains(
            "\nCapabilities a policy can deny ([[capabilities.deny]]):\n  cxx.file_read\n  \
             cxx.file_write\n  posix.anti_debug\n  posix.dynamic_loading\n  \
             posix.environment_access\n  posix.file_read\n  posix.file_write\n  posix.network\n  \
             posix.process_spawn\nIts open questions: binary.capability_call (A slice imports a \
             capability that the policy denies, with no direct call site of it)\n"
        ),
        "{}",
        r.stdout
    );
    // #16 (PR-16b): the change kinds and causes a compare policy can name, with their defaults.
    assert!(
        r.stdout.contains(
            "\nChanges a compare policy can act on ([compare.changes]), with their default \
             action:\n"
        ),
        "{}",
        r.stdout
    );
    for (kind, action) in [
        ("PolicyChanged", "warn"),
        ("LayerChanged", "fail"),
        ("VerdictChanged", "decided"),
        ("FindingNew", "decided"),
        ("FindingDecisionChanged", "decided"),
        ("ViolationDecisionChanged", "decided"),
        ("OpenQuestionNew", "decided"),
        ("OpenQuestionResolved", "ignore"),
        ("OpenQuestionTreatmentChanged", "decided"),
        ("BindNarrowed", "ignore"),
    ] {
        let line = format!("  {kind:<28} {action}\n");
        assert!(r.stdout.contains(&line), "{line:?}:\n{}", r.stdout);
    }
    assert!(
        r.stdout.contains(
            "Causes of an item not comparable ([compare.not_comparable]), with their default \
             treatment:\n"
        ),
        "{}",
        r.stdout
    );
    for cause in ["Coverage", "Request", "Policy"] {
        let line = format!("  {cause:<28} count_as_gap\n");
        assert!(r.stdout.contains(&line), "{line:?}:\n{}", r.stdout);
    }
}

#[test]
fn the_v0_1_commands_are_gone() {
    for command in [
        "lift",
        "assess",
        "trace",
        "policy-from-source",
        "runtime",
        "aibom",
    ] {
        assert_eq!(run(&[&command]).code, 2, "{command}");
    }
}

// --- the active API probe (PR-3b-2) -----------------------------------------------------------

/// A server on 127.0.0.1 that reads one request and answers `response`, or holds the connection
/// open for 3 s without answering when `response` is `None`.
fn api_server(response: Option<&'static str>) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut request = vec![];
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ => break,
            }
        }
        match response {
            Some(body) => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
            None => std::thread::sleep(std::time::Duration::from_secs(3)),
        }
    });
    addr.to_string()
}

/// A server on 127.0.0.1 that sends 404 headers announcing a long body, and never sends it.
fn not_found_server() -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut request = vec![];
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ => break,
            }
        }
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 1000000\r\n\r\n");
        std::thread::sleep(std::time::Duration::from_secs(5));
    });
    addr.to_string()
}

/// A loopback address where nothing listens.
fn refused_addr() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn version_coverage(s: &Session) -> &CoverageState {
    &s.coverage
        .iter()
        .find(|c| c.check.as_str() == "runtime_api.version")
        .expect("runtime_api.version coverage")
        .state
}

#[test]
fn the_api_probe_records_the_version() {
    let d = store(true);
    let addr = api_server(Some("{\"version\":\"0.12.3\"}"));
    let r = inspect(d.path(), &[&"--active", &"api-probe", &"--api-addr", &addr]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.active.len(), 1);
    assert!(s.request.audit.iter().any(|a| a.as_str() == "runtime_api"));
    assert!(matches!(
        &s.probes[0].result,
        ProbeResult::Answered { status: 200, version: Some(v) } if v.as_str() == Some("0.12.3")
    ));
    assert_eq!(version_coverage(&s), &CoverageState::Complete);
    for key in ["api_connect_ms", "api_io_ms", "api_response_bytes"] {
        assert!(s.request.budgets.contains_key(key), "{key}");
    }
    for expected in [
        "active=api-probe".to_string(),
        format!("api probe: {addr} → answered (HTTP 200), version 0.12.3"),
    ] {
        assert!(
            r.stderr.contains(&expected),
            "{expected:?} missing:\n{}",
            r.stderr
        );
    }
}

#[test]
fn a_refused_probe_closes_the_check() {
    let d = store(true);
    let addr = refused_addr();
    let r = inspect(
        d.path(),
        &[
            &"--active",
            &"api-probe",
            &"--api-addr",
            &addr,
            &"--fail-on-incomplete",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.outcome.completeness, Completeness::Complete);
    assert_eq!(s.probes[0].result, ProbeResult::Refused);
    assert!(
        r.stderr.contains(&format!("api probe: {addr} → refused")),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr.contains(sigil_model::render::PROBE_SCOPE_NOTE),
        "the probe's limits are not stated:\n{}",
        r.stderr
    );
}

#[test]
fn a_probe_that_times_out_leaves_the_result_incomplete() {
    let d = store(true);
    let addr = api_server(None);
    let r = inspect(
        d.path(),
        &[
            &"--active",
            &"api-probe",
            &"--api-addr",
            &addr,
            &"--budget",
            &"api_io_ms=200",
            &"--fail-on-incomplete",
        ],
    );
    assert_eq!(r.code, 4, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.budgets["api_io_ms"], 200);
    assert!(matches!(version_coverage(&s), CoverageState::Error { .. }));
    assert!(r.stderr.contains("timed out (read)"), "{}", r.stderr);
}

#[test]
fn a_non_200_answer_is_unsupported_without_waiting_for_its_body() {
    let d = store(true);
    let addr = not_found_server();
    let started = std::time::Instant::now();
    let r = inspect(
        d.path(),
        &[
            &"--active",
            &"api-probe",
            &"--api-addr",
            &addr,
            &"--budget",
            &"api_io_ms=4000",
        ],
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "waited {:?}",
        started.elapsed()
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(
        s.probes[0].result,
        ProbeResult::Answered {
            status: 404,
            version: None
        }
    );
    assert!(
        matches!(version_coverage(&s), CoverageState::Unsupported { what } if what.contains("HTTP 404")),
        "{:?}",
        version_coverage(&s)
    );
    assert!(
        r.stderr.contains("answered (HTTP 404), no version"),
        "{}",
        r.stderr
    );
}

#[test]
fn the_probe_is_shown_in_markdown_and_with_observe_mode() {
    let d = store(true);
    let addr = refused_addr();
    let r = inspect(
        d.path(),
        &[
            &"--active",
            &"api-probe",
            &"--api-addr",
            &addr,
            &"--format",
            &"md",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("\n## Runtime API\n"), "{}", r.stdout);

    let r = inspect(
        d.path(),
        &[
            &"--mode",
            &"observe",
            &"--active",
            &"api-probe",
            &"--api-addr",
            &addr,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.mode, Mode::Observe);
    assert_eq!(s.probes.len(), 1);
    for check in ["exposure.binds", "runtime_api.version"] {
        assert!(
            s.request
                .required_checks
                .iter()
                .any(|c| c.as_str() == check),
            "{check}"
        );
    }
}

#[test]
fn probe_budgets_at_their_maximum_are_accepted() {
    let d = store(true);
    let addr = refused_addr();
    let r = inspect(
        d.path(),
        &[
            &"--active",
            &"api-probe",
            &"--api-addr",
            &addr,
            &"--budget",
            &"api_connect_ms=30000",
            &"--budget",
            &"api_io_ms=60000",
            &"--budget",
            &"api_response_bytes=1048576",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.budgets["api_response_bytes"], 1 << 20);
}

#[test]
fn the_probe_target_is_checked_before_anything_runs() {
    let d = store(true);
    let cases: &[(&[&str], &str)] = &[
        (&["--api-addr", "127.0.0.1:11434"], "--active"),
        (&["--allow-remote"], "--active"),
        (
            &["--active", "api-probe", "--api-addr", "192.0.2.1"],
            "--allow-remote",
        ),
        (
            &["--active", "api-probe", "--api-addr", "[2001:db8::1]:80"],
            "--allow-remote",
        ),
        (
            &["--active", "api-probe", "--api-addr", "https://127.0.0.1"],
            "scheme",
        ),
        (
            &["--active", "api-probe", "--api-addr", "example.com"],
            "not an IP address",
        ),
        (
            &["--active", "api-probe", "--api-addr", "0.0.0.0"],
            "unspecified",
        ),
        (
            &["--active", "api-probe", "--api-addr", "127.0.0.1:0"],
            "port 0",
        ),
        (
            &["--active", "api-probe", "--api-addr", "127.0.0.1:"],
            "port",
        ),
        (
            &["--active", "api-probe", "--api-addr", "127.0.0.1/api"],
            "path",
        ),
        (
            &[
                "--active",
                "api-probe",
                "--api-addr",
                "[fe80::1%eth0]:11434",
            ],
            "zone",
        ),
        (
            &["--active", "api-probe", "--api-addr", "[127.0.0.1]:11434"],
            "IPv6",
        ),
        (
            &["--active", "api-probe", "--budget", "api_io_ms=0"],
            "greater than 0",
        ),
        (
            &["--active", "api-probe", "--budget", "api_connect_ms=30001"],
            "at most 30000",
        ),
        (
            &["--active", "api-probe", "--budget", "api_io_ms=60001"],
            "at most 60000",
        ),
        (
            &[
                "--active",
                "api-probe",
                "--budget",
                "api_response_bytes=1048577",
            ],
            "at most 1048576",
        ),
        (&["--budget", "api_io_ms=200"], "--active api-probe"),
    ];
    for (given, expected) in cases {
        let extra: Vec<&dyn AsRef<std::ffi::OsStr>> = given
            .iter()
            .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
            .collect();
        let r = inspect(d.path(), &extra);
        assert_eq!(r.code, 2, "{given:?}: {}", r.stderr);
        assert!(
            r.stderr.contains(expected),
            "{expected:?} for {given:?}:\n{}",
            r.stderr
        );
        assert!(r.stdout.is_empty(), "{}", r.stdout);
    }
}

// --- AI-BOM v2 (PR-3b-3a) ---------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn aibom_of(text: &str) -> sigil_model::AiBom {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not an AI-BOM v2 ({e}):\n{text}"))
}

#[test]
fn inspect_writes_an_aibom_linked_to_its_session() {
    let d = store(false);
    let r = inspect(d.path(), &[&"--format", &"aibom"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let bom = aibom_of(&r.stdout);
    assert_eq!(bom.schema, sigil_model::render::aibom::AiBomSchema::V2);
    assert_eq!(bom.outcome.verdict, Verdict::Warn);
    assert_eq!(bom.models.len(), 1);
    // The summary names the session's hash, and says the session itself was not saved.
    let line = r
        .stderr
        .lines()
        .find(|l| l.starts_with("session sha256: "))
        .unwrap_or_else(|| panic!("no session hash line:\n{}", r.stderr));
    assert!(line.contains(bom.session.sha256.as_str()), "{line}");
    assert!(line.contains("--format session"), "{line}");
    // The document is pretty JSON with a trailing newline.
    assert!(r.stdout.ends_with("}\n"));

    let out = TempDir::new().unwrap();
    let path = out.path().join("bom.json");
    let r = inspect(d.path(), &[&"--format", &"aibom", &"--out", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    aibom_of(&fs::read_to_string(&path).unwrap());
}

#[test]
fn session_render_gives_the_aibom_of_a_saved_session() {
    let (_dir, path) = saved_warn();
    let r = run(&[&"session", &"render", &path, &"--format", &"aibom"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let bom = aibom_of(&r.stdout);
    // A session SIGIL saved hashes to its file.
    assert_eq!(
        bom.session.sha256.as_str(),
        sha256_hex(&fs::read(&path).unwrap())
    );
    assert_eq!(bom.findings.len(), 1);
    // Markdown is still the session's report.
    let r = run(&[&"session", &"render", &path, &"--format", &"md"]);
    assert!(r.stdout.starts_with("# SIGIL session\n"), "{}", r.stdout);
}

#[test]
fn an_aibom_of_a_session_written_before_pr76_hashes_its_upgraded_form() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-model/tests/fixtures/pre-pr76/warn.json");
    let r = run(&[&"session", &"render", &path, &"--format", &"aibom"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let bom = aibom_of(&r.stdout);
    let file = fs::read(&path).unwrap();
    let session: Session = serde_json::from_slice(&file).unwrap();
    let upgraded = session.to_canonical_json().unwrap();
    assert_eq!(bom.session.sha256.as_str(), sha256_hex(upgraded.as_bytes()));
    assert_ne!(bom.session.sha256.as_str(), sha256_hex(&file));
}

#[test]
fn help_lists_the_aibom_format() {
    let r = run(&[&"inspect", &"ollama", &"--help"]);
    assert!(r.stdout.contains("aibom"), "{}", r.stdout);
    let r = run(&[&"session", &"render", &"--help"]);
    assert!(r.stdout.contains("aibom"), "{}", r.stdout);
}

// --- the documented commands (README, docs/ollama-inspection.md) ------------------------------

/// The `cargo run … -p sigil-cli -- ARGS` commands of the fenced `bash` blocks of `markdown`, in
/// order, as argument lists. A trailing `\` joins lines, and a token starting with `#` starts a
/// comment.
fn documented_commands(markdown: &str) -> Vec<Vec<String>> {
    let mut commands = vec![];
    let mut in_bash = false;
    let mut pending = String::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !in_bash {
            in_bash = trimmed == "```bash";
            continue;
        }
        if trimmed == "```" {
            in_bash = false;
            continue;
        }
        if let Some(head) = trimmed.strip_suffix('\\') {
            pending.push_str(head);
            pending.push(' ');
            continue;
        }
        pending.push_str(trimmed);
        let joined = std::mem::take(&mut pending);
        let tokens: Vec<&str> = joined
            .split_whitespace()
            .take_while(|t| !t.starts_with('#'))
            .collect();
        if tokens.len() < 2 || tokens[0] != "cargo" || tokens[1] != "run" {
            continue;
        }
        let Some(dash) = tokens.iter().position(|t| *t == "--") else {
            continue;
        };
        if !tokens[2..dash].windows(2).any(|w| w == ["-p", "sigil-cli"]) {
            continue;
        }
        commands.push(tokens[dash + 1..].iter().map(|t| t.to_string()).collect());
    }
    commands
}

/// `args` with the API probe pointed at `addr`: for a command with `--active`, any `--api-addr`
/// the docs give (`--api-addr X` or `--api-addr=X`) is replaced. Other commands are unchanged.
fn isolate_probe(args: &[String], addr: &str) -> Vec<String> {
    if !args
        .iter()
        .any(|a| a == "--active" || a.starts_with("--active="))
    {
        return args.to_vec();
    }
    let mut out = vec![];
    let mut value_follows = false;
    for a in args {
        if value_follows {
            value_follows = false;
        } else if a == "--api-addr" {
            value_follows = true;
        } else if !a.starts_with("--api-addr=") {
            out.push(a.clone());
        }
    }
    out.extend(["--api-addr".to_string(), addr.to_string()]);
    out
}

/// `args` with any `--install-dir` (`--install-dir X` or `--install-dir=X`) pointed at `dir`, so
/// that no test reads a real installation.
fn isolate_install(args: &[String], dir: &str) -> Vec<String> {
    let mut out = vec![];
    let mut value_follows = false;
    for a in args {
        if value_follows {
            value_follows = false;
            out.push(dir.to_string());
        } else if a == "--install-dir" {
            value_follows = true;
            out.push(a.clone());
        } else if a.starts_with("--install-dir=") {
            out.push(format!("--install-dir={dir}"));
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// `args` with any `--service-unit` (`--service-unit X` or `--service-unit=X`) pointed at
/// `unit`, so that no test reads a real unit or the installation it names.
fn isolate_unit(args: &[String], unit: &str) -> Vec<String> {
    let mut out = vec![];
    let mut value_follows = false;
    for a in args {
        if value_follows {
            value_follows = false;
            out.push(unit.to_string());
        } else if a == "--service-unit" {
            value_follows = true;
            out.push(a.clone());
        } else if a.starts_with("--service-unit=") {
            out.push(format!("--service-unit={unit}"));
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// `args` with every `<PATH>` of a `binary inspect` command replaced by `fixture`, so that no
/// test reads a file outside the workspace. Flags and their values are kept.
fn isolate_binary(args: &[String], fixture: &str) -> Vec<String> {
    if args.first().map(String::as_str) != Some("binary") {
        return args.to_vec();
    }
    const VALUED: &[&str] = &[
        "--policy",
        "--budget",
        "--policy-time",
        "--format",
        "--out",
        "--fail-on",
    ];
    let mut out = vec![];
    let mut value_follows = false;
    for (i, a) in args.iter().enumerate() {
        if i < 2 || value_follows {
            value_follows = false;
            out.push(a.clone());
        } else if a.starts_with("--") {
            value_follows = VALUED.contains(&a.as_str());
            out.push(a.clone());
        } else {
            out.push(fixture.to_string());
        }
    }
    out
}

/// A server on 127.0.0.1 that answers every request with an Ollama version, and counts them.
fn counting_api_server() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let requests = std::sync::Arc::new(AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let mut request = vec![];
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte) {
                    Ok(1) => request.push(byte[0]),
                    _ => break,
                }
            }
            // Counted before the reply, so the count is final when the CLI exits.
            counted.fetch_add(1, Ordering::SeqCst);
            let body = "{\"version\":\"0.0.0-docs\"}";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (addr, requests)
}

/// Runs the commands of `doc` (relative to the workspace) in order, in one temporary directory,
/// with `OLLAMA_MODELS` set to a store whose model has no license (one WARN finding). Each must
/// exit 0, 3, or 4: never an execution error (1) or a usage error (2). Every API probe goes to a
/// server of this test, which must see exactly one request per active command, every
/// `--install-dir` to a synthetic tree, and every `--service-unit` to a unit that names it.
/// Returns the number of commands and of active commands.
fn run_documented(doc: &str) -> (usize, usize) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(doc);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {doc}: {e}"));
    let models = store(false);
    let install = install_tree();
    let units = unit_for(install.path());
    let unit = units.path().join("ollama.service");
    let cwd = TempDir::new().unwrap();
    let (server, requests) = counting_api_server();
    let commands = documented_commands(&text);
    let mut active = 0;
    for documented in &commands {
        let args: Vec<String> = documented
            .iter()
            .map(|a| a.replace("<FINDING-ID>", LICENSE_MISSING))
            .collect();
        assert!(
            !args.iter().any(|a| a.contains('<') || a.contains('>')),
            "{doc}: a placeholder is left in `sigil {}`",
            args.join(" ")
        );
        // Counted from the docs, so a probe that escapes the server is a missing request.
        active += usize::from(
            args.iter()
                .any(|a| a == "--active" || a.starts_with("--active=")),
        );
        // Never reach a real Ollama from a test, whatever address the docs give.
        let args = isolate_probe(&args, &server);
        // Nor a real installation.
        let args = isolate_install(&args, install.path().to_str().unwrap());
        // Nor a real unit.
        let args = isolate_unit(&args, unit.to_str().unwrap());
        // Nor a file outside the workspace.
        let fixture = elf_fixture("libdata.so");
        let args = isolate_binary(&args, fixture.to_str().unwrap());
        let out = sigil()
            .current_dir(cwd.path())
            .env("OLLAMA_MODELS", models.path())
            .args(&args)
            .output()
            .unwrap();
        let code = out.status.code().unwrap();
        assert!(
            matches!(code, 0 | 3 | 4),
            "{doc}: `sigil {}` exited {code}:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        active,
        "{doc}: the probe server must see one request per active command"
    );
    (commands.len(), active)
}

#[test]
fn every_documented_command_runs() {
    let (readme, readme_active) = run_documented("README.md");
    let (guide, guide_active) = run_documented("docs/ollama-inspection.md");
    let n = readme + guide;
    assert!(n >= 10, "only {n} documented commands were found");
    assert!(
        readme_active + guide_active >= 2,
        "the docs' active commands were not found"
    );
}

#[test]
fn the_binary_inspect_guide_s_commands_run() {
    let (n, _) = run_documented("docs/binary-inspect.md");
    assert!(n >= 3, "only {n} documented commands were found");
}

#[test]
fn documented_probes_are_pointed_at_the_test_server() {
    let v = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    let to = "127.0.0.1:5";
    // An address the docs give is replaced, in either form.
    assert_eq!(
        isolate_probe(
            &v(&[
                "inspect",
                "ollama",
                "--active",
                "api-probe",
                "--api-addr",
                "127.0.0.1:11434"
            ]),
            to
        ),
        v(&[
            "inspect",
            "ollama",
            "--active",
            "api-probe",
            "--api-addr",
            to
        ])
    );
    assert_eq!(
        isolate_probe(
            &v(&[
                "inspect",
                "ollama",
                "--active=api-probe",
                "--api-addr=10.0.0.1",
                "--allow-remote"
            ]),
            to
        ),
        v(&[
            "inspect",
            "ollama",
            "--active=api-probe",
            "--allow-remote",
            "--api-addr",
            to
        ])
    );
    // Without one, it is added; a command without `--active` is left alone.
    assert_eq!(
        isolate_probe(&v(&["inspect", "ollama", "--active", "api-probe"]), to),
        v(&[
            "inspect",
            "ollama",
            "--active",
            "api-probe",
            "--api-addr",
            to
        ])
    );
    assert_eq!(
        isolate_probe(&v(&["inspect", "ollama", "--out", "o"]), to),
        v(&["inspect", "ollama", "--out", "o"])
    );
}

// --- --install-dir (PR-4a) ---------------------------------------------------------------------

/// A synthetic installation: no file is an official one, so the release is not established.
fn install_tree() -> TempDir {
    let d = TempDir::new().unwrap();
    fs::create_dir_all(d.path().join("bin")).unwrap();
    fs::create_dir_all(d.path().join("lib/ollama")).unwrap();
    fs::write(d.path().join("bin/ollama"), b"not the official binary").unwrap();
    fs::write(d.path().join("lib/ollama/libggml.so.0.13.1"), b"lib").unwrap();
    d
}

#[test]
fn install_dir_adds_the_install_root_and_its_summary_line() {
    let models = store(true);
    let install = install_tree();
    let r = inspect(models.path(), &[&"--install-dir", &install.path()]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert!(s
        .request
        .roots
        .iter()
        .any(|root| root.id.as_str() == "install"));
    assert!(s
        .request
        .required_checks
        .iter()
        .any(|c| c.as_str() == "artifacts.release"));
    assert!(
        r.stderr.contains("release: not established ("),
        "{}",
        r.stderr
    );
    let r = inspect(models.path(), &[&"--install-dir", &"/nonexistent/sigil"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("release: install not found"),
        "{}",
        r.stderr
    );
    // Without --install-dir there is no release line.
    let r = inspect(models.path(), &[]);
    assert!(!r.stderr.contains("release:"), "{}", r.stderr);
}

#[test]
fn out_inside_the_install_dir_is_a_usage_error_and_writes_nothing() {
    let models = store(true);
    let install = install_tree();
    let out = install.path().join("report.md");
    let r = inspect(
        models.path(),
        &[
            &"--install-dir",
            &install.path(),
            &"--format",
            &"md",
            &"--out",
            &out,
        ],
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.contains("inside the install directory"),
        "{}",
        r.stderr
    );
    assert!(!out.exists());
}

#[test]
fn install_budgets_apply_with_install_dir_only() {
    let models = store(true);
    let install = install_tree();
    let r = inspect(
        models.path(),
        &[
            &"--install-dir",
            &install.path(),
            &"--budget",
            &"install_bytes=0",
            &"--budget",
            &"install_files_discovered=7",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.budgets["install_bytes"], 0);
    assert_eq!(s.request.budgets["install_files_discovered"], 7);
    let discovery = s
        .coverage
        .iter()
        .find(|c| c.check.as_str() == "artifacts.discovery")
        .unwrap();
    assert!(
        matches!(&discovery.state, CoverageState::BudgetExceeded { budget, .. } if budget == "install_bytes"),
        "{discovery:?}"
    );
    let r = inspect(models.path(), &[&"--budget", &"install_bytes=1"]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("--install-dir"), "{}", r.stderr);
    // The depth and hop limits of the install walk are fixed.
    let r = inspect(
        models.path(),
        &[
            &"--install-dir",
            &install.path(),
            &"--budget",
            &"install_walk_depth=3",
        ],
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
}

#[test]
fn a_saved_install_session_is_reverified_by_render_and_explain() {
    let models = store(true);
    let install = install_tree();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("s.json");
    let r = inspect(
        models.path(),
        &[&"--install-dir", &install.path(), &"--out", &path],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(run(&[&"session", &"render", &path]).code, 0);
    assert_eq!(run(&[&"explain", &path, &"--verdict"]).code, 0);
    // Tamper with one expected value: validate still passes, the verifier does not.
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let rows = v["reference_matches"].as_array_mut().unwrap();
    let absent = rows
        .iter_mut()
        .find(|r| r["result"]["Absent"]["kind"] == "File")
        .unwrap();
    absent["result"] = serde_json::json!({"Absent": {"kind": "Directory"}});
    fs::write(&path, v.to_string()).unwrap();
    let r = run(&[&"session", &"render", &path]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("disagree with the embedded reference set"),
        "{}",
        r.stderr
    );
    assert_eq!(run(&[&"explain", &path, &"--verdict"]).code, 1);
}

/// PR-4c-2c: `install_tree()` with the fixture `libdata.so`, which reports `LLAMA_COMMIT`
/// `6f3a9f3de`, as `lib/ollama/libllama-common.so.0.0.1`.
fn install_tree_with_a_commit() -> TempDir {
    let d = install_tree();
    fs::copy(
        elf_fixture("libdata.so"),
        d.path().join("lib/ollama/libllama-common.so.0.0.1"),
    )
    .unwrap();
    d
}

#[test]
fn an_open_release_claim_is_reported_and_reverified_by_render() {
    let models = store(true);
    let install = install_tree_with_a_commit();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("s.json");
    let r = inspect(
        models.path(),
        &[&"--install-dir", &install.path(), &"--out", &path],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains(
            "; consistent with ollama v0.30.5, v0.30.6, v0.30.7 by self-reported commit 6f3a9f3de \
             (open)"
        ),
        "{}",
        r.stderr
    );
    let rendered = run(&[&"session", &"render", &path]);
    assert_eq!(rendered.code, 0, "{}", rendered.stderr);
    let piece = |text: &str| sigil_model::UntrustedText::new(text).markdown_inline();
    let commits = format!(
        "{} {} {} ({})",
        piece("Self-reported commits:"),
        piece("LLAMA_COMMIT"),
        piece("6f3a9f3de"),
        piece("lib/ollama/libllama-common.so.0.0.1")
    );
    // The one commit the tree reports, and nothing after it on the line.
    assert!(
        rendered.stdout.lines().any(|l| l == commits),
        "{}",
        rendered.stdout
    );
    // Other candidates: validate still passes, the verifier does not.
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    v["releases"][0]["candidates"] = serde_json::json!(["v0.30.6"]);
    fs::write(&path, v.to_string()).unwrap();
    let r = run(&[&"session", &"render", &path]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("release claims disagree with the embedded reference set"),
        "{}",
        r.stderr
    );
}

#[test]
fn the_embedded_set_under_another_id_is_refused_by_render() {
    let models = store(true);
    let install = install_tree_with_a_commit();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("s.json");
    let r = inspect(
        models.path(),
        &[&"--install-dir", &install.path(), &"--out", &path],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    // The set renamed in the knowledge entry, the rows, and the claims.
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace("\"ollama-official\"", "\"x\"");
    assert!(!text.contains("ollama-official"));
    fs::write(&path, text).unwrap();
    let r = run(&[&"session", &"render", &path]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr.contains("reference knowledge disagrees with"),
        "{}",
        r.stderr
    );
}

/// A saved session with an open claim, made by `inspect` over `install_tree_with_a_commit()`.
fn saved_open_claim_session() -> (TempDir, std::path::PathBuf) {
    let models = store(true);
    let install = install_tree_with_a_commit();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("s.json");
    let r = inspect(
        models.path(),
        &[&"--install-dir", &install.path(), &"--out", &path],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    (dir, path)
}

#[test]
fn an_open_claim_of_an_older_set_version_is_noted_not_reverified() {
    let (_dir, path) = saved_open_claim_session();
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    for k in v["knowledge"].as_array_mut().unwrap() {
        if k["kind"] == "ReferenceManifest" {
            k["sha256"] = serde_json::Value::from("0".repeat(64));
        }
    }
    // Not re-verified, so even other candidates render.
    v["releases"][0]["candidates"] = serde_json::json!(["v0.30.6"]);
    fs::write(&path, v.to_string()).unwrap();
    let r = run(&[&"session", &"render", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("reference matches and release claims were made with another reference set"),
        "{}",
        r.stderr
    );
}

#[test]
fn explain_refuses_a_session_with_changed_release_claims() {
    let (_dir, path) = saved_open_claim_session();
    assert_eq!(run(&[&"explain", &path, &"--coverage"]).code, 0);
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    v["releases"][0]["candidates"] = serde_json::json!(["v0.30.6"]);
    fs::write(&path, v.to_string()).unwrap();
    let r = run(&[&"explain", &path, &"--coverage"]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("release claims disagree with the embedded reference set"),
        "{}",
        r.stderr
    );
}

#[test]
fn a_session_made_with_another_reference_set_is_rendered_with_a_note() {
    let models = store(true);
    let install = install_tree();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("s.json");
    let r = inspect(
        models.path(),
        &[&"--install-dir", &install.path(), &"--out", &path],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    for k in v["knowledge"].as_array_mut().unwrap() {
        if k["kind"] == "ReferenceManifest" {
            k["sha256"] = serde_json::Value::from("0".repeat(64));
        }
    }
    fs::write(&path, v.to_string()).unwrap();
    let r = run(&[&"session", &"render", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("another reference set"), "{}", r.stderr);
}

#[test]
fn documented_install_dirs_are_pointed_at_the_test_tree() {
    let v = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    assert_eq!(
        isolate_install(
            &v(&["inspect", "ollama", "--install-dir", "/usr/local"]),
            "/t"
        ),
        v(&["inspect", "ollama", "--install-dir", "/t"])
    );
    assert_eq!(
        isolate_install(&v(&["inspect", "ollama", "--install-dir=/usr/local"]), "/t"),
        v(&["inspect", "ollama", "--install-dir=/t"])
    );
    assert_eq!(
        isolate_install(&v(&["inspect", "ollama", "--out", "o"]), "/t"),
        v(&["inspect", "ollama", "--out", "o"])
    );
}

#[test]
fn documented_service_units_are_pointed_at_the_test_unit() {
    let v = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    assert_eq!(
        isolate_unit(
            &v(&["inspect", "ollama", "--service-unit", "/etc/ollama.service"]),
            "/t"
        ),
        v(&["inspect", "ollama", "--service-unit", "/t"])
    );
    assert_eq!(
        isolate_unit(
            &v(&["inspect", "ollama", "--service-unit=/etc/ollama.service"]),
            "/t"
        ),
        v(&["inspect", "ollama", "--service-unit=/t"])
    );
    assert_eq!(
        isolate_unit(&v(&["inspect", "ollama", "--out", "o"]), "/t"),
        v(&["inspect", "ollama", "--out", "o"])
    );
}

#[test]
fn binary_budgets_apply_with_install_dir_only() {
    let models = store(true);
    let install = install_tree();
    let r = inspect(
        models.path(),
        &[
            &"--install-dir",
            &install.path(),
            &"--budget",
            &"binary_parse_bytes=4096",
            &"--budget",
            &"binary_imports=2",
            &"--budget",
            &"binary_scan_bytes=8192",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.budgets["binary_parse_bytes"], 4096);
    assert_eq!(s.request.budgets["binary_imports"], 2);
    assert_eq!(s.request.budgets["binary_scan_bytes"], 8192);
    for budget in ["binary_imports=2", "binary_scan_bytes=2"] {
        let r = inspect(models.path(), &[&"--budget", &budget]);
        assert_eq!(r.code, 2, "{budget}: {}", r.stderr);
        assert!(r.stderr.contains("--install-dir"), "{budget}: {}", r.stderr);
    }
}

// --- --service-unit (PR-4d-1) -------------------------------------------------------------------

/// A unit in its own directory whose `ExecStart=` (line 2) runs `install`'s `bin/ollama`.
fn unit_for(install: &Path) -> TempDir {
    let d = TempDir::new().unwrap();
    let exe = fs::canonicalize(install).unwrap().join("bin/ollama");
    write(
        d.path(),
        "ollama.service",
        &format!("[Service]\nExecStart={} serve\n", exe.display()),
    );
    d
}

#[test]
fn service_unit_inspects_the_installation_its_exec_start_names() {
    let models = store(true);
    let install = install_tree();
    let units = unit_for(install.path());
    let unit = units.path().join("ollama.service");
    let r = inspect(models.path(), &[&"--service-unit", &unit]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    let root = |id: &str| {
        s.request
            .roots
            .iter()
            .find(|r| r.id.as_str() == id)
            .map(|r| r.path.as_bytes().to_vec())
    };
    let canonical = |p: &Path| {
        use std::os::unix::ffi::OsStrExt;
        fs::canonicalize(p).unwrap().as_os_str().as_bytes().to_vec()
    };
    assert_eq!(root("install"), Some(canonical(install.path())));
    assert_eq!(root("service-unit"), Some(canonical(&unit)));
    assert!(
        r.stderr.contains("release: not established ("),
        "{}",
        r.stderr
    );
    let r = inspect(
        models.path(),
        &[&"--service-unit", &unit, &"--format", &"md"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let found_by = r
        .stdout
        .lines()
        .find(|l| l.starts_with("Found by"))
        .unwrap_or_else(|| panic!("no Found by line:\n{}", r.stdout));
    // Markdown escapes the punctuation: `ExecStart\=` and `\(line 2\)`.
    assert!(found_by.contains("ollama\\.service"), "{found_by}");
    assert!(found_by.contains("ExecStart\\="), "{found_by}");
    assert!(found_by.contains("\\(line 2\\)"), "{found_by}");
    let with_code = inspect(models.path(), &[&"--service-unit", &unit, &"--code"]);
    assert_eq!(with_code.code, 0, "{}", with_code.stderr);
    let session = session_of(&with_code);
    assert!(session.request.code);
    assert!(session
        .coverage
        .iter()
        .any(|c| c.check.as_str() == "artifacts.code"));
}

#[test]
fn service_unit_and_install_dir_exclude_each_other() {
    let models = store(true);
    let install = install_tree();
    let units = unit_for(install.path());
    let r = inspect(
        models.path(),
        &[
            &"--service-unit",
            &units.path().join("ollama.service"),
            &"--install-dir",
            &install.path(),
        ],
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("cannot be used with"), "{}", r.stderr);
}

#[test]
fn a_unit_that_cannot_be_inspected_is_an_input_error() {
    let models = store(true);
    let r = inspect(
        models.path(),
        &[&"--service-unit", &"/nonexistent/sigil.service"],
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("--service-unit /nonexistent/sigil.service: not found"),
        "{}",
        r.stderr
    );
    let install = install_tree();
    let units = unit_for(install.path());
    let unit = units.path().join("ollama.service");
    let r = inspect(
        models.path(),
        &[
            &"--service-unit",
            &unit,
            &"--budget",
            &"service_unit_bytes=4",
        ],
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("over service_unit_bytes"), "{}", r.stderr);
}

#[test]
fn a_unit_whose_installation_the_walk_cannot_give_is_an_input_error() {
    let models = store(true);
    let install = install_tree();
    let units = unit_for(install.path());
    let unit = units.path().join("ollama.service");
    let elsewhere = TempDir::new().unwrap();
    let out = elsewhere.path().join("report.md");
    let r = inspect(
        models.path(),
        &[
            &"--service-unit",
            &unit,
            &"--budget",
            &"install_files_discovered=0",
            &"--format",
            &"md",
            &"--out",
            &out,
        ],
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr.contains(
            "was not recorded by the installation's walk (install_files_discovered reached"
        ),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    assert!(!out.exists(), "{}", out.display());
}

#[test]
fn the_unit_s_budgets() {
    let models = store(true);
    let install = install_tree();
    let units = unit_for(install.path());
    let unit = units.path().join("ollama.service");
    // Its own budget only with it; the install budgets with it too.
    let r = inspect(models.path(), &[&"--budget", &"service_unit_bytes=10"]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.contains("applies to --service-unit only"),
        "{}",
        r.stderr
    );
    let r = inspect(
        models.path(),
        &[
            &"--service-unit",
            &unit,
            &"--budget",
            &"install_bytes=1048576",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        session_of(&r).request.budgets.get("install_bytes"),
        Some(&1_048_576)
    );
}

#[test]
fn out_under_the_unit_s_directory_or_its_installation_is_refused() {
    let models = store(true);
    let install = install_tree();
    let units = unit_for(install.path());
    let unit = units.path().join("ollama.service");
    for out in [
        units.path().join("report.md"),
        install.path().join("report.md"),
    ] {
        let r = inspect(
            models.path(),
            &[&"--service-unit", &unit, &"--format", &"md", &"--out", &out],
        );
        assert_eq!(r.code, 2, "{}: {}", out.display(), r.stderr);
        assert!(
            r.stderr.contains("SIGIL never writes under a scan root"),
            "{}",
            r.stderr
        );
        assert!(!out.exists(), "{}", out.display());
    }
}

// --- binary inspect (PR-4b-2a) ------------------------------------------------------------------

fn elf_fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/elf")
        .join(name)
}

/// The inputs in a temporary directory: `libdata.so`, `net.o`, and `NOTES.txt`.
fn inputs() -> TempDir {
    let d = TempDir::new().unwrap();
    fs::copy(elf_fixture("libdata.so"), d.path().join("libdata.so")).unwrap();
    fs::copy(elf_fixture("net.o"), d.path().join("net.o")).unwrap();
    fs::write(d.path().join("NOTES.txt"), b"notes").unwrap();
    d
}

fn binary(extra: &[&dyn AsRef<std::ffi::OsStr>]) -> Run {
    let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = vec![&"binary", &"inspect"];
    args.extend_from_slice(extra);
    run(&args)
}

fn sha_of(path: &Path) -> String {
    sha256_hex(&fs::read(path).unwrap())
}

#[test]
fn binary_inspect_writes_a_valid_session_and_a_line_per_input() {
    let d = inputs();
    let (so, o) = (d.path().join("libdata.so"), d.path().join("net.o"));
    let r = binary(&[&so, &o]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(
        s.outcome.completeness,
        Completeness::Incomplete {
            missing_required: vec![
                sigil_model::CheckId::new(sigil_model::BINARY_DEPENDENCIES).unwrap()
            ],
            gaps: vec![]
        }
    );
    assert!(r.stderr.contains("audit=binary"), "{}", r.stderr);
    let lines: Vec<&str> = r
        .stderr
        .lines()
        .filter(|l| l.starts_with("binary: "))
        .collect();
    assert_eq!(lines.len(), 2, "{}", r.stderr);
    assert!(
        lines[0].contains("libdata.so")
            && lines[0].contains("ELF Dyn x86_64")
            && lines[0].ends_with("complete"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains("net.o") && lines[1].contains("ELF Rel x86_64"),
        "{}",
        lines[1]
    );
    assert!(!r.stderr.contains("model blob hashing"), "{}", r.stderr);
    // Deterministic but for the observation and the policy time.
    let mut again = session_of(&binary(&[&so, &o]));
    again.observation = s.observation.clone();
    again.outcome.policy_time = s.outcome.policy_time.clone();
    assert_eq!(again, s);
}

#[test]
fn eleven_inputs_are_summarized_in_argument_order() {
    let d = TempDir::new().unwrap();
    let paths: Vec<PathBuf> = (1..=11)
        .map(|n| {
            let p = d.path().join(format!("f{n}.txt"));
            fs::write(&p, format!("{n}")).unwrap();
            p
        })
        .collect();
    let args: Vec<&dyn AsRef<std::ffi::OsStr>> = paths
        .iter()
        .map(|p| p as &dyn AsRef<std::ffi::OsStr>)
        .collect();
    let r = binary(&args);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines: Vec<&str> = r
        .stderr
        .lines()
        .filter(|l| l.starts_with("binary: "))
        .collect();
    assert_eq!(lines.len(), 11, "{}", r.stderr);
    for (k, line) in lines.iter().enumerate() {
        assert!(line.contains(&format!("/f{}.txt ", k + 1)), "{k}: {line}");
    }
    let roots = r.stderr.lines().find(|l| l.starts_with("roots: ")).unwrap();
    assert!(
        roots.find("(binary-2)").unwrap() < roots.find("(binary-10)").unwrap(),
        "{roots}"
    );
}

#[test]
fn two_hundred_inputs_fit_in_32_file_descriptors() {
    // Review P2-3: one SafeFs per input, dropped after its read.
    let d = TempDir::new().unwrap();
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c")
        .arg("ulimit -n 32 && exec \"$0\" \"$@\"")
        .arg(assert_cmd::cargo::cargo_bin("sigil"))
        .args(["binary", "inspect"]);
    for n in 0..200 {
        let p = d.path().join(format!("f{n}"));
        fs::write(&p, format!("{n}")).unwrap();
        cmd.arg(p);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s: Session = serde_json::from_slice(&out.stdout).unwrap();
    // Container, identity, and dependency coverage for each input.
    assert_eq!(s.coverage.len(), 3 * 200);
}

#[test]
fn an_unsupported_input_is_incomplete_and_exits_0_or_4() {
    let d = inputs();
    let notes = d.path().join("NOTES.txt");
    let r = binary(&[&notes]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(matches!(
        session_of(&r).outcome.completeness,
        Completeness::Incomplete { .. }
    ));
    assert!(
        r.stderr
            .contains("unsupported: not a supported ELF or Mach-O"),
        "{}",
        r.stderr
    );
    assert_eq!(binary(&[&notes, &"--fail-on-incomplete"]).code, 4);
}

#[test]
fn binary_inspect_takes_a_policy() {
    let d = inputs();
    let notes = d.path().join("NOTES.txt");
    let o = TempDir::new().unwrap();
    let none = write(
        o.path(),
        "none.toml",
        "schema = \"sigil-policy/1\"\nname = \"none\"\n[scope]\nbinary_audit = []\n",
    );
    let r = binary(&[&notes, &"--policy", &none]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(session_of(&r).outcome.completeness, Completeness::Complete);
    let bad = write(o.path(), "bad.toml", "schema = \"nope\"\n");
    assert_eq!(binary(&[&notes, &"--policy", &bad]).code, 1);
}

#[test]
fn inputs_that_cannot_be_inspected_exit_1_and_write_nothing() {
    let d = inputs();
    let o = TempDir::new().unwrap();
    let out = o.path().join("report.json");
    for input in [d.path().join("missing"), d.path().to_path_buf()] {
        let r = binary(&[&input, &"--out", &out]);
        assert_eq!(r.code, 1, "{}: {}", input.display(), r.stderr);
        assert!(!out.exists());
    }
}

#[test]
fn out_on_an_input_or_a_hard_link_of_one_is_refused_and_the_input_kept() {
    use std::os::unix::fs::symlink;
    let d = inputs();
    let so = d.path().join("libdata.so");
    let before = sha_of(&so);
    let link = d.path().join("link.so");
    symlink(&so, &link).unwrap();
    let hard = d.path().join("hard.json");
    fs::hard_link(&so, &hard).unwrap();
    for out in [&so, &link, &hard] {
        let r = binary(&[&so, &"--out", out]);
        assert_eq!(r.code, 2, "{}: {}", out.display(), r.stderr);
        assert_eq!(sha_of(&so), before, "{}", out.display());
    }
    // Next to the input is fine.
    let next = d.path().join("report.md");
    let r = binary(&[&so, &"--format", &"md", &"--out", &next]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(fs::read_to_string(&next).unwrap().contains("## Binaries"));
    assert_eq!(sha_of(&so), before);
}

#[test]
fn binary_budgets_are_recorded_and_others_refused() {
    let d = inputs();
    let so = d.path().join("libdata.so");
    let r = binary(&[
        &so,
        &"--budget",
        &"binary_bytes=1000000",
        &"--budget",
        &"binary_parse_bytes=1048576",
        &"--budget",
        &"binary_imports=10",
        &"--budget",
        &"binary_scan_bytes=2048",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let b = session_of(&r).request.budgets;
    assert_eq!(b["binary_bytes"], 1_000_000);
    assert_eq!(b["binary_parse_bytes"], 1_048_576);
    assert_eq!(b["binary_imports"], 10);
    assert_eq!(b["binary_scan_bytes"], 2048);
    for bad in ["install_bytes=1", "files_discovered=1", "nope=1"] {
        assert_eq!(binary(&[&so, &"--budget", &bad]).code, 2, "{bad}");
    }
    let models = store(true);
    assert_eq!(
        inspect(models.path(), &[&"--budget", &"binary_bytes=1"]).code,
        2
    );
}

#[test]
fn binary_inspect_help_lists_its_flags() {
    let r = binary(&[&"--help"]);
    assert_eq!(r.code, 0);
    for flag in [
        "--policy",
        "--budget",
        "--policy-time",
        "--format",
        "--out",
        "--fail-on",
        "--fail-on-incomplete",
        "<PATH>...",
    ] {
        assert!(r.stdout.contains(flag), "{flag}: {}", r.stdout);
    }
}

#[test]
fn a_saved_binary_session_is_rendered_and_explained() {
    let d = inputs();
    let o = TempDir::new().unwrap();
    let saved = o.path().join("s.json");
    let r = binary(&[
        &d.path().join("libdata.so"),
        &d.path().join("NOTES.txt"),
        &"--out",
        &saved,
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let md = run(&[&"session", &"render", &saved]);
    assert_eq!(md.code, 0, "{}", md.stderr);
    assert!(md.stdout.contains("## Binaries"));
    let bom = run(&[&"session", &"render", &saved, &"--format", &"aibom"]);
    assert_eq!(bom.code, 0, "{}", bom.stderr);
    let ex = run(&[&"explain", &saved, &"--coverage"]);
    assert_eq!(ex.code, 0, "{}", ex.stderr);
    assert!(ex.stdout.contains("binary.container"), "{}", ex.stdout);
}

// --- binary inspect: review of Part B -----------------------------------------------------------

/// `--out` is refused before anything is read: a FIFO named as the input and as `--out` exits 2
/// (refused), not 1 (the FIFO, read as an input, would be fatal). The hard-link refusal says so.
#[test]
fn out_on_an_input_is_refused_before_the_read() {
    let d = TempDir::new().unwrap();
    let fifo = d.path().join("fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    let r = binary(&[&fifo, &"--out", &fifo]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("is the input"), "{}", r.stderr);
    let d = inputs();
    let so = d.path().join("libdata.so");
    let hard = d.path().join("hard.json");
    fs::hard_link(&so, &hard).unwrap();
    let r = binary(&[&so, &"--out", &hard]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.contains("is a hard link of the input"),
        "{}",
        r.stderr
    );
}

/// #143 review P2-1: `--out` naming the `--policy` file, a symlink to it, or a hard link of it is
/// refused before anything is read (exit 2), by `binary inspect` and `inspect ollama` alike, and
/// the policy keeps its bytes. An `--out` next to it is written.
#[test]
fn out_on_the_policy_file_is_refused_and_the_policy_kept() {
    use std::os::unix::fs::symlink;
    let d = inputs();
    let so = d.path().join("libdata.so");
    let models = TempDir::new().unwrap();
    let p = TempDir::new().unwrap();
    let policy = p.path().join("policy.toml");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../sigil-engine/policies/default.toml"),
        &policy,
    )
    .unwrap();
    let before = sha_of(&policy);
    let link = p.path().join("link.toml");
    symlink(&policy, &link).unwrap();
    let hard = p.path().join("hard.json");
    fs::hard_link(&policy, &hard).unwrap();
    for command in ["binary inspect", "inspect ollama"] {
        let with_out = |out: &Path| match command {
            "binary inspect" => binary(&[&so, &"--policy", &policy, &"--out", &out]),
            _ => inspect(models.path(), &[&"--policy", &policy, &"--out", &out]),
        };
        for out in [&policy, &link, &hard] {
            let r = with_out(out);
            assert_eq!(r.code, 2, "{command} --out {}: {}", out.display(), r.stderr);
            assert!(
                r.stderr.contains("the policy file"),
                "{command} --out {}: {}",
                out.display(),
                r.stderr
            );
            assert_eq!(sha_of(&policy), before, "{command} --out {}", out.display());
        }
        let next = p.path().join(format!("{}.json", command.replace(' ', "-")));
        let r = with_out(&next);
        assert_eq!(r.code, 0, "{command}: {}", r.stderr);
        assert!(next.exists(), "{command}");
        assert_eq!(sha_of(&policy), before, "{command}");
    }
}

/// A partial input: its summary line, and a `missing` line naming only the entries that keep the
/// check open.
#[test]
fn the_summary_names_partial_inputs_and_only_the_open_entries() {
    let d = inputs();
    fs::write(
        d.path().join("cut.so"),
        &fs::read(elf_fixture("libdata.so")).unwrap()[..300],
    )
    .unwrap();
    let r = binary(&[
        &d.path().join("libdata.so"),
        &d.path().join("cut.so"),
        &d.path().join("NOTES.txt"),
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = |needle: &str| {
        r.stderr
            .lines()
            .find(|l| l.starts_with("binary: ") && l.contains(needle))
            .unwrap_or_else(|| panic!("{needle}: {}", r.stderr))
            .to_string()
    };
    assert!(line("cut.so").contains("partial ("), "{}", r.stderr);
    let missing = r
        .stderr
        .lines()
        .find(|l| l.trim_start().starts_with("missing  binary.container"))
        .unwrap();
    assert!(missing.contains("inst:binary-2/cut.so"), "{missing}");
    assert!(missing.contains("inst:binary-3/NOTES.txt"), "{missing}");
    assert!(!missing.contains("inst:binary-1/libdata.so"), "{missing}");
}

/// An input over `binary_bytes`: `not read` on its line, and in the Markdown.
#[test]
fn an_input_over_binary_bytes_is_shown_as_not_read() {
    let d = inputs();
    let size = fs::metadata(d.path().join("libdata.so")).unwrap().len();
    let budget = format!("binary_bytes={}", size + 10);
    let o = TempDir::new().unwrap();
    let md = o.path().join("r.md");
    let r = binary(&[
        &d.path().join("libdata.so"),
        &d.path().join("net.o"),
        &"--budget",
        &budget,
        &"--format",
        &"md",
        &"--out",
        &md,
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let net = r
        .stderr
        .lines()
        .find(|l| l.starts_with("binary: ") && l.contains("net.o"))
        .unwrap();
    assert!(net.contains("not read"), "{net}");
    assert!(net.contains("budget exceeded"), "{net}");
    let text = fs::read_to_string(&md).unwrap();
    assert!(
        text.contains(&UntrustedText::new("not read: BudgetExceeded").markdown_inline()),
        "{text}"
    );
}

/// A policy that requires nothing of a binary inspection is said so in the summary.
#[test]
fn a_policy_that_requires_nothing_is_noted() {
    let d = inputs();
    let o = TempDir::new().unwrap();
    let none = write(
        o.path(),
        "none.toml",
        "schema = \"sigil-policy/1\"\nname = \"none\"\n[scope]\nbinary_audit = []\n",
    );
    let r = binary(&[&d.path().join("NOTES.txt"), &"--policy", &none]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("requires no check"), "{}", r.stderr);
    let r = binary(&[&d.path().join("NOTES.txt")]);
    assert!(!r.stderr.contains("requires no check"), "{}", r.stderr);
}

/// A long path is cut in the message, the reason is kept.
#[test]
fn a_fatal_message_keeps_its_reason_after_a_long_path() {
    let d = TempDir::new().unwrap();
    let long = d
        .path()
        .join("d".repeat(200))
        .join("e".repeat(200))
        .join("f".repeat(200));
    let r = binary(&[&long]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("not found"), "{}", r.stderr);
}

// --- binary inspect --code (PR-5a-2; #46) ------------------------------------------------------

fn code_fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/code")
        .join(name)
}

/// `text` as the Markdown report shows it.
fn esc_md(text: &str) -> String {
    UntrustedText::new(text).markdown_inline()
}

/// The `binary.code` entry of input `n` (0-based, in argument order).
fn code_entry(s: &Session, n: usize) -> &sigil_model::Coverage {
    sigil_model::render::binary_inputs(s)[n]
        .code
        .unwrap_or_else(|| panic!("input {n} has no binary.code entry"))
}

#[test]
fn binary_code_md_shows_the_kernels_connect_call_site() {
    let kernel = code_fixture("suspicious_kernel-gcc-O2.o");
    let r = binary(&[&"--code", &kernel, &"--format", &"md"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let row = format!(
        "| {} | {} | {} |",
        esc_md("posix.network"),
        esc_md("connect"),
        esc_md("1: kernel @ 0x4d: connect(rdi=0, rsi=0, rdx=0)")
    );
    assert!(r.stdout.contains(&row), "{row}\n{}", r.stdout);
    assert!(
        r.stdout.contains(&esc_md("binary.code: complete; ")),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains(&esc_md(CODE_CAVEAT)), "{}", r.stdout);
}

#[test]
fn binary_code_session_is_byte_identical_but_for_the_observation() {
    let kernel = code_fixture("suspicious_kernel-gcc-O2.o");
    let args: [&dyn AsRef<std::ffi::OsStr>; 4] = [
        &"--code",
        &kernel,
        &"--policy-time",
        &"2026-10-18T00:00:00Z",
    ];
    let (first, second) = (binary(&args), binary(&args));
    assert_eq!((first.code, second.code), (0, 0), "{}", first.stderr);
    let a = session_of(&first);
    let mut b = session_of(&second);
    assert!(a.request.code);
    assert_eq!(a.request.budgets["binary_code_bytes"], 256 << 20);
    assert_eq!(a.code.len(), 1);
    assert_eq!(code_entry(&a, 0).state, CoverageState::Complete);
    assert_eq!(a.to_canonical_json().unwrap(), first.stdout);
    // Only the run's own times (one-second resolution) may differ.
    b.observation.started_at = a.observation.started_at.clone();
    b.observation.finished_at = a.observation.finished_at.clone();
    assert_eq!(b.to_canonical_json().unwrap(), first.stdout);
}

#[test]
fn legacy_x86_order_duplicates_observe_and_saved_sessions_keep_the_code_contract() {
    let models = store(true);
    let install = TempDir::new().unwrap();
    let install_root = install.path();
    fs::create_dir_all(install.path().join("bin")).unwrap();
    fs::create_dir_all(install.path().join("lib/ollama")).unwrap();
    let exe = install.path().join("bin/ollama");
    fs::copy(code_fixture("net-plt-gcc.so"), &exe).unwrap();
    let duplicate = install.path().join("lib/ollama/copy.so");
    fs::copy(&exe, &duplicate).unwrap();
    let other = code_fixture("spawn.so");
    let empty = write(
        install.path(),
        "empty.toml",
        "schema = \"sigil-policy/1\"\nname = \"empty\"\n[scope]\n\
         binary_audit = []\nbinary_code_audit = []\n\
         install_audit = []\ninstall_code_audit = []\n",
    );
    let saved = install.path().join("saved.json");
    for policy in [None, Some(&empty)] {
        for enabled in [false, true] {
            let mut flags: Vec<&dyn AsRef<OsStr>> = vec![&"--policy-time", &"2026-10-18T00:00:00Z"];
            if enabled {
                flags.push(&"--code");
            }
            if let Some(path) = policy {
                flags.extend([&"--policy" as &dyn AsRef<OsStr>, path]);
            }
            let check = |result: Run| {
                assert_eq!(result.code, 0, "{}", result.stderr);
                let s = session_of(&result);
                assert_eq!(s.request.code, enabled);
                assert!(s.request.code_analysis.is_none());
                assert!(s.artifacts.iter().all(|a| a.code_slice_inventory.is_none()));
                assert!(!result
                    .stderr
                    .lines()
                    .any(|line| line.starts_with("slice: ")));
                assert!(!s.knowledge.iter().any(|k| k.id == "code-abi-signatures"));
                if !enabled {
                    assert!(s.code.is_empty());
                    assert!(!s.request.budgets.contains_key("binary_code_bytes"));
                    assert!(!s
                        .coverage
                        .iter()
                        .any(|c| matches!(c.check.as_str(), "binary.code" | "artifacts.code")));
                }
                fs::write(&saved, &result.stdout).unwrap();
                let mut verify: Vec<&dyn AsRef<OsStr>> = vec![&"session", &"verify", &saved];
                if let Some(path) = policy {
                    verify.extend([&"--policy" as &dyn AsRef<OsStr>, path]);
                }
                let verified = run(&verify);
                assert_eq!(verified.code, 0, "{}", verified.stderr);
                let rendered = run(&[&"session", &"render", &saved]);
                assert_eq!(rendered.code, 0, "{}", rendered.stderr);
                assert_eq!(rendered.stdout, render_session(&s));
                s
            };
            let mut args = flags.clone();
            args.extend([&exe as &dyn AsRef<OsStr>, &other, &duplicate]);
            let forward = check(binary(&args));
            let mut args = flags.clone();
            args.extend([&other as &dyn AsRef<OsStr>, &duplicate, &exe]);
            let reverse = check(binary(&args));
            assert_eq!(forward.code, reverse.code);
            assert_eq!(forward.artifacts.len(), 2);
            assert_eq!(forward.code.len(), if enabled { 2 } else { 0 });
            if enabled {
                assert_eq!(
                    code_entry(&forward, 0).budget,
                    code_entry(&forward, 2).budget
                );
            }
            let mut args = flags.clone();
            args.push(&exe);
            let standalone = check(binary(&args));
            for observe in [false, true] {
                let mut args = flags.clone();
                args.extend([&"--install-dir" as &dyn AsRef<OsStr>, &install_root]);
                if observe {
                    args.extend([&"--mode" as &dyn AsRef<OsStr>, &"observe"]);
                }
                let s = check(inspect(models.path(), &args));
                assert_eq!(s.code, standalone.code);
            }
        }
    }
}

#[test]
fn binary_code_help_documents_the_flag_and_its_budget() {
    let r = binary(&[&"--help"]);
    assert_eq!(r.code, 0);
    for text in [
        "--code",
        "With --code, the direct call sites of capability imports are recorded too",
        "direct call sites of capability imports",
        "AArch64 ELF64 little-endian",
        "never run",
        "binary_code_bytes, which needs --code",
        "binary_code_audit with --code",
    ] {
        assert!(r.stdout.contains(text), "{text}: {}", r.stdout);
    }
    // inspect ollama has no --code (parent spec §10).
    let models = store(true);
    assert_eq!(inspect(models.path(), &[&"--code"]).code, 2);
}

#[test]
fn binary_code_bytes_needs_code() {
    let kernel = code_fixture("suspicious_kernel-gcc-O2.o");
    let r = binary(&[&kernel, &"--budget", &"binary_code_bytes=4096"]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("--budget binary_code_bytes=4096: needs --code"),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    // With --code it is recorded.
    let r = binary(&[&"--code", &kernel, &"--budget", &"binary_code_bytes=4096"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(session_of(&r).request.budgets["binary_code_bytes"], 4096);
    // inspect ollama knows no code budget.
    let models = store(true);
    assert_eq!(
        inspect(models.path(), &[&"--budget", &"binary_code_bytes=4096"]).code,
        2
    );
}

/// The rule is checked once every argument is parsed: the budget may come before `--code`.
#[test]
fn binary_code_bytes_before_code_is_accepted() {
    let kernel = code_fixture("suspicious_kernel-gcc-O2.o");
    let r = binary(&[&"--budget", &"binary_code_bytes=4096", &"--code", &kernel]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert!(s.request.code);
    assert_eq!(s.request.budgets["binary_code_bytes"], 4096);
}

#[test]
fn binary_code_a_small_budget_is_partial_and_fails_on_incomplete() {
    let kernel = code_fixture("suspicious_kernel-gcc-O2.o");
    let r = binary(&[&"--code", &kernel, &"--budget", &"binary_code_bytes=1"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.request.budgets["binary_code_bytes"], 1);
    let c = code_entry(&s, 0);
    assert!(
        matches!(&c.state, CoverageState::Partial { missing }
            if missing.iter().any(|m| m == "binary_code_bytes: 1 exceeded")),
        "{:?}",
        c.state
    );
    assert!(matches!(
        s.outcome.completeness,
        Completeness::Incomplete { .. }
    ));
    let r = binary(&[
        &"--code",
        &kernel,
        &"--budget",
        &"binary_code_bytes=1",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(r.code, 4, "{}", r.stderr);
}

#[test]
fn binary_code_an_unsupported_input_exits_0() {
    let d = inputs();
    let notes = d.path().join("NOTES.txt");
    let r = binary(&[&"--code", &notes]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(
        code_entry(&s, 0).state,
        CoverageState::Unsupported {
            what: BINARY_UNSUPPORTED.to_string()
        }
    );
    assert_eq!(
        binary(&[&"--code", &notes, &"--fail-on-incomplete"]).code,
        4
    );
}

#[test]
fn binary_code_audit_empty_completes_and_the_note_names_both_lists() {
    let kernel = code_fixture("suspicious_kernel-gcc-O2.o");
    let d = inputs();
    let notes = d.path().join("NOTES.txt");
    let o = TempDir::new().unwrap();
    let policy = |name: &str, scope: &str| {
        write(
            o.path(),
            &format!("{name}.toml"),
            &format!("schema = \"sigil-policy/1\"\nname = \"{name}\"\n[scope]\n{scope}"),
        )
    };
    let code_none = policy("code-none", "binary_code_audit = []\n");
    let both = policy("both", "binary_audit = []\nbinary_code_audit = []\n");
    let container_none = policy("container-none", "binary_audit = []\n");
    // binary.code is Partial but not required: COMPLETE, and no note (binary.container is).
    let r = binary(&[
        &"--code",
        &kernel,
        &"--budget",
        &"binary_code_bytes=1",
        &"--policy",
        &code_none,
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.outcome.completeness, Completeness::Complete);
    assert!(matches!(
        code_entry(&s, 0).state,
        CoverageState::Partial { .. }
    ));
    assert!(!r.stderr.contains("requires no check"), "{}", r.stderr);
    // Both lists empty: the note names both.
    let r = binary(&[&"--code", &notes, &"--policy", &both]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(session_of(&r).outcome.completeness, Completeness::Complete);
    assert!(
        r.stderr.contains(
            "note: the policy requires no check of a binary inspection \
             (binary_audit = [] and binary_code_audit = []): the result is COMPLETE whatever \
             the inputs"
        ),
        "{}",
        r.stderr
    );
    // binary_audit = [] alone, with --code: binary.code is still required, and no note.
    let r = binary(&[&"--code", &notes, &"--policy", &container_none]);
    assert!(matches!(
        session_of(&r).outcome.completeness,
        Completeness::Incomplete { .. }
    ));
    assert!(!r.stderr.contains("requires no check"), "{}", r.stderr);
    // Without --code, the note names binary_audit alone.
    let r = binary(&[&notes, &"--policy", &container_none]);
    assert!(
        r.stderr
            .contains("(binary_audit = []): the result is COMPLETE"),
        "{}",
        r.stderr
    );
}

#[test]
fn binary_code_summary_lines_show_the_code_state() {
    let d = inputs();
    let kernel = code_fixture("suspicious_kernel-gcc-O2.o");
    let cfg = code_fixture("cfg.so");
    let notes = d.path().join("NOTES.txt");
    let r = binary(&[&"--code", &kernel, &cfg, &notes]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = |needle: &str| {
        r.stderr
            .lines()
            .find(|l| l.starts_with("binary: ") && l.contains(needle))
            .unwrap_or_else(|| panic!("{needle}: {}", r.stderr))
            .to_string()
    };
    assert!(
        line("suspicious_kernel-gcc-O2.o")
            .ends_with("  complete  signature scan: complete  code: complete"),
        "{}",
        r.stderr
    );
    assert!(
        line("cfg.so").ends_with("  code: partial (3 gaps)"),
        "{}",
        r.stderr
    );
    assert!(
        line("NOTES.txt").ends_with(&format!("  code: unsupported: {BINARY_UNSUPPORTED}")),
        "{}",
        r.stderr
    );
    // Without --code, no code state.
    let r = binary(&[&kernel]);
    assert!(!r.stderr.contains("code: "), "{}", r.stderr);
}

// --- capability hints without --code (#47) ------------------------------------------------------

/// The session's hints as (feature, value).
fn hint_pairs(s: &Session) -> Vec<(String, String)> {
    s.hints
        .iter()
        .map(|h| (h.feature.to_string(), h.value.as_str().unwrap().to_string()))
        .collect()
}

/// A row of a Capabilities table, as the Markdown shows it.
fn capability_row(feature: &str, import: &str, cell: &str) -> String {
    format!(
        "| {} | {} | {} |",
        esc_md(feature),
        esc_md(import),
        esc_md(cell)
    )
}

/// Whether the one input's ELF facts say it is stripped.
fn stripped(s: &Session) -> Option<bool> {
    match &s.binaries[0].container {
        ContainerFacts::Elf(e) => e.stripped,
        ContainerFacts::MachO(_) => None,
    }
}

/// #47: a stripped copy of a linked file that imports `connect`. `strip` (binutils) makes the
/// copy; the test fails, rather than skips, without it.
#[test]
fn capability_hints_survive_stripping() {
    let d = TempDir::new().unwrap();
    let original = code_fixture("net-plt-gcc.so");
    let copy = d.path().join("net-stripped.so");
    let status = std::process::Command::new("strip")
        .arg("--strip-all")
        .arg("-o")
        .arg(&copy)
        .arg(&original)
        .status()
        .unwrap_or_else(|e| panic!("strip (binutils) is required by this test: {e}"));
    assert!(status.success(), "strip failed: {status}");
    // The copy is stripped, and the original is not: the test is not vacuous.
    let r = binary(&[&original]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        stripped(&session_of(&r)),
        Some(false),
        "the fixture must keep .symtab, and strip -o must leave it untouched"
    );
    let r = binary(&[&copy]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(stripped(&s), Some(true));
    assert_eq!(
        hint_pairs(&s),
        [("posix.network".to_string(), "connect".to_string())]
    );
    let r = binary(&[&copy, &"--format", &"md"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains(&capability_row("posix.network", "connect", NOT_ANALYZED)),
        "{}",
        r.stdout
    );
}

#[test]
fn capability_hints_of_dynamic_loading() {
    // dl.so imports dlsym (not dlopen: plan P-h).
    let dl = code_fixture("dl.so");
    let r = binary(&[&dl]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(
        hint_pairs(&s),
        [("posix.dynamic_loading".to_string(), "dlsym".to_string())]
    );
    let r = binary(&[&dl, &"--format", &"md"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(&capability_row(
            "posix.dynamic_loading",
            "dlsym",
            NOT_ANALYZED
        )),
        "{}",
        r.stdout
    );
}

#[test]
fn capability_hints_none_is_an_empty_non_failing_report() {
    // No undefined symbol at all.
    let clean = code_fixture("clean_kernel-gcc-O2.o");
    let r = binary(&[&clean]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert!(s.hints.is_empty(), "{:?}", s.hints);
    assert_eq!(s.outcome.completeness, Completeness::Complete);
    let r = binary(&[&clean, &"--format", &"md", &"--fail-on-incomplete"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains(&format!("\n{}\n", esc_md(NO_CAPABILITY_IMPORTS))),
        "{}",
        r.stdout
    );
    // With --code too: no call site, and binary.code is complete.
    let r = binary(&[
        &"--code",
        &clean,
        &"--format",
        &"md",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains(&format!("\n{}\n", esc_md(NO_CAPABILITY_IMPORTS))),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains(&esc_md("binary.code: complete; ")),
        "{}",
        r.stdout
    );
}

/// Plan P-r: an import list cut short at `binary_imports` keeps no hint past the cut, so "no
/// hint" is not "No capability imports.". `net-plt-gcc.so` calls `connect`, and
/// `binary_imports=0` keeps none of its imports; its code is still searched in full.
#[test]
fn capability_hints_of_a_cut_short_import_list() {
    let net = code_fixture("net-plt-gcc.so");
    let r = binary(&[&"--code", &"--budget", &"binary_imports=0", &net]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert!(s.hints.is_empty(), "{:?}", s.hints);
    assert!(
        s.binaries[0].imports_cut_short(),
        "{:?}",
        s.binaries[0].gaps
    );
    assert_eq!(code_entry(&s, 0).state, CoverageState::Complete);
    assert!(
        s.code.iter().flat_map(|c| &c.call_sites).any(|c| matches!(
            &c.target,
            CallTarget::Import { symbol, .. } if symbol.as_str() == Some("connect")
        )),
        "{:?}",
        s.code
    );
    let r = binary(&[
        &"--code",
        &"--budget",
        &"binary_imports=0",
        &net,
        &"--format",
        &"md",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains(&format!("\n{}\n", esc_md(&no_capability_imports_kept(0)))),
        "{}",
        r.stdout
    );
    assert!(
        !r.stdout
            .contains(&format!("\n{}\n", esc_md(NO_CAPABILITY_IMPORTS))),
        "{}",
        r.stdout
    );
}

/// PR-5a-2 spec §5 Install: an installation whose binary imports `connect` shows the column.
#[test]
fn capability_hints_in_an_install_report() {
    let models = store(true);
    let tree = TempDir::new().unwrap();
    fs::create_dir_all(tree.path().join("bin")).unwrap();
    fs::create_dir_all(tree.path().join("lib/ollama")).unwrap();
    fs::copy(elf_fixture("libdata.so"), tree.path().join("bin/ollama")).unwrap();
    let r = inspect(
        models.path(),
        &[&"--install-dir", &tree.path(), &"--format", &"md"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let at = r
        .stdout
        .find(&esc_md("Binaries:"))
        .unwrap_or_else(|| panic!("{}", r.stdout));
    let binaries = &r.stdout[at..];
    assert!(
        binaries.contains(&format!("| {} |", esc_md("Capabilities (imports)"))),
        "{binaries}"
    );
    let row = binaries
        .lines()
        .find(|l| l.starts_with(&format!("| {} |", esc_md("bin/ollama"))))
        .unwrap_or_else(|| panic!("{binaries}"));
    assert!(
        row.contains(&format!("| {} |", esc_md("posix.network"))),
        "{row}"
    );
}

// --- Component identification (PR-4c-1) -------------------------------------------------------

/// `libdata.so` (SONAME `libdata.so.1`, the four `LLAMA_*` values) copied as libllama-common.
fn llama_common() -> (TempDir, PathBuf) {
    let d = TempDir::new().unwrap();
    let path = d.path().join("libllama-common.so.0.0.1");
    fs::copy(elf_fixture("libdata.so"), &path).unwrap();
    (d, path)
}

#[test]
fn a_binary_s_component_is_on_its_summary_line_and_in_its_facts() {
    let (_d, path) = llama_common();
    let r = binary(&[&path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = r
        .stderr
        .lines()
        .find(|l| l.starts_with("binary: "))
        .unwrap_or_else(|| panic!("{}", r.stderr));
    assert!(
        line.ends_with(
            "  complete  signature scan: complete  component: llama.cpp/common (name only)"
        ),
        "{line}"
    );
    let r = binary(&[&path, &"--format", &"md"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for (label, value) in [
        ("Component", "llama.cpp/common"),
        ("Identity", "name only"),
        ("Versions", "0.0.1 (file name), 1 (LLAMA_BUILD_NUMBER)"),
    ] {
        let row = format!("| {} | {} |", esc_md(label), esc_md(value));
        assert!(r.stdout.contains(&row), "{row}\n{}", r.stdout);
    }
    // The AI-BOM of the saved session projects the claim.
    let saved = path.with_file_name("session.json");
    let r = binary(&[&path, &"--out", &saved]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(&[&"session", &"render", &saved, &"--format", &"aibom"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let bom: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    let component = &bom["artifacts"][0]["slices"][0]["components"][0];
    assert_eq!(component["component"], "llama.cpp/common", "{bom}");
    assert_eq!(component["status"], "NameOnly", "{bom}");
    assert_eq!(
        component["versions"],
        serde_json::json!(["0.0.1", "1"]),
        "{bom}"
    );
    // A name the database does not know: no claim, and the line ends at its status.
    let d = inputs();
    let r = binary(&[&d.path().join("libdata.so")]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = r
        .stderr
        .lines()
        .find(|l| l.starts_with("binary: "))
        .unwrap_or_else(|| panic!("{}", r.stderr));
    assert!(
        line.ends_with("  complete  signature scan: complete"),
        "{line}"
    );
}

/// `ggml_version()`'s returned value is a version of libggml-base, and F-I2 holds on it (PR-4c-2b).
#[test]
fn ggml_version_is_a_version_and_f_i2_holds_on_the_fixtures() {
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../sigil-engine/tests/fixtures/returns");
    for (fixture, versions, identity) in [
        (
            "version-gcc-O2.so",
            "0 (SONAME), 0.13.1 (ggml_version), 0.13.1 (file name)",
            "name only",
        ),
        (
            "version-1.0.0-gcc-O2.so",
            "0 (SONAME), 0.13.1 (file name), 1.0.0 (ggml_version)",
            "conflicting",
        ),
    ] {
        let d = TempDir::new().unwrap();
        let path = d.path().join("libggml-base.so.0.13.1");
        fs::copy(fixtures.join(fixture), &path).unwrap();
        let r = binary(&[&path, &"--format", &"md"]);
        assert_eq!(r.code, 0, "{}", r.stderr);
        for (label, value) in [("Versions", versions), ("Identity", identity)] {
            let row = format!("| {} | {} |", esc_md(label), esc_md(value));
            assert!(r.stdout.contains(&row), "{fixture}: {row}\n{}", r.stdout);
        }
    }
}

#[test]
fn the_install_report_shows_each_binary_s_component() {
    let models = store(true);
    let tree = TempDir::new().unwrap();
    fs::create_dir_all(tree.path().join("bin")).unwrap();
    fs::create_dir_all(tree.path().join("lib/ollama")).unwrap();
    fs::copy(elf_fixture("libdata.so"), tree.path().join("bin/ollama")).unwrap();
    let r = inspect(
        models.path(),
        &[&"--install-dir", &tree.path(), &"--format", &"md"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let at = r
        .stdout
        .find(&esc_md("Binaries:"))
        .unwrap_or_else(|| panic!("{}", r.stdout));
    let row = r.stdout[at..]
        .lines()
        .find(|l| l.starts_with(&format!("| {} |", esc_md("bin/ollama"))))
        .unwrap_or_else(|| panic!("{}", r.stdout));
    let start = format!(
        "| {} | {} | {} |",
        esc_md("bin/ollama"),
        esc_md("Dyn x86_64"),
        esc_md("ollama (name only)")
    );
    assert!(row.starts_with(&start), "{row}");
}

/// PR-4c-2a: each `binary:` line has the input's `binary.identity` state (`signature scan: …`),
/// and the Markdown its Signature scan column and Signatures. A Mach-O is not scanned: the
/// inspection is incomplete.
#[test]
fn a_binary_s_identity_is_on_its_summary_line_and_in_its_report() {
    let d = inputs();
    let hello = d.path().join("hello");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../sigil-engine/tests/fixtures/macho/hello-universal"),
        &hello,
    )
    .unwrap();
    let (so, notes) = (d.path().join("libdata.so"), d.path().join("NOTES.txt"));
    let r = binary(&[&so, &notes, &hello]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = |needle: &str| {
        r.stderr
            .lines()
            .find(|l| l.starts_with("binary: ") && l.contains(needle))
            .unwrap_or_else(|| panic!("{needle}: {}", r.stderr))
            .to_string()
    };
    assert!(
        line("libdata.so").ends_with("  complete  signature scan: complete"),
        "{}",
        r.stderr
    );
    assert!(
        line("NOTES.txt").ends_with(&format!(
            "  signature scan: unsupported: {BINARY_UNSUPPORTED}"
        )),
        "{}",
        r.stderr
    );
    assert!(
        line("hello").ends_with("  complete  signature scan: unsupported: string scan: ELF only"),
        "{}",
        r.stderr
    );
    let s = session_of(&r);
    assert!(
        matches!(&s.outcome.completeness, Completeness::Incomplete { missing_required, .. }
            if missing_required.iter().any(|c| c.as_str() == "binary.identity")),
        "{:?}",
        s.outcome.completeness
    );
    let r = binary(&[&so, &"--format", &"md"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains(r"| Path | SHA\-256 | Size | Type | Container facts | Signature scan |"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains(&esc_md("No signature found.")),
        "{}",
        r.stdout
    );
}

/// PR-4c-2a, ADR-010: a file named as NVIDIA's runtime is identified by name and hash only. Its
/// `binary.identity` is `OutOfScope`, which closes the check, and its report says it was not
/// scanned rather than that no signature was found.
#[test]
fn an_nvidia_named_file_is_not_scanned_and_its_report_says_so() {
    let d = inputs();
    let cudart = d.path().join("libcudart.so.12");
    fs::copy(d.path().join("libdata.so"), &cudart).unwrap();
    let r = binary(&[&cudart]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = r
        .stderr
        .lines()
        .find(|l| l.starts_with("binary: "))
        .unwrap_or_else(|| panic!("{}", r.stderr));
    assert!(
        line.contains(&format!(
            "  complete  signature scan: out of scope: {NAME_AND_HASH_ONLY_WHY}"
        )),
        "{line}"
    );
    assert_eq!(
        session_of(&r).outcome.completeness,
        Completeness::Incomplete {
            missing_required: vec![
                sigil_model::CheckId::new(sigil_model::BINARY_DEPENDENCIES).unwrap()
            ],
            gaps: vec![]
        }
    );
    let r = binary(&[&cudart, &"--format", &"md"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains(&esc_md(NOT_SCANNED)), "{}", r.stdout);
    assert!(!r.stdout.contains(&esc_md(NO_SIGNATURES)), "{}", r.stdout);
}

// --- capability denials (#51) --------------------------------------------------------------------

/// A policy file in `d` that denies `posix.process_spawn`.
fn deny_spawn(d: &Path) -> PathBuf {
    let path = d.join("deny-spawn.toml");
    fs::write(
        &path,
        "schema = \"sigil-policy/1\"\nname = \"no-spawn\"\n[[capabilities.deny]]\nfeature = \"posix.process_spawn\"\naction = \"fail\"\nreason = \"no processes\"\n",
    )
    .unwrap();
    path
}

/// #51's acceptance criterion end to end: under a policy that denies `posix.process_spawn`, a file
/// that calls `execve` FAILs (exit 3 with `--fail-on fail`), its report shows the violation with
/// its call site, and a file that calls only `connect` passes.
#[test]
fn a_denied_capability_s_call_fails_binary_inspect() {
    let d = TempDir::new().unwrap();
    let policy = deny_spawn(d.path());
    let spawn = code_fixture("spawn.so");
    let r = binary(&[
        &"--code",
        &spawn,
        &"--policy",
        &policy,
        &"--fail-on",
        &"fail",
        &"--format",
        &"md",
    ]);
    assert_eq!(r.code, 3, "{}", r.stderr);
    let slice = format!("sha256:{}#x86_64@0", sha_of(&spawn));
    let row = format!(
        "| {} | fail | {} | {} |",
        esc_md("policy:capabilities.deny.posix.process_spawn"),
        esc_md(&slice),
        esc_md("cs:0x1124")
    );
    assert!(r.stdout.contains(&row), "{row}\n{}", r.stdout);

    let net = code_fixture("net-plt-gcc.so");
    let r = binary(&[&"--code", &net, &"--policy", &policy, &"--fail-on", &"fail"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    assert!(s.policy_violations.is_empty() && s.open_questions.is_empty());
}

/// Without `--code`, the call is not known: an open question, INCOMPLETE (exit 4 with
/// `--fail-on-incomplete`), never a pass; `explain --finding` explains it.
#[test]
fn without_code_a_denied_import_is_an_open_question_explain_can_explain() {
    let d = TempDir::new().unwrap();
    let policy = deny_spawn(d.path());
    let spawn = code_fixture("spawn.so");
    let r = binary(&[&spawn, &"--policy", &policy, &"--fail-on-incomplete"]);
    assert_eq!(r.code, 4, "{}", r.stderr);
    let s = session_of(&r);
    assert_eq!(s.open_questions.len(), 1);
    let saved = d.path().join("session.json");
    fs::write(&saved, &r.stdout).unwrap();
    let id = s.open_questions[0].id.to_string();
    let r = run(&[&"explain", &saved, &"--finding", &id]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(
            "calls:posix.process_spawn: unknown, not modeled: calls in code that was not analyzed"
        ),
        "{}",
        r.stdout
    );
}

/// Plan review P2-2: `session verify` says whether a saved session is what its policy gives. A
/// session whose violation was removed and whose verdict was set to PASS is consistent in itself,
/// so it still renders; it does not verify.
#[test]
fn session_verify_checks_a_session_against_its_policy() {
    let d = TempDir::new().unwrap();
    let policy = deny_spawn(d.path());
    let spawn = code_fixture("spawn.so");
    let r = binary(&[&"--code", &spawn, &"--policy", &policy]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let saved = d.path().join("session.json");
    fs::write(&saved, &r.stdout).unwrap();
    let time = session_of(&r).outcome.policy_time;
    let r = run(&[&"session", &"verify", &saved, &"--policy", &policy]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout,
        format!(
            "verified: {} is what the policy no-spawn ({}) gives at {time}: FAIL + INCOMPLETE\n",
            saved.display(),
            sha_of(&policy)
        )
    );

    // The built-in policy is another policy.
    let r = run(&[&"session", &"verify", &saved]);
    assert_eq!(r.code, 1, "{}", r.stdout);
    assert!(
        r.stderr
            .contains("the session records the policy no-spawn sigil-policy/1 ("),
        "{}",
        r.stderr
    );

    // The violation removed and the verdict set to PASS.
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&saved).unwrap()).unwrap();
    v["policy_violations"] = serde_json::json!([]);
    v["outcome"]["verdict"] = serde_json::json!("Pass");
    let tampered = d.path().join("tampered.json");
    fs::write(&tampered, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    let r = run(&[&"session", &"render", &tampered]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(&[&"session", &"verify", &tampered, &"--policy", &policy]);
    assert_eq!(r.code, 1, "{}", r.stdout);
    assert!(
        r.stderr.contains(&format!(
            "{} is not what the policy no-spawn gives: policy violations the policy gives, and \
             the session lacks: policy:capabilities.deny.posix.process_spawn on sha256:{}#x86_64@0; \
             the outcome is PASS + INCOMPLETE, and the policy gives FAIL + INCOMPLETE",
            tampered.display(),
            sha_of(&spawn)
        )),
        "{}",
        r.stderr
    );
}

#[test]
fn aarch64_code_binary_install_service_and_observe_share_the_same_facts() {
    let models = store(true);
    let install = TempDir::new().unwrap();
    fs::create_dir_all(install.path().join("bin")).unwrap();
    fs::create_dir_all(install.path().join("lib/ollama")).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/code-aarch64/elf-clang-plt.so");
    let exe = install.path().join("bin/ollama");
    fs::copy(&fixture, &exe).unwrap();
    let units = unit_for(install.path());
    let unit = units.path().join("ollama.service");
    let standalone = binary(&[&"--code", &exe]);
    assert_eq!(standalone.code, 0, "{}", standalone.stderr);
    let expected = session_of(&standalone);
    assert_eq!(expected.code[0].call_sites.len(), 2);
    assert!(
        standalone.stderr.contains(&format!(
            "slice: {}  aarch64  code: complete",
            expected.code[0].slice
        )),
        "{}",
        standalone.stderr
    );
    assert_eq!(
        expected.request.code_analysis,
        Some(sigil_model::CodeAnalysis::MultiarchV1)
    );
    for result in [
        inspect(
            models.path(),
            &[&"--code", &"--install-dir", &install.path()],
        ),
        inspect(models.path(), &[&"--code", &"--service-unit", &unit]),
        inspect(
            models.path(),
            &[
                &"--code",
                &"--install-dir",
                &install.path(),
                &"--mode",
                &"observe",
            ],
        ),
    ] {
        assert_eq!(result.code, 0, "{}", result.stderr);
        let s = session_of(&result);
        assert_eq!(s.code, expected.code);
        assert!(
            result.stderr.contains(&format!(
                "slice: {}  aarch64  code: complete",
                expected.code[0].slice
            )),
            "{}",
            result.stderr
        );
        assert_eq!(s.request.code_analysis, expected.request.code_analysis);
        assert_eq!(
            s.coverage
                .iter()
                .filter(|c| c.check.as_str() == "artifacts.code"
                    && matches!(c.scope, sigil_model::Ref::Slice(_)))
                .count(),
            1
        );
    }
    let limited = binary(&[
        &"--code",
        &exe,
        &"--budget",
        &"binary_code_bytes=0",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(limited.code, 4, "{}", limited.stderr);
    assert!(session_of(&limited).code.is_empty());
    assert!(
        limited.stderr.contains(&format!(
            "slice: {}  aarch64  code: partial",
            expected.code[0].slice
        )),
        "{}",
        limited.stderr
    );
    let limited = inspect(
        models.path(),
        &[
            &"--code",
            &"--service-unit",
            &unit,
            &"--budget",
            &"binary_code_bytes=0",
            &"--fail-on-incomplete",
        ],
    );
    assert_eq!(limited.code, 4, "{}", limited.stderr);
    assert!(session_of(&limited).code.is_empty());
}

#[test]
fn aarch64_import_budget_returns_a_valid_partial_session() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/issue129/import-data.o");
    let result = binary(&[&"--code", &"--budget", &"binary_imports=0", &path]);
    assert_eq!(result.code, 0, "{}", result.stderr);
    let session = session_of(&result);
    session.validate().unwrap();
    assert!(session
        .coverage
        .iter()
        .any(|c| c.check.as_str() == sigil_model::BINARY_CODE
            && matches!(c.scope, sigil_model::Ref::Slice(_))
            && matches!(c.state, CoverageState::Partial { .. })));
    let incomplete = binary(&[
        &"--code",
        &"--budget",
        &"binary_imports=0",
        &"--fail-on-incomplete",
        &path,
    ]);
    assert_eq!(incomplete.code, 4, "{}", incomplete.stderr);
}

#[test]
fn aarch64_required_layout_gap_exhaustion_is_a_valid_partial_report() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/code-aarch64-gap-limit/calls-257.o");
    let r = binary(&[&"--code", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let s = session_of(&r);
    s.validate().unwrap();
    assert_eq!(s.code[0].functions.len(), 1);
    assert_eq!(s.code[0].call_sites.len(), 1);
    assert!(s.coverage.iter().any(|c| c.check.as_str() == "binary.code" && matches!(&c.state, CoverageState::Partial { missing } if missing.iter().any(|g| g == "code: gaps limit 256 reached"))));
    let r = binary(&[&"--code", &path, &"--fail-on-incomplete"]);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert_eq!(session_of(&r).code, s.code);
}

#[test]
fn aarch64_capability_policy_round_trips_through_session_verify() {
    let d = TempDir::new().unwrap();
    let policy = d.path().join("deny-network.toml");
    fs::write(&policy, "schema = \"sigil-policy/1\"\nname = \"no-network\"\n[scope]\nbinary_audit = []\n[[capabilities.deny]]\nfeature = \"posix.network\"\naction = \"fail\"\nreason = \"no connections\"\n").unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/code-aarch64/elf-clang-plt.so");
    for limited in [false, true] {
        let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = vec![
            &"--code",
            &fixture,
            &"--policy",
            &policy,
            &"--fail-on",
            &"fail",
            &"--fail-on-incomplete",
        ];
        if limited {
            args.extend([
                &"--budget" as &dyn AsRef<std::ffi::OsStr>,
                &"binary_code_bytes=0",
            ]);
        }
        let r = binary(&args);
        assert_eq!(r.code, if limited { 4 } else { 3 }, "{}", r.stderr);
        let s = session_of(&r);
        assert_eq!(s.policy_violations.len(), usize::from(!limited));
        assert_eq!(s.open_questions.len(), usize::from(limited));
        let saved = d.path().join("session.json");
        fs::write(&saved, &r.stdout).unwrap();
        let verified = run(&[&"session", &"verify", &saved, &"--policy", &policy]);
        assert_eq!(verified.code, 0, "{}", verified.stderr);
        let rendered = run(&[&"session", &"render", &saved]);
        assert_eq!(rendered.code, 0, "{}", rendered.stderr);
        assert_eq!(rendered.stdout, render_session(&s));
        if !limited {
            assert!(
                rendered.stdout.contains(&esc_md("x0=0, x1=0, x2=0")),
                "{}",
                rendered.stdout
            );
        }
    }
}

#[test]
fn macho_library_policy_binary_installation_and_saved_verification() {
    let d = TempDir::new().unwrap();
    let policy = d.path().join("deny-network.toml");
    fs::write(&policy, "schema = \"sigil-policy/1\"\nname = \"no-network\"\n[scope]\nbinary_audit = []\n[[capabilities.deny]]\nfeature = \"posix.network\"\naction = \"fail\"\nreason = \"test\"\n").unwrap();
    let models = store(true);
    for name in [
        "arm64-classic",
        "x86-classic",
        "duplicate-name-dylibs",
        "universal-mixed",
        "arm64-object.o",
    ] {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../sigil-engine/tests/fixtures/code-macho")
            .join(name);
        let r = binary(&[
            &"--code",
            &fixture,
            &"--policy",
            &policy,
            &"--fail-on",
            &"fail",
            &"--fail-on-incomplete",
        ]);
        let unbound = name == "arm64-object.o";
        assert_eq!(r.code, if unbound { 4 } else { 3 }, "{name}: {}", r.stderr);
        let s = session_of(&r);
        assert_eq!(s.policy_violations.len(), usize::from(!unbound), "{name}");
        if unbound {
            assert!(s
                .open_questions
                .iter()
                .any(|q| q.rule.as_str() == sigil_model::CAPABILITY_RULE));
        } else {
            assert_eq!(s.policy_violations[0].evidence.len(), 2, "{name}");
        }
        assert!(r.stderr.contains("slice:"));
        if name == "universal-mixed" {
            assert!(matches!(
                s.outcome.completeness,
                sigil_model::Completeness::Incomplete { .. }
            ));
            let incomplete_only = binary(&[
                &"--code",
                &fixture,
                &"--policy",
                &policy,
                &"--fail-on-incomplete",
            ]);
            assert_eq!(incomplete_only.code, 4, "{}", incomplete_only.stderr);
        }
        let saved = d.path().join("session.json");
        fs::write(&saved, &r.stdout).unwrap();
        let verified = run(&[&"session", &"verify", &saved, &"--policy", &policy]);
        assert_eq!(verified.code, 0, "{name}: {}", verified.stderr);
        let rendered = run(&[&"session", &"render", &saved]);
        assert_eq!(rendered.code, 0, "{}", rendered.stderr);
        assert_eq!(rendered.stdout, render_session(&s));
        let args = if name == "x86-classic" {
            "rdi=0, rsi=0, rdx=0"
        } else {
            "x0=0, x1=0, x2=0"
        };
        if !unbound {
            assert!(
                rendered.stdout.contains(&esc_md(args)),
                "{}",
                rendered.stdout
            );
        }
        if name == "duplicate-name-dylibs" || unbound {
            let install = TempDir::new().unwrap();
            fs::create_dir_all(install.path().join("bin")).unwrap();
            fs::create_dir_all(install.path().join("lib/ollama")).unwrap();
            fs::copy(&fixture, install.path().join("bin/ollama")).unwrap();
            let installed = inspect(
                models.path(),
                &[
                    &"--code",
                    &"--install-dir",
                    &install.path(),
                    &"--policy",
                    &policy,
                ],
            );
            assert_eq!(installed.code, 0, "{}", installed.stderr);
            let mut ins = session_of(&installed);
            assert_eq!(ins.code, s.code);
            if unbound {
                let questions = |s: &Session| {
                    s.open_questions
                        .iter()
                        .filter(|q| q.rule.as_str() == sigil_model::CAPABILITY_RULE)
                        .map(|q| q.evidence.clone())
                        .collect::<Vec<_>>()
                };
                assert_eq!(questions(&ins), questions(&s));
            } else {
                assert_eq!(
                    ins.policy_violations[0].evidence,
                    s.policy_violations[0].evidence
                );
                let md = render_session(&ins);
                assert!(md.contains(&esc_md("2 direct calls; partial")), "{md}");
            }
            fs::write(&saved, &installed.stdout).unwrap();
            assert_eq!(
                run(&[&"session", &"verify", &saved, &"--policy", &policy]).code,
                0
            );
            let sigil_model::CallTarget::Import {
                macho_import: Some(w),
                ..
            } = &mut ins.code[0].call_sites[0].target
            else {
                unreachable!()
            };
            w.weak = !w.weak;
            fs::write(&saved, serde_json::to_vec(&ins).unwrap()).unwrap();
            assert_ne!(
                run(&[&"session", &"verify", &saved, &"--policy", &policy]).code,
                0
            );
        }
    }
}

#[test]
fn macho_saved_cxx_mapping_cannot_borrow_another_named_library() {
    use sigil_model::*;
    let d = TempDir::new().unwrap();
    let text = "schema = \"sigil-policy/1\"\nname = \"cxx-pinned\"\n[[capabilities.deny]]\nfeature = \"cxx.file_write\"\naction = \"fail\"\nreason = \"test\"\n";
    let path = d.path().join("deny-cxx.toml");
    fs::write(&path, text).unwrap();
    let policy = sigil_engine::policy::Policy::load(text).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../sigil-engine/tests/fixtures/code-macho/duplicate-name-dylibs");
    let produced = binary(&[&"--code", &fixture]);
    assert_eq!(produced.code, 0);
    let mut s = session_of(&produced);
    s.code[0].call_sites.drain(..2);
    let raw =
        UntrustedText::new("__ZNSt3__14__fs10filesystem8__removeERKNS1_4pathEPNS_10error_codeE");
    let mut imports: Vec<_> = [LIBCXX, LIBSYSTEM]
        .into_iter()
        .enumerate()
        .map(|(i, lib)| MachOImport {
            name: raw.clone(),
            library: MachOLibrary::Dylib {
                ordinal: i as u32 + 1,
                name: Some(UntrustedText::new(lib)),
            },
            weak: false,
        })
        .collect();
    s.code[0].call_sites[0].target = CallTarget::Import {
        symbol: raw,
        via: ImportVia::MachOStub,
        macho_import: Some(imports[1].clone()),
    };
    let ContainerFacts::MachO(m) = &mut s.binaries[0].container else {
        unreachable!()
    };
    m.load_dylibs = vec![UntrustedText::new(LIBCXX), UntrustedText::new(LIBSYSTEM)];
    imports.sort();
    m.imports = imports;
    s.relations
        .retain(|r| !matches!(r, Relation::Declares { .. }));
    for lib in [LIBCXX, LIBSYSTEM] {
        s.relations.push(Relation::Declares {
            from: s.binaries[0].slice.clone(),
            needed: UntrustedText::new(lib),
            kind: DeclKind::MachOLoadDylib,
        });
    }
    s.hints = sigil_engine::analyze::hints::derive(&s.binaries).unwrap();
    let at = s.outcome.policy_time.clone();
    sigil_engine::policy::evaluate(&mut s, &policy, at).unwrap();
    assert!(s.policy_violations.is_empty());
    s.validate().unwrap();
    let saved = d.path().join("session.json");
    fs::write(&saved, s.to_canonical_json().unwrap()).unwrap();
    let verified = run(&[&"session", &"verify", &saved, &"--policy", &path]);
    assert_eq!(verified.code, 0, "{}", verified.stderr);
    let rendered = run(&[&"session", &"render", &saved]);
    assert_eq!(rendered.code, 0, "{}", rendered.stderr);
    let row = rendered
        .stdout
        .lines()
        .find(|line| line.starts_with("| cxx\\.file\\_write | "))
        .unwrap();
    assert!(row.contains("none found"), "{row}");
    let rule = PolicyRuleRef::new("policy:capabilities.deny.cxx.file_write").unwrap();
    s.policy_violations.push(PolicyViolation {
        policy_rule: rule.clone(),
        subject: Ref::Slice(s.code[0].slice.clone()),
        evidence: vec![EvidenceRef::Code {
            slice: s.code[0].slice.clone(),
            loc: Loc::CallSite(s.code[0].call_sites[0].id.clone()),
        }],
        decision: PolicyDecision {
            action: Action::Fail,
            source: rule,
            reason: Some("test".into()),
            expires: None,
        },
    });
    s.open_questions
        .retain(|q| q.rule.as_str() != CAPABILITY_RULE);
    s.outcome.verdict = Verdict::Fail;
    fs::write(&saved, s.to_canonical_json().unwrap()).unwrap();
    let rejected = run(&[&"session", &"verify", &saved, &"--policy", &path]);
    assert_ne!(rejected.code, 0);
    assert!(
        rejected.stderr.contains("admitted direct call"),
        "{}",
        rejected.stderr
    );
}

#[test]
fn macho_thin_fat_install_service_observe_and_shared_budget() {
    use sigil_model::{CoverageState, Ref};
    let models = store(true);
    for name in [
        "arm64-classic",
        "x86-classic",
        "universal",
        "universal-mixed",
    ] {
        let install = TempDir::new().unwrap();
        fs::create_dir_all(install.path().join("bin")).unwrap();
        fs::create_dir_all(install.path().join("lib/ollama")).unwrap();
        let exe = install.path().join("bin/ollama");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../sigil-engine/tests/fixtures/code-macho")
                .join(name),
            &exe,
        )
        .unwrap();
        let units = unit_for(install.path());
        let unit = units.path().join("ollama.service");
        let expected = session_of(&binary(&[&"--code", &exe]));
        let slice_states = |s: &Session, check: &str| {
            s.coverage
                .iter()
                .filter(|c| c.check.as_str() == check && matches!(c.scope, Ref::Slice(_)))
                .map(|c| (c.scope.clone(), c.state.clone(), c.budget.clone()))
                .collect::<Vec<_>>()
        };
        for args in [
            vec![&"--install-dir" as &dyn AsRef<OsStr>, &install.path()],
            vec![&"--service-unit" as &dyn AsRef<OsStr>, &unit],
            vec![
                &"--install-dir" as &dyn AsRef<OsStr>,
                &install.path(),
                &"--mode",
                &"observe",
            ],
        ] {
            let off = session_of(&inspect(models.path(), &args));
            assert!(off.code.is_empty());
            assert!(off.request.code_analysis.is_none());
            let mut with_code = args.clone();
            with_code.push(&"--code");
            let r = inspect(models.path(), &with_code);
            assert_eq!(r.code, 0, "{name}: {}", r.stderr);
            let s = session_of(&r);
            assert_eq!(s.code, expected.code, "{name}");
            assert_eq!(
                s.relations, off.relations,
                "code cannot change service identity"
            );
            assert_eq!(
                slice_states(&s, "artifacts.code"),
                slice_states(&expected, "binary.code")
            );
            let parents: Vec<_> = s
                .coverage
                .iter()
                .filter(|c| {
                    c.check.as_str() == "artifacts.code" && !matches!(c.scope, Ref::Slice(_))
                })
                .collect();
            assert!(!parents.is_empty());
            for parent in parents {
                assert_eq!(
                    matches!(parent.state, CoverageState::Complete),
                    name != "universal-mixed"
                );
            }
        }
        let off = session_of(&binary(&[&exe]));
        assert!(off.code.is_empty());
        assert!(off.request.code_analysis.is_none());
        if name == "universal" {
            // The first (x86) slice consumes 7094 bytes; the next slice cannot reset that cap.
            let cap = "binary_code_bytes=7094";
            for (check, r) in [
                (
                    "binary.code",
                    binary(&[&"--code", &exe, &"--budget", &cap, &"--fail-on-incomplete"]),
                ),
                (
                    "artifacts.code",
                    inspect(
                        models.path(),
                        &[
                            &"--code",
                            &"--install-dir",
                            &install.path(),
                            &"--budget",
                            &cap,
                            &"--fail-on-incomplete",
                        ],
                    ),
                ),
            ] {
                assert_eq!(r.code, 4, "{}", r.stderr);
                let s = session_of(&r);
                let children = slice_states(&s, check);
                assert_eq!(children.len(), 2);
                assert_eq!(
                    children
                        .iter()
                        .filter(|(_, state, _)| matches!(state, CoverageState::Complete))
                        .count(),
                    1
                );
                assert_eq!(
                    children
                        .iter()
                        .map(|(_, _, b)| b.as_ref().map_or(0, |b| b.used))
                        .sum::<u64>(),
                    7094
                );
                assert!(s
                    .coverage
                    .iter()
                    .filter(|c| c.check.as_str() == check && !matches!(c.scope, Ref::Slice(_)))
                    .all(|c| !matches!(c.state, CoverageState::Complete)));
            }
        }
    }
}

// --- compare (#16, PR-16a) ----------------------------------------------------------------------

fn diff_case(case: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/examples/diff-v1")
        .join(case)
}

#[test]
fn the_fixture_diffs_are_judged_under_the_built_in_policy() {
    let policy = sigil_engine::policy::Policy::builtin_default().unwrap();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/examples/diff-v1");
    let mut n = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let case = entry.unwrap().path();
        let diff: Diff =
            serde_json::from_str(&fs::read_to_string(case.join("diff.json")).unwrap()).unwrap();
        assert_eq!(
            diff.evaluation.policy(),
            &policy.knowledge(),
            "{}",
            case.display()
        );
        assert_eq!(
            diff.evaluation,
            policy.compare.judge(
                &diff.baseline.completeness,
                &diff.current.completeness,
                &diff.changes,
                &diff.not_comparable
            ),
            "{}",
            case.display()
        );
        n += 1;
    }
    assert_eq!(n, 11);
}

#[test]
fn compare_writes_the_diff_of_two_saved_sessions() {
    let case = diff_case("05-loopback-to-wildcard");
    let (baseline, current) = (case.join("baseline.json"), case.join("current.json"));
    let r = run(&[&"compare", &"--baseline", &baseline, &"--current", &current]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let got: Diff = serde_json::from_str(&r.stdout).unwrap();
    let mut expected: Diff =
        serde_json::from_str(&fs::read_to_string(case.join("diff.json")).unwrap()).unwrap();
    // The fixture was compared by the example tool; this is the CLI's own.
    assert_eq!(got.tool.name, "sigil");
    expected.tool = got.tool.clone();
    assert_eq!(got, expected);
    assert_eq!(r.stdout, expected.to_canonical_json().unwrap());
    let summary = format!(
        "compare: {} {}, {} not comparable",
        expected.changes.len(),
        if expected.changes.len() == 1 {
            "change"
        } else {
            "changes"
        },
        expected.not_comparable.len()
    );
    assert!(r.stderr.contains(&summary), "{}", r.stderr);
    let md = run(&[
        &"compare",
        &"--baseline",
        &baseline,
        &"--current",
        &current,
        &"--format",
        &"md",
    ]);
    assert_eq!(md.code, 0, "{}", md.stderr);
    assert_eq!(md.stdout, fs::read_to_string(case.join("diff.md")).unwrap());
}

#[test]
fn compare_is_deterministic_and_one_session_twice_has_no_differences() {
    let s = diff_case("01-identical").join("baseline.json");
    let first = run(&[&"compare", &"--baseline", &s, &"--current", &s]);
    let second = run(&[&"compare", &"--baseline", &s, &"--current", &s]);
    assert_eq!(first.code, 0, "{}", first.stderr);
    assert_eq!(first.stdout, second.stdout);
    let diff: Diff = serde_json::from_str(&first.stdout).unwrap();
    assert!(diff.changes.is_empty() && diff.not_comparable.is_empty());
}

#[test]
fn compare_names_an_input_that_is_not_a_valid_session() {
    let dir = TempDir::new().unwrap();
    let broken = write(dir.path(), "current.json", "{not json");
    let good = diff_case("01-identical").join("baseline.json");
    let r = run(&[&"compare", &"--baseline", &good, &"--current", &broken]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("current.json"), "{}", r.stderr);
    assert!(r.stderr.contains("not valid JSON"), "{}", r.stderr);
    assert!(r.stdout.is_empty());
}

#[test]
fn compare_never_writes_an_input() {
    let dir = TempDir::new().unwrap();
    let case = diff_case("05-loopback-to-wildcard");
    let baseline = dir.path().join("baseline.json");
    fs::copy(case.join("baseline.json"), &baseline).unwrap();
    let current = case.join("current.json");
    let before = fs::read(&baseline).unwrap();
    let r = run(&[
        &"compare",
        &"--baseline",
        &baseline,
        &"--current",
        &current,
        &"--out",
        &baseline,
    ]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("is the input"), "{}", r.stderr);
    assert_eq!(fs::read(&baseline).unwrap(), before);
    let link = dir.path().join("link.json");
    fs::hard_link(&baseline, &link).unwrap();
    let r = run(&[
        &"compare",
        &"--baseline",
        &baseline,
        &"--current",
        &current,
        &"--out",
        &link,
    ]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("hard link"), "{}", r.stderr);
    assert_eq!(fs::read(&baseline).unwrap(), before);
    // A symlink to an input, and the current input itself, are refused all the same.
    let symlink = dir.path().join("symlink.json");
    std::os::unix::fs::symlink(&baseline, &symlink).unwrap();
    let r = run(&[
        &"compare",
        &"--baseline",
        &baseline,
        &"--current",
        &current,
        &"--out",
        &symlink,
    ]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert_eq!(fs::read(&baseline).unwrap(), before);
    assert!(fs::symlink_metadata(&symlink).unwrap().is_symlink());
    let current_copy = dir.path().join("current.json");
    fs::copy(&current, &current_copy).unwrap();
    let current_before = fs::read(&current_copy).unwrap();
    let r = run(&[
        &"compare",
        &"--baseline",
        &baseline,
        &"--current",
        &current_copy,
        &"--out",
        &current_copy,
    ]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert_eq!(fs::read(&current_copy).unwrap(), current_before);
    let out = dir.path().join("out/diff.md");
    let r = run(&[
        &"compare",
        &"--baseline",
        &baseline,
        &"--current",
        &current,
        &"--format",
        &"md",
        &"--out",
        &out,
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.is_empty());
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        fs::read_to_string(case.join("diff.md")).unwrap()
    );
}

#[test]
fn compare_of_two_inspections_reports_a_removed_license() {
    let (licensed, unlicensed) = (store(true), store(false));
    let a = inspect(licensed.path(), &[]);
    let b = inspect(unlicensed.path(), &[]);
    let dir = TempDir::new().unwrap();
    let pa = write(dir.path(), "a.json", &a.stdout);
    let pb = write(dir.path(), "b.json", &b.stdout);
    let r = run(&[&"compare", &"--baseline", &pa, &"--current", &pb]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    assert!(
        diff.changes.iter().any(|c| matches!(
            c,
            Change::FindingNew { rule, .. } if rule.as_str() == "model.license_missing"
        )),
        "{diff:#?}"
    );
    assert!(
        diff.changes.iter().any(|c| matches!(
            c,
            Change::LicenseChanged {
                current: LicenseState::NoLayer,
                ..
            }
        )),
        "{diff:#?}"
    );
}

// --- compare policies and exit codes (#16, PR-16b) ---------------------------------------------

#[test]
fn compare_exits_3_when_the_diff_s_verdict_reaches_fail_on() {
    let case = diff_case("03-blob-digest-changed");
    let (baseline, current) = (case.join("baseline.json"), case.join("current.json"));
    let plain = run(&[&"compare", &"--baseline", &baseline, &"--current", &current]);
    assert_eq!(plain.code, 0, "{}", plain.stderr);
    assert!(
        plain.stderr.contains(
            "compare: 1 change, 0 not comparable: FAIL + COMPLETE under default (sha256:"
        ),
        "{}",
        plain.stderr
    );
    for level in ["fail", "warn"] {
        let r = run(&[
            &"compare",
            &"--baseline",
            &baseline,
            &"--current",
            &current,
            &"--fail-on",
            &level,
        ]);
        assert_eq!(r.code, 3, "--fail-on {level}: {}", r.stderr);
        let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(diff.evaluation.verdict(), Verdict::Fail);
    }
    let same = diff_case("01-identical").join("baseline.json");
    let pass = run(&[
        &"compare",
        &"--baseline",
        &same,
        &"--current",
        &same,
        &"--fail-on",
        &"warn",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(pass.code, 0, "{}", pass.stderr);
    assert!(pass.stderr.contains("PASS + COMPLETE"), "{}", pass.stderr);
}

#[test]
fn compare_fails_when_an_expired_override_lets_a_finding_fail() {
    // User decision, 2026-11-13: one policy, one store with a tampered blob, and an override of
    // its rule that expires between the two runs. The only difference is the finding's decision,
    // ignore then FAIL, and the diff fails as it does for a new FAIL finding.
    let d = store(true);
    let weights = blob(d.path(), b"weights");
    let hex = weights.strip_prefix("sha256:").unwrap();
    fs::write(d.path().join(format!("blobs/sha256-{hex}")), b"tampered").unwrap();
    let dir = TempDir::new().unwrap();
    let policy = write(
        dir.path(),
        "waived.toml",
        "schema = \"sigil-policy/1\"\nname = \"waived\"\n\n\
         [rules.\"model.blob_digest_mismatch\"]\naction = \"ignore\"\n\
         reason = \"re-pull scheduled\"\nexpires = \"2027-06-30\"\n",
    );
    let at = |time: &str| {
        let r = inspect(d.path(), &[&"--policy", &policy, &"--policy-time", &time]);
        assert_eq!(r.code, 0, "{}", r.stderr);
        r
    };
    let (waived, expired) = (at("2027-06-01T00:00:00Z"), at("2027-07-01T00:00:00Z"));
    assert_eq!(session_of(&waived).outcome.verdict, Verdict::Pass);
    assert_eq!(session_of(&expired).outcome.verdict, Verdict::Fail);
    let pa = write(dir.path(), "a.json", &waived.stdout);
    let pb = write(dir.path(), "b.json", &expired.stdout);
    let compare = |baseline: &Path, current: &Path, level: &str| {
        run(&[
            &"compare",
            &"--baseline",
            &baseline,
            &"--current",
            &current,
            &"--fail-on",
            &level,
        ])
    };
    let r = compare(&pa, &pb, "fail");
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(
        r.stderr.contains("FAIL + COMPLETE under default (sha256:"),
        "{}",
        r.stderr
    );
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    let kinds: Vec<ChangeKind> = diff.changes.iter().map(Change::kind).collect();
    assert_eq!(
        kinds,
        [
            ChangeKind::VerdictChanged,
            ChangeKind::FindingDecisionChanged
        ]
    );
    assert_eq!(
        diff.evaluation.weigh(&diff.changes[1]),
        (sigil_model::Action::Fail, true)
    );
    // The other way round, the override weakens the baseline: it warns, and never fails.
    let r = compare(&pb, &pa, "fail");
    assert_eq!(r.code, 0, "{}", r.stderr);
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(diff.evaluation.verdict(), Verdict::Warn);
    assert_eq!(compare(&pb, &pa, "warn").code, 3);
}

#[test]
fn compare_fails_when_only_an_open_question_makes_the_current_session_fail() {
    // Review P1 of PR #137, then #138. Both sessions read the same file, which imports `execve`;
    // the current one's policy denies `posix.process_spawn`, and without `--code` that import is
    // an open question, treated `fail`. Open questions are compared now, but under two policies
    // the question on one side only is not comparable (cause `Policy`): a gap. The worse verdict
    // (`VerdictChanged`, decided) still fails the diff, which is incomplete too.
    let dir = TempDir::new().unwrap();
    let head = "schema = \"sigil-policy/1\"\nname = \"ci\"\n\n[scope]\nbinary_audit = []\n\n\
                [open_questions]\ndefault = \"fail\"\n";
    let before = write(dir.path(), "before.toml", head);
    let after = write(
        dir.path(),
        "after.toml",
        &format!(
            "{head}\n[[capabilities.deny]]\nfeature = \"posix.process_spawn\"\naction = \"fail\"\n\
             reason = \"no processes\"\n"
        ),
    );
    let spawn = code_fixture("spawn.so");
    let a = binary(&[&spawn, &"--policy", &before]);
    let b = binary(&[&spawn, &"--policy", &after]);
    assert_eq!((a.code, b.code), (0, 0), "{}\n{}", a.stderr, b.stderr);
    let (sa, sb) = (session_of(&a), session_of(&b));
    assert!(sa.open_questions.is_empty() && sb.policy_violations.is_empty());
    assert_eq!(sb.open_questions.len(), 1);
    assert_eq!(sb.findings, sa.findings);
    assert_eq!(
        (sa.outcome.verdict, sb.outcome.verdict),
        (Verdict::Pass, Verdict::Fail)
    );
    assert_eq!(sa.outcome.completeness, Completeness::Complete);
    assert_eq!(sb.outcome.completeness, Completeness::Complete);
    let pa = write(dir.path(), "a.json", &a.stdout);
    let pb = write(dir.path(), "b.json", &b.stdout);
    let r = run(&[
        &"compare",
        &"--baseline",
        &pa,
        &"--current",
        &pb,
        &"--policy",
        &after,
        &"--fail-on",
        &"fail",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(
        r.stderr.contains("FAIL + INCOMPLETE under ci (sha256:"),
        "{}",
        r.stderr
    );
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    let kinds: Vec<ChangeKind> = diff.changes.iter().map(Change::kind).collect();
    assert_eq!(
        kinds,
        [ChangeKind::PolicyChanged, ChangeKind::VerdictChanged]
    );
    assert_eq!(diff.not_comparable.len(), 1, "{:?}", diff.not_comparable);
    let n = &diff.not_comparable[0];
    assert!(
        matches!(&n.item, Item::OpenQuestion { at, .. } if at == "capability:posix.process_spawn@"),
        "{n:?}"
    );
    assert_eq!((n.cause, n.open_in), (Cause::Policy, Side::Both));
    assert_eq!(
        diff.evaluation.weigh(&diff.changes[1]),
        (sigil_model::Action::Fail, true)
    );
}

#[test]
fn compare_fails_on_a_new_open_question_in_a_session_that_already_fails() {
    // #138: one policy denies `posix.network` and `posix.process_spawn` and treats open questions
    // as `fail`; without `--code`, each denied import is an open question. The file at one path
    // imports `connect` in the baseline (net-plt-gcc.so), `connect` and `execve` in the current
    // one (spawn.so). The baseline already fails by its network question, so the verdict does
    // not change: only the new process_spawn question can fail the comparison. Before #138 the
    // diff held a `FileContentChanged` alone (`warn` under this policy) and exited 0.
    let dir = TempDir::new().unwrap();
    let policy = write(
        dir.path(),
        "ci.toml",
        "schema = \"sigil-policy/1\"\nname = \"ci\"\n\n[scope]\nbinary_audit = []\n\n\
         [open_questions]\ndefault = \"fail\"\n\n\
         [[capabilities.deny]]\nfeature = \"posix.network\"\naction = \"fail\"\n\
         reason = \"no connections\"\n\n\
         [[capabilities.deny]]\nfeature = \"posix.process_spawn\"\naction = \"fail\"\n\
         reason = \"no processes\"\n\n\
         [compare.changes.FileContentChanged]\naction = \"warn\"\n\
         reason = \"the file is replaced on purpose here\"\n",
    );
    let lib = dir.path().join("lib.so");
    fs::copy(code_fixture("net-plt-gcc.so"), &lib).unwrap();
    let a = binary(&[&lib, &"--policy", &policy]);
    fs::copy(code_fixture("spawn.so"), &lib).unwrap();
    let b = binary(&[&lib, &"--policy", &policy]);
    assert_eq!((a.code, b.code), (0, 0), "{}\n{}", a.stderr, b.stderr);
    let (sa, sb) = (session_of(&a), session_of(&b));
    assert_eq!((sa.open_questions.len(), sb.open_questions.len()), (1, 2));
    assert_eq!(
        (sa.outcome.verdict, sb.outcome.verdict),
        (Verdict::Fail, Verdict::Fail)
    );
    assert_eq!(sa.outcome.completeness, Completeness::Complete);
    assert_eq!(sb.outcome.completeness, Completeness::Complete);
    let pa = write(dir.path(), "a.json", &a.stdout);
    let pb = write(dir.path(), "b.json", &b.stdout);
    let r = run(&[
        &"compare",
        &"--baseline",
        &pa,
        &"--current",
        &pb,
        &"--policy",
        &policy,
        &"--fail-on",
        &"fail",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(
        r.stderr.contains("FAIL + COMPLETE under ci (sha256:"),
        "{}",
        r.stderr
    );
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    let kinds: Vec<ChangeKind> = diff.changes.iter().map(Change::kind).collect();
    // The network question keys alike in both files although its slice ID changed.
    assert_eq!(
        kinds,
        [ChangeKind::OpenQuestionNew, ChangeKind::FileContentChanged]
    );
    assert!(diff.not_comparable.is_empty(), "{:?}", diff.not_comparable);
    let Change::OpenQuestionNew {
        rule, at, current, ..
    } = &diff.changes[0]
    else {
        panic!("{:?}", diff.changes[0]);
    };
    assert_eq!(rule.as_str(), "binary.capability_call");
    assert_eq!(at, "capability:posix.process_spawn@");
    assert_eq!(current.len(), 1);
    assert_eq!(
        diff.evaluation.weigh(&diff.changes[0]),
        (sigil_model::Action::Fail, true)
    );
    assert_eq!(
        diff.evaluation.weigh(&diff.changes[1]),
        (sigil_model::Action::Warn, false)
    );
}

#[test]
fn compare_exits_4_when_an_item_not_comparable_counts_as_a_gap() {
    // Models m and n; the baseline inventoried m only, so n is not comparable (Request).
    let d = store(true);
    let weights = blob(d.path(), b"n weights");
    let license = blob(d.path(), b"MIT");
    manifest(
        d.path(),
        "registry.ollama.ai/library/n/latest",
        &[
            (MODEL_MEDIA, weights.as_str()),
            (LICENSE_MEDIA, license.as_str()),
        ],
    );
    let a = inspect(d.path(), &[&"--model", &"m:latest"]);
    let b = inspect(d.path(), &[]);
    assert_eq!((a.code, b.code), (0, 0), "{}\n{}", a.stderr, b.stderr);
    let dir = TempDir::new().unwrap();
    let pa = write(dir.path(), "a.json", &a.stdout);
    let pb = write(dir.path(), "b.json", &b.stdout);
    let plain = run(&[&"compare", &"--baseline", &pa, &"--current", &pb]);
    assert_eq!(plain.code, 0, "{}", plain.stderr);
    let diff: Diff = serde_json::from_str(&plain.stdout).unwrap();
    assert!(!diff.not_comparable.is_empty(), "{diff:#?}");
    assert_ne!(diff.evaluation.verdict(), Verdict::Fail, "{diff:#?}");
    let DiffCompleteness::Incomplete { not_comparable, .. } = diff.evaluation.completeness() else {
        panic!("{diff:#?}");
    };
    assert_eq!(
        usize::try_from(*not_comparable).unwrap(),
        diff.not_comparable.len()
    );
    assert!(
        plain
            .stderr
            .contains(" + INCOMPLETE under default (sha256:"),
        "{}",
        plain.stderr
    );
    let r = run(&[
        &"compare",
        &"--baseline",
        &pa,
        &"--current",
        &pb,
        &"--fail-on",
        &"fail",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(r.code, 4, "{}", r.stderr);
}

#[test]
fn compare_exits_4_when_an_input_is_incomplete() {
    // Review P1: case 10's current session is incomplete, so the comparison is too.
    let case = diff_case("10-check-now-open");
    let (baseline, current) = (case.join("baseline.json"), case.join("current.json"));
    let r = run(&[
        &"compare",
        &"--baseline",
        &baseline,
        &"--current",
        &current,
        &"--fail-on",
        &"fail",
        &"--fail-on-incomplete",
    ]);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("WARN + INCOMPLETE under default (sha256:"),
        "{}",
        r.stderr
    );
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(
        diff.evaluation.completeness(),
        &DiffCompleteness::Incomplete {
            inputs: Some(Side::Current),
            not_comparable: 0
        }
    );
    // One incomplete session as both inputs: no changes, and still incomplete.
    let r = run(&[
        &"compare",
        &"--baseline",
        &current,
        &"--current",
        &current,
        &"--fail-on-incomplete",
    ]);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("compare: 0 changes, 0 not comparable: PASS + INCOMPLETE under default"),
        "{}",
        r.stderr
    );
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(
        diff.evaluation.completeness(),
        &DiffCompleteness::Incomplete {
            inputs: Some(Side::Both),
            not_comparable: 0
        }
    );
    let r = run(&[&"compare", &"--baseline", &current, &"--current", &current]);
    assert_eq!(r.code, 0, "{}", r.stderr);
}

#[test]
fn compare_judges_under_the_policy_s_compare_section() {
    let dir = TempDir::new().unwrap();
    let policy = write(
        dir.path(),
        "ci.toml",
        "schema = \"sigil-policy/1\"\nname = \"ci\"\n\n[compare.changes.LayerChanged]\n\
         action = \"ignore\"\nreason = \"The model is retrained nightly\"\n",
    );
    let case = diff_case("03-blob-digest-changed");
    let r = run(&[
        &"compare",
        &"--baseline",
        &case.join("baseline.json"),
        &"--current",
        &case.join("current.json"),
        &"--policy",
        &policy,
        &"--fail-on",
        &"warn",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let diff: Diff = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(diff.evaluation.policy().id, "ci");
    assert_eq!(diff.evaluation.verdict(), Verdict::Pass);
    let layer = &diff.evaluation.changes()[&ChangeKind::LayerChanged];
    assert_eq!(layer.action, CompareAction::Ignore);
    assert_eq!(layer.source.as_str(), "policy:compare.changes.LayerChanged");
    assert_eq!(
        layer.reason.as_deref(),
        Some("The model is retrained nightly")
    );
    assert!(
        r.stderr.contains("PASS + COMPLETE under ci (sha256:"),
        "{}",
        r.stderr
    );
}

#[test]
fn compare_names_a_policy_that_does_not_load() {
    let dir = TempDir::new().unwrap();
    let policy = write(
        dir.path(),
        "typo.toml",
        "schema = \"sigil-policy/1\"\nname = \"t\"\n\n[compare.changes.LayerChanges]\n\
         action = \"warn\"\n",
    );
    let s = diff_case("01-identical").join("baseline.json");
    let r = run(&[
        &"compare",
        &"--baseline",
        &s,
        &"--current",
        &s,
        &"--policy",
        &policy,
    ]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("typo.toml"), "{}", r.stderr);
    assert!(r.stderr.contains("LayerChanges"), "{}", r.stderr);
    assert!(r.stdout.is_empty());
}

#[test]
fn compare_never_writes_its_policy() {
    let dir = TempDir::new().unwrap();
    let text = "schema = \"sigil-policy/1\"\nname = \"t\"\n";
    let policy = write(dir.path(), "p.toml", text);
    let s = diff_case("01-identical").join("baseline.json");
    let r = run(&[
        &"compare",
        &"--baseline",
        &s,
        &"--current",
        &s,
        &"--policy",
        &policy,
        &"--out",
        &policy,
    ]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("is the input"), "{}", r.stderr);
    assert_eq!(fs::read_to_string(&policy).unwrap(), text);
    let link = dir.path().join("link.toml");
    fs::hard_link(&policy, &link).unwrap();
    let r = run(&[
        &"compare",
        &"--baseline",
        &s,
        &"--current",
        &s,
        &"--policy",
        &policy,
        &"--out",
        &link,
    ]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("hard link"), "{}", r.stderr);
    assert_eq!(fs::read_to_string(&policy).unwrap(), text);
}
