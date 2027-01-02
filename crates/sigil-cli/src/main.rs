//! `sigil`: the v2 command line (plan §4.8).
//!
//! - `inspect ollama` inspects an Ollama installation: its model store, and, in observe mode,
//!   the runtime's listening sockets. With `--install-dir` it compares the installation's files
//!   with the embedded official release manifests. With `--active api-probe` it also asks the
//!   runtime's API for its version (one request to a literal address, loopback unless
//!   `--allow-remote`). It writes the session (or its Markdown) and a summary.
//! - `session render` renders a saved session, as Markdown or as its AI-BOM v2.
//! - `session verify` checks that a saved session is what its policy gives (#51).
//! - `explain` explains a finding or open question, the verdict, or the coverage of a saved
//!   session (#21).
//! - `compare` reports what changed between two saved sessions, as `sigil-diff/1` JSON or its
//!   Markdown, judged under a policy's `[compare]` section (#16).
//! - `rules` lists the detection rules, the capabilities a policy can deny, and the change kinds
//!   and causes a compare policy can act on.
//! - `binary inspect` inspects files directly: each one's digest, format, and container facts, in
//!   one session (PR-4b-2a). With `--code`, it also records the direct call sites of capability
//!   imports (PR-5a).
//!
//! Exit codes: 0 normal, 1 execution error, 2 usage error, 3 `--fail-on` reached by the verdict
//! (of a session, or of a comparison), 4 `--fail-on-incomplete` with an incomplete result (when 3
//! does not apply).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use sha2::{Digest, Sha256};
use sigil_engine::analyze::deps::{DepsBudgets, CANDIDATES, CONTEXTS, SEARCH_PATHS};
use sigil_engine::code::CodeBudgets;
use sigil_engine::collect::fs::FsBudgets;
use sigil_engine::collect::install::InstallBudgets;
use sigil_engine::collect::named::NamedBudgets;
use sigil_engine::collect::ollama_store::DEFAULT_MANIFEST_LIMIT;
use sigil_engine::collect::service_unit::{
    self, UnitFacts, DEFAULT_UNIT_BYTES, SERVICE_UNIT_BYTES,
};
use sigil_engine::explain::{self, Format as ExplainFormat};
use sigil_engine::inspect::{
    binary_session, observe_session, store_session, ActiveInput, BinaryRequest, InspectError,
    InstallRequest, InstallSource, ObserveRequest, StoreRequest, MODELS_ROOT,
};
use sigil_engine::observe::host;
use sigil_engine::observe::proc::ProcBudgets;
use sigil_engine::policy::catalog::{self, RULES};
use sigil_engine::policy::Policy;
use sigil_engine::reference;
use sigil_model::diff::{Cause, ChangeKind, CompareAction, DiffCompleteness};
use sigil_model::render::aibom::project;
use sigil_model::render::markdown::render_session;
use sigil_model::render::{
    action, artifact_type, binary_inputs, completeness, component_labels, coverage_state,
    mode as mode_name, open_claim, probe_result, severity, subject, tool_version, verdict,
    PROBE_SCOPE_NOTE,
};
use sigil_model::{
    binary_root_index, is_binary_inspection, is_binary_root, is_loopback, target, ActiveFeature,
    Completeness, Coverage, CoverageState, KnowledgeKind, MemberKind, MemberResult, Mode,
    OqTreatment, ReleaseBasis, ScanRoot, Session, Sha256Hex, Timestamp, ToolInfo, UntrustedText,
    ValidatedSession, Verdict, ARTIFACTS_DISCOVERY, ARTIFACTS_RELEASE, BINARY_BYTES,
    BINARY_CODE_BYTES, BINARY_SCAN_BYTES, INSTALL_ROOT,
};
use sigil_probe::{
    probe_version, ProbeOptions, MAX_CONNECT_TIMEOUT, MAX_IO_DEADLINE, MAX_RESPONSE,
};

mod out;

#[derive(Debug, Parser)]
#[command(name = "sigil", version = env!("SIGIL_VERSION"))]
#[command(about = "Local-first, read-only security inspection of local AI runtimes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect a runtime installation.
    Inspect {
        #[command(subcommand)]
        target: InspectTarget,
    },
    /// Inspect files directly: digest, format, container facts, and with --code the direct call
    /// sites of capability imports. Nothing is executed.
    Binary {
        #[command(subcommand)]
        command: BinaryCommand,
    },
    /// Work with a saved session.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Explain a finding or open question, the verdict, or the coverage of a saved session.
    /// Deterministic: the same session gives the same text.
    Explain(ExplainArgs),
    /// Compare two saved sessions: what changed from the baseline to the current one, each
    /// change with the IDs of its evidence, and what could not be judged.
    Compare(CompareArgs),
    /// List the detection rules, the capabilities a policy can deny, and what a compare policy
    /// can act on.
    Rules,
}

#[derive(Debug, Subcommand)]
enum InspectTarget {
    /// Ollama: its model store, and in observe mode the runtime's listening sockets.
    Ollama(OllamaArgs),
}

#[derive(Debug, Subcommand)]
enum BinaryCommand {
    /// Inspect one or more files into one session. ELF and thin/universal Mach-O executables,
    /// shared libraries and relocatable objects get their container facts; any other regular file
    /// is recorded as unsupported; a path that is not a readable regular file is an error. With --code, the
    /// direct call sites of capability imports are recorded too.
    Inspect(BinaryArgs),
}

#[derive(Debug, Args)]
struct BinaryArgs {
    /// The files. Symlinks anywhere in a path, the last component included, are resolved first;
    /// the file is then opened without following any symlink (one swapped in afterwards is an
    /// error), and is never executed or loaded.
    #[arg(value_name = "PATH", required = true)]
    paths: Vec<PathBuf>,
    /// Also analyze code: the direct call sites of capability imports (connect, dlopen, getenv,
    /// …), with their arguments and functions, and a binary.code check per input. x86-64 and
    /// AArch64 ELF64 little-endian and 64-bit little-endian Mach-O arm64/x86-64;
    /// the file is never run or loaded.
    #[arg(long)]
    code: bool,
    /// A policy file (TOML) [default: the built-in policy]. Its binary_audit applies, and its
    /// binary_code_audit with --code.
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// A read budget: binary_bytes, binary_parse_bytes, binary_imports, binary_scan_bytes, or
    /// dependency_contexts, dependency_candidates, dependency_search_paths, or
    /// binary_code_bytes, which needs --code (e.g. binary_bytes=1073741824).
    #[arg(long = "budget", value_name = "KEY=VALUE")]
    budgets: Vec<String>,
    /// The instant that policy expiry is judged at: now, or RFC 3339 UTC.
    #[arg(long, value_name = "now|RFC3339", default_value = "now")]
    policy_time: String,
    /// The document written.
    #[arg(long, value_enum, default_value = "session")]
    format: BinaryFormat,
    /// Write the document here instead of stdout (none of the inputs, the --policy file
    /// included, which are never replaced; another existing file is replaced, or refused on a
    /// file system that cannot exchange files).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Exit with 3 when the verdict reaches this level.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
    /// Exit with 4 when the result is incomplete (and 3 does not apply), e.g. an unsupported
    /// input.
    #[arg(long)]
    fail_on_incomplete: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BinaryFormat {
    /// The session (canonical JSON).
    Session,
    /// The session as Markdown.
    Md,
}

#[derive(Debug, Args)]
struct OllamaArgs {
    /// static reads files only; observe also reads the allowed /proc entries.
    #[arg(long, value_enum, default_value = "static")]
    mode: ModeArg,
    /// Read allowlisted initial environment values of selected runtime processes. Requires
    /// --mode observe. Initial environment is not the process's current getenv() state.
    #[arg(long)]
    observe_env: bool,

    /// The model store [default: $OLLAMA_MODELS, else ~/.ollama/models].
    #[arg(long, value_name = "DIR")]
    models_dir: Option<PathBuf>,
    /// An Ollama installation prefix: bin/ollama and lib/ollama/ are compared with the official
    /// release manifests embedded in SIGIL [default: not inspected].
    #[arg(long, value_name = "DIR")]
    install_dir: Option<PathBuf>,
    /// A systemd service unit: the installation its ExecStart= names is inspected as with
    /// --install-dir [default: not read].
    #[arg(long, value_name = "FILE", conflicts_with = "install_dir")]
    service_unit: Option<PathBuf>,
    /// Analyze direct capability-import calls in supported x86-64 and AArch64 ELF and Mach-O files.
    #[arg(long)]
    code: bool,
    /// Inventory only the model with this display name (e.g. llama3.2:latest).
    #[arg(long, value_name = "NAME")]
    model: Option<String>,
    /// A policy file (TOML) [default: the built-in policy].
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// A read budget, by the name the session records (e.g. files_discovered=4096).
    #[arg(long = "budget", value_name = "KEY=VALUE")]
    budgets: Vec<String>,
    /// The instant that policy expiry is judged at: now, or RFC 3339 UTC.
    #[arg(long, value_name = "now|RFC3339", default_value = "now")]
    policy_time: String,
    /// The document written.
    #[arg(long, value_enum, default_value = "session")]
    format: DocFormat,
    /// Write the document here instead of stdout (outside the models and install directories,
    /// and not the --policy file, which is never replaced).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Exit with 3 when the verdict reaches this level.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
    /// Exit with 4 when the result is incomplete (and 3 does not apply).
    #[arg(long)]
    fail_on_incomplete: bool,
    /// An active feature, off by default. api-probe sends one GET /api/version to --api-addr.
    #[arg(long, value_enum, value_name = "FEATURE")]
    active: Vec<ActiveArg>,
    /// The API probe's target: an IP address or localhost, with an optional :PORT (an IPv6
    /// address with a port in brackets); names are not resolved [default: 127.0.0.1:11434].
    #[arg(long, value_name = "ADDR", requires = "active")]
    api_addr: Option<String>,
    /// Allow --api-addr to name a non-loopback address.
    #[arg(long, requires = "active")]
    allow_remote: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ActiveArg {
    /// One GET /api/version to --api-addr, bounded in time and size.
    ApiProbe,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Static,
    Observe,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DocFormat {
    /// The session (canonical JSON).
    Session,
    /// The session as Markdown.
    Md,
    /// The AI-BOM v2 (JSON): a projection of the session, which it names by SHA-256.
    Aibom,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    Warn,
    Fail,
}

#[derive(Debug, Subcommand)]
enum SessionCommand {
    /// Render a saved session.
    Render(RenderArgs),
    /// Check that a saved session is what its policy gives: it names the policy, and evaluating
    /// it again gives the same decisions, policy violations, open questions, and outcome. The
    /// analysis and the policy time are the session's: this checks what the policy makes of
    /// them, not them (inspect the files again for that).
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// The session (JSON).
    session: PathBuf,
    /// The policy the session was evaluated with (default: the built-in policy).
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RenderArgs {
    /// The session (JSON).
    session: PathBuf,
    #[arg(long, value_enum, default_value = "md")]
    format: RenderFormat,
    /// Write here instead of stdout (not the session, which is never replaced; another existing
    /// file is replaced, or refused on a file system that cannot exchange files).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RenderFormat {
    /// Markdown.
    Md,
    /// The AI-BOM v2 (JSON): a projection of the session, which it names by SHA-256.
    Aibom,
}

#[derive(Debug, Args)]
struct CompareArgs {
    /// The earlier session (JSON).
    #[arg(long, value_name = "FILE")]
    baseline: PathBuf,
    /// The later session (JSON).
    #[arg(long, value_name = "FILE")]
    current: PathBuf,
    /// A policy file (TOML) whose [compare] section judges the changes [default: the built-in
    /// policy].
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// The document written.
    #[arg(long, value_enum, default_value = "json")]
    format: CompareFormat,
    /// Write here instead of stdout (none of the inputs, which are never replaced; another
    /// existing file is replaced, or refused on a file system that cannot exchange files).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Exit with 3 when the diff's verdict reaches this level.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
    /// Exit with 4 when the diff is incomplete (an input is, or an item not comparable counts as
    /// a gap) and 3 does not apply.
    #[arg(long)]
    fail_on_incomplete: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompareFormat {
    /// The diff (sigil-diff/1, canonical JSON).
    Json,
    /// The diff as Markdown.
    Md,
}

#[derive(Debug, Args)]
struct ExplainArgs {
    /// The session (JSON).
    session: PathBuf,
    #[command(flatten)]
    question: Question,
    /// text for a terminal, md for a review ticket.
    #[arg(long, value_enum, default_value = "text")]
    format: TextFormat,
    /// Write here instead of stdout (not the session, which is never replaced; another existing
    /// file is replaced, or refused on a file system that cannot exchange files).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct Question {
    /// Explain this finding or open question: its rule, decision, evidence, and remediation.
    #[arg(long, value_name = "ID")]
    finding: Option<String>,
    /// Explain the verdict and completeness.
    #[arg(long)]
    verdict: bool,
    /// Explain the coverage of every check.
    #[arg(long)]
    coverage: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TextFormat {
    Text,
    Md,
}

/// Why a command did not complete.
enum Failure {
    /// Exit 2.
    Usage(String),
    /// Exit 1.
    Run(String),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Inspect {
            target: InspectTarget::Ollama(args),
        } => inspect_ollama(&args),
        Command::Binary {
            command: BinaryCommand::Inspect(args),
        } => inspect_binary(&args),
        Command::Session {
            command: SessionCommand::Render(args),
        } => render(&args).map(|()| 0),
        Command::Session {
            command: SessionCommand::Verify(args),
        } => verify_session(&args).map(|()| 0),
        Command::Explain(args) => explain_session(&args).map(|()| 0),
        Command::Compare(args) => compare_sessions(&args),
        Command::Rules => rules().map(|()| 0),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(Failure::Usage(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
        Err(Failure::Run(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

// --- inspect ollama ---------------------------------------------------------------------------

/// `--out` is kept out of the models dir, `--install-dir`, and with `--service-unit` the
/// installation and the unit's directory, by path and by the `dev:ino` the unit's reads saw
/// (PR-4d-1). It is not the `--policy` file either (#143 review P2-1).
fn ollama_out(
    out: &Path,
    models_dir: &Path,
    install_dir: Option<&Path>,
    unit: Option<&UnitFacts>,
    policy: Option<&Path>,
) -> Result<out::Target, Failure> {
    let mut roots = vec![(models_dir, "models")];
    if let Some(dir) = install_dir {
        roots.push((dir, "install"));
    }
    if let Some(u) = unit {
        roots.push((u.prefix.as_path(), "install"));
        roots.push((u.dir.as_path(), "service-unit"));
    }
    let files: Vec<NotOut> = policy.map(NotOut::policy).into_iter().collect();
    let mut target = check_out(out, &roots, &files)?;
    if let Some(u) = unit {
        for (id, name) in [(u.prefix_id, "install"), (u.dir_id, "service-unit")] {
            target
                .exclude(id, name)
                .map_err(|e| Failure::Usage(format!("--out {}: {}", shown_path(out), shown(&e))))?;
        }
    }
    Ok(target)
}

fn inspect_ollama(args: &OllamaArgs) -> Result<u8, Failure> {
    conclude(
        ollama_concluded(args)?,
        args.out.as_deref(),
        args.fail_on,
        args.fail_on_incomplete,
    )
}

/// `inspect ollama` up to the write (#143 review P2-1): the store (and in observe mode the
/// runtime) read into a session, `--out` kept out of the scan roots and off the `--policy` file,
/// and the document with the policy file's inode as read protected (none without `--policy`).
fn ollama_concluded(args: &OllamaArgs) -> Result<Concluded, Failure> {
    let started_at = now()?;
    let mode = match args.mode {
        ModeArg::Static => Mode::Static,
        ModeArg::Observe => Mode::Observe,
    };
    if args.observe_env && mode != Mode::Observe {
        return Err(Failure::Usage(
            "--observe-env requires --mode observe".to_string(),
        ));
    }
    if args.code && args.install_dir.is_none() && args.service_unit.is_none() {
        return Err(Failure::Usage(
            "--code requires --install-dir or --service-unit".to_string(),
        ));
    }
    let policy_time = policy_time(&args.policy_time, &started_at)?;
    let models_dir = args.models_dir.clone().unwrap_or_else(default_models_dir);
    let probing = args.active.contains(&ActiveArg::ApiProbe);
    let probe_target = if probing {
        Some(api_target(args.api_addr.as_deref(), args.allow_remote)?)
    } else {
        None
    };
    let given = budgets(
        &args.budgets,
        mode,
        args.observe_env,
        probing,
        args.install_dir.is_some() || args.service_unit.is_some(),
        args.service_unit.is_some(),
        args.code,
    )?;
    // PR-4d-1: the unit is read first. It names the installation, and `--out` is kept out of
    // that and the unit's directory by the `dev:ino` the reads saw as well as by path. The
    // exclusion does not depend on the path lookup: a directory renamed after the read cannot
    // let the write in. The engine then requires the walk's root to be that prefix.
    let unit = match &args.service_unit {
        Some(path) => Some(Box::new(
            service_unit::collect(path, given.service_unit).map_err(Failure::Run)?,
        )),
        None => None,
    };
    let target = match &args.out {
        Some(out) => Some(ollama_out(
            out,
            &models_dir,
            args.install_dir.as_deref(),
            unit.as_deref(),
            args.policy.as_deref(),
        )?),
        None => None,
    };
    let (policy, policy_read) = load_policy_as_read(args.policy.as_deref())?;

    let store = StoreRequest {
        deps_budgets: given.deps,
        models_dir,
        model_filter: args.model.clone(),
        budgets: given.fs,
        manifest_limit: given.manifest_limit,
        install: match (&args.install_dir, unit) {
            (Some(dir), _) => Some(InstallRequest {
                source: InstallSource::Dir(dir.clone()),
                budgets: given.install,
            }),
            (None, Some(unit)) => Some(InstallRequest {
                source: InstallSource::ServiceUnit(unit),
                budgets: given.install,
            }),
            (None, None) => None,
        },
    };
    let tool = tool_info();
    let proc_root = Path::new("/proc");
    let observation = host::meta(mode, proc_root, started_at);
    let active = match probe_target {
        Some(target) => probe(
            target,
            ProbeOptions {
                allow_remote: args.allow_remote,
                ..given.probe
            },
        )?,
        None => ActiveInput::default(),
    };
    let assembled = match mode {
        Mode::Static => store_session(&store, &active, &policy, tool, observation, policy_time),
        Mode::Observe => observe_session(
            &ObserveRequest {
                observe_env: args.observe_env,
                store,
                proc_root: proc_root.to_path_buf(),
                proc_budgets: given.proc,
            },
            &active,
            &policy,
            tool,
            observation,
            policy_time,
        ),
    };
    let session = assembled.map_err(|e| match e {
        InspectError::Input(message) => Failure::Run(message),
        other => Failure::Run(shown(&other.to_string())),
    })?;
    // `--out` is kept out of the scan roots, so only the policy file as read is protected.
    concluded(
        session,
        args.format,
        target,
        policy_read.into_iter().collect(),
    )
}

/// `--policy-time`: `now` (the start of the run) or an RFC 3339 UTC instant.
fn policy_time(given: &str, started_at: &Timestamp) -> Result<Timestamp, Failure> {
    match given {
        "now" => Ok(started_at.clone()),
        given => Timestamp::new(given)
            .map_err(|e| Failure::Usage(format!("--policy-time: {}", shown(&e.to_string())))),
    }
}

/// This build. `build.rs` sets the revision.
fn tool_info() -> ToolInfo {
    let rev = env!("SIGIL_GIT_REV");
    ToolInfo {
        name: "sigil".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        git_rev: (!rev.is_empty()).then(|| rev.to_string()),
    }
}

/// An inspection ready to write (#142): the session with its finish time, its document with the
/// inodes the write must not replace, and the hash of a session written only as its AI-BOM (for
/// the summary).
struct Concluded {
    session: Session,
    output: Output,
    unsaved: Option<Sha256Hex>,
}

/// The end of an inspection up to the write: the finish time, and the document (`aibom` gives
/// the session's hash for the summary). `protected`: inodes the write must not replace (the
/// inputs).
fn concluded(
    mut session: Session,
    format: DocFormat,
    target: Option<out::Target>,
    protected: Vec<(u64, u64)>,
) -> Result<Concluded, Failure> {
    let finished = now()?;
    if finished > session.observation.started_at {
        session.observation.finished_at = finished;
    }
    let mut unsaved = None;
    let document = match format {
        DocFormat::Session => canonical_json(&session)?,
        DocFormat::Md => render_session(&session),
        DocFormat::Aibom => {
            let (json, sha256) = aibom_json(&session)?;
            unsaved = Some(sha256);
            json
        }
    };
    Ok(Concluded {
        session,
        output: Output {
            document,
            target,
            protected,
        },
        unsaved,
    })
}

/// The end of an inspection: its [`Concluded`] document written, the summary, and the exit code
/// (3 for `--fail-on`, else 4 for `--fail-on-incomplete`).
fn conclude(
    c: Concluded,
    out: Option<&Path>,
    fail_on: Option<FailOn>,
    fail_on_incomplete: bool,
) -> Result<u8, Failure> {
    c.output.write()?;
    summary(&c.session, out, c.unsaved.as_ref());
    let incomplete = matches!(
        c.session.outcome.completeness,
        Completeness::Incomplete { .. }
    );
    Ok(exit_code(
        c.session.outcome.verdict,
        incomplete,
        fail_on,
        fail_on_incomplete,
    ))
}

/// The exit code of a judged result (a session's or a comparison's): 3 when the verdict reaches
/// `--fail-on`, else 4 when it is incomplete and `--fail-on-incomplete` was given, else 0.
fn exit_code(
    verdict: Verdict,
    incomplete: bool,
    fail_on: Option<FailOn>,
    fail_on_incomplete: bool,
) -> u8 {
    let failed = match fail_on {
        Some(FailOn::Warn) => verdict >= Verdict::Warn,
        Some(FailOn::Fail) => verdict == Verdict::Fail,
        None => false,
    };
    if failed {
        3
    } else if fail_on_incomplete && incomplete {
        4
    } else {
        0
    }
}

// --- binary inspect ---------------------------------------------------------------------------

fn inspect_binary(args: &BinaryArgs) -> Result<u8, Failure> {
    conclude(
        binary_concluded(args)?,
        args.out.as_deref(),
        args.fail_on,
        args.fail_on_incomplete,
    )
}

/// `binary inspect` up to the write (#142): the inputs read into a session, `--out` checked
/// against them before the read and as read, and the document with the inputs' inodes as read
/// protected, then the `--policy` file's (#143 review P2-1).
fn binary_concluded(args: &BinaryArgs) -> Result<Concluded, Failure> {
    let started_at = now()?;
    let policy_time = policy_time(&args.policy_time, &started_at)?;
    let (budgets, deps_budgets) = binary_budgets(&args.budgets, args.code)?;
    let target = match &args.out {
        Some(out) => Some(check_binary_out(out, &args.paths, args.policy.as_deref())?),
        None => None,
    };
    let (policy, policy_read) = load_policy_as_read(args.policy.as_deref())?;
    let observation = host::meta(Mode::Static, Path::new("/proc"), started_at);
    let session = binary_session(
        &BinaryRequest {
            deps_budgets,
            paths: args.paths.clone(),
            budgets,
        },
        &policy,
        tool_info(),
        observation,
        policy_time,
    )
    .map_err(|e| match e {
        // Already escaped for a terminal line, the path cut and the reason whole.
        InspectError::Input(message) => Failure::Run(message),
        other => Failure::Run(shown(&other.to_string())),
    })?;
    // The read resolved the inputs again, so `--out` is checked against them as read, and the
    // write puts back any of their inodes it displaces.
    if let (Some(t), Some(out)) = (&target, &args.out) {
        check_out_against_inputs(t.path(), out, &session)?;
    }
    // The inputs, then the policy file, as they were read.
    let mut protected = protected_inodes(&session);
    protected.extend(policy_read);
    let format = match args.format {
        BinaryFormat::Session => DocFormat::Session,
        BinaryFormat::Md => DocFormat::Md,
    };
    concluded(session, format, target, protected)
}

/// The budgets of `binary inspect`, by the names the session records. With `code` (`--code`),
/// the code budgets, whose `binary_code_bytes` is the only one `--budget` sets (PR-5a-2 spec
/// §2): the aggregate limits keep their defaults, which the session does not record.
fn binary_budgets(given: &[String], code: bool) -> Result<(NamedBudgets, DepsBudgets), Failure> {
    let mut b = NamedBudgets::default();
    let mut deps = DepsBudgets::default();
    let mut code_budgets = code.then(CodeBudgets::default);
    for entry in given {
        let usage = |why: &str| Failure::Usage(format!("--budget {}: {why}", shown(entry)));
        let Some((key, value)) = entry.split_once('=') else {
            return Err(usage("expected KEY=VALUE"));
        };
        let value: u64 = value
            .parse()
            .map_err(|_| usage("the value is not a whole number"))?;
        match key {
            BINARY_BYTES => b.bytes = value,
            "binary_parse_bytes" => b.binary.parse_bytes = value,
            "binary_imports" => b.binary.imports = value,
            BINARY_SCAN_BYTES => b.binary.scan_bytes = value,
            CONTEXTS => deps.contexts = value,
            CANDIDATES => deps.candidates = value,
            SEARCH_PATHS => deps.search_paths = value,
            BINARY_CODE_BYTES => match code_budgets.as_mut() {
                Some(c) => c.bytes = value,
                None => return Err(usage("needs --code")),
            },
            _ => return Err(usage("unknown budget; known for binary inspect: binary_bytes, binary_parse_bytes, binary_imports, binary_scan_bytes, dependency_contexts, dependency_candidates, dependency_search_paths, and with --code binary_code_bytes")),
        }
    }
    b.binary.code = code_budgets;
    Ok((b, deps))
}

/// `--out` of `binary inspect` (spec §3, D4). It must not be an input: each input is a scan root
/// that is a file, compared after resolution. It must not be a hard link of one either, compared
/// by `dev:ino`. Nor the `--policy` file, likewise (#143 review P2-1). The write itself never
/// opens an existing file (`out::Target`), but refusing says what went wrong. The output is
/// pinned with no directory roots: the inputs are files.
fn check_binary_out(
    out: &Path,
    inputs: &[PathBuf],
    policy: Option<&Path>,
) -> Result<out::Target, Failure> {
    let mut files: Vec<NotOut> = inputs
        .iter()
        .map(|path| NotOut::input(path, "SIGIL never writes a scan root"))
        .collect();
    files.extend(policy.map(NotOut::policy));
    check_out_not_files(out, &files)
}

/// `--out` that is none of `inputs`, after resolution or as a hard link (`dev:ino`); `never`
/// says why. Pinned with no directory roots: the inputs are files.
fn check_out_not_inputs(
    out: &Path,
    inputs: &[PathBuf],
    never: &str,
) -> Result<out::Target, Failure> {
    let files: Vec<NotOut> = inputs
        .iter()
        .map(|path| NotOut::input(path, never))
        .collect();
    check_out_not_files(out, &files)
}

/// A file a run reads, which `--out` must not be: its path, what it is to the run (`input`,
/// `policy file`), and why SIGIL never writes it.
struct NotOut<'a> {
    path: &'a Path,
    what: &'a str,
    never: &'a str,
}

impl<'a> NotOut<'a> {
    /// An input; `never` says why it is never written.
    fn input(path: &'a Path, never: &'a str) -> Self {
        NotOut {
            path,
            what: "input",
            never,
        }
    }

    /// The `--policy` file (#143 review P2-1).
    fn policy(path: &'a Path) -> Self {
        NotOut {
            path,
            what: "policy file",
            never: "SIGIL never writes a policy it reads",
        }
    }
}

/// `--out` that is none of `files` ([`out_is_none_of`]), pinned with no directory roots: the
/// files are files.
fn check_out_not_files(out: &Path, files: &[NotOut]) -> Result<out::Target, Failure> {
    let target =
        resolved(out).map_err(|e| Failure::Usage(format!("--out {}: {e}", shown_path(out))))?;
    out_is_none_of(out, &target, files)?;
    pin(out, &target, vec![])
}

/// `--out`, resolved to `target`, is none of `files`: not one after resolution (a symlink to one
/// included), and not a hard link of one (`dev:ino`). Refused with a usage error that names the
/// file.
fn out_is_none_of(out: &Path, target: &Path, files: &[NotOut]) -> Result<(), Failure> {
    use std::os::unix::fs::MetadataExt;
    // Nothing to compare (`inspect ollama` without `--policy`): no lookup at `--out` either.
    if files.is_empty() {
        return Ok(());
    }
    let existing = existing_inode(out, target)?;
    for file in files {
        // A file that cannot be resolved is the command's own error (exit 1), later.
        let Ok(canonical) = fs::canonicalize(file.path) else {
            continue;
        };
        if target == canonical {
            return Err(Failure::Usage(format!(
                "--out {} is the {} {}; {}",
                shown_path(out),
                file.what,
                shown_path(file.path),
                file.never
            )));
        }
        if let (Some(e), Ok(m)) = (existing, fs::metadata(&canonical)) {
            if e == (m.dev(), m.ino()) {
                return Err(Failure::Usage(format!(
                    "--out {} is a hard link of the {} {}; {}",
                    shown_path(out),
                    file.what,
                    shown_path(file.path),
                    file.never
                )));
            }
        }
    }
    Ok(())
}

/// The `dev:ino` of the file at `target`, `None` when there is none. Any other error is reported:
/// the comparison it feeds must not be skipped silently.
fn existing_inode(out: &Path, target: &Path) -> Result<Option<(u64, u64)>, Failure> {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(target) {
        Ok(m) => Ok(Some((m.dev(), m.ino()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Failure::Run(format!(
            "--out {} cannot be checked: {e}",
            shown_path(out)
        ))),
    }
}

/// `--out` against the files the inspection actually read: not one of them by recorded path, and
/// not a hard link of one by `dev:ino`. An input that resolved elsewhere at the read than at
/// [`check_binary_out`] (a symlink swapped meanwhile) is caught here, before anything is written.
fn check_out_against_inputs(target: &Path, out: &Path, s: &Session) -> Result<(), Failure> {
    use std::os::unix::ffi::OsStrExt;
    let existing = existing_inode(out, target)?;
    for i in s.instances.iter().filter(|i| is_binary_root(&i.root)) {
        if i.path.as_bytes() == target.as_os_str().as_bytes()
            || existing == Some((i.stat.dev, i.stat.ino))
        {
            return Err(Failure::Usage(format!(
                "--out {} is the input {}, as it was read; SIGIL never writes a scan root",
                shown_path(out),
                i.path.terminal_line()
            )));
        }
    }
    Ok(())
}

/// The `dev:ino` of every input, read or over budget: the write puts back any of them it
/// displaces (spec §3.1).
fn protected_inodes(s: &Session) -> Vec<(u64, u64)> {
    s.instances
        .iter()
        .filter(|i| is_binary_root(&i.root))
        .map(|i| (i.stat.dev, i.stat.ino))
        .collect()
}

/// `$OLLAMA_MODELS`, else `$HOME/.ollama/models`, as Ollama itself.
fn default_models_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("OLLAMA_MODELS") {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".ollama/models")
}

/// The default port of the Ollama API.
const API_PORT: u16 = 11434;

/// The API probe's target from `--api-addr` (default `127.0.0.1:11434`). Only a literal address
/// or `localhost` (127.0.0.1) is accepted: nothing is resolved. A non-loopback target needs
/// `--allow-remote`.
fn api_target(given: Option<&str>, allow_remote: bool) -> Result<SocketAddr, Failure> {
    let target = match given {
        Some(text) => parse_api_addr(text)
            .map_err(|why| Failure::Usage(format!("--api-addr {}: {why}", shown(text))))?,
        None => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), API_PORT),
    };
    if !allow_remote && !is_loopback(target.ip()) {
        return Err(Failure::Usage(format!(
            "--api-addr {target} is not a loopback address; the API probe stays on this host \
             unless --allow-remote is given"
        )));
    }
    Ok(target)
}

/// `IP`, `IP:PORT`, `[IPv6]`, `[IPv6]:PORT`, `localhost`, or `localhost:PORT`.
fn parse_api_addr(text: &str) -> Result<SocketAddr, String> {
    if text.contains("://") {
        return Err(
            "a URL scheme is not accepted (the probe speaks plain HTTP to IP[:PORT])".into(),
        );
    }
    if text.contains('/') {
        return Err("a path is not accepted; give IP[:PORT]".into());
    }
    if text.contains('%') {
        return Err("an IPv6 zone ID is not accepted".into());
    }
    let (ip, port): (IpAddr, Option<&str>) = if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or("an IPv6 address in brackets needs a closing `]`")?;
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| format!("{host} in brackets is not an IPv6 address"))?;
        let port = match after {
            "" => None,
            after => Some(
                after
                    .strip_prefix(':')
                    .ok_or("expected `:PORT` after `]`")?,
            ),
        };
        (ip.into(), port)
    } else {
        // A bare IPv6 address has more than one colon and no port.
        let (host, port) = match text.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            _ => (text, None),
        };
        let ip = if host == "localhost" {
            Ipv4Addr::LOCALHOST.into()
        } else {
            host.parse().map_err(|_| {
                format!("{host} is not an IP address (names are not resolved: give an IP address or localhost)")
            })?
        };
        (ip, port)
    };
    if ip.is_unspecified() {
        return Err("an unspecified address (0.0.0.0, ::) is not a target".into());
    }
    let port = match port {
        None => API_PORT,
        Some("") => return Err("the port is empty".into()),
        Some(p) if !p.bytes().all(|b| b.is_ascii_digit()) => {
            return Err(format!("the port {p} is not a number"))
        }
        Some(p) => p
            .parse()
            .map_err(|_| format!("the port {p} is out of range"))?,
    };
    if port == 0 {
        return Err("port 0 is not a target".into());
    }
    Ok(SocketAddr::new(ip, port))
}

/// Runs the API probe and records it for the engine. The target was checked by `api_target`, so
/// a probe that is not attempted indicates a bug.
fn probe(target: SocketAddr, options: ProbeOptions) -> Result<ActiveInput, Failure> {
    let at = now()?;
    let probe = probe_version(target, &options, at)
        .map_err(|e| Failure::Run(format!("the API probe was not attempted: {e}")))?;
    let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    Ok(ActiveInput {
        features: vec![ActiveFeature::ApiProbe {
            address: probe.address.clone(),
            port: probe.port,
            allow_remote: options.allow_remote,
        }],
        probes: vec![probe],
        budgets: BTreeMap::from([
            (
                "api_connect_ms".to_string(),
                millis(options.connect_timeout),
            ),
            ("api_io_ms".to_string(), millis(options.io_deadline)),
            ("api_response_bytes".to_string(), options.max_response),
        ]),
    })
}

/// The largest value a probe budget accepts (`sigil-probe`'s maximums, in the budget's unit).
fn probe_maximum(key: &str) -> u64 {
    let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    match key {
        "api_connect_ms" => millis(MAX_CONNECT_TIMEOUT),
        "api_io_ms" => millis(MAX_IO_DEADLINE),
        _ => MAX_RESPONSE,
    }
}

/// The budgets of one run.
struct Budgets {
    deps: DepsBudgets,
    fs: FsBudgets,
    manifest_limit: u64,
    proc: ProcBudgets,
    probe: ProbeOptions,
    install: InstallBudgets,
    service_unit: u64,
}

/// The budgets, by the names the session records in `request.budgets`.
fn budgets(
    given: &[String],
    mode: Mode,
    observe_env: bool,
    probing: bool,
    install: bool,
    unit: bool,
    code: bool,
) -> Result<Budgets, Failure> {
    let mut fs_budgets = FsBudgets::default();
    let mut manifest_limit = DEFAULT_MANIFEST_LIMIT;
    let mut proc_budgets = ProcBudgets::default();
    let mut probe_options = ProbeOptions::default();
    let mut install_budgets = InstallBudgets::default();
    install_budgets.binary.code = code.then(CodeBudgets::default);
    let mut service_unit = DEFAULT_UNIT_BYTES;
    let mut deps = DepsBudgets::default();
    for entry in given {
        let usage = |why: &str| Failure::Usage(format!("--budget {}: {why}", shown(entry)));
        let Some((key, value)) = entry.split_once('=') else {
            return Err(usage("expected KEY=VALUE"));
        };
        let value: u64 = value
            .parse()
            .map_err(|_| usage("the value is not a whole number"))?;
        let small = |v: u64| u32::try_from(v).map_err(|_| usage("the value is too large"));
        match key {
            "files_discovered" => fs_budgets.max_files = value,
            "entries_listed" => fs_budgets.max_entries = value,
            "directory_entries" => fs_budgets.max_dir_entries = value,
            "walk_depth" => fs_budgets.max_depth = small(value)?,
            "link_hops" => fs_budgets.max_link_hops = small(value)?,
            "manifest_bytes" => manifest_limit = value,
            "processes_listed" | "fds_per_process" | "tcp_table_bytes" | "proc_maps_bytes"
                | "proc_maps_total_bytes" | "proc_maps_entries" | "proc_status_bytes" | "process_values"
                | "proc_environ_bytes" | "proc_environ_total_bytes" if mode == Mode::Static => {
                    return Err(usage("this budget applies to --mode observe only"));
                }
            "proc_environ_bytes" | "proc_environ_total_bytes" if !observe_env => {
                return Err(usage("this budget requires --observe-env"));
            }
            "processes_listed" => proc_budgets.max_processes = value,
            "fds_per_process" => proc_budgets.max_fds = value,
            "tcp_table_bytes" => proc_budgets.max_table_bytes = value,
            "proc_maps_bytes" => proc_budgets.max_maps_bytes = value,
            "proc_maps_total_bytes" => proc_budgets.max_maps_total_bytes = value,
            "proc_maps_entries" => proc_budgets.max_maps_entries = value,
            "proc_status_bytes" => proc_budgets.max_status_bytes = value,
            "process_values" => proc_budgets.max_process_values = value,
            "proc_environ_bytes" => proc_budgets.max_environ_bytes = value,
            "proc_environ_total_bytes" => proc_budgets.max_environ_total_bytes = value,
            "api_connect_ms" | "api_io_ms" | "api_response_bytes" if !probing => {
                return Err(usage("this budget applies to --active api-probe only"));
            }
            "api_connect_ms" | "api_io_ms" | "api_response_bytes" if value == 0 => return Err(usage("the value must be greater than 0")),
            "api_connect_ms" | "api_io_ms" | "api_response_bytes" if value > probe_maximum(key) => return Err(usage(&format!("the value must be at most {}", probe_maximum(key)))),
            "api_connect_ms" => probe_options.connect_timeout = Duration::from_millis(value),
            "api_io_ms" => probe_options.io_deadline = Duration::from_millis(value),
            "api_response_bytes" => probe_options.max_response = value,
            "install_files_discovered" | "install_entries_listed" | "install_bytes" | CONTEXTS | CANDIDATES | SEARCH_PATHS if !install => {
                return Err(usage("this budget applies to --install-dir or --service-unit only"));
            }
            "install_files_discovered" => install_budgets.files = value,
            "install_entries_listed" => install_budgets.entries = value,
            "install_bytes" => install_budgets.bytes = value,
            CONTEXTS => deps.contexts = value,
            CANDIDATES => deps.candidates = value,
            SEARCH_PATHS => deps.search_paths = value,
            "binary_parse_bytes" | "binary_imports" | BINARY_SCAN_BYTES if !install => return Err(usage("this budget applies to --install-dir or --service-unit only")),
            "binary_parse_bytes" => install_budgets.binary.parse_bytes = value,
            "binary_imports" => install_budgets.binary.imports = value,
            BINARY_SCAN_BYTES => install_budgets.binary.scan_bytes = value,
            BINARY_CODE_BYTES => match install_budgets.binary.code.as_mut() {
                Some(b) => b.bytes = value,
                None => return Err(usage("needs --code")),
            },
            SERVICE_UNIT_BYTES if !unit => return Err(usage("this budget applies to --service-unit only")),
            SERVICE_UNIT_BYTES => service_unit = value,
            "service_unit_values" => return Err(usage("this budget is fixed at 16384; it has no CLI override")),
            _ => return Err(usage("unknown budget; known: files_discovered, entries_listed, directory_entries, walk_depth, link_hops, manifest_bytes; observe: processes_listed, fds_per_process, tcp_table_bytes, proc_maps_bytes, proc_maps_total_bytes, proc_maps_entries, proc_status_bytes, process_values; with --observe-env: proc_environ_bytes, proc_environ_total_bytes; active api-probe: api_connect_ms, api_io_ms, api_response_bytes; install: install_files_discovered, install_entries_listed, install_bytes, binary_parse_bytes, binary_imports, binary_scan_bytes, dependency_contexts, dependency_candidates, dependency_search_paths; with --code: binary_code_bytes; unit: service_unit_bytes")),
        }
    }
    Ok(Budgets {
        fs: fs_budgets,
        manifest_limit,
        proc: proc_budgets,
        probe: probe_options,
        install: install_budgets,
        service_unit,
        deps,
    })
}

/// `--out` must not lie inside a scan root, given with its name (`models`, `install`) (C-5):
/// SIGIL never writes under a scan root. Nor may it be one of `files` ([`out_is_none_of`]).
/// Returns the output pinned ([`out::Target::pin`]): the document is written through its
/// directory's fd, which must stay out of the scan roots by `dev:ino`, so neither a symlink
/// swapped in at `--out` nor a directory renamed later redirects the write.
fn check_out(
    out: &Path,
    roots: &[(&Path, &str)],
    files: &[NotOut],
) -> Result<out::Target, Failure> {
    use std::os::unix::fs::MetadataExt;
    let target =
        resolved(out).map_err(|e| Failure::Usage(format!("--out {}: {e}", shown_path(out))))?;
    let mut ids = vec![];
    for (dir, name) in roots {
        let root = resolved(dir).map_err(|e| {
            Failure::Usage(format!("the {name} directory {}: {e}", shown_path(dir)))
        })?;
        if target.starts_with(&root) {
            return Err(Failure::Usage(format!(
                "--out {} is inside the {name} directory {}; SIGIL never writes under a scan root",
                shown_path(&target),
                shown_path(&root)
            )));
        }
        if let Ok(m) = fs::metadata(&root) {
            ids.push((m.dev(), m.ino()));
        }
    }
    out_is_none_of(out, &target, files)?;
    pin(out, &target, ids)
}

fn pin(out: &Path, target: &Path, roots: Vec<(u64, u64)>) -> Result<out::Target, Failure> {
    out::Target::pin(target, roots)
        .map_err(|e| Failure::Usage(format!("--out {}: {}", shown_path(out), shown(&e))))
}

/// Where `path` leads once its missing directories are created: its longest existing prefix
/// resolved through symlinks, then the rest applied lexically, `..` included. The rest does not
/// exist yet and is created as plain directories, so `new/..` is the directory `new` was created
/// in. A part of the rest that exists as a symlink (one that does not resolve) is refused: where
/// it would lead cannot be checked.
fn resolved(path: &Path) -> Result<PathBuf, String> {
    use std::path::Component;
    let absolute = std::path::absolute(path).map_err(|e| e.to_string())?;
    let parts: Vec<Component> = absolute.components().collect();
    for existing in (1..=parts.len()).rev() {
        let prefix: PathBuf = parts[..existing].iter().collect();
        let Ok(mut real) = fs::canonicalize(&prefix) else {
            continue;
        };
        for part in &parts[existing..] {
            match part {
                Component::ParentDir => {
                    real.pop();
                }
                Component::CurDir => {}
                other => {
                    real.push(other.as_os_str());
                    if fs::symlink_metadata(&real).is_ok() {
                        return Err(format!(
                            "{} exists but cannot be resolved (a symlink to nothing?)",
                            shown_path(&real)
                        ));
                    }
                }
            }
        }
        return Ok(real);
    }
    // The root always resolves; a path with no existing prefix is relative to nothing.
    Err("no part of the path exists".to_string())
}

fn load_policy(path: Option<&Path>) -> Result<Policy, Failure> {
    let Some(path) = path else {
        return Policy::builtin_default()
            .map_err(|e| Failure::Run(format!("the built-in policy: {e}")));
    };
    let text = fs::read_to_string(path).map_err(|e| policy_unreadable(path, &e))?;
    parse_policy(path, &text)
}

/// `--policy` as read, with its `dev:ino` for the write to protect ([`load_policy_with_identity`]),
/// or the built-in policy, with none.
fn load_policy_as_read(path: Option<&Path>) -> Result<(Policy, Option<(u64, u64)>), Failure> {
    match path {
        Some(path) => {
            let (policy, read) = load_policy_with_identity(path)?;
            Ok((policy, Some(read)))
        }
        None => Ok((load_policy(None)?, None)),
    }
}

/// A policy file a command that writes `--out` reads (`compare`, `binary inspect`, `inspect
/// ollama`), with the `dev:ino` of the file it was read from (`fstat` on the descriptor), as for
/// `compare`'s sessions: `--out` never replaces it, even one moved there after the read.
fn load_policy_with_identity(path: &Path) -> Result<(Policy, (u64, u64)), Failure> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let unreadable = |e: std::io::Error| policy_unreadable(path, &e);
    let mut file = fs::File::open(path).map_err(unreadable)?;
    let read = file
        .metadata()
        .map(|m| (m.dev(), m.ino()))
        .map_err(unreadable)?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(unreadable)?;
    Ok((parse_policy(path, &text)?, read))
}

/// The policy file at `path` could not be read.
fn policy_unreadable(path: &Path, e: &std::io::Error) -> Failure {
    Failure::Run(format!("--policy {} cannot be read: {e}", shown_path(path)))
}

/// `text`, the policy file at `path`, loaded.
fn parse_policy(path: &Path, text: &str) -> Result<Policy, Failure> {
    Policy::load(text).map_err(|e| {
        Failure::Run(format!(
            "--policy {} is invalid: {}",
            shown_path(path),
            shown(&e.to_string())
        ))
    })
}

/// The session as SIGIL writes it.
fn canonical_json(s: &Session) -> Result<String, Failure> {
    s.to_canonical_json()
        .map_err(|e| Failure::Run(format!("the session cannot be serialized: {e}")))
}

/// The SHA-256 of `s`'s canonical JSON: what an AI-BOM or a diff names a session by. A session
/// SIGIL saved hashes to its file.
fn session_sha256(s: &Session) -> Result<Sha256Hex, Failure> {
    let digest = Sha256::digest(canonical_json(s)?.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Sha256Hex::new(hex).map_err(|e| Failure::Run(format!("the session hash: {e}")))
}

/// The AI-BOM v2 of `s` (pretty JSON with a trailing newline), and the SHA-256 of the session's
/// canonical JSON that it carries. A session SIGIL saved hashes to its file.
fn aibom_json(s: &Session) -> Result<(String, Sha256Hex), Failure> {
    let sha256 = session_sha256(s)?;
    let bom = project(s, sha256.clone());
    let mut json = serde_json::to_string_pretty(&bom)
        .map_err(|e| Failure::Run(format!("the AI-BOM cannot be serialized: {e}")))?;
    json.push('\n');
    Ok((json, sha256))
}

/// The header and summary, to stderr (plan §4.8). `unsaved` is the hash of a session that was
/// written only as its AI-BOM.
fn summary(s: &Session, out: Option<&Path>, unsaved: Option<&Sha256Hex>) {
    let r = &s.request;
    let audit: Vec<&str> = r.audit.iter().map(|a| a.as_str()).collect();
    let mut header = format!(
        "SIGIL {}  mode={}  audit={}",
        s.tool.version,
        mode_name(r.mode),
        audit.join(",")
    );
    if !r.active.is_empty() {
        let active: Vec<&str> = r
            .active
            .iter()
            .map(|f| match f {
                ActiveFeature::ApiProbe { .. } => "api-probe",
            })
            .collect();
        header.push_str(&format!("  active={}", active.join(",")));
    }
    let mut lines = vec![header];
    // Binary roots in argument order (`binary-<n>` by number).
    let mut ordered: Vec<&ScanRoot> = r.roots.iter().collect();
    ordered.sort_by_key(|root| binary_root_index(&root.id));
    let roots: Vec<String> = ordered
        .iter()
        .map(|root| format!("{} ({})", root.path.terminal_line(), root.id))
        .collect();
    lines.push(format!("roots: {}", roots.join(", ")));
    for b in binary_inputs(s) {
        let path = b.instance.map_or(&b.root.path, |i| &i.path);
        let sha = b.artifact.map_or_else(
            || "not read".to_string(),
            |a| {
                let hex = a.id.as_str().trim_start_matches("sha256:");
                format!("sha256:{}…", &hex[..hex.len().min(12)])
            },
        );
        let state = entry_state(b.coverage);
        // The input's binary.identity state: whether its signature scan was done (PR-4c-2a).
        let identity = format!("  signature scan: {}", entry_state(b.identity));
        // With code analysis, the input's binary.code state follows (PR-5a-2).
        let code = if r.code {
            format!("  code: {}", entry_state(b.code))
        } else {
            String::new()
        };
        // The input's component claims (PR-4c-1), slice by slice.
        let labels: Vec<String> = b
            .artifact
            .map(|a| {
                a.slices
                    .iter()
                    .filter_map(|slice| component_labels(s, &slice.id))
                    .collect()
            })
            .unwrap_or_default();
        let component = if labels.is_empty() {
            String::new()
        } else {
            format!("  component: {}", shown(&labels.join(", ")))
        };
        lines.push(format!(
            "binary: {}  {}  {sha}  {state}{identity}{code}{component}",
            path.terminal_line(),
            artifact_type(b.artifact)
        ));
    }
    if r.code_analysis.is_some() {
        let check = if is_binary_inspection(r) {
            sigil_model::BINARY_CODE
        } else {
            sigil_model::ARTIFACTS_CODE
        };
        let coverage: std::collections::BTreeMap<_, _> = s
            .coverage
            .iter()
            .filter_map(|c| {
                if c.check.as_str() != check {
                    return None;
                }
                let sigil_model::Ref::Slice(slice) = &c.scope else {
                    return None;
                };
                Some((slice, c))
            })
            .collect();
        let capability_calls = sigil_model::capability_calls::CapabilityCalls::new(s);
        let mut slices: Vec<_> = s.artifacts.iter().flat_map(|a| &a.slices).collect();
        slices.sort_by(|a, b| a.id.cmp(&b.id));
        for slice in slices {
            lines.push(format!(
                "slice: {}  {}  code: {}",
                shown(slice.id.as_str()),
                slice.arch.name(),
                entry_state(coverage.get(&slice.id).copied())
            ));
            if capability_calls.marked_macho(&slice.id) {
                let features: std::collections::BTreeSet<_> = s
                    .hints
                    .iter()
                    .filter(|h| h.subject == slice.id && h.signal == sigil_model::Signal::Import)
                    .map(|h| h.feature.as_str())
                    .collect();
                let capabilities: Vec<_> = features
                    .into_iter()
                    .map(|feature| {
                        if !capability_calls.mapping_supported() {
                            return format!("{feature} (call eligibility unavailable: unrecognized capability table)");
                        }
                        let evidence = capability_calls.evidence(&slice.id, feature);
                        let unresolved = if evidence.unresolved.is_empty() {
                            String::new()
                        } else {
                            format!(", {} unresolved direct calls", evidence.unresolved.len())
                        };
                        format!(
                            "{feature} ({} admitted direct calls{unresolved})",
                            evidence.admitted.len()
                        )
                    })
                    .collect();
                if !capabilities.is_empty() {
                    lines.push(format!("  capabilities: {}", capabilities.join(", ")));
                }
            }
        }
    }
    lines.extend(release_line(s));
    for p in &s.probes {
        lines.push(format!(
            "api probe: {} → {}",
            shown(&target(&p.address, p.port)),
            probe_result(&p.result).terminal()
        ));
    }
    if !s.probes.is_empty() {
        lines.push(format!("note: {PROBE_SCOPE_NOTE}"));
    }
    let o = &s.outcome;
    lines.push(format!(
        "verdict: {:<15}confirmed: {} fail · {} warn · {} policy violations",
        verdict(o.verdict),
        o.confirmed_failures,
        o.confirmed_warnings,
        s.policy_violations.len()
    ));
    match &o.completeness {
        Completeness::Complete => {
            lines.push(format!("completeness: {}", completeness(&o.completeness)));
        }
        Completeness::Incomplete {
            missing_required,
            gaps,
        } => {
            lines.push(format!(
                "completeness: {}  {} required check(s) not closed, {} open question(s) counted as gaps",
                completeness(&o.completeness),
                missing_required.len(),
                gaps.len()
            ));
            for check in missing_required {
                let states: Vec<String> = s
                    .coverage
                    .iter()
                    // Only the entries that keep the check open: a binary inspection has one
                    // per input.
                    .filter(|c| c.check == *check && !c.state.can_close())
                    .map(|c| {
                        format!(
                            "{}: {}",
                            shown(&subject(&c.scope)),
                            coverage_state(&c.state).terminal()
                        )
                    })
                    .collect();
                let states = if states.is_empty() {
                    "no coverage entry".to_string()
                } else {
                    states.join("; ")
                };
                lines.push(format!("  missing  {}  {states}", shown(check.as_str())));
            }
            for gap in gaps {
                lines.push(format!("  gap      {}", shown(gap.as_str())));
            }
        }
    }
    for f in &s.findings {
        lines.push(format!(
            "  {:<8} {}",
            action(f.decision.action),
            shown(f.id.as_str())
        ));
    }
    if is_binary_inspection(r) && r.required_checks.is_empty() {
        // What made it empty: binary_audit, and with code analysis binary_code_audit too.
        let lists = if r.code {
            "binary_audit = [] and binary_code_audit = []"
        } else {
            "binary_audit = []"
        };
        lines.push(format!(
            "note: the policy requires no check of a binary inspection ({lists}): \
             the result is COMPLETE whatever the inputs"
        ));
    }
    if r.roots.iter().any(|root| root.id.as_str() == MODELS_ROOT) {
        lines.push(
            "note: model blob hashing is unbounded by default (its I/O grows with model size)"
                .to_string(),
        );
    }
    if let Some(sha256) = unsaved {
        lines.push(format!(
            "session sha256: {sha256} (not saved: write it with --format session to keep the evidence)"
        ));
    }
    if let Some(out) = out {
        lines.push(format!("wrote {}", shown_path(out)));
    }
    eprintln!("{}", lines.join("\n"));
}

/// A binary input's coverage entry on its summary line: `partial (<n> gaps)` for a partial one,
/// the state otherwise, or `no coverage entry`.
fn entry_state(c: Option<&Coverage>) -> String {
    match c.map(|c| &c.state) {
        // The same count as the Markdown `binary.code` line (`sigil_model::render::code`).
        Some(CoverageState::Partial { missing }) => {
            format!(
                "partial ({})",
                sigil_model::render::code::partial_gaps(missing.len())
            )
        }
        Some(state) => coverage_state(state).terminal(),
        None => "no coverage entry".to_string(),
    }
}

/// `release: …` for a session with an install root (PR-4a).
fn release_line(s: &Session) -> Option<String> {
    s.request
        .roots
        .iter()
        .find(|r| r.id.as_str() == INSTALL_ROOT)?;
    let state = |check: &str| {
        s.coverage
            .iter()
            .find(|c| c.check.as_str() == check)
            .map(|c| &c.state)
    };
    if matches!(
        state(ARTIFACTS_DISCOVERY),
        Some(CoverageState::Unavailable { .. })
    ) {
        return Some("release: install not found".to_string());
    }
    let Some(claim) = s
        .releases
        .iter()
        .find(|c| matches!(c.basis, ReleaseBasis::ReferenceMatches { .. }))
    else {
        let why = match state(ARTIFACTS_RELEASE) {
            Some(CoverageState::Partial { missing }) if missing.len() == 1 => "1 reason".into(),
            Some(CoverageState::Partial { missing }) => format!("{} reasons", missing.len()),
            Some(other) => coverage_state(other).terminal(),
            None => "no coverage entry".to_string(),
        };
        return Some(format!(
            "release: not established ({why}; sigil explain --coverage){}",
            open_release(s)
        ));
    };
    let tag = claim.candidates.first()?;
    let rows = || s.reference_matches.iter().filter(|r| r.release == *tag);
    let part = |kind: MemberKind, name: &str| {
        let present = rows()
            .filter(|r| r.instance.is_some() && r.result.matches())
            .filter(|r| match &r.result {
                MemberResult::File { .. } => kind == MemberKind::File,
                MemberResult::Symlink { .. } => kind == MemberKind::Symlink,
                MemberResult::Directory => kind == MemberKind::Directory,
                _ => false,
            })
            .count();
        let absent = rows()
            .filter(|r| r.result == MemberResult::Absent { kind })
            .count();
        format!("{present}/{} {name}", present + absent)
    };
    let counts = format!(
        "{}, {}, {}",
        part(MemberKind::File, "files"),
        part(MemberKind::Symlink, "symlinks"),
        part(MemberKind::Directory, "directories")
    );
    let candidates = shown(&claim.candidates.join(", "));
    Some(
        if matches!(state(ARTIFACTS_RELEASE), Some(CoverageState::Complete)) {
            format!("release: ollama {candidates} ({counts} reference-matched; nothing absent)")
        } else {
            format!("release: content matches {candidates} ({counts} present); incomplete")
        },
    )
}

/// `; consistent with <product> … by self-reported commit … (open)` for a session with an open
/// release claim (PR-4c-2c), each distinct value once; empty without one.
fn open_release(s: &Session) -> String {
    let Some((claim, commits)) = open_claim(s) else {
        return String::new();
    };
    let mut values: Vec<String> = vec![];
    for value in commits.iter().map(|c| c.value.terminal_line()) {
        if !values.contains(&value) {
            values.push(value);
        }
    }
    let noun = if values.len() == 1 {
        "commit"
    } else {
        "commits"
    };
    format!(
        "; consistent with {} {} by self-reported {noun} {} (open)",
        shown(claim.product.as_str()),
        shown(&claim.candidates.join(", ")),
        values.join(", ")
    )
}

// --- session render, explain, rules -----------------------------------------------------------

/// Re-verifies the reference rows and the release claims of a saved session that names the
/// embedded set: `validate` cannot re-derive them (PR-4a §3.3, PR-4c-2c). A session made with
/// another set (or another version of it) is noted on stderr; one that has the embedded set's
/// SHA-256 under another id is refused.
fn reverify(session: &Session, path: &Path) -> Result<(), Failure> {
    if !session
        .knowledge
        .iter()
        .any(|k| k.kind == KnowledgeKind::ReferenceManifest)
    {
        return Ok(());
    }
    let set = reference::official().map_err(|e| Failure::Run(format!("the embedded set: {e}")))?;
    let failure = |what: &str, errors: Vec<String>| {
        Failure::Run(format!(
            "{}: {what} the embedded reference set: {}",
            shown_path(path),
            first_five(&errors)
        ))
    };
    if !reference::names(session, set)
        .map_err(|e| failure("the session's reference knowledge disagrees with", vec![e]))?
    {
        eprintln!(
            "note: reference matches and release claims were made with another reference set and \
             are not re-verified"
        );
        return Ok(());
    }
    reference::verify_reference_matches(session, set)
        .map_err(|e| failure("the session's reference matches disagree with", e))?;
    // PR-4c-2c: the release claims are recomputed from the rows, the binary facts, and the set.
    reference::verify_release_claims(session, set)
        .map_err(|e| failure("the session's release claims disagree with", e))
}

/// `session verify` (#51, plan review P2-2): `validate` checks that a session agrees with
/// itself; this checks that it is what the policy gives, by evaluating it again
/// (`policy::verify`). The session is loaded and re-verified as for `session render`.
fn verify_session(args: &VerifyArgs) -> Result<(), Failure> {
    let checked = load_session(&args.session)?;
    let session = checked.as_session();
    reverify(session, &args.session)?;
    let policy = load_policy(args.policy.as_deref())?;
    sigil_engine::policy::verify_validated(&checked, &policy).map_err(|errors| {
        // A session another build made may differ by that build's data alone.
        let build = tool_info();
        let other = if session.tool == build {
            String::new()
        } else {
            format!(
                " (the session was made by SIGIL {}; this is {})",
                shown(&tool_version(&session.tool)),
                tool_version(&build)
            )
        };
        Failure::Run(format!(
            "{} is not what the policy {} gives: {}{other}",
            shown_path(&args.session),
            shown(&policy.name),
            first_five(&errors)
        ))
    })?;
    // The policy time is the session's own, as is the analysis: say which one was used.
    Output {
        document: format!(
            "verified: {} is what the policy {} ({}) gives at {}: {} + {}\n",
            shown_path(&args.session),
            shown(&policy.name),
            policy.sha256,
            session.outcome.policy_time,
            sigil_model::render::verdict(session.outcome.verdict),
            sigil_model::render::completeness(&session.outcome.completeness)
        ),
        target: None,
        protected: vec![],
    }
    .write()
}

/// The first five of `errors`, shown for a terminal and joined, then how many more there are.
fn first_five(errors: &[String]) -> String {
    let first: Vec<String> = errors.iter().take(5).map(|e| shown(e)).collect();
    match errors.len().saturating_sub(5) {
        0 => first.join("; "),
        n => format!("{} (and {n} more)", first.join("; ")),
    }
}

/// `--out` of a command that reads one saved session (`session render`, `explain`; #139): never
/// that session, by path, symlink or hard link (`dev:ino`), checked before it is read.
fn session_out(out: Option<&Path>, session: &Path) -> Result<Option<out::Target>, Failure> {
    out.map(|out| {
        check_out_not_inputs(
            out,
            &[session.to_path_buf()],
            "SIGIL never writes a session it reads",
        )
    })
    .transpose()
}

fn render(args: &RenderArgs) -> Result<(), Failure> {
    render_output(args)?.write()
}

/// `session render` up to the write (#142): the document, and the session's inode as it was
/// read, which the write must not replace.
fn render_output(args: &RenderArgs) -> Result<Output, Failure> {
    let target = session_out(args.out.as_deref(), &args.session)?;
    let (checked, read) = load_session_with_identity(&args.session)?;
    let session = checked.as_session();
    reverify(session, &args.session)?;
    let document = match args.format {
        RenderFormat::Md => render_session(session),
        RenderFormat::Aibom => aibom_json(session)?.0,
    };
    // The session as it was read, never a later lookup of its path: a session moved to `--out`
    // after the read is put back, not replaced (#139).
    Ok(Output {
        document,
        target,
        protected: vec![read],
    })
}

fn explain_session(args: &ExplainArgs) -> Result<(), Failure> {
    explain_output(args)?.write()
}

/// `explain` up to the write (#142): the text, and the session's inode as it was read.
fn explain_output(args: &ExplainArgs) -> Result<Output, Failure> {
    let target = session_out(args.out.as_deref(), &args.session)?;
    let (checked, read) = load_session_with_identity(&args.session)?;
    let session = checked.as_session();
    reverify(session, &args.session)?;
    let format = match args.format {
        TextFormat::Text => ExplainFormat::Text,
        TextFormat::Md => ExplainFormat::Markdown,
    };
    let q = &args.question;
    let mut text = if let Some(id) = &q.finding {
        explain::finding(session, id, format).map_err(|e| Failure::Run(e.to_string()))?
    } else if q.verdict {
        explain::verdict(session, format)
    } else {
        explain::coverage(session, format)
    };
    text.push('\n');
    // As in `render`: the session's inode as read is protected (#139).
    Ok(Output {
        document: text,
        target,
        protected: vec![read],
    })
}

fn rules() -> Result<(), Failure> {
    let mut text = String::new();
    for r in RULES {
        text.push_str(&format!(
            "{:<34} {:<5} {}\n",
            r.id,
            severity(r.default),
            r.summary
        ));
    }
    // #51: the keys a `[[capabilities.deny]]` entry may name, and the rule of its open questions.
    let keys = catalog::capabilities()
        .map_err(|m| Failure::Run(format!("the embedded capability table is invalid: {m}")))?;
    text.push_str("\nCapabilities a policy can deny ([[capabilities.deny]]):\n");
    for key in keys {
        text.push_str(&format!("  {key}\n"));
    }
    text.push_str(&format!(
        "Its open questions: {} ({})\n",
        sigil_model::CAPABILITY_RULE,
        catalog::CAPABILITY_SUMMARY
    ));
    // #16 (PR-16b): what a `[compare]` section can name, and what it gives without an entry, in
    // the policy file's own spelling.
    text.push_str(
        "\nChanges a compare policy can act on ([compare.changes]), with their default action:\n",
    );
    // The name column fits the longest kind, `OpenQuestionTreatmentChanged`.
    for kind in ChangeKind::ALL {
        let action = match kind.default_action() {
            CompareAction::Fail => "fail",
            CompareAction::Warn => "warn",
            CompareAction::Ignore => "ignore",
            CompareAction::Decided => "decided",
        };
        text.push_str(&format!("  {:<28} {action}\n", kind.name()));
    }
    text.push_str(
        "Causes of an item not comparable ([compare.not_comparable]), with their default \
         treatment:\n",
    );
    for cause in Cause::ALL {
        let treatment = match cause.default_treatment() {
            OqTreatment::CountAsGap => "count_as_gap",
            OqTreatment::Warn => "warn",
            OqTreatment::Fail => "fail",
            OqTreatment::Ignore => "ignore",
        };
        text.push_str(&format!("  {:<28} {treatment}\n", cause.name()));
    }
    Output {
        document: text,
        target: None,
        protected: vec![],
    }
    .write()
}

// --- compare ----------------------------------------------------------------------------------

/// `compare` (#16): the differences between two saved sessions, as `sigil-diff/1` JSON or its
/// Markdown, judged under the `[compare]` section of `--policy` (the built-in policy without
/// one, PR-16b). Each session is loaded and re-verified as for `session render`. `--out` is none
/// of the inputs (the two sessions and the policy file), by path or by `dev:ino`, and the write
/// never replaces one. A one-line summary goes to stderr. The exit code is 3 when the diff's
/// verdict reaches `--fail-on`, else 4 when it is incomplete and `--fail-on-incomplete` was
/// given, else 0.
fn compare_sessions(args: &CompareArgs) -> Result<u8, Failure> {
    let (output, diff) = compare_output(args)?;
    output.write()?;
    let evaluation = &diff.evaluation;
    let incomplete = matches!(
        evaluation.completeness(),
        DiffCompleteness::Incomplete { .. }
    );
    eprintln!(
        "compare: {} {}, {} not comparable: {} + {} under {} (sha256:{}) (baseline sha256:{}, \
         current sha256:{})",
        diff.changes.len(),
        if diff.changes.len() == 1 {
            "change"
        } else {
            "changes"
        },
        diff.not_comparable.len(),
        verdict(evaluation.verdict()),
        if incomplete { "INCOMPLETE" } else { "COMPLETE" },
        shown(&evaluation.policy().id),
        evaluation.policy().sha256,
        diff.baseline.sha256,
        diff.current.sha256
    );
    Ok(exit_code(
        evaluation.verdict(),
        incomplete,
        args.fail_on,
        args.fail_on_incomplete,
    ))
}

/// `compare` up to the write (#142): the diff, its document, and the inodes of the inputs as
/// they were read (the two sessions and the policy file), which the write must not replace.
fn compare_output(args: &CompareArgs) -> Result<(Output, sigil_model::diff::Diff), Failure> {
    let mut inputs = vec![args.baseline.clone(), args.current.clone()];
    inputs.extend(args.policy.clone());
    let target = match &args.out {
        Some(out) => Some(check_out_not_inputs(
            out,
            &inputs,
            "SIGIL never writes an input of a comparison",
        )?),
        None => None,
    };
    let (policy, policy_read) = load_policy_as_read(args.policy.as_deref())?;
    let (baseline, baseline_read) = load_session_with_identity(&args.baseline)?;
    reverify(baseline.as_session(), &args.baseline)?;
    let (current, current_read) = load_session_with_identity(&args.current)?;
    reverify(current.as_session(), &args.current)?;
    let diff = sigil_model::diff::compare(
        &baseline,
        session_sha256(baseline.as_session())?,
        &current,
        session_sha256(current.as_session())?,
        tool_info(),
        &policy.compare,
    );
    let document = match args.format {
        CompareFormat::Json => diff
            .to_canonical_json()
            .map_err(|e| Failure::Run(format!("the diff cannot be serialized: {e}")))?,
        CompareFormat::Md => sigil_model::diff::markdown(&diff),
    };
    // The files as they were read, never a later lookup of their paths: an input moved to
    // `--out` after it was read is still protected (PR #136 review P2-1).
    let mut protected = vec![baseline_read, current_read];
    protected.extend(policy_read);
    Ok((
        Output {
            document,
            target,
            protected,
        },
        diff,
    ))
}

/// A saved session: JSON, schema `sigil-session/1`, and valid.
fn load_session(path: &Path) -> Result<ValidatedSession, Failure> {
    load_session_with_identity(path).map(|(session, _)| session)
}

/// [`load_session`], with the `dev:ino` of the file the session was read from: `fstat` on the
/// descriptor it was read through, never a later lookup of `path`, so a file moved or replaced
/// after the read keeps the identity it was read with (PR #136 review P2-1).
fn load_session_with_identity(path: &Path) -> Result<(ValidatedSession, (u64, u64)), Failure> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let name = shown_path(path);
    let unreadable = |e: std::io::Error| Failure::Run(format!("{name} cannot be read: {e}"));
    let mut file = fs::File::open(path).map_err(unreadable)?;
    let read = file
        .metadata()
        .map(|m| (m.dev(), m.ino()))
        .map_err(unreadable)?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(unreadable)?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| Failure::Run(format!("{name} is not valid JSON: {e}")))?;
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some("sigil-session/1") => {}
        Some(other) => {
            return Err(Failure::Run(format!(
                "{name} has schema {}; this SIGIL reads sigil-session/1",
                shown(other)
            )))
        }
        None => {
            return Err(Failure::Run(format!(
                "{name} is not a SIGIL session (no \"schema\": \"sigil-session/1\"); \
                 an AI-BOM v1 report of SIGIL 0.1 cannot be read by this version"
            )))
        }
    }
    let session: Session = serde_json::from_value(value).map_err(|e| {
        Failure::Run(format!(
            "{name} is not a valid session: {}",
            shown(&e.to_string())
        ))
    })?;
    let session = ValidatedSession::new(session).map_err(|errors| {
        let first: Vec<String> = errors
            .iter()
            .take(5)
            .map(|e| shown(&e.to_string()))
            .collect();
        Failure::Run(format!(
            "{name} is not a valid session ({} errors): {}",
            errors.len(),
            first.join("; ")
        ))
    })?;
    Ok((session, read))
}

// --- output -----------------------------------------------------------------------------------

/// A document ready to write (#142): where (`None`: stdout), and the inodes the write must not
/// replace (the inputs, as they were read). Every command writes its document through one, and
/// [`Output::write`] is the only write: what a command built is what it writes. A command that
/// reads files builds one, then writes it; a test can move an input onto `--out` in between.
struct Output {
    document: String,
    target: Option<out::Target>,
    protected: Vec<(u64, u64)>,
}

impl Output {
    /// Writes the document to its target, pinned by the command's `--out` check, or to stdout. An existing file there is replaced, never written through, and a file whose
    /// `dev:ino` is in `protected` is not replaced ([`out::Target::write`]).
    fn write(&self) -> Result<(), Failure> {
        match &self.target {
            Some(target) => target
                .write(self.document.as_bytes(), &self.protected)
                .map_err(|e| {
                    Failure::Run(format!(
                        "--out {} cannot be written: {}",
                        shown_path(target.path()),
                        shown(&e)
                    ))
                }),
            None => {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(self.document.as_bytes())
                    .and_then(|()| stdout.flush())
                    .map_err(|e| Failure::Run(format!("stdout: {e}")))
            }
        }
    }
}

/// Text for a terminal line: control and bidirectional characters escaped.
fn shown(text: &str) -> String {
    UntrustedText::new(text).terminal_line()
}

fn shown_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    UntrustedText::from_bytes(path.as_os_str().as_bytes()).terminal_line()
}

/// The current instant, RFC 3339 UTC to the second.
fn now() -> Result<Timestamp, Failure> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Run("the system clock is before 1970".to_string()))?
        .as_secs();
    let days = i64::try_from(secs / 86_400)
        .map_err(|_| Failure::Run("the system clock is out of range".to_string()))?;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    Timestamp::new(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    ))
    .map_err(|e| Failure::Run(format!("the system clock: {e}")))
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::{civil_from_days, parse_api_addr};

    /// A tree `inst/bin/ollama`, `units/ollama.service` (its `ExecStart=` names the installation
    /// by its canonical path), and `models/`, with the unit read.
    fn unit_tree() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        sigil_engine::collect::service_unit::UnitFacts,
    ) {
        use sigil_engine::collect::service_unit::{collect, DEFAULT_UNIT_BYTES};
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        std::fs::create_dir_all(p.join("inst/bin")).unwrap();
        std::fs::write(p.join("inst/bin/ollama"), b"binary").unwrap();
        std::fs::create_dir(p.join("units")).unwrap();
        std::fs::create_dir(p.join("models")).unwrap();
        let exe = p.join("inst/bin/ollama");
        std::fs::write(
            p.join("units/ollama.service"),
            format!("[Service]\nExecStart={} serve\n", exe.display()),
        )
        .unwrap();
        let facts = collect(&p.join("units/ollama.service"), DEFAULT_UNIT_BYTES).unwrap();
        (d, p, facts)
    }

    /// PR-4d-1 review: `--out` in a directory that was the installation, or the unit's
    /// directory, when the unit was read, and is somewhere else by now. `check_out`'s path
    /// lookup finds another directory at the old path, so only the `dev:ino` the reads saw
    /// refuses it. Nothing is created there.
    #[test]
    fn out_is_kept_out_of_the_unit_s_reads_by_dev_ino() {
        for (renamed, name) in [("inst", "install"), ("units", "service-unit")] {
            let (_d, p, facts) = unit_tree();
            let moved = p.join(format!("{renamed}.moved"));
            std::fs::rename(p.join(renamed), &moved).unwrap();
            std::fs::create_dir(p.join(renamed)).unwrap();
            let before = std::fs::read_dir(&moved).unwrap().count();
            let out = moved.join("r.md");
            let refused = super::ollama_out(&out, &p.join("models"), None, Some(&facts), None);
            let Err(super::Failure::Usage(message)) = refused else {
                panic!("{name}: --out in the moved directory was not refused");
            };
            assert!(
                message.contains(&format!("the {name} directory as it was read")),
                "{name}: {message}"
            );
            assert!(!out.exists(), "{name}");
            assert_eq!(std::fs::read_dir(&moved).unwrap().count(), before, "{name}");
        }
    }

    /// Plan review P1: an input that resolves to `--out` at the read, after `check_binary_out`
    /// passed (a symlink swapped in between), is caught against the inputs as read, and the
    /// write puts its inode back.
    #[test]
    fn out_is_checked_against_the_inputs_as_read() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let report = p.join("report.json");
        std::fs::write(&report, b"report").unwrap();
        // The state after the swap: the input argument leads to --out.
        symlink(&report, p.join("input.so")).unwrap();
        let at = sigil_model::Timestamp::new("2026-10-12T00:00:00Z").unwrap();
        let s = sigil_engine::inspect::binary_session(
            &sigil_engine::inspect::BinaryRequest {
                deps_budgets: Default::default(),
                paths: vec![p.join("input.so")],
                budgets: Default::default(),
            },
            &sigil_engine::policy::Policy::builtin_default().unwrap(),
            super::tool_info(),
            sigil_engine::observe::host::meta(
                sigil_model::Mode::Static,
                std::path::Path::new("/proc"),
                at.clone(),
            ),
            at,
        )
        .unwrap();
        assert!(matches!(
            super::check_out_against_inputs(&report, &report, &s),
            Err(super::Failure::Usage(_))
        ));
        let m = std::fs::metadata(&report).unwrap();
        assert_eq!(super::protected_inodes(&s), [(m.dev(), m.ino())]);
        let target = super::out::Target::pin(&report, vec![]).unwrap();
        assert!(target.write(b"doc", &super::protected_inodes(&s)).is_err());
        assert_eq!(std::fs::read(&report).unwrap(), b"report");
        // An output elsewhere passes.
        let other = p.join("other.json");
        assert!(super::check_out_against_inputs(&other, &other, &s).is_ok());
        // Review of Part B: each half of the check alone. A hard link of the input, by inode:
        let hard = p.join("hard.json");
        std::fs::hard_link(&report, &hard).unwrap();
        assert!(super::check_out_against_inputs(&hard, &hard, &s).is_err());
        // The input's path, now a new file (another inode), by path:
        std::fs::remove_file(&report).unwrap();
        std::fs::write(&report, b"new").unwrap();
        assert!(super::check_out_against_inputs(&report, &report, &s).is_err());
    }

    /// PR #136 review P2-1: an input of `compare` moved to `--out` after it was read, and after
    /// `--out` was checked against the inputs. A lookup of the input's path finds nothing now, so
    /// only the `dev:ino` the read saw keeps the write from replacing it.
    #[test]
    fn compare_protects_an_input_moved_to_out_after_it_was_read() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/examples/session-v1/01-complete-pass.json"
        );
        let (a, b, out) = (p.join("a.json"), p.join("b.json"), p.join("diff.json"));
        std::fs::copy(example, &a).unwrap();
        std::fs::copy(example, &b).unwrap();
        let bytes = std::fs::read(&a).unwrap();
        let Ok(target) = super::check_out_not_inputs(&out, &[a.clone(), b.clone()], "never") else {
            panic!("--out names neither input when it is checked");
        };
        let (Ok((_, a_read)), Ok((_, b_read))) = (
            super::load_session_with_identity(&a),
            super::load_session_with_identity(&b),
        ) else {
            panic!("both inputs load");
        };
        let m = std::fs::metadata(&a).unwrap();
        assert_eq!(a_read, (m.dev(), m.ino()));
        // Moved after the read: the baseline is at --out, and its path names nothing.
        std::fs::rename(&a, &out).unwrap();
        assert!(std::fs::metadata(&a).is_err());
        assert!(target.write(b"doc", &[a_read, b_read]).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), bytes);
        let mut names: Vec<_> = std::fs::read_dir(&p)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["b.json", "diff.json"], "no temporary file left");
    }

    /// `sigil <args>`, parsed by the command line itself (#142): a test of a command's output
    /// goes through that command's own arguments.
    fn command(args: &[&str]) -> super::Command {
        use clap::Parser;
        match super::Cli::try_parse_from(std::iter::once("sigil").chain(args.iter().copied())) {
            Ok(cli) => cli.command,
            Err(e) => panic!("{e}"),
        }
    }

    /// The value of a step that succeeded; its message otherwise (`Failure` has no `Debug`).
    fn ok<T>(result: Result<T, super::Failure>) -> T {
        match result {
            Ok(value) => value,
            Err(super::Failure::Usage(m) | super::Failure::Run(m)) => panic!("{m}"),
        }
    }

    /// The `dev:ino` of the file at `path`.
    fn inode(path: &std::path::Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).unwrap();
        (m.dev(), m.ino())
    }

    /// `path` as an argument (the temporary directories are UTF-8).
    fn arg(path: &std::path::Path) -> &str {
        path.to_str().unwrap()
    }

    /// `side` (`baseline` or `current`) of diff example 05, copied to `dir`: a saved session that
    /// loads and re-verifies, which the CLI tests compare.
    fn saved(dir: &std::path::Path, side: &str) -> std::path::PathBuf {
        let example = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/examples/diff-v1/05-loopback-to-wildcard")
            .join(format!("{side}.json"));
        let path = dir.join(format!("{side}.json"));
        std::fs::copy(example, &path).unwrap();
        path
    }

    /// A `--policy` file in `dir`: a copy of the text the built-in policy loads.
    fn policy_file(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("policy.toml");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../sigil-engine/policies/default.toml"
            ),
            &path,
        )
        .unwrap();
        path
    }

    /// #142: `input`, which a command read to build `built`, moved onto `--out` (`out`) after the
    /// read, as another process could. The write is refused as meeting an input, and `out` keeps
    /// the input's bytes: it was put back, not replaced.
    fn put_back_when_moved_onto_out(
        built: &super::Output,
        input: &std::path::Path,
        out: &std::path::Path,
    ) {
        let bytes = std::fs::read(input).unwrap();
        std::fs::rename(input, out).unwrap();
        match built.write() {
            Ok(()) => panic!("the write replaced {}", input.display()),
            Err(super::Failure::Usage(m)) => panic!("{m}"),
            Err(super::Failure::Run(m)) => {
                let why = m
                    .split_once(" cannot be written: ")
                    .map_or("", |(_, why)| why);
                assert!(super::out::refused_as_an_input(why), "{m}");
            }
        }
        assert_eq!(std::fs::read(out).unwrap(), bytes);
    }

    /// #142: `session render` protects the session as it read it: moved onto `--out` after the
    /// read, the session is put back, not replaced.
    #[test]
    fn render_protects_the_session_it_read() {
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let (session, out) = (saved(&p, "baseline"), p.join("report.md"));
        let super::Command::Session {
            command: super::SessionCommand::Render(args),
        } = command(&["session", "render", arg(&session), "--out", arg(&out)])
        else {
            panic!("not `session render`");
        };
        let built = ok(super::render_output(&args));
        assert_eq!(built.protected, [inode(&session)]);
        put_back_when_moved_onto_out(&built, &session, &out);
    }

    /// #142: as `session render`, `explain`.
    #[test]
    fn explain_protects_the_session_it_read() {
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let (session, out) = (saved(&p, "baseline"), p.join("verdict.txt"));
        let super::Command::Explain(args) =
            command(&["explain", arg(&session), "--verdict", "--out", arg(&out)])
        else {
            panic!("not `explain`");
        };
        let built = ok(super::explain_output(&args));
        assert_eq!(built.protected, [inode(&session)]);
        put_back_when_moved_onto_out(&built, &session, &out);
    }

    /// #142: `compare` protects each input as it read it (the two sessions and the policy file):
    /// one moved onto `--out` after the read is put back, not replaced.
    #[test]
    fn compare_protects_its_inputs_as_it_read_them() {
        for moved in ["baseline", "current", "policy"] {
            let d = tempfile::TempDir::new().unwrap();
            let p = std::fs::canonicalize(d.path()).unwrap();
            let (baseline, current) = (saved(&p, "baseline"), saved(&p, "current"));
            let policy = policy_file(&p);
            let out = p.join("diff.json");
            let super::Command::Compare(args) = command(&[
                "compare",
                "--baseline",
                arg(&baseline),
                "--current",
                arg(&current),
                "--policy",
                arg(&policy),
                "--out",
                arg(&out),
            ]) else {
                panic!("not `compare`");
            };
            let (built, _) = ok(super::compare_output(&args));
            assert_eq!(
                built.protected,
                [inode(&baseline), inode(&current), inode(&policy)],
                "{moved}"
            );
            let input = match moved {
                "baseline" => &baseline,
                "current" => &current,
                _ => &policy,
            };
            put_back_when_moved_onto_out(&built, input, &out);
        }
    }

    /// #142: `binary inspect` protects each input as it read it, not only the first: the second
    /// of two, moved onto `--out` after the read, is put back, not replaced. Any regular file is
    /// an input (recorded as unsupported).
    #[test]
    fn binary_inspect_protects_its_inputs_as_it_read_them() {
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let (first, second) = (p.join("first.bin"), p.join("second.bin"));
        let out = p.join("report.json");
        std::fs::write(&first, b"not a binary").unwrap();
        std::fs::write(&second, b"not a binary either").unwrap();
        let super::Command::Binary {
            command: super::BinaryCommand::Inspect(args),
        } = command(&[
            "binary",
            "inspect",
            arg(&first),
            arg(&second),
            "--out",
            arg(&out),
        ])
        else {
            panic!("not `binary inspect`");
        };
        let built = ok(super::binary_concluded(&args));
        // In the order the session records them: `binary-1`, then `binary-2`.
        assert_eq!(built.output.protected, [inode(&first), inode(&second)]);
        put_back_when_moved_onto_out(&built.output, &second, &out);
    }

    /// #143 review P2-1: `binary inspect` protects the `--policy` file as it read it, after the
    /// inputs: moved onto `--out` after the read, the policy is put back, not replaced.
    #[test]
    fn binary_inspect_protects_the_policy_it_read() {
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let (input, policy, out) = (p.join("input.bin"), policy_file(&p), p.join("report.json"));
        std::fs::write(&input, b"not a binary").unwrap();
        let super::Command::Binary {
            command: super::BinaryCommand::Inspect(args),
        } = command(&[
            "binary",
            "inspect",
            arg(&input),
            "--policy",
            arg(&policy),
            "--out",
            arg(&out),
        ])
        else {
            panic!("not `binary inspect`");
        };
        let built = ok(super::binary_concluded(&args));
        assert_eq!(built.output.protected, [inode(&input), inode(&policy)]);
        put_back_when_moved_onto_out(&built.output, &policy, &out);
    }

    /// #143 review P2-1: `inspect ollama` protects the `--policy` file as it read it: moved onto
    /// `--out` after the read, the policy is put back, not replaced. Without `--policy` it
    /// protects nothing: its `--out` is kept out of the scan roots. An empty model store is enough
    /// for a session.
    #[test]
    fn inspect_protects_the_policy_it_read() {
        let d = tempfile::TempDir::new().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let models = p.join("models");
        std::fs::create_dir(&models).unwrap();
        let (policy, out) = (policy_file(&p), p.join("report.json"));
        let inspect = |policy: Option<&std::path::Path>| {
            let mut args = vec!["inspect", "ollama", "--mode", "static"];
            args.extend(["--models-dir", arg(&models), "--out", arg(&out)]);
            if let Some(policy) = policy {
                args.extend(["--policy", arg(policy)]);
            }
            let super::Command::Inspect {
                target: super::InspectTarget::Ollama(args),
            } = command(&args)
            else {
                panic!("not `inspect ollama`");
            };
            ok(super::ollama_concluded(&args))
        };
        assert_eq!(inspect(None).output.protected, []);
        let built = inspect(Some(&policy));
        assert_eq!(built.output.protected, [inode(&policy)]);
        put_back_when_moved_onto_out(&built.output, &policy, &out);
    }

    #[test]
    fn api_addresses_are_literal() {
        for (given, expected) in [
            ("127.0.0.1", "127.0.0.1:11434"),
            ("127.0.0.1:8080", "127.0.0.1:8080"),
            ("localhost", "127.0.0.1:11434"),
            ("localhost:8080", "127.0.0.1:8080"),
            ("::1", "[::1]:11434"),
            ("[::1]", "[::1]:11434"),
            ("[::1]:8080", "[::1]:8080"),
            ("::ffff:127.0.0.1", "[::ffff:127.0.0.1]:11434"),
            ("10.0.0.5:11434", "10.0.0.5:11434"),
        ] {
            assert_eq!(
                parse_api_addr(given).map(|a| a.to_string()),
                Ok(expected.to_string()),
                "{given}"
            );
        }
    }

    #[test]
    fn api_addresses_that_are_not_targets_are_refused() {
        for (given, why) in [
            ("http://127.0.0.1:11434", "scheme"),
            ("https://127.0.0.1", "scheme"),
            ("127.0.0.1/api", "path"),
            ("[fe80::1%eth0]:11434", "zone"),
            ("example.com", "not an IP address"),
            ("localhost.localdomain", "not an IP address"),
            ("[localhost]", "not an IPv6 address"),
            ("[127.0.0.1]", "not an IPv6 address"),
            ("[::1", "closing"),
            ("[::1]8080", "`:PORT`"),
            ("0.0.0.0", "unspecified"),
            ("[::]:11434", "unspecified"),
            ("127.0.0.1:0", "port 0"),
            ("127.0.0.1:", "empty"),
            ("127.0.0.1:+80", "not a number"),
            ("127.0.0.1:65536", "out of range"),
            ("", "not an IP address"),
        ] {
            match parse_api_addr(given) {
                Ok(a) => panic!("{given} gave {a}"),
                Err(e) => assert!(e.contains(why), "{given}: {e}"),
            }
        }
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_734), (2026, 10, 8));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    /// Golden example 12: one placement matching v0.30.6, a claim for it.
    fn example_12() -> sigil_model::Session {
        serde_json::from_str(include_str!(
            "../../../schemas/examples/session-v1/12-conflicting-identity.json"
        ))
        .unwrap()
    }

    fn set_release(s: &mut sigil_model::Session, state: sigil_model::CoverageState) {
        s.coverage
            .retain(|c| c.check.as_str() != sigil_model::ARTIFACTS_RELEASE);
        s.coverage.push(sigil_model::Coverage {
            check: sigil_model::CheckId::new(sigil_model::ARTIFACTS_RELEASE).unwrap(),
            scope: sigil_model::Ref::Audit,
            state,
            budget: None,
        });
    }

    #[test]
    fn the_release_line_names_the_claim_and_its_counts() {
        use sigil_model::{CoverageState, MemberKind, MemberResult};
        let mut s = example_12();
        set_release(&mut s, CoverageState::Complete);
        assert_eq!(
            super::release_line(&s).unwrap(),
            "release: ollama v0.30.6 (1/1 files, 0/0 symlinks, 0/0 directories reference-matched; \
             nothing absent)"
        );
        let mut absent = s.reference_matches[0].clone();
        absent.member = "bin/ollama".to_string();
        absent.instance = None;
        absent.result = MemberResult::Absent {
            kind: MemberKind::File,
        };
        s.reference_matches.push(absent);
        set_release(
            &mut s,
            CoverageState::Partial {
                missing: vec!["v0.30.6: 1 files absent".to_string()],
            },
        );
        assert_eq!(
            super::release_line(&s).unwrap(),
            "release: content matches v0.30.6 (1/2 files, 0/0 symlinks, 0/0 directories \
             present); incomplete"
        );
        s.releases.clear();
        assert_eq!(
            super::release_line(&s).unwrap(),
            "release: not established (1 reason; sigil explain --coverage)"
        );
        s.request.roots.clear();
        assert_eq!(super::release_line(&s), None);
    }

    #[test]
    fn the_release_line_names_an_open_claim_and_its_commits() {
        use sigil_model::{ReleaseBasis, UntrustedText};
        // Example 17 (PR-4c-2c).
        let mut s: sigil_model::Session = serde_json::from_str(include_str!(
            "../../../schemas/examples/session-v1/17-open-release.json"
        ))
        .unwrap();
        let line = |s: &sigil_model::Session| super::release_line(s).unwrap();
        assert_eq!(
            line(&s),
            "release: not established (1 reason; sigil explain --coverage); consistent with \
             ollama v0.30.5, v0.30.6, v0.30.7 by self-reported commit 6f3a9f3de (open)"
        );
        let ReleaseBasis::SelfReportedCommit { commits } = &mut s.releases[0].basis else {
            panic!("example 17's claim is open");
        };
        // A value reported twice is shown once; another value, and a control character in it, are
        // shown escaped.
        let mut other = commits[0].clone();
        other.field = "ggml_commit".to_string();
        commits.push(other.clone());
        assert_eq!(
            line(&s),
            "release: not established (1 reason; sigil explain --coverage); consistent with \
             ollama v0.30.5, v0.30.6, v0.30.7 by self-reported commit 6f3a9f3de (open)"
        );
        let ReleaseBasis::SelfReportedCommit { commits } = &mut s.releases[0].basis else {
            panic!("example 17's claim is open");
        };
        other.value = UntrustedText::new("6f3a9f3\u{1b}");
        commits.push(other);
        assert_eq!(
            line(&s),
            "release: not established (1 reason; sigil explain --coverage); consistent with \
             ollama v0.30.5, v0.30.6, v0.30.7 by self-reported commits 6f3a9f3de, 6f3a9f3\\u{001B} \
             (open)"
        );
        // The product is the claim's own.
        s.releases[0].product = sigil_model::ComponentKey::new("llama.cpp").unwrap();
        assert!(
            line(&s).contains("; consistent with llama.cpp v0.30.5, v0.30.6, v0.30.7 by "),
            "{}",
            line(&s)
        );
    }

    #[test]
    fn the_exit_code_prefers_fail_on_over_fail_on_incomplete() {
        use super::{exit_code, FailOn};
        use sigil_model::Verdict;
        assert_eq!(exit_code(Verdict::Fail, true, Some(FailOn::Fail), true), 3);
        assert_eq!(exit_code(Verdict::Warn, true, Some(FailOn::Fail), true), 4);
        assert_eq!(
            exit_code(Verdict::Warn, false, Some(FailOn::Warn), false),
            3
        );
        assert_eq!(exit_code(Verdict::Pass, true, Some(FailOn::Warn), false), 0);
        assert_eq!(exit_code(Verdict::Fail, true, None, false), 0);
        assert_eq!(exit_code(Verdict::Pass, true, None, true), 4);
    }
}
