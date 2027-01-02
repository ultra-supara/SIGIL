//! Renderers of a session (plan §4.3, §4.10). Pure: no I/O, so they also run in the browser
//! viewer. Every value they show goes through the [`UntrustedText`] escape API.

pub mod aibom;
pub mod code;
mod deps_values;
pub mod html;
pub mod markdown;
pub(crate) mod md;

use crate::coverage::{AbsenceBasis, CoverageState, SkipReason, Unavailability};
use crate::evidence::{Loc, NotObservable, Ref, UnknownReason};
use crate::finding::{Action, Completeness, FindingKind, OqTreatment, Severity, Verdict};
use crate::hint::Signal;
use crate::identity::IdentityStatus;
use crate::probe::{target, ActiveFeature, ProbePhase, ProbeResult};
use crate::session::{Mode, ToolInfo};
use crate::text::UntrustedText;

/// A value to show, made of SIGIL's own text and input-derived text. Each output escapes every
/// piece: SIGIL's text too, since it carries IDs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shown(Vec<Piece>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Own(String),
    Input(UntrustedText),
}

impl Shown {
    /// SIGIL's own text.
    pub fn own(text: impl Into<String>) -> Shown {
        Shown(vec![Piece::Own(text.into())])
    }

    /// Input-derived text.
    pub fn input(text: &UntrustedText) -> Shown {
        Shown(vec![Piece::Input(text.clone())])
    }

    /// Appends SIGIL's own text.
    pub fn and(mut self, text: impl Into<String>) -> Shown {
        self.0.push(Piece::Own(text.into()));
        self
    }

    /// Appends input-derived text.
    pub fn and_input(mut self, text: &UntrustedText) -> Shown {
        self.0.push(Piece::Input(text.clone()));
        self
    }

    /// Appends another value.
    pub fn and_shown(mut self, other: Shown) -> Shown {
        self.0.extend(other.0);
        self
    }

    /// Escaped for inline Markdown ([`UntrustedText::markdown_inline`]).
    pub fn markdown(&self) -> String {
        self.0
            .iter()
            .map(|p| match p {
                Piece::Own(text) => UntrustedText::new(text.as_str()).markdown_inline(),
                Piece::Input(text) => text.markdown_inline(),
            })
            .collect()
    }

    /// Escaped for a terminal line ([`UntrustedText::terminal_line`]).
    pub fn terminal(&self) -> String {
        self.0
            .iter()
            .map(|p| match p {
                Piece::Own(text) => UntrustedText::new(text.as_str()).terminal_line(),
                Piece::Input(text) => text.terminal_line(),
            })
            .collect()
    }
}

/// The version of a SIGIL build, with its source revision when it is known.
pub fn tool_version(tool: &ToolInfo) -> String {
    match &tool.git_rev {
        Some(rev) => format!("{} ({rev})", tool.version),
        None => tool.version.clone(),
    }
}

/// What a finding, open question, policy violation, or coverage entry is about.
pub fn subject(r: &Ref) -> String {
    match r {
        Ref::Audit => "the audit".to_string(),
        Ref::Root(id) => id.to_string(),
        Ref::Artifact(id) => id.to_string(),
        Ref::Slice(id) => id.to_string(),
        Ref::Instance(id) => id.to_string(),
        Ref::Component { slice, component } => format!("{component} in {slice}"),
        Ref::Role(role) => format!("role {role}"),
        Ref::SearchPath { role, search_path } => format!("{search_path} of role {role}"),
        Ref::Process(p) => format!("process {} (start {})", p.pid, p.start_ticks),
        Ref::Model(id) => id.to_string(),
        Ref::Listener(id) => id.to_string(),
        Ref::Probe(id) => id.to_string(),
    }
}

/// One input of a binary inspection, as reports show it (PR-4b-2a).
pub struct BinaryInput<'s> {
    pub root: &'s crate::session::ScanRoot,
    pub instance: Option<&'s crate::artifact::FileInstance>,
    /// `None` when the input was not read (over `binary_bytes`).
    pub artifact: Option<&'s crate::artifact::Artifact>,
    /// Its `binary.container` entry.
    pub coverage: Option<&'s crate::coverage::Coverage>,
    /// Its `binary.code` entry, in an inspection with `request.code` (PR-5a-2).
    pub code: Option<&'s crate::coverage::Coverage>,
    /// Its `binary.identity` entry (PR-4c-2a).
    pub identity: Option<&'s crate::coverage::Coverage>,
}

/// The inputs of a binary inspection, in argument order: `binary-<n>` by number, not in the
/// canonical order, which puts `binary-10` before `binary-2` (spec §5.1).
pub fn binary_inputs(s: &crate::session::Session) -> Vec<BinaryInput<'_>> {
    use std::collections::BTreeMap;

    use crate::artifact::InstanceContent;
    use crate::binary_input::{binary_root_index, BINARY_CODE, BINARY_CONTAINER, BINARY_IDENTITY};
    let mut roots: Vec<(u32, &crate::session::ScanRoot)> = s
        .request
        .roots
        .iter()
        .filter_map(|r| Some((binary_root_index(&r.id)?, r)))
        .collect();
    roots.sort_by_key(|(n, _)| *n);
    // Indexed once: a binary inspection may have many inputs.
    let mut instances = BTreeMap::new();
    for i in &s.instances {
        instances.entry(&i.root).or_insert(i);
    }
    let artifacts: BTreeMap<_, _> = s.artifacts.iter().map(|a| (&a.id, a)).collect();
    let mut coverage = BTreeMap::new();
    let mut code = BTreeMap::new();
    let mut identity = BTreeMap::new();
    for c in &s.coverage {
        let Ref::Instance(at) = &c.scope else {
            continue;
        };
        match c.check.as_str() {
            BINARY_CONTAINER => {
                coverage.entry(at).or_insert(c);
            }
            BINARY_CODE => {
                code.entry(at).or_insert(c);
            }
            BINARY_IDENTITY => {
                identity.entry(at).or_insert(c);
            }
            _ => {}
        }
    }
    roots
        .into_iter()
        .map(|(_, root)| {
            let instance = instances.get(&root.id).copied();
            let artifact = instance.and_then(|i| match &i.content {
                InstanceContent::Read { artifact } => artifacts.get(artifact).copied(),
                InstanceContent::NotRead { .. } => None,
            });
            let coverage = instance.and_then(|i| coverage.get(&i.id).copied());
            let code = instance.and_then(|i| code.get(&i.id).copied());
            let identity = instance.and_then(|i| identity.get(&i.id).copied());
            BinaryInput {
                root,
                instance,
                artifact,
                coverage,
                code,
                identity,
            }
        })
        .collect()
}

/// The local code diagnostic used by a slice's capability report. Legacy reports retain
/// their input/content summary; marked reports use only the applicable slice entry.
pub fn code_coverage_for_slice<'s>(
    s: &'s crate::Session,
    slice: &crate::SliceId,
    legacy: Option<&'s crate::Coverage>,
) -> Option<&'s crate::Coverage> {
    if s.request.code_analysis.is_none() {
        return legacy;
    }
    let check = if crate::is_binary_inspection(&s.request) {
        crate::BINARY_CODE
    } else {
        crate::ARTIFACTS_CODE
    };
    s.coverage
        .iter()
        .find(|c| c.check.as_str() == check && matches!(&c.scope, Ref::Slice(of) if of == slice))
}

/// The open release claim the reports show, with its commits (PR-4c-2c): none beside a claim
/// by reference matches of any product, otherwise the first claim by self-reported commits.
pub fn open_claim(
    s: &crate::session::Session,
) -> Option<(
    &crate::identity::ReleaseClaim,
    &[crate::identity::ReportedCommit],
)> {
    use crate::identity::ReleaseBasis;
    if s.releases
        .iter()
        .any(|c| matches!(c.basis, ReleaseBasis::ReferenceMatches { .. }))
    {
        return None;
    }
    s.releases.iter().find_map(|c| match &c.basis {
        ReleaseBasis::SelfReportedCommit { commits } => Some((c, commits.as_slice())),
        ReleaseBasis::ReferenceMatches { .. } => None,
    })
}

/// The component claims of a slice, in session order (PR-4c-1).
pub fn claims_of<'s>(
    s: &'s crate::session::Session,
    slice: &crate::id::SliceId,
) -> Vec<&'s crate::identity::ComponentClaim> {
    s.components
        .iter()
        .filter(|c| c.subject == *slice)
        .collect()
}

/// A claim as reports name it: `<component> (<status>)`, e.g. `llama.cpp/common (name only)`.
pub fn component_label(c: &crate::identity::ComponentClaim) -> String {
    format!("{} ({})", c.component, identity_status(c.status))
}

/// The labels of a slice's claims joined with `, `, or `None` without a claim: the install
/// table's Component cell and the `binary:` summary line.
pub fn component_labels(s: &crate::session::Session, slice: &crate::id::SliceId) -> Option<String> {
    let labels: Vec<String> = claims_of(s, slice)
        .into_iter()
        .map(component_label)
        .collect();
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(", "))
    }
}

/// Where a version value came from: `file name`, `SONAME`, `install name`, `version string`, or
/// the embedded field, e.g. `LLAMA_BUILD_NUMBER`.
pub fn version_source(source: &crate::identity::VersionSource) -> String {
    use crate::identity::{NameKind, VersionSource};
    match source {
        VersionSource::SelfName { kind } => match kind {
            NameKind::Filename => "file name",
            NameKind::Soname => "SONAME",
            NameKind::InstallName => "install name",
            NameKind::VersionString => "version string",
        }
        .to_string(),
        VersionSource::Embedded { field } => field.clone(),
    }
}

/// A hint's kind, as the Signatures tables name it (PR-4c-2a).
pub fn hint_kind(signal: Signal) -> &'static str {
    match signal {
        Signal::Export => "export",
        Signal::Import => "import",
        Signal::String => "string",
        Signal::Needed => "NEEDED",
        Signal::GoFunction => "Go function",
    }
}

/// Where in its slice a hint was found: `symbol <name>`, `<section> + 0x<offset>`, a file offset,
/// an address, a function, or a call site.
pub fn hint_where(at: &Loc) -> Shown {
    match at {
        Loc::Symbol(name) => Shown::own("symbol ").and_input(name),
        Loc::Section { name, offset } => Shown::input(name).and(format!(" + {offset:#x}")),
        Loc::FileOffset(offset) => Shown::own(format!("file offset {offset:#x}")),
        Loc::VAddr(addr) => Shown::own(format!("address {addr:#x}")),
        Loc::Function(f) => Shown::own(format!("function {f}")),
        Loc::CallSite(c) => Shown::own(format!("call site {c}")),
    }
}

/// An artifact's type: `ELF Rel x86_64`, `Mach-O`, `other`, or `not read`.
pub fn artifact_type(a: Option<&crate::artifact::Artifact>) -> String {
    use crate::artifact::Format;
    match a {
        None => "not read".to_string(),
        Some(a) => match a.format {
            Format::Elf { kind } => {
                let arch = a.slices.first().map_or("-", |s| s.arch.name());
                format!("ELF {kind:?} {arch}")
            }
            Format::MachO => "Mach-O".to_string(),
            Format::MachOFat => "Mach-O fat".to_string(),
            Format::Other => "other".to_string(),
        },
    }
}

/// Why a check could not run, as reports show it.
pub fn unavailability(why: Unavailability) -> &'static str {
    match why {
        Unavailability::PermissionDenied => "permission denied",
        Unavailability::NotFound => "not found",
        Unavailability::PlatformUnsupported => "platform unsupported",
    }
}

/// A coverage state.
pub fn coverage_state(state: &CoverageState) -> Shown {
    match state {
        CoverageState::Complete => Shown::own("complete"),
        CoverageState::Partial { missing } => {
            Shown::own(format!("partial: {}", missing.join("; ")))
        }
        CoverageState::NotPresent {
            scope,
            basis: AbsenceBasis::ConnectionRefused,
            ..
        } => Shown::own(format!("not present: connection refused at {scope}")),
        CoverageState::NotPresent { scope, .. } => Shown::own(format!("not present in {scope}")),
        CoverageState::ProfileMismatch { profile, failed } => {
            let failed: Vec<String> = failed.iter().map(ToString::to_string).collect();
            Shown::own(format!(
                "profile mismatch: {profile} (failed: {})",
                failed.join(", ")
            ))
        }
        CoverageState::OutOfScope { why } => Shown::own(format!("out of scope: {why}")),
        CoverageState::Skipped { by } => Shown::own(match by {
            SkipReason::ModeDisabled => "skipped: not run in this mode".to_string(),
            SkipReason::Flag { flag } => format!("skipped: {flag}"),
        }),
        CoverageState::Unavailable { why } => {
            Shown::own(format!("unavailable: {}", unavailability(*why)))
        }
        CoverageState::Unsupported { what } => Shown::own(format!("unsupported: {what}")),
        CoverageState::BudgetExceeded {
            budget,
            used,
            limit,
        } => Shown::own(format!("budget exceeded: {budget} ({used} of {limit})")),
        CoverageState::Error { message } => Shown::own("error: ").and_input(message),
    }
}

/// What an API probe can and cannot say (ADR-002 active mode; PR-3b-2 design §6.1). Shown next
/// to every probe in a report, in `explain`, and in the CLI summary.
pub const PROBE_SCOPE_NOTE: &str = "A probe is one request to that address from SIGIL's network namespace. An answer is the endpoint's own claim: it is not tied to an observed process, the runtime's binary, or the model store. A refusal means nothing answered there: a runtime in another network namespace or on another host is neither seen nor ruled out.";

/// How a probe ended.
pub fn probe_result(r: &ProbeResult) -> Shown {
    match r {
        ProbeResult::Answered {
            status,
            version: Some(version),
        } => Shown::own(format!("answered (HTTP {status}), version ")).and_input(version),
        ProbeResult::Answered {
            status,
            version: None,
        } => Shown::own(format!("answered (HTTP {status}), no version")),
        ProbeResult::Refused => Shown::own("refused"),
        ProbeResult::TimedOut { phase } => {
            Shown::own(format!("timed out ({})", probe_phase(*phase)))
        }
        ProbeResult::TooLarge { limit } => Shown::own(format!("response over {limit} bytes")),
        ProbeResult::Malformed { why } => Shown::own(format!("unreadable response: {why}")),
        ProbeResult::Failed { message } => Shown::own("failed: ").and_input(message),
    }
}

/// The label of a value, as reports show it.
pub fn probe_phase(p: ProbePhase) -> &'static str {
    match p {
        ProbePhase::Connect => "connect",
        ProbePhase::Write => "write",
        ProbePhase::Read => "read",
    }
}

/// A requested active feature, e.g. `api-probe 127.0.0.1:11434`.
pub fn active_feature(f: &ActiveFeature) -> String {
    match f {
        ActiveFeature::ApiProbe {
            address,
            port,
            allow_remote,
        } => {
            let remote = if *allow_remote {
                " (remote allowed)"
            } else {
                ""
            };
            format!("api-probe {}{remote}", target(address, *port))
        }
    }
}

/// The label of a value, as reports show it.
pub fn mode(m: Mode) -> &'static str {
    match m {
        Mode::Static => "static",
        Mode::Observe => "observe",
    }
}

/// The label of a value, as reports show it.
pub fn verdict(v: Verdict) -> &'static str {
    match v {
        Verdict::Pass => "PASS",
        Verdict::Warn => "WARN",
        Verdict::Fail => "FAIL",
    }
}

/// The label of a value, as reports show it.
pub fn action(a: Action) -> &'static str {
    match a {
        Action::Fail => "fail",
        Action::Warn => "warn",
        Action::Ignore => "ignore",
    }
}

/// The label of a value, as reports show it.
pub fn treatment(t: &OqTreatment) -> &'static str {
    match t {
        OqTreatment::CountAsGap => "count as gap",
        OqTreatment::Warn => "warn",
        OqTreatment::Fail => "fail",
        OqTreatment::Ignore => "ignore",
    }
}

/// The label of a value, as reports show it.
pub fn kind(k: FindingKind) -> &'static str {
    match k {
        FindingKind::Integrity => "integrity",
        FindingKind::Exposure => "exposure",
        FindingKind::Loader => "loader",
        FindingKind::Precondition => "precondition",
    }
}

/// The label of a value, as reports show it.
pub fn not_observable(n: NotObservable) -> &'static str {
    match n {
        NotObservable::PermissionDenied => "permission denied",
        NotObservable::NoProcess => "no process",
        NotObservable::ModeDisabled => "not read in this mode",
        NotObservable::NamespaceMismatch => "another namespace",
        NotObservable::ReadIncomplete => "read incompletely",
    }
}

/// Why a condition is unknown, as reports show it (#51).
pub fn unknown_reason(r: &UnknownReason) -> String {
    match r {
        UnknownReason::InsufficientEvidence => "the evidence settles neither way".to_string(),
        UnknownReason::PremiseUnresolved => "a premise is not established".to_string(),
        UnknownReason::NotObservable(why) => format!("not observable ({})", not_observable(*why)),
        UnknownReason::NotModeled { what } => format!("not modeled: {what}"),
        UnknownReason::RunTimeDependent { what } => format!("decided at run time: {what}"),
        UnknownReason::RequiresActive { what } => format!("needs an active observation: {what}"),
        UnknownReason::CheckIncomplete { check } => format!("{check} did not close"),
    }
}

/// The label of a value, as reports show it.
pub fn completeness(c: &Completeness) -> &'static str {
    match c {
        Completeness::Complete => "COMPLETE",
        Completeness::Incomplete { .. } => "INCOMPLETE",
    }
}

/// The label of a value, as reports show it.
pub fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Warn => "warn",
        Severity::Fail => "fail",
    }
}

/// The label of a value, as reports show it. The JSON (session and AI-BOM) keeps the enum name.
pub fn identity_status(s: IdentityStatus) -> &'static str {
    match s {
        IdentityStatus::Conflicting => "conflicting",
        IdentityStatus::ReferenceMatched => "reference matched",
        IdentityStatus::Corroborated => "corroborated",
        IdentityStatus::NameOnly => "name only",
        IdentityStatus::Unidentified => "unidentified",
    }
}
