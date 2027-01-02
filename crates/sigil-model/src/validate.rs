//! [`Session::validate`]: invariants the types alone cannot express.
//!
//! - **References resolve and keys are unique.** Every ID or key a fact, claim, condition, or
//!   evidence pointer names exists in the session. IDs are unique in their domain, and so are the
//!   keys records are referred to by: one result per obligation, profile, and slice; one support
//!   per rule and slice; one knowledge entry per kind, ID, and version; one claim per component
//!   and slice; one binding premise, load-facts entry, coverage entry, and capability per key.
//! - **Records that describe the same thing agree.** A check result agrees with the obligation
//!   result it decides; a `ProfileMismatch` names obligations that failed; a mapping listed in
//!   load facts is one recorded for its process.
//! - **Active probes match the request.** Each requested target is a canonical IP address, is
//!   loopback unless remote targets were allowed, and has exactly one probe; each probe was
//!   requested and is identified by its target. `runtime_api.version` coverage is scoped to a
//!   probe, every probe has it, and it closes the check only as the probe's outcome supports:
//!   `Complete` on a 200 answer with a version, `NotPresent` on a refused connection, never
//!   `OutOfScope`. A refused connection is evidence for that check only, citing refused probes.
//! - **Claims do not exceed their evidence.** A condition names the record that decides it and is
//!   `Met` or `NotMet` only as that record settles (plan §4.4.9, [`Session::settles`]); a finding
//!   has every condition established; an identity status is the one its assertions support, and
//!   a `KnownHash` is a reference row of the claim's artifact;
//!   `TargetVerified` and `FeatureMatch` name obligations that passed, with locations;
//!   `ReferenceVerified` is about the reference artifact itself.
//! - **Premises are carried** (plan §4.4.7, AC-12). A fact or condition resting on a
//!   `FeatureMatch` carries its unverified premises as unresolved, a decided condition has no
//!   unresolved premise, and `would_evaluate` is never stronger than `candidate`.
//! - **The recorded outcome is consistent** with the recorded decisions and coverage. This does
//!   not evaluate policy: it never decides an action, a treatment, or which checks are required.
//!   It only refuses a session whose verdict, counts, or completeness contradict what it records.

mod code_coverage;
mod multiarch;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::access::PrincipalClaim;
use crate::artifact::{
    Arch, Artifact, ElfType, FileInstance, Format, InstanceContent, MapsRead, NsInode, ProcessExe,
    ProcessObs, ProcessRef, Slice, Stability,
};
use crate::binary::{ContainerFacts, ElfAbi};
use crate::code::{ArgValue, CallTarget, CheckResult, CheckUnknown, CodeFacts};
use crate::coverage::{AbsenceBasis, CoverageState};
use crate::evidence::ObsSource;
use crate::evidence::{
    Basis, ConfigRef, EvidenceRef, Loc, Observability, ProfileRuleRef, Ref, Support, Tri,
    UnknownReason,
};
use crate::finding::{
    rule_support_key, Action, Completeness, CondEvidence, CondState, Condition, OqTreatment,
    PolicyDecision, Settles, Verdict,
};
use crate::id::{
    ArtifactId, AssumptionId, CheckId, ComponentKey, CondId, FindingId, InstanceId, ListenerId,
    ModelId, ObligationId, OpenQuestionId, PremiseId, ProbeId, ProcessRole, ProfileRef, RefSetId,
    RootId, SliceId,
};
use crate::identity::{
    is_commit, ComponentClaim, IdentityAssertion, IdentityStatus, ReleaseBasis, ReportedCommit,
};
use crate::index::{OrderedMap, SessionIndex, SessionLookup};
use crate::load::{ProcessValue, ProcessValueRead, TriValue, ValueKey, ValueOrigin};
use crate::model::{digest_hex, BlobLookup, ModelLayer};
use crate::probe::{is_loopback, ActiveFeature, ProbeResult, RUNTIME_API_VERSION};
use crate::reference::{
    EntryKind, MemberResult, ReferenceMatch, ARTIFACTS_DISCOVERY, ARTIFACTS_RELEASE, INSTALL_ROOT,
    SERVICE_UNIT_ROOT,
};
use crate::relation::{
    BindingState, DependencyContext, ObligationState, Relation, RuleSupport, RuleSupportRef,
    SearchDir, SearchRule,
};
use crate::session::{KnowledgeKind, Mode, Session};

/// A specific reason a session is invalid. `at` names where, by list and ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// Two entries of one domain share an ID.
    DuplicateId {
        kind: &'static str,
        id: String,
    },
    /// A reference to something the session does not contain.
    Dangling {
        kind: &'static str,
        id: String,
        at: String,
    },
    /// A list that must not be empty is empty.
    Empty {
        what: &'static str,
        at: String,
    },
    /// A slice ID disagrees with its artifact, architecture, or offset.
    SliceMismatch {
        slice: SliceId,
    },
    /// `resolved` must be present exactly when `link_chain` is not empty.
    LinkChainInconsistent {
        instance: InstanceId,
    },
    /// A model layer's lookup disagrees with its digest: a malformed digest must be
    /// `NotLookedUp`, a well-formed one must not be, and a found blob must be the instance at
    /// `blobs/sha256-<hex>` in the manifest's root.
    LayerBlobInconsistent {
        model: ModelId,
        digest: String,
    },
    /// A model's licenses are not what was read from its license layers' blobs.
    LicenseInconsistent {
        model: ModelId,
    },
    /// A listener's address is not an IP address.
    ListenerAddressInvalid {
        listener: ListenerId,
    },
    /// A requested active target is not the canonical text of a specified IP address with a
    /// non-zero port.
    ActiveTargetInvalid {
        target: String,
    },
    /// A requested non-loopback target without `allow_remote`.
    RemoteNotAllowed {
        target: String,
    },
    /// A probe's address is not a valid target, or its ID is not `probe:api/<address>:<port>`.
    ProbeTargetInvalid {
        probe: ProbeId,
    },
    /// A probe that no requested feature asked for.
    ProbeNotRequested {
        probe: ProbeId,
    },
    /// A requested probe with no record.
    ProbeMissing {
        probe: ProbeId,
    },
    /// Coverage of `runtime_api.version` on a probe closes the check, but the probe's outcome
    /// does not support that: `Complete` needs a 200 answer with a version, `NotPresent` a
    /// refused connection, and a requested probe is never out of scope.
    CoverageContradictsProbe {
        check: CheckId,
        probe: ProbeId,
        why: &'static str,
    },
    /// An absence resting on a refused connection whose evidence names no probe, or a probe that
    /// was not refused.
    RefusalNotObserved {
        check: CheckId,
    },
    /// `runtime_api.version` coverage on something other than a probe: it is about one probe.
    ScopeNotAProbe {
        check: CheckId,
    },
    /// A probe without its `runtime_api.version` coverage.
    ProbeUncovered {
        probe: ProbeId,
    },
    /// An absence on a refused connection for a check other than `runtime_api.version`.
    RefusalForAnotherCheck {
        check: CheckId,
    },
    /// A mapping recorded under a process it does not belong to.
    MappingOfAnotherProcess {
        pid: u32,
        at: String,
    },
    /// An identity status that its assertions do not support (PR-4c-1 spec §5).
    StatusUnsupported {
        subject: SliceId,
        component: ComponentKey,
        status: IdentityStatus,
    },
    /// A `KnownHash` that is not a reference row of a placement of the claim's artifact, or whose
    /// `matched` is not that row's result (I1; PR-4c-1).
    KnownHashDisagrees {
        subject: SliceId,
        component: ComponentKey,
        release: String,
        member: String,
        why: &'static str,
    },
    /// `TargetVerified` names an obligation that did not pass for that profile and slice.
    ObligationNotPassed {
        profile: ProfileRef,
        slice: SliceId,
        obligation: ObligationId,
    },
    /// A check result, or a `ProfileMismatch`, that disagrees with the obligation result recorded
    /// for that profile and slice.
    ObligationResultDisagrees {
        at: String,
        profile: ProfileRef,
        slice: SliceId,
        obligation: ObligationId,
    },
    /// `ReferenceVerified` for a slice whose artifact is not the reference.
    NotTheReference {
        slice: SliceId,
        reference: ArtifactId,
    },
    /// A rule named twice that disagrees: `ReferenceVerified.rule` and its record's rule, or a
    /// relation's rule and the rule of its modeled basis.
    RuleMismatch {
        at: String,
    },
    /// A coverage state that is about one slice (`ProfileMismatch`) with a scope that is not a
    /// slice.
    ScopeNotASlice {
        check: CheckId,
    },
    /// A mapping listed in load facts that is about another file.
    MappingOfAnotherFile {
        instance: InstanceId,
    },
    /// Load facts that list mappings but say mappings were not observable.
    MappedButNotObservable {
        instance: InstanceId,
    },
    /// An unverified premise of the `FeatureMatch` (or the fact) a claim or condition rests on,
    /// missing from its unresolved premises.
    PremiseDropped {
        at: String,
        premise: PremiseId,
    },
    /// `would_evaluate` claims more than `candidate` (plan §4.4.4).
    WouldEvaluateStrongerThanCandidate {
        instance: InstanceId,
        role: ProcessRole,
    },
    /// `Met`/`NotMet` with evidence that settles neither.
    InsufficientEvidence {
        at: String,
        condition: CondId,
    },
    /// `Met` with evidence that settles `NotMet`, or the reverse.
    ContradictedByEvidence {
        at: String,
        condition: CondId,
    },
    /// `Met`/`NotMet` with unresolved premises (it is `Unknown` until they are resolved).
    DecidedWithUnresolved {
        at: String,
        condition: CondId,
    },
    /// An `Unknown` whose reason contradicts its evidence or premises.
    UnknownReasonInconsistent {
        at: String,
        condition: CondId,
    },
    /// A finding with a condition that is not `Met` or still has unresolved premises.
    FindingNotEstablished {
        finding: FindingId,
        condition: CondId,
    },
    /// An open question with every condition established (it would be a finding).
    OpenQuestionSettled {
        question: OpenQuestionId,
    },
    /// An open question with a refuted condition (the rule simply does not apply).
    OpenQuestionRefuted {
        question: OpenQuestionId,
        condition: CondId,
    },
    /// An `Ignore` decision or treatment without a reason.
    IgnoreWithoutReason {
        at: String,
    },
    /// The verdict is not the maximum action of the recorded decisions.
    VerdictInconsistent {
        recorded: Verdict,
        expected: Verdict,
    },
    /// A confirmed count does not match the findings' decisions.
    CountInconsistent {
        field: &'static str,
        recorded: u32,
        expected: u32,
    },
    /// A required check is not closed but the outcome does not say so.
    RequiredCheckNotClosed {
        check: CheckId,
    },
    /// `missing_required` lists a check that is not required.
    NotRequired {
        check: CheckId,
    },
    /// `missing_required` lists a check whose coverage is complete or out of scope.
    ListedCheckClosed {
        check: CheckId,
    },
    /// An open question treated as a gap that the outcome does not list.
    GapNotListed {
        question: OpenQuestionId,
    },
    /// `gaps` lists an open question that is missing or not treated as a gap.
    GapNotCountAsGap {
        question: OpenQuestionId,
    },
    /// `Incomplete` with nothing missing.
    IncompleteWithoutReason,
    /// A reference-match row disagrees with its placement, its reference, or discovery
    /// (V1–V8; PR-4a).
    ReferenceRow {
        release: String,
        member: String,
        why: &'static str,
    },
    /// A release claim by reference matches whose candidates differ from the releases every
    /// placement matches (V10).
    ReleaseCandidates {
        product: ComponentKey,
        recorded: Vec<String>,
        derived: Vec<String>,
    },
    /// A release claim by reference matches whose files are not exactly the placements, or that
    /// was made while discovery was not complete (V10).
    ReleaseBasisIncomplete {
        product: ComponentKey,
    },
    /// `artifacts.release` coverage that disagrees with the claim, discovery, and absent members
    /// (V11).
    ReleaseCoverage {
        complete: bool,
    },
    /// A release claim V12 rejects (PR-4c-2c): two claims for one product, a candidate listed
    /// twice, or an open claim (`SelfReportedCommit`) that is not made for an install with a
    /// reference set in `knowledge`, is beside a claim by reference matches, or does not rest on
    /// the session's own embedded commits (none, a duplicate, a value that is not 7 to 40
    /// lowercase hex digits, or no `Embedded` assertion with its field, value, and evidence).
    Release {
        product: ComponentKey,
        why: &'static str,
    },
    /// A `BinaryFacts` record, a `Declares` relation, or `artifacts.identity` disagrees with the
    /// session (B1–B8, B11, B12; S2, PR-4c-2a).
    Binary {
        slice: String,
        why: String,
    },
    /// A binary inspection's input, its root, its `binary.container`, or its `binary.identity`
    /// disagrees with the session (B9, B10; PR-4b-2a; S1, PR-4c-2a).
    BinaryInput {
        at: String,
        why: String,
    },
    /// Code facts, `binary.code`, or a hint disagree with the session (C1–C6; PR-5a; S3,
    /// PR-4c-2a).
    Code {
        at: String,
        why: String,
    },
    /// A capability violation or open question disagrees with the session's hints and code facts
    /// (P1, P2; #51), or a session with one does not record the one capability table its binaries
    /// were analyzed with (`at` is `knowledge`).
    Capability {
        at: String,
        why: String,
    },
    /// A service unit's root, its instance, or a `ServiceUnit` source disagrees with the session
    /// (PR-4d-1).
    ServiceUnit {
        at: String,
        why: String,
    },
    /// An observed process's executable, a mapping, `maps_read`, or `processes.observed`
    /// disagrees with the session (P1–P6; PR-4d-2).
    Process {
        at: String,
        why: String,
    },
    ProcessValue {
        at: String,
        why: &'static str,
    },
    DependencyContext {
        at: String,
        why: &'static str,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ValidationError::*;
        match self {
            DuplicateId { kind, id } => write!(f, "duplicate {kind} ID {id}"),
            Dangling { kind, id, at } => write!(f, "{at}: unknown {kind} {id}"),
            Empty { what, at } => write!(f, "{at}: {what} must not be empty"),
            SliceMismatch { slice } => write!(f, "slice {slice} disagrees with its artifact, arch, or offset"),
            LinkChainInconsistent { instance } => {
                write!(f, "instance {instance}: `resolved` must be set exactly when `link_chain` is not empty")
            }
            LayerBlobInconsistent { model, digest } => {
                write!(f, "models[{model}]: the lookup of {digest:?} must be NotLookedUp exactly when the digest is malformed, and a found blob must be blobs/sha256-<hex> in the manifest's root")
            }
            ListenerAddressInvalid { listener } => {
                write!(f, "listeners[{listener}]: the address must be an IPv4 or IPv6 address")
            }
            ActiveTargetInvalid { target } => {
                write!(f, "request.active: target {target:?} must be the canonical text of a specified IP address and a non-zero port")
            }
            RemoteNotAllowed { target } => {
                write!(f, "request.active: target {target} is not loopback, so it needs allow_remote")
            }
            ProbeTargetInvalid { probe } => {
                write!(f, "probes[{probe}]: the address must be a valid target and the ID probe:api/<address>:<port>")
            }
            ProbeNotRequested { probe } => write!(f, "probes[{probe}]: no requested feature asked for it"),
            ProbeMissing { probe } => write!(f, "request.active: the requested probe {probe} has no record"),
            CoverageContradictsProbe { check, probe, why } => {
                write!(f, "coverage[{check}] on {probe}: {why}")
            }
            ScopeNotAProbe { check } => {
                write!(f, "coverage[{check}]: it is about one probe, so it must be scoped to a probe")
            }
            ProbeUncovered { probe } => {
                write!(f, "probes[{probe}]: no runtime_api.version coverage")
            }
            RefusalForAnotherCheck { check } => write!(
                f,
                "coverage[{check}]: a refused connection is evidence for runtime_api.version only"
            ),
            RefusalNotObserved { check } => write!(
                f,
                "coverage[{check}]: an absence on a refused connection must cite probes, each refused"
            ),
            LicenseInconsistent { model } => {
                write!(f, "models[{model}]: each license must be the text read from its license layer's blob")
            }
            MappingOfAnotherProcess { pid, at } => write!(f, "{at}: mapping of process {pid} recorded under another process"),
            StatusUnsupported { subject, component, status } => {
                write!(f, "component {component} of {subject}: status {status:?} is not what its assertions support")
            }
            KnownHashDisagrees { subject, component, release, member, why } => {
                write!(f, "component {component} of {subject}: KnownHash {release} {member}: {why}")
            }
            ObligationNotPassed { profile, slice, obligation } => write!(
                f,
                "TargetVerified for {profile} on {slice} names obligation {obligation}, which did not pass there"
            ),
            ObligationResultDisagrees { at, profile, slice, obligation } => write!(
                f,
                "{at}: disagrees with the result of obligation {obligation} recorded for {profile} on {slice}"
            ),
            NotTheReference { slice, reference } => {
                write!(f, "ReferenceVerified on {slice}, whose artifact is not the reference {reference}")
            }
            RuleMismatch { at } => write!(f, "{at}: names two different rules for the same claim"),
            ScopeNotASlice { check } => write!(f, "coverage[{check}]: a ProfileMismatch must be scoped to a slice"),
            MappingOfAnotherFile { instance } => {
                write!(f, "loads[{instance}]: lists a mapping of another file")
            }
            MappedButNotObservable { instance } => {
                write!(f, "loads[{instance}]: lists mappings but says mappings were not observable")
            }
            PremiseDropped { at, premise } => {
                write!(f, "{at}: does not carry the unresolved premise {premise} of what it rests on")
            }
            WouldEvaluateStrongerThanCandidate { instance, role } => {
                write!(f, "loads[{instance} @ {role}]: would_evaluate is stronger than candidate")
            }
            InsufficientEvidence { at, condition } => {
                write!(f, "{at}: condition {condition} is decided on evidence that settles neither way")
            }
            ContradictedByEvidence { at, condition } => {
                write!(f, "{at}: condition {condition} is the opposite of what its evidence settles")
            }
            DecidedWithUnresolved { at, condition } => {
                write!(f, "{at}: condition {condition} is decided but has unresolved premises")
            }
            UnknownReasonInconsistent { at, condition } => {
                write!(f, "{at}: condition {condition} has an Unknown reason that contradicts its evidence or premises")
            }
            FindingNotEstablished { finding, condition } => write!(
                f,
                "finding {finding}: condition {condition} is not Met without unresolved premises (an open question, not a finding)"
            ),
            OpenQuestionSettled { question } => {
                write!(f, "open question {question}: every condition is established (a finding, not an open question)")
            }
            OpenQuestionRefuted { question, condition } => {
                write!(f, "open question {question}: condition {condition} is NotMet, so the rule does not apply")
            }
            IgnoreWithoutReason { at } => write!(f, "{at}: Ignore needs a reason"),
            VerdictInconsistent { recorded, expected } => {
                write!(f, "outcome: verdict {recorded:?} but the recorded decisions give {expected:?}")
            }
            CountInconsistent { field, recorded, expected } => {
                write!(f, "outcome: {field} is {recorded} but the findings' decisions give {expected}")
            }
            RequiredCheckNotClosed { check } => {
                write!(f, "outcome: required check {check} is not closed but is not reported as missing")
            }
            NotRequired { check } => write!(f, "outcome: missing_required lists {check}, which is not required"),
            ListedCheckClosed { check } => write!(f, "outcome: missing_required lists {check}, whose coverage is closed"),
            GapNotListed { question } => write!(f, "outcome: open question {question} counts as a gap but is not listed"),
            GapNotCountAsGap { question } => {
                write!(f, "outcome: gaps lists {question}, which is not an open question treated as a gap")
            }
            IncompleteWithoutReason => write!(f, "outcome: Incomplete with no missing check and no gap"),
            ReferenceRow { release, member, why } => write!(f, "reference_matches[{release} {member}]: {why}"),
            ReleaseCandidates { product, recorded, derived } => write!(
                f,
                "releases[{product}]: candidates {recorded:?}, but every placement matches {derived:?}"
            ),
            ReleaseBasisIncomplete { product } => write!(
                f,
                "releases[{product}]: the basis must list every install placement, after a complete discovery"
            ),
            Release { product, why } => write!(f, "releases[{product}]: {why}"),
            Binary { slice, why } => write!(f, "binaries[{slice}]: {why}"),
            BinaryInput { at, why } => write!(f, "binary input {at}: {why}"),
            Code { at, why } => write!(f, "{at}: {why}"),
            Capability { at, why } => write!(f, "{at}: {why}"),
            ServiceUnit { at, why } => write!(f, "{at}: {why}"),
            Process { at, why } => write!(f, "{at}: {why}"),
            ProcessValue { at, why } | DependencyContext { at, why } => write!(f, "{at}: {why}"),

            ReleaseCoverage { complete } => write!(
                f,
                "{ARTIFACTS_RELEASE} is {}, which disagrees with the claim, discovery, and absent members",
                if *complete { "Complete" } else { "not Complete" }
            ),
        }
    }
}

impl std::error::Error for ValidationError {}

impl ValidationError {
    fn code(at: &(impl fmt::Display + ?Sized), why: impl Into<String>) -> Self {
        ValidationError::Code {
            at: at.to_string(),
            why: why.into(),
        }
    }
}

impl Session {
    /// Checks the invariants described in the module documentation. Invalid marked descriptor
    /// shapes are rejected before indexing; otherwise returns every violation.
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        if self.request.code_analysis.is_some() {
            // Check every count before allocating slice indexes. The limit is per artifact,
            // not per session, and does not reinterpret markerless saved sessions.
            for artifact in &self.artifacts {
                if artifact.slices.len() > crate::code_coverage::MAX_CODE_SLICES {
                    return Err(vec![ValidationError::code(
                        &artifact.id,
                        "code inventory exceeds 64 recorded slices per artifact",
                    )]);
                }
            }
            // A repeated descriptor can amplify SessionIndex's fat-CPU membership work.
            // This is already invalid, so reject its shape before constructing that index.
            let mut slices = HashSet::new();
            for slice in self.artifacts.iter().flat_map(|a| &a.slices) {
                if !slices.insert(&slice.id) {
                    return Err(vec![ValidationError::code(
                        &slice.id,
                        "duplicate recorded code slice",
                    )]);
                }
            }
        }
        let index = SessionIndex::new(self);
        let mut v = Validator::new(self, &index);
        v.run();
        if v.errors.is_empty() {
            Ok(())
        } else {
            Err(v.errors)
        }
    }
}

/// A session whose invariants have been checked, held behind immutable access. Consumers that
/// require valid input can accept this type without validating the same session again.
///
/// The contained session cannot be edited while retaining the validation proof:
/// ```compile_fail
/// fn edit(checked: sigil_model::ValidatedSession) {
///     checked.as_session().outcome.confirmed_failures = 0;
/// }
/// ```
#[derive(Debug)]
pub struct ValidatedSession {
    session: Session,
}

impl ValidatedSession {
    pub fn new(session: Session) -> Result<Self, Vec<ValidationError>> {
        session.validate()?;
        Ok(Self { session })
    }

    pub fn as_session(&self) -> &Session {
        &self.session
    }

    /// Recover the editable session. Further edits require validation again before it can be
    /// passed to a consumer of `ValidatedSession`.
    pub fn into_inner(self) -> Session {
        self.session
    }
}

/// Most slices have very few functions or calls. Avoid a heap allocation for the common
/// empty/single-ID case, while retaining hashed membership for larger tables.
#[derive(Default)]
enum IdSet<'a> {
    #[default]
    Empty,
    One(&'a str),
    Many(HashSet<&'a str>),
}

impl<'a> IdSet<'a> {
    fn insert(&mut self, id: &'a str) -> bool {
        match self {
            Self::Empty => *self = Self::One(id),
            Self::One(first) if *first == id => return false,
            Self::One(first) => *self = Self::Many(HashSet::from([*first, id])),
            Self::Many(ids) => return ids.insert(id),
        }
        true
    }

    fn contains(&self, id: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::One(first) => *first == id,
            Self::Many(ids) => ids.contains(id),
        }
    }
}

#[derive(Default)]
struct CodeIndex<'a> {
    functions: IdSet<'a>,
    calls: IdSet<'a>,
}

/// What I1 looks up, built once per validation: the reference rows by reference, release, and
/// member (in session order), and each placement whose content was read, with its artifact.
struct RowIndex<'a> {
    rows: HashMap<(&'a RefSetId, &'a str, &'a str), Vec<&'a ReferenceMatch>>,
    held: HashSet<(&'a InstanceId, &'a ArtifactId)>,
}

impl<'a> RowIndex<'a> {
    fn new(s: &'a Session) -> Self {
        let mut rows: HashMap<_, Vec<_>> = HashMap::new();
        for r in &s.reference_matches {
            rows.entry((&r.reference, r.release.as_str(), r.member.as_str()))
                .or_default()
                .push(r);
        }
        let held = s
            .instances
            .iter()
            .filter_map(|i| match &i.content {
                InstanceContent::Read { artifact } => Some((&i.id, artifact)),
                InstanceContent::NotRead { .. } => None,
            })
            .collect();
        Self { rows, held }
    }
}

struct Validator<'a> {
    s: &'a Session,
    index: &'a SessionIndex<'a>,
    errors: Vec<ValidationError>,
    models: IdSet<'a>,
    listeners: IdSet<'a>,
    probes: IdSet<'a>,
    values: IdSet<'a>,
    access: IdSet<'a>,
    assumptions: IdSet<'a>,
    profiles: HashSet<String>,
    refsets: HashSet<&'a str>,
    code: HashMap<&'a str, CodeIndex<'a>>,
}

/// The target `address:port` names, when `address` is the canonical text of a specified IP
/// address and `port` is not zero.
fn probe_target(address: &str, port: u16) -> Option<SocketAddr> {
    let ip = address.parse::<IpAddr>().ok()?;
    (ip.to_string() == address && !ip.is_unspecified() && port != 0)
        .then(|| SocketAddr::new(ip, port))
}

/// Collects IDs, reporting duplicates.
fn unique<'a>(
    errors: &mut Vec<ValidationError>,
    kind: &'static str,
    ids: impl Iterator<Item = &'a str>,
) -> IdSet<'a> {
    let mut seen = IdSet::default();
    for id in ids {
        if !seen.insert(id) {
            errors.push(ValidationError::DuplicateId {
                kind,
                id: id.to_string(),
            });
        }
    }
    seen
}

/// Checks that composite keys are unique, reporting duplicates.
fn unique_keys(
    errors: &mut Vec<ValidationError>,
    kind: &'static str,
    keys: impl Iterator<Item = String>,
) {
    let mut seen = HashSet::new();
    for key in keys {
        if seen.contains(&key) {
            errors.push(ValidationError::DuplicateId { kind, id: key });
        } else {
            seen.insert(key);
        }
    }
}

impl<'a> Validator<'a> {
    fn new(s: &'a Session, index: &'a SessionIndex<'a>) -> Self {
        let mut errors = vec![];
        for (kind, duplicates) in [
            ("root", &index.duplicate_roots),
            ("artifact", &index.duplicate_artifacts),
            ("slice", &index.duplicate_slices),
            ("instance", &index.duplicate_instances),
        ] {
            errors.extend(duplicates.iter().map(|id| ValidationError::DuplicateId {
                kind,
                id: (*id).to_string(),
            }));
        }
        let models = unique(&mut errors, "model", s.models.iter().map(|m| m.id.as_str()));
        let listeners = unique(
            &mut errors,
            "listener",
            s.listeners.iter().map(|l| l.id.as_str()),
        );
        let probes = unique(&mut errors, "probe", s.probes.iter().map(|p| p.id.as_str()));
        let values = unique(&mut errors, "value", s.values.iter().map(|v| v.id.as_str()));
        let access = unique(
            &mut errors,
            "access",
            s.access.iter().map(|a| a.id.as_str()),
        );
        let assumptions = unique(
            &mut errors,
            "assumption",
            s.assumptions.iter().map(|a| a.id.as_str()),
        );
        unique(
            &mut errors,
            "finding",
            s.findings.iter().map(|f| f.id.as_str()),
        );
        unique(
            &mut errors,
            "open question",
            s.open_questions.iter().map(|q| q.id.as_str()),
        );
        unique(
            &mut errors,
            "code facts of slice",
            s.code.iter().map(|c| c.slice.as_str()),
        );
        Self::unique_record_keys(s, &mut errors);
        let profiles = s
            .knowledge
            .iter()
            .filter(|k| k.kind == KnowledgeKind::Profile)
            .map(|k| format!("{}@{}", k.id, k.version))
            .collect();
        let refsets = s
            .knowledge
            .iter()
            .filter(|k| k.kind == KnowledgeKind::ReferenceManifest)
            .map(|k| k.id.as_str())
            .collect();
        let mut code = HashMap::with_capacity(s.code.len());
        for facts in &s.code {
            let index = CodeIndex {
                functions: unique(
                    &mut errors,
                    "function",
                    facts.functions.iter().map(|f| f.id.as_str()),
                ),
                calls: unique(
                    &mut errors,
                    "call site",
                    facts.call_sites.iter().map(|c| c.id.as_str()),
                ),
            };
            code.insert(facts.slice.as_str(), index);
        }
        Validator {
            s,
            index,
            errors,
            models,
            listeners,
            probes,
            values,
            access,
            assumptions,
            profiles,
            refsets,
            code,
        }
    }

    /// The keys other records are referred to by, or that must have one entry each.
    fn unique_record_keys(s: &Session, errors: &mut Vec<ValidationError>) {
        unique_keys(
            errors,
            "active feature",
            s.request.active.iter().map(|feature| match feature {
                ActiveFeature::ApiProbe { address, port, .. } => {
                    format!("api-probe {address}:{port}")
                }
            }),
        );
        unique_keys(
            errors,
            "knowledge",
            s.knowledge
                .iter()
                .map(|k| format!("{:?} {}@{}", k.kind, k.id, k.version)),
        );
        unique_keys(
            errors,
            "obligation result",
            s.relations.iter().flat_map(|r| match r {
                Relation::ProfileMatch {
                    profile,
                    slice,
                    obligations,
                } => obligations
                    .iter()
                    .map(|o| format!("{} on {profile} {slice}", o.id))
                    .collect(),
                _ => vec![],
            }),
        );
        unique_keys(
            errors,
            "rule support",
            s.rule_support.iter().map(|r| {
                rule_support_key(&RuleSupportRef {
                    profile: r.profile.clone(),
                    rule: r.rule.clone(),
                    slice: r.slice.clone(),
                })
            }),
        );
        unique_keys(
            errors,
            "component claim",
            s.components
                .iter()
                .map(|c| format!("{} on {}", c.component, c.subject)),
        );
        unique_keys(
            errors,
            "binding premise",
            s.bindings.iter().map(|b| {
                format!(
                    "{} {} @ {} -> {}",
                    b.site.slice, b.site.call, b.process_role, b.analyzed_definer
                )
            }),
        );
        unique_keys(
            errors,
            "load facts",
            s.loads.iter().map(|l| {
                format!(
                    "{} @ {} ({})",
                    l.instance, l.context.process_role, l.context.rule
                )
            }),
        );
        // Coverage's key is the check and the full typed scope. Format its diagnostic only
        // for duplicates; valid sessions need neither cloned IDs nor Debug strings here.
        let mut coverage = HashSet::with_capacity(s.coverage.len());
        for c in &s.coverage {
            if !coverage.insert((&c.check, &c.scope)) {
                errors.push(ValidationError::DuplicateId {
                    kind: "coverage",
                    id: format!("{} on {:?}", c.check, c.scope),
                });
            }
        }
        for record in &s.access {
            unique_keys(
                errors,
                "write capability",
                record
                    .capabilities
                    .iter()
                    .map(|c| format!("{}: {:?}", record.id, c.capability)),
            );
        }
    }

    fn run(&mut self) {
        let s = self.s;
        self.artifacts_and_instances();
        self.models();
        self.processes();
        self.listeners();
        self.probes();
        self.probe_coverage();
        for value in &s.values {
            let at = format_args!("values[{}]", value.id);
            self.origin(&value.origin, &at);
            self.process_value(value, &at);
            if let crate::load::TriValue::Unknown { reason } = &value.value {
                self.reason(reason, &at);
            }
        }
        self.deps_values_coverage();
        self.components();
        for release in &s.releases {
            let at = format_args!("releases[{}]", release.product);
            if release.candidates.is_empty() {
                self.empty("ReleaseClaim.candidates", &at);
            }
            match &release.basis {
                ReleaseBasis::ReferenceMatches { reference, files } => {
                    self.refset(reference.as_str(), &at);
                    if files.is_empty() {
                        self.empty("ReleaseBasis.files", &at);
                    }
                    for file in files {
                        self.instance(file, &at);
                    }
                }
                ReleaseBasis::SelfReportedCommit { commits } => {
                    for c in commits {
                        self.evidence(&c.at, &at);
                    }
                }
            }
        }
        self.release_claims();
        self.reference_matches();
        self.binaries();
        self.binary_inputs();
        self.service_units();
        self.process_links();
        self.multiarch_code();
        if s.request.code_analysis.is_none() {
            self.code_coverage();
        } else {
            self.multiarch_coverage();
        }
        self.identity_coverage();
        self.import_hints();
        self.signature_hints();
        for hint in &s.hints {
            let at = format_args!("hints[{} on {}]", hint.feature, hint.subject);
            self.slice(&hint.subject, &at);
            self.loc(&hint.subject, &hint.at, &at);
        }
        for facts in &s.code {
            self.code_facts(facts);
        }
        self.dependency_relations();
        for record in &s.rule_support {
            self.rule_support(record);
        }
        for binding in &s.bindings {
            let at = format_args!("bindings[{} @ {}]", binding.site.call, binding.process_role);
            self.call_ref(&binding.site.slice, binding.site.call.as_str(), &at);
            self.instance(&binding.analyzed_definer, &at);
            self.binding_state(&binding.state, &at);
        }
        self.loads();
        for record in &s.access {
            let at = format_args!("access[{}]", record.id);
            match &record.runtime {
                PrincipalClaim::Value { value } => self.value(value.as_str(), &at),
                PrincipalClaim::Unknown { reason } => self.reason(reason, &at),
            }
        }
        for coverage in &s.coverage {
            let at = format_args!("coverage[{}]", coverage.check);
            self.subject(&coverage.scope, &at);
            match &coverage.state {
                CoverageState::NotPresent { evidence, .. } => {
                    for e in evidence {
                        self.evidence(e, &at);
                    }
                }
                CoverageState::ProfileMismatch { profile, failed } => {
                    self.profile(profile, &at);
                    if failed.is_empty() {
                        self.empty("ProfileMismatch.failed", &at);
                    }
                    let Ref::Slice(slice) = &coverage.scope else {
                        self.errors.push(ValidationError::ScopeNotASlice {
                            check: coverage.check.clone(),
                        });
                        continue;
                    };
                    for obligation in failed {
                        self.agrees(profile, slice, obligation, ObligationState::Fail, &at);
                    }
                }
                _ => {}
            }
        }
        self.findings_and_questions();
        self.capabilities();
        self.outcome();
    }

    // --- reference helpers --------------------------------------------------------------------

    fn dangling(&mut self, kind: &'static str, id: &str, at: &(impl fmt::Display + ?Sized)) {
        self.errors.push(ValidationError::Dangling {
            kind,
            id: id.to_string(),
            at: at.to_string(),
        });
    }

    fn empty(&mut self, what: &'static str, at: &(impl fmt::Display + ?Sized)) {
        self.errors.push(ValidationError::Empty {
            what,
            at: at.to_string(),
        });
    }

    fn artifact(&mut self, id: &ArtifactId, at: &(impl fmt::Display + ?Sized)) {
        if !self.index.artifacts.contains_key(id.as_str()) {
            self.dangling("artifact", id.as_str(), at);
        }
    }

    fn slice(&mut self, id: &SliceId, at: &(impl fmt::Display + ?Sized)) {
        if !self.index.slices.contains_key(id.as_str()) {
            self.dangling("slice", id.as_str(), at);
        }
    }

    fn instance(&mut self, id: &InstanceId, at: &(impl fmt::Display + ?Sized)) {
        if !self.index.instances.contains_key(id.as_str()) {
            self.dangling("instance", id.as_str(), at);
        }
    }

    fn listener(&mut self, id: &ListenerId, at: &(impl fmt::Display + ?Sized)) {
        if !self.listeners.contains(id.as_str()) {
            self.dangling("listener", id.as_str(), at);
        }
    }

    fn probe(&mut self, id: &ProbeId, at: &(impl fmt::Display + ?Sized)) {
        if !self.probes.contains(id.as_str()) {
            self.dangling("probe", id.as_str(), at);
        }
    }

    fn model(&mut self, id: &ModelId, at: &(impl fmt::Display + ?Sized)) {
        if !self.models.contains(id.as_str()) {
            self.dangling("model", id.as_str(), at);
        }
    }

    fn value(&mut self, id: &str, at: &(impl fmt::Display + ?Sized)) {
        if !self.values.contains(id) {
            self.dangling("value", id, at);
        }
    }

    fn profile(&mut self, profile: &ProfileRef, at: &(impl fmt::Display + ?Sized)) {
        if !self.profiles.contains(profile.as_str()) {
            self.dangling("profile", profile.as_str(), at);
        }
    }

    fn refset(&mut self, id: &str, at: &(impl fmt::Display + ?Sized)) {
        if !self.refsets.contains(id) {
            self.dangling("reference manifest", id, at);
        }
    }

    fn assumption(&mut self, id: &AssumptionId, at: &(impl fmt::Display + ?Sized)) {
        if !self.assumptions.contains(id.as_str()) {
            self.dangling("assumption", id.as_str(), at);
        }
    }

    fn process(&mut self, process: &ProcessRef, at: &(impl fmt::Display + ?Sized)) {
        if self.index.process_observation(process).is_none() {
            self.dangling("process", &process.pid.to_string(), at);
        }
    }

    fn config(&mut self, config: &ConfigRef, at: &(impl fmt::Display + ?Sized)) {
        self.instance(&config.file, at);
    }

    fn profile_rule(&mut self, rule: &ProfileRuleRef, at: &(impl fmt::Display + ?Sized)) {
        self.profile(&rule.profile, at);
    }

    fn function(&mut self, slice: &SliceId, id: &str, at: &(impl fmt::Display + ?Sized)) {
        let known = self
            .code
            .get(slice.as_str())
            .is_some_and(|c| c.functions.contains(id));
        if !known {
            self.dangling("function", id, at);
        }
    }

    fn call_ref(&mut self, slice: &SliceId, id: &str, at: &(impl fmt::Display + ?Sized)) {
        self.slice(slice, at);
        let known = self
            .code
            .get(slice.as_str())
            .is_some_and(|c| c.calls.contains(id));
        if !known {
            self.dangling("call site", id, at);
        }
    }

    fn loc(&mut self, slice: &SliceId, loc: &Loc, at: &(impl fmt::Display + ?Sized)) {
        match loc {
            Loc::Function(f) => self.function(slice, f.as_str(), at),
            Loc::CallSite(c) => self.call_ref(slice, c.as_str(), at),
            Loc::FileOffset(_) | Loc::VAddr(_) | Loc::Section { .. } | Loc::Symbol(_) => {}
        }
    }

    fn evidence(&mut self, evidence: &EvidenceRef, at: &(impl fmt::Display + ?Sized)) {
        match evidence {
            EvidenceRef::Artifact { artifact } => self.artifact(artifact, at),
            EvidenceRef::Code { slice, loc } => {
                self.slice(slice, at);
                self.loc(slice, loc, at);
            }
            EvidenceRef::Instance { instance } => self.instance(instance, at),
            EvidenceRef::Config(config) => self.config(config, at),
            EvidenceRef::Process { process } => self.process(process, at),
            EvidenceRef::Value { value } => self.value(value.as_str(), at),
            EvidenceRef::Access { access } => {
                if !self.access.contains(access.as_str()) {
                    self.dangling("access", access.as_str(), at);
                }
            }
            EvidenceRef::ProfileRule(rule) => self.profile_rule(rule, at),
            EvidenceRef::Model { model } => self.model(model, at),
            EvidenceRef::Listener { listener } => self.listener(listener, at),
            EvidenceRef::Probe { probe } => self.probe(probe, at),
        }
    }

    fn subject(&mut self, subject: &Ref, at: &(impl fmt::Display + ?Sized)) {
        match subject {
            Ref::Audit | Ref::Role(_) | Ref::SearchPath { .. } => {}
            Ref::Root(root) => {
                if !self.index.roots.contains_key(root.as_str()) {
                    self.dangling("root", root.as_str(), at);
                }
            }
            Ref::Artifact(a) => self.artifact(a, at),
            Ref::Slice(sl) | Ref::Component { slice: sl, .. } => self.slice(sl, at),
            Ref::Instance(i) => self.instance(i, at),
            Ref::Process(p) => self.process(p, at),
            Ref::Model(m) => self.model(m, at),
            Ref::Listener(l) => self.listener(l, at),
            Ref::Probe(p) => self.probe(p, at),
        }
    }

    fn reason(&mut self, reason: &UnknownReason, _at: &(impl fmt::Display + ?Sized)) {
        // Every UnknownReason is self-contained; `CheckIncomplete` may name any check, required
        // or not, so there is nothing to resolve.
        let _ = reason;
    }

    // --- facts --------------------------------------------------------------------------------

    fn artifacts_and_instances(&mut self) {
        let s = self.s;
        for artifact in &s.artifacts {
            for slice in &artifact.slices {
                if !slice
                    .id
                    .matches_parts(&artifact.id, slice.arch, slice.offset)
                    || slice.size == 0
                    || slice
                        .offset
                        .checked_add(slice.size)
                        .is_none_or(|end| end > artifact.size)
                {
                    self.errors.push(ValidationError::SliceMismatch {
                        slice: slice.id.clone(),
                    });
                }
            }
        }
        for instance in &s.instances {
            let at = format_args!("instances[{}]", instance.id);
            if !self.index.roots.contains_key(instance.root.as_str()) {
                self.dangling("root", instance.root.as_str(), &at);
            }
            if let InstanceContent::Read { artifact } = &instance.content {
                self.artifact(artifact, &at);
            }
            if instance.link_chain.is_empty() != instance.resolved.is_none() {
                self.errors.push(ValidationError::LinkChainInconsistent {
                    instance: instance.id.clone(),
                });
            }
            if let Some(proof) = &instance.path_proof {
                let valid = self
                    .index
                    .roots
                    .get(instance.root.as_str())
                    .is_some_and(|root| crate::dependency_path::valid_proof(root, instance, proof));
                if !valid {
                    self.dependency_error(&at, "invalid recorded parent proof");
                }
            }
            for source in &instance.discovered_by {
                match source {
                    crate::artifact::DiscoverySource::Walk => {}
                    crate::artifact::DiscoverySource::Argument => {
                        // A binary inspection's inputs, and the unit `--service-unit` names
                        // (PR-4d-1): both are named on the command line.
                        let unit = instance.root.as_str() == SERVICE_UNIT_ROOT;
                        if !crate::binary_input::is_binary_root(&instance.root) && !unit {
                            self.errors.push(ValidationError::BinaryInput {
                                at: instance.id.to_string(),
                                why: "discovered by Argument outside a binary inspection's roots \
                                      and the service-unit root"
                                    .to_string(),
                            });
                        }
                    }
                    crate::artifact::DiscoverySource::ServiceUnit { config } => {
                        self.config(config, &at)
                    }
                    crate::artifact::DiscoverySource::ProcessExe { process } => {
                        self.process(process, &at)
                    }
                    crate::artifact::DiscoverySource::Manifest { manifest } => {
                        self.instance(manifest, &at)
                    }
                }
            }
        }
    }

    /// A model's manifest and blobs exist; each blob is the one its well-formed digest names;
    /// each license is the text read from its license layer's blob.
    fn models(&mut self) {
        let s = self.s;
        let index = self.index;
        let placed = |id: &InstanceId| index.instances.get(id.as_str()).copied();
        for model in &s.models {
            let at = format_args!("models[{}]", model.id);
            self.instance(&model.manifest, &at);
            let manifest_root = placed(&model.manifest).map(|i| &i.root);
            for layer in &model.layers {
                let hex = layer.digest.as_str().and_then(digest_hex);
                let BlobLookup::Found { instance: blob } = &layer.blob else {
                    // Only a malformed digest is not looked up.
                    let not_looked_up = matches!(layer.blob, BlobLookup::NotLookedUp);
                    if not_looked_up != hex.is_none() {
                        self.errors.push(ValidationError::LayerBlobInconsistent {
                            model: model.id.clone(),
                            digest: String::from_utf8_lossy(layer.digest.as_bytes()).into_owned(),
                        });
                    }
                    continue;
                };
                self.instance(blob, &at);
                let consistent = match (hex, placed(blob)) {
                    (None, _) => false,
                    // Dangling: reported above.
                    (Some(_), None) => true,
                    (Some(hex), Some(inst)) => {
                        // The path as discovered: the root's path, then `blobs/sha256-<hex>`.
                        let root_path = index.roots.get(inst.root.as_str());
                        let at_its_path = root_path.is_none_or(|root| {
                            let mut expected = root.path.as_bytes().to_vec();
                            while expected.last() == Some(&b'/') {
                                expected.pop();
                            }
                            expected.extend_from_slice(b"/blobs/sha256-");
                            expected.extend_from_slice(hex.as_str().as_bytes());
                            inst.path.as_bytes() == expected.as_slice()
                        });
                        at_its_path && manifest_root.is_none_or(|root| *root == inst.root)
                    }
                };
                if !consistent {
                    self.errors.push(ValidationError::LayerBlobInconsistent {
                        model: model.id.clone(),
                        digest: String::from_utf8_lossy(layer.digest.as_bytes()).into_owned(),
                    });
                }
            }
            let read = |layer: &ModelLayer| match &placed(layer.blob.instance()?)?.content {
                InstanceContent::Read { artifact } => Some(artifact),
                InstanceContent::NotRead { .. } => None,
            };
            let more = &model.more_licenses;
            for license in model.license.iter().chain(more.iter().flatten()) {
                self.artifact(&license.artifact, &at);
            }
            let first = model
                .license
                .as_ref()
                .is_none_or(|l| model.license_layer().and_then(read) == Some(&l.artifact));
            // A session written before `more_licenses` has none, whatever its layers.
            let others = more.is_empty()
                || model
                    .more_license_layers()
                    .map(read)
                    .eq(more.iter().map(|l| l.as_ref().map(|l| &l.artifact)));
            if !first || !others {
                self.errors.push(ValidationError::LicenseInconsistent {
                    model: model.id.clone(),
                });
            }
        }
    }

    /// A listener's address is an IP address, and its owner a recorded process.
    fn listeners(&mut self) {
        let s = self.s;
        for listener in &s.listeners {
            let at = format_args!("listeners[{}]", listener.id);
            if listener.address.parse::<core::net::IpAddr>().is_err() {
                self.errors.push(ValidationError::ListenerAddressInvalid {
                    listener: listener.id.clone(),
                });
            }
            if let crate::listener::ListenerOwner::Process { process } = &listener.owner {
                self.process(process, &at);
            }
        }
    }

    /// Each requested target is valid, loopback unless allowed remote, and probed exactly once;
    /// each probe was requested and is identified by its target.
    fn probes(&mut self) {
        let s = self.s;
        let mut requested = BTreeSet::new();
        for feature in &s.request.active {
            let ActiveFeature::ApiProbe {
                address,
                port,
                allow_remote,
            } = feature;
            let Some(target) = probe_target(address, *port) else {
                self.errors.push(ValidationError::ActiveTargetInvalid {
                    target: format!("{address}:{port}"),
                });
                continue;
            };
            if !allow_remote && !is_loopback(target.ip()) {
                self.errors.push(ValidationError::RemoteNotAllowed {
                    target: target.to_string(),
                });
            }
            requested.insert(ProbeId::api(target));
        }
        for probe in &s.probes {
            let identified = probe_target(&probe.address, probe.port)
                .is_some_and(|target| ProbeId::api(target) == probe.id);
            if !identified {
                self.errors.push(ValidationError::ProbeTargetInvalid {
                    probe: probe.id.clone(),
                });
            } else if !requested.contains(&probe.id) {
                self.errors.push(ValidationError::ProbeNotRequested {
                    probe: probe.id.clone(),
                });
            }
        }
        for probe in requested {
            if !self.probes.contains(probe.as_str()) {
                self.errors.push(ValidationError::ProbeMissing { probe });
            }
        }
    }

    /// `runtime_api.version` coverage is about one probe: it is scoped to a probe, every probe
    /// has it, and it closes the check only as that probe's outcome supports. A refused
    /// connection is evidence for that check only, and rests on refused probes. A gap never
    /// contradicts an outcome.
    fn probe_coverage(&mut self) {
        let s = self.s;
        let outcome = |id: &ProbeId| s.probes.iter().find(|p| p.id == *id).map(|p| &p.result);
        for probe in &s.probes {
            let covered = s.coverage.iter().any(|c| {
                c.check.as_str() == RUNTIME_API_VERSION && c.scope == Ref::Probe(probe.id.clone())
            });
            if !covered {
                self.errors.push(ValidationError::ProbeUncovered {
                    probe: probe.id.clone(),
                });
            }
        }
        for c in &s.coverage {
            let version = c.check.as_str() == RUNTIME_API_VERSION;
            if let CoverageState::NotPresent {
                evidence,
                basis: AbsenceBasis::ConnectionRefused,
                ..
            } = &c.state
            {
                if !version {
                    self.errors.push(ValidationError::RefusalForAnotherCheck {
                        check: c.check.clone(),
                    });
                }
                let probes: Vec<&ProbeId> = evidence
                    .iter()
                    .filter_map(|e| match e {
                        EvidenceRef::Probe { probe } => Some(probe),
                        _ => None,
                    })
                    .collect();
                let refused = !probes.is_empty()
                    && probes
                        .iter()
                        .all(|p| matches!(outcome(p), Some(ProbeResult::Refused)));
                if !refused {
                    self.errors.push(ValidationError::RefusalNotObserved {
                        check: c.check.clone(),
                    });
                }
            }
            if !version {
                continue;
            }
            let Ref::Probe(id) = &c.scope else {
                self.errors.push(ValidationError::ScopeNotAProbe {
                    check: c.check.clone(),
                });
                continue;
            };
            // An unknown probe is reported as dangling.
            let Some(result) = outcome(id) else {
                continue;
            };
            let why = match (&c.state, result) {
                (
                    CoverageState::Complete,
                    ProbeResult::Answered {
                        status: 200,
                        version: Some(_),
                    },
                ) => None,
                (CoverageState::Complete, _) => Some("Complete needs a 200 answer with a version"),
                (
                    CoverageState::NotPresent {
                        evidence,
                        basis: AbsenceBasis::ConnectionRefused,
                        ..
                    },
                    ProbeResult::Refused,
                ) => (!evidence.contains(&EvidenceRef::Probe { probe: id.clone() }))
                    .then_some("the absence must cite the probe it rests on"),
                (CoverageState::NotPresent { .. }, _) => {
                    Some("NotPresent needs a refused connection, on the basis ConnectionRefused")
                }
                (CoverageState::OutOfScope { .. }, _) => {
                    Some("a requested probe is never out of scope")
                }
                _ => None,
            };
            if let Some(why) = why {
                self.errors.push(ValidationError::CoverageContradictsProbe {
                    check: c.check.clone(),
                    probe: id.clone(),
                    why,
                });
            }
        }
    }

    fn processes(&mut self) {
        let s = self.s;
        for obs in &s.processes {
            let at = format_args!("processes[{}]", obs.process.pid);
            if let ProcessExe::Instance { instance } = &obs.exe {
                self.instance(instance, &at);
            }
            for mapping in &obs.mappings {
                if mapping.process != obs.process {
                    self.errors.push(ValidationError::MappingOfAnotherProcess {
                        pid: mapping.process.pid,
                        at: at.to_string(),
                    });
                }
                if let Some(instance) = &mapping.instance {
                    self.instance(instance, &at);
                }
                if let (Some(crate::NsInode::Inode(process_ns)), Some(collector_ns)) =
                    (&obs.mnt_ns, s.observation.mnt_ns)
                {
                    let decided = match mapping.same_mount_ns {
                        Tri::Yes { .. } => Some(true),
                        Tri::No { .. } => Some(false),
                        Tri::Unknown { .. } => None,
                    };
                    if decided.is_some_and(|same| same != (*process_ns == collector_ns)) {
                        self.process_error(
                            &at,
                            "mapping namespace claim contradicts process.mnt_ns",
                        );
                    }
                }
                self.tri(&mapping.same_mount_ns, &at);
            }
        }
    }

    fn origin(&mut self, origin: &ValueOrigin, at: &(impl fmt::Display + ?Sized)) {
        match origin {
            ValueOrigin::Configured { file, .. } => self.config(file, at),
            ValueOrigin::PredictedLaunch { from, .. } => {
                for value in from {
                    self.value(value.as_str(), at);
                }
            }
            ValueOrigin::ObservedProcess { process, .. } => self.process(process, at),
            ValueOrigin::ChildDerived { by, from, .. } => {
                self.profile_rule(by, at);
                for value in from {
                    self.value(value.as_str(), at);
                }
            }
        }
    }

    /// The status rule (PR-4c-1 spec §5) and I1. `Signature` is not identity evidence: no rule
    /// counts it.
    fn new_check(&self, check: &str) -> bool {
        self.index.new_check(check)
    }

    fn new_coverage(&mut self, check: &str, scope: &crate::Ref) -> Option<&'a crate::Coverage> {
        let entry = self.index.coverage_occurrence(check, scope);
        if let Some(coverage) = entry.and_then(|entry| entry.unique()) {
            Some(coverage)
        } else {
            self.dependency_error(
                &format_args!("{check} on {scope:?}"),
                "new check requires exactly one coverage entry for its scope",
            );
            None
        }
    }

    fn value_error(&mut self, at: &(impl fmt::Display + ?Sized), why: &'static str) {
        self.errors.push(ValidationError::ProcessValue {
            at: at.to_string(),
            why,
        });
    }

    fn dependency_error(&mut self, at: &(impl fmt::Display + ?Sized), why: &'static str) {
        self.errors.push(ValidationError::DependencyContext {
            at: at.to_string(),
            why,
        });
    }

    /// Whether a `Complete` dependency check would hide a file that was not analyzed or a name
    /// that nothing accounts for.
    fn dependency_has_gap(
        &self,
        instance: &crate::FileInstance,
        accounts: &crate::dependency_accounting::Accounts<'_>,
    ) -> bool {
        let crate::InstanceContent::Read { artifact } = &instance.content else {
            return false;
        };
        let Some(artifact) = self.index.artifacts.get(artifact.as_str()).copied() else {
            return true;
        };
        match artifact.format {
            crate::Format::MachO | crate::Format::MachOFat => true,
            crate::Format::Elf {
                kind: crate::ElfType::Exec | crate::ElfType::Dyn,
            } => {
                if instance.stability != crate::Stability::NoChangeDetected {
                    return true;
                }
                let Some(slice) = artifact
                    .slices
                    .first()
                    .filter(|_| artifact.slices.len() == 1)
                else {
                    return true;
                };
                let Some(facts) = self.index.binaries.get(slice.id.as_str()).copied() else {
                    return true;
                };
                let crate::ContainerFacts::Elf(elf) = &facts.container else {
                    return true;
                };
                let Some(abi) = elf.abi else {
                    return true;
                };
                elf.needed.iter().any(|needed| {
                    accounts.source(&instance.id, slice.arch, &abi, needed)
                        == crate::dependency_accounting::NameSource::Missing
                }) || !facts.gaps.is_empty()
                    || !abi.is_64
                    || !matches!(
                        (slice.arch, abi.machine),
                        (crate::Arch::X86_64, 62) | (crate::Arch::Aarch64, 183)
                    )
                    || (slice.arch == crate::Arch::X86_64 && !abi.little_endian)
            }
            _ => false,
        }
    }

    fn declares_dependency(&self, instance: &crate::FileInstance) -> bool {
        crate::dependency_accounting::elf(instance, &self.index.artifacts, &self.index.binaries)
            .is_some_and(|(artifact, _, elf, _)| {
                !matches!(
                    artifact.format,
                    crate::Format::Elf {
                        kind: crate::ElfType::Rel
                    }
                ) && !elf.needed.is_empty()
            })
    }

    fn lists_resolution_limits(&self, check: &str, scope: &crate::Ref) -> bool {
        self.index
            .coverage_occurrence(check, scope)
            .and_then(|entry| entry.unique())
            .is_some_and(
                |c| matches!(&c.state, CoverageState::Partial { missing } if !missing.is_empty()),
            )
    }

    fn deps_values_coverage(&mut self) {
        use crate::{
            is_binary_inspection, is_binary_root, CoverageState, ProcessValueRead, Ref, TriValue,
            ValueKey, ValueOrigin, ARTIFACTS_DEPENDENCIES, ARTIFACTS_DEPENDENCY_RESOLUTION,
            BINARY_CONTAINER, BINARY_DEPENDENCIES, BINARY_DEPENDENCY_RESOLUTION, INSTALL_ROOT,
            RUNTIME_ROLE, SERVICE_UNIT_ROOT, VALUES_CONFIGURED, VALUES_OBSERVED,
        };
        let s = self.s;
        let index = self.index;
        let root = |name: &str| index.roots.get(name).copied();
        if self.new_check(VALUES_CONFIGURED) {
            let scope = root(SERVICE_UNIT_ROOT).map_or(Ref::Audit, |r| Ref::Root(r.id.clone()));
            if let Some(c) = self.new_coverage(VALUES_CONFIGURED, &scope) {
                let at = format_args!("coverage[values.configured]");
                if root(SERVICE_UNIT_ROOT).is_some() {
                    if !matches!(c.state, CoverageState::Partial { .. }) {
                        self.dependency_error(
                            &at,
                            "supplied-unit values.configured must remain Partial",
                        );
                    }
                    for value in &s.values {
                        if matches!(value.origin, ValueOrigin::PredictedLaunch { .. })
                            && !matches!(value.value, TriValue::Unknown { .. })
                        {
                            self.value_error(
                                &format_args!("values[{}]", value.id),
                                "supplied-unit effective predictions must remain Unknown",
                            );
                        }
                    }
                } else if root(INSTALL_ROOT).is_some() {
                    if !matches!(c.state, CoverageState::OutOfScope { .. }) {
                        self.dependency_error(
                            &at,
                            "values.configured without a supplied unit must be OutOfScope",
                        );
                    }
                } else if !matches!(c.state, CoverageState::Skipped { .. }) {
                    self.dependency_error(
                        &at,
                        "values.configured without an installation must be Skipped",
                    );
                }
            }
            for c in self.index.coverage_for_check(VALUES_CONFIGURED) {
                if c.scope != scope {
                    self.dependency_error(
                        &format_args!("coverage[values.configured]"),
                        "values.configured has an unexpected scope",
                    );
                }
            }
        }
        if self.new_check(VALUES_OBSERVED) {
            let audit = self.new_coverage(VALUES_OBSERVED, &Ref::Audit);
            if s.request.mode == crate::Mode::Static
                && audit.is_some_and(|c| !matches!(c.state, CoverageState::Skipped { .. }))
            {
                self.dependency_error(
                    &format_args!("coverage[values.observed]"),
                    "static values.observed must be Skipped",
                );
            }
            for obs in &s.processes {
                let scope = Ref::Process(obs.process.clone());
                let Some(c) = self.new_coverage(VALUES_OBSERVED, &scope) else {
                    continue;
                };
                let rows = self.index.observed_summary(&obs.process);
                if let CoverageState::OutOfScope { .. } = c.state {
                    let holds = self.index.listener_holds_process(&obs.process);
                    if !holds
                        || rows.is_some_and(|rows| rows.count != 0)
                        || obs.roles.iter().any(|r| r.as_str() == RUNTIME_ROLE)
                    {
                        self.dependency_error(
                            &format_args!("values.observed on {}", obs.process.pid),
                            "values.observed cannot exclude a selected process",
                        );
                    }
                }
                if c.state == CoverageState::Complete {
                    let one = |key: &ValueKey, read: ProcessValueRead, absent_allowed: bool| {
                        let matching = self
                            .index
                            .observed_key_occurrence(&obs.process, key)
                            .and_then(|entry| entry.unique());
                        matches!(matching, Some(v) if matches!(&v.origin,
                            ValueOrigin::ObservedProcess { read: Some(actual), .. } if *actual == read)
                            && (matches!(v.value, TriValue::Known(_)) || (absent_allowed && matches!(v.value, TriValue::Absent))))
                    };
                    let mut complete = one(&ValueKey::Cwd, ProcessValueRead::Cwd, false)
                        && one(&ValueKey::User, ProcessValueRead::EffectiveUid, false)
                        && one(&ValueKey::Group, ProcessValueRead::EffectiveGid, false);
                    if s.request.observe_env {
                        for name in [
                            "CUDA_VISIBLE_DEVICES",
                            "DYLD_LIBRARY_PATH",
                            "GGML_BACKEND_DIR",
                            "GGML_BACKEND_PATH",
                            "HIP_VISIBLE_DEVICES",
                            "LD_LIBRARY_PATH",
                            "OLLAMA_HOST",
                            "OLLAMA_LIBRARY_PATH",
                            "OLLAMA_MODELS",
                        ] {
                            complete &= one(
                                &ValueKey::Env(crate::UntrustedText::new(name)),
                                ProcessValueRead::InitialEnvironment,
                                true,
                            );
                        }
                    }
                    complete &= !rows.is_some_and(|rows| rows.has_unknown);
                    if !complete {
                        self.value_error(
                            &format_args!("values.observed on {}", obs.process.pid),
                            "Complete values.observed has unknown or missing requested values",
                        );
                    }
                }
            }
            for c in self.index.coverage_for_check(VALUES_OBSERVED) {
                if !matches!(c.scope, Ref::Audit | Ref::Process(_)) {
                    self.dependency_error(
                        &format_args!("coverage[values.observed]"),
                        "values.observed must be scoped to Audit or Process",
                    );
                }
            }
        }
        let accounts = s
            .coverage
            .iter()
            .any(|c| {
                matches!(
                    c.check.as_str(),
                    ARTIFACTS_DEPENDENCIES | BINARY_DEPENDENCIES
                ) && c.state == CoverageState::Complete
            })
            .then(|| {
                crate::dependency_accounting::Accounts::new(
                    &s.instances,
                    &self.index.artifacts,
                    &self.index.binaries,
                    &s.relations,
                )
            });
        if self.new_check(ARTIFACTS_DEPENDENCIES) {
            let scope = root(INSTALL_ROOT).map_or(Ref::Audit, |r| Ref::Root(r.id.clone()));
            if let Some(c) = self.new_coverage(ARTIFACTS_DEPENDENCIES, &scope) {
                if root(INSTALL_ROOT).is_none() && !matches!(c.state, CoverageState::Skipped { .. })
                {
                    self.dependency_error(
                        &format_args!("coverage[artifacts.dependencies]"),
                        "dependencies without an installation must be Skipped",
                    );
                }
                if let Some(accounts) = accounts
                    .as_ref()
                    .filter(|_| c.state == CoverageState::Complete)
                {
                    let files = || {
                        s.instances
                            .iter()
                            .filter(|i| i.root.as_str() == INSTALL_ROOT)
                    };
                    if files().any(|i| self.dependency_has_gap(i, accounts)) {
                        self.dependency_error(
                            &format_args!("coverage[artifacts.dependencies]"),
                            "Complete dependencies omit a missing name or an unanalyzed file",
                        );
                    }
                    if files().any(|i| self.declares_dependency(i))
                        && !self.lists_resolution_limits(ARTIFACTS_DEPENDENCY_RESOLUTION, &scope)
                    {
                        self.dependency_error(
                            &format_args!("coverage[artifacts.dependencies]"),
                            "Complete dependencies need the limits in artifacts.dependency_resolution",
                        );
                    }
                }
                if c.state == CoverageState::Complete
                    && s.coverage.iter().any(|d| {
                        matches!(
                            d.check.as_str(),
                            crate::ARTIFACTS_DISCOVERY | crate::ARTIFACTS_CONTAINER
                        ) && d.scope == scope
                            && !d.state.can_close()
                    })
                {
                    self.dependency_error(
                        &format_args!("coverage[artifacts.dependencies]"),
                        "Complete dependencies contradict incomplete discovery",
                    );
                }
            }
            for c in self.index.coverage_for_check(ARTIFACTS_DEPENDENCIES) {
                if c.scope != scope {
                    self.dependency_error(
                        &format_args!("coverage[artifacts.dependencies]"),
                        "artifacts.dependencies has an unexpected scope",
                    );
                }
            }
        }
        if self.new_check(BINARY_DEPENDENCIES) {
            if is_binary_inspection(&s.request) {
                for instance in s.instances.iter().filter(|i| is_binary_root(&i.root)) {
                    let scope = Ref::Instance(instance.id.clone());
                    let Some(c) = self.new_coverage(BINARY_DEPENDENCIES, &scope) else {
                        continue;
                    };
                    if let Some(accounts) = accounts
                        .as_ref()
                        .filter(|_| c.state == CoverageState::Complete)
                    {
                        if self.dependency_has_gap(instance, accounts) {
                            self.dependency_error(
                                &format_args!("binary.dependencies on {}", instance.id),
                                "Complete dependencies omit a missing name or an unanalyzed file",
                            );
                        }
                        if self.declares_dependency(instance)
                            && !self.lists_resolution_limits(BINARY_DEPENDENCY_RESOLUTION, &scope)
                        {
                            self.dependency_error(
                                &format_args!("binary.dependencies on {}", instance.id),
                                "Complete dependencies need the limits in binary.dependency_resolution",
                            );
                        }
                    }
                    let container = self
                        .index
                        .coverage_occurrence(BINARY_CONTAINER, &scope)
                        .map(|entry| entry.first);
                    if c.state == CoverageState::Complete
                        && container.is_none_or(|d| !d.state.can_close())
                    {
                        self.dependency_error(
                            &format_args!("binary.dependencies on {}", instance.id),
                            "Complete dependencies contradict incomplete binary.container",
                        );
                    }
                }
                for c in self.index.coverage_for_check(BINARY_DEPENDENCIES) {
                    if !matches!(&c.scope, Ref::Instance(id) if self.index.binary_inputs.contains_key(id.as_str()))
                    {
                        self.dependency_error(
                            &format_args!("coverage[binary.dependencies]"),
                            "binary.dependencies must be scoped to a binary input instance",
                        );
                    }
                }
            } else if self
                .new_coverage(BINARY_DEPENDENCIES, &Ref::Audit)
                .is_some_and(|c| !matches!(c.state, CoverageState::Skipped { .. }))
            {
                self.dependency_error(
                    &format_args!("coverage[binary.dependencies]"),
                    "binary.dependencies without binary inputs must be Skipped",
                );
            }
        }
        for relation in &s.relations {
            if matches!(relation, crate::Relation::Candidate { context: None, .. })
                && (self.new_check(ARTIFACTS_DEPENDENCIES) || self.new_check(BINARY_DEPENDENCIES))
            {
                self.dependency_error(
                    &format_args!("relations[Candidate]"),
                    "new dependency checks require Candidate context",
                );
            }
            let crate::Relation::Candidate {
                context: Some(context),
                ..
            } = relation
            else {
                continue;
            };
            let Some(requester) = self
                .index
                .instances
                .get(context.requester.as_str())
                .copied()
            else {
                continue;
            };
            let (check, scope) = if is_binary_root(&requester.root) {
                (BINARY_DEPENDENCIES, Ref::Instance(requester.id.clone()))
            } else {
                (ARTIFACTS_DEPENDENCIES, Ref::Root(requester.root.clone()))
            };
            if self.new_check(check) {
                if let Some(c) = self.new_coverage(check, &scope) {
                    if matches!(
                        c.state,
                        CoverageState::OutOfScope { .. }
                            | CoverageState::Skipped { .. }
                            | CoverageState::NotPresent { .. }
                            | CoverageState::Unsupported { .. }
                    ) {
                        self.dependency_error(
                            &format_args!("dependency context for {}", requester.id),
                            "contextual Candidate contradicts its dependency coverage",
                        );
                    }
                }
            }
        }
    }

    fn process_value(&mut self, value: &ProcessValue, at: &(impl fmt::Display + ?Sized)) {
        let guarded = self.new_check(crate::VALUES_OBSERVED);
        let ValueOrigin::ObservedProcess { source, read, .. } = &value.origin else {
            return;
        };
        let Some(read) = read else {
            if guarded {
                self.value_error(at, "values.observed requires explicit read provenance");
            }
            return; // a session without the new check preserves the old source contract
        };
        if self.s.request.mode != Mode::Observe {
            self.value_error(at, "process read requires observe mode");
        }
        if *source != ObsSource::Proc {
            self.value_error(at, "process read requires Proc source");
        }
        if *read == ProcessValueRead::InitialEnvironment && !self.s.request.observe_env {
            self.value_error(at, "initial environment requires observe_env");
        }
        let ValueOrigin::ObservedProcess { process, .. } = &value.origin else {
            return;
        };
        if self.index.process_observation(process).is_some() {
            let known = self.index.process_has_role(process, &value.process_role);
            let label = value
                .process_role
                .as_str()
                .strip_prefix("observed:")
                .is_some_and(|hex| {
                    hex.len() == 64
                        && hex
                            .bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                });
            if !known && !label {
                self.value_error(
                    at,
                    "observed value role is neither this process's role nor an observation label",
                );
            }
        }
        if let ValueKey::Env(name) = &value.key {
            if !crate::allowlisted_env_name(name.as_bytes()) {
                self.value_error(at, "initial environment key is not allowlisted");
            }
        }
        if !matches!(
            (read, &value.key),
            (ProcessValueRead::Cwd, ValueKey::Cwd)
                | (ProcessValueRead::EffectiveUid, ValueKey::User)
                | (ProcessValueRead::EffectiveGid, ValueKey::Group)
                | (ProcessValueRead::InitialEnvironment, ValueKey::Env(_))
        ) {
            self.value_error(at, "process read does not match value key");
        }
    }

    fn dependency_placement(
        &mut self,
        id: &InstanceId,
        at: &(impl fmt::Display + ?Sized),
    ) -> Option<(&'a Artifact, &'a Slice, ElfAbi)> {
        self.instance(id, at);
        let instance = self.index.instances.get(id.as_str()).copied()?;
        let InstanceContent::Read { artifact } = &instance.content else {
            self.dependency_error(at, "dependency needs a stable read ELF placement");
            return None;
        };
        let artifact = self.index.artifacts.get(artifact.as_str()).copied()?;
        if instance.stability != Stability::NoChangeDetected
            || instance.stat.mode & 0o170_000 != 0o100_000
            || !matches!(
                artifact.format,
                Format::Elf {
                    kind: ElfType::Exec | ElfType::Dyn
                }
            )
        {
            self.dependency_error(at, "dependency needs a stable read ELF placement");
            return None;
        }
        if artifact.slices.len() != 1 {
            self.dependency_error(at, "dependency needs exactly one ELF slice");
            return None;
        }
        let slice = &artifact.slices[0];
        let abi = self
            .index
            .binaries
            .get(slice.id.as_str())
            .and_then(|facts| match &facts.container {
                ContainerFacts::Elf(elf) => elf.abi,
                _ => None,
            });
        let Some(abi) = abi else {
            self.dependency_error(at, "dependency needs a supported matching ELF ABI");
            return None;
        };
        let supported = matches!(
            (slice.arch, abi.machine),
            (Arch::X86_64, 62) | (Arch::Aarch64, 183)
        );
        if !supported || !abi.is_64 || (slice.arch == Arch::X86_64 && !abi.little_endian) {
            self.dependency_error(at, "dependency needs a supported matching ELF ABI");
            return None;
        }
        Some((artifact, slice, abi))
    }

    fn dependency_elf(
        &self,
        id: &InstanceId,
    ) -> Option<(&'a crate::FileInstance, &'a crate::ElfFacts, &'a SliceId)> {
        let file = self.index.instances.get(id.as_str()).copied()?;
        let InstanceContent::Read { artifact } = &file.content else {
            return None;
        };
        let artifact = self.index.artifacts.get(artifact.as_str()).copied()?;
        let [slice] = artifact.slices.as_slice() else {
            return None;
        };
        let facts = self.index.binaries.get(slice.id.as_str()).copied()?;
        let ContainerFacts::Elf(elf) = &facts.container else {
            return None;
        };
        Some((file, elf, &slice.id))
    }

    fn dependency_search_rule(
        &self,
        needed: &crate::UntrustedText,
        via: SearchRule,
        context: &DependencyContext,
        cwd: Option<(&crate::ValueId, &[u8])>,
    ) -> Result<(), &'static str> {
        use crate::dependency_path::{expand, parent};
        use crate::{DependencySearch, ProcessValueRead, TriValue, ValueKey, ValueOrigin};
        let (requester, elf, slice) = self
            .dependency_elf(&context.requester)
            .ok_or("search witness requester ELF facts unavailable")?;
        let mut required = vec![];
        let (raw, owner, direct) = match (&context.search, via) {
            (DependencySearch::DirectPath, SearchRule::DirectPath) => {
                if !needed.as_bytes().contains(&b'/') {
                    return Err("DirectPath must match a dependency containing a slash");
                }
                (needed.as_bytes(), requester, true)
            }
            (DependencySearch::DefaultDir { index }, SearchRule::DefaultDir) => {
                let raw = crate::dependency_search::DEFAULT_DIRS
                    .get(usize::from(*index))
                    .ok_or("default-directory witness is out of range")?;
                (*raw, requester, false)
            }
            (DependencySearch::Runpath { entry, component }, SearchRule::Runpath) => (
                self.index
                    .search_parts
                    .elf(slice, true, *entry, *component)?,
                requester,
                false,
            ),
            (
                DependencySearch::Rpath {
                    owner,
                    entry,
                    component,
                },
                SearchRule::Rpath,
            ) => {
                if !elf.runpath.is_empty() {
                    return Err("requester RUNPATH suppresses RPATH search");
                }
                if !context.loader_chain.contains(owner) {
                    return Err("RPATH owner is outside loader_chain");
                }
                let (file, owner_elf, owner_slice) = self
                    .dependency_elf(owner)
                    .ok_or("RPATH owner ELF facts unavailable")?;
                if !owner_elf.runpath.is_empty() {
                    return Err("owner RUNPATH suppresses its RPATH");
                }
                (
                    self.index
                        .search_parts
                        .elf(owner_slice, false, *entry, *component)?,
                    file,
                    false,
                )
            }
            (DependencySearch::LdLibraryPath { value, component }, SearchRule::LdLibraryPath) => {
                if !context.values.contains(value) {
                    return Err("LD_LIBRARY_PATH witness is not a contextual input");
                }
                let v = self
                    .index
                    .process_values
                    .get(value.as_str())
                    .copied()
                    .ok_or("LD_LIBRARY_PATH witness value is missing")?;
                if !self.s.request.observe_env
                    || self.s.request.mode != Mode::Observe
                    || !matches!(&v.key, ValueKey::Env(name) if name.as_bytes() == b"LD_LIBRARY_PATH")
                    || !matches!(&v.value, TriValue::Known(_))
                    || !matches!(&v.origin, ValueOrigin::ObservedProcess {
                        process, source: ObsSource::Proc, read: Some(ProcessValueRead::InitialEnvironment),
                    } if context.process.as_ref() == Some(process))
                {
                    return Err("LD_LIBRARY_PATH witness requires a Known qualified same-process initial value");
                }
                let first = context
                    .loader_chain
                    .first()
                    .ok_or("loader_chain must end at requester")?;
                let (owner, _, _) = self
                    .dependency_elf(first)
                    .ok_or("environment ORIGIN owner is unavailable")?;
                required.push(value.clone());
                (
                    self.index.search_parts.environment(value, *component)?,
                    owner,
                    false,
                )
            }
            _ => return Err("search witness does not match via"),
        };
        let expanded = expand(
            raw,
            crate::dependency_path::bounded_parent(owner.path.as_bytes())?,
        )?;
        let (absolute, uses_cwd) =
            crate::dependency_search::absolute(&expanded, cwd.map(|(_, path)| path))?;
        if uses_cwd {
            let (id, _) = cwd.ok_or("dependency cwd: qualified same-process cwd required")?;
            required.push(id.clone());
        }
        let directory = if direct { parent(&absolute) } else { absolute };
        if directory != context.search_dir.as_bytes() {
            return Err("search rule does not derive the recorded directory");
        }
        if context.values.len() != required.len()
            || required.iter().any(|id| !context.values.contains(id))
        {
            return Err("context values do not exactly match search witness inputs");
        }
        Ok(())
    }

    fn dependency_relations(&mut self) {
        let s = self.s;
        let mut locally_valid = vec![false; s.relations.len()];
        for (i, relation) in s.relations.iter().enumerate() {
            let before = self.errors.len();
            self.relation(relation);
            locally_valid[i] = self.errors.len() == before
                && matches!(
                    relation,
                    crate::Relation::Candidate {
                        context: Some(_),
                        ..
                    }
                );
        }
        for i in crate::dependency_search::ungrounded(&s.relations, &locally_valid) {
            self.dependency_error(&format_args!("relations[{i}]"),
                "loader_chain has no locally valid Candidate for its exact process and ordered prefix");
        }
    }

    fn dependency_context(
        &mut self,
        from: &SliceId,
        needed: &crate::UntrustedText,
        candidate: &InstanceId,
        via: SearchRule,
        context: &DependencyContext,
        at: &(impl fmt::Display + ?Sized),
    ) {
        let requester = self.dependency_placement(&context.requester, at);
        if requester.is_some_and(|(_, slice, _)| slice.id != *from) {
            self.dependency_error(at, "requester does not own from slice");
        }
        let target = self.dependency_placement(candidate, at);
        if let Some((artifact, _, _)) = target {
            if artifact.format != (Format::Elf { kind: ElfType::Dyn }) {
                self.dependency_error(at, "candidate must be ET_DYN");
            }
        }
        if let (Some((_, a, abi_a)), Some((_, b, abi_b))) = (requester, target) {
            if a.arch != b.arch || abi_a != abi_b {
                self.dependency_error(at, "dependency needs a supported matching ELF ABI");
            }
        }
        let declares = self.index.has_elf_declaration(from.as_str(), needed);
        if !declares {
            self.dependency_error(at, "candidate has no matching ELF declaration");
        }
        if !self.index.search_parts.needed(from, needed) {
            self.dependency_error(at, "candidate name is not in requester DT_NEEDED");
        }
        if needed.as_bytes().contains(&b'/') != (via == SearchRule::DirectPath) {
            self.dependency_error(at, "DirectPath must match a dependency containing a slash");
        }
        if !context.search_dir.as_bytes().starts_with(b"/")
            || context.search_dir.as_bytes().contains(&0)
        {
            self.dependency_error(at, "dependency search_dir must be an absolute path");
        }
        if context.loader_chain.last() != Some(&context.requester) {
            self.dependency_error(at, "loader_chain must end at requester");
        }
        let mut seen = HashSet::new();
        for owner in &context.loader_chain {
            if !seen.insert(owner) {
                self.dependency_error(at, "loader_chain repeats an instance");
            }
            let ancestor = self.dependency_placement(owner, at);
            if let (Some((_, a, aa)), Some((_, b, ab))) = (requester, ancestor) {
                if a.arch != b.arch || aa != ab {
                    self.dependency_error(at, "loader_chain needs a supported matching ELF ABI");
                }
            }
        }
        if let Some(process) = &context.process {
            self.process(process, at);
            if self.s.request.mode != Mode::Observe {
                self.dependency_error(at, "process dependency context requires observe mode");
            }
            if let Some(obs) = self.index.process_observations.get(process).copied() {
                if !matches!(&obs.exe, crate::ProcessExe::Instance { instance }
                    if context.loader_chain.first() == Some(instance))
                {
                    self.dependency_error(at, "process seed is not the recorded executable");
                }
                if !matches!(&obs.mnt_ns, Some(NsInode::Inode(n)) if Some(*n) == self.s.observation.mnt_ns)
                {
                    self.dependency_error(
                        at,
                        "process seed requires the collector mount namespace",
                    );
                }
            }
        }
        if context.process.is_none() && !context.values.is_empty() {
            self.dependency_error(at, "dependency values require a process");
        }
        let mut values = HashSet::new();
        let mut has_library_path = false;
        let mut cwd = None;
        let mut cwd_id = None;
        let mut cwd_count = 0usize;
        for id in &context.values {
            self.value(id.as_str(), at);
            if !values.insert(id) {
                self.dependency_error(at, "dependency input repeats a value");
            }
            let Some(value) = self.index.process_value(id.as_str()) else {
                continue;
            };
            let ValueOrigin::ObservedProcess {
                process,
                read,
                source,
            } = &value.origin
            else {
                self.dependency_error(
                    at,
                    "dependency input is not an observed value of this process",
                );
                continue;
            };
            let same_process_read =
                context.process.as_ref() == Some(process) && *source == ObsSource::Proc;
            if !same_process_read {
                self.dependency_error(
                    at,
                    "dependency input is not an observed value of this process",
                );
            }
            let unique = self
                .index
                .observed_values
                .get(process)
                .and_then(|rows| rows.keys.get(&crate::index::ObservedKey::of(&value.key)))
                .and_then(|entry| entry.unique())
                .is_some_and(|only| only.id == *id);
            if !unique {
                self.dependency_error(at, "dependency input key is not unique for this process");
            }
            if matches!(value.value, TriValue::Unknown { .. }) {
                self.dependency_error(at, "dependency input is unknown");
            }
            match (&value.key, read) {
                (ValueKey::Env(name), Some(ProcessValueRead::InitialEnvironment))
                    if name.as_bytes() == b"LD_LIBRARY_PATH" =>
                {
                    if matches!(value.value, TriValue::Known(_)) {
                        has_library_path = true;
                    }
                }
                (ValueKey::Cwd, Some(ProcessValueRead::Cwd)) => {
                    cwd_count += 1;
                    let namespace = self
                        .index
                        .process_observation(process)
                        .and_then(|p| p.mnt_ns.as_ref());
                    let same = matches!(namespace, Some(NsInode::Inode(n)) if Some(*n) == self.s.observation.mnt_ns);
                    if !same {
                        self.dependency_error(at, "cwd requires the collector mount namespace");
                    }
                    match &value.value {
                        TriValue::Known(path) => {
                            match crate::dependency_path::qualify_cwd(path.as_bytes()) {
                                Ok(()) => {
                                    if same_process_read
                                        && same
                                        && self.s.request.mode == Mode::Observe
                                    {
                                        cwd = Some(path.as_bytes());
                                        cwd_id = Some(id);
                                    }
                                }
                                Err(why) => self.dependency_error(at, why),
                            }
                        }
                        _ => self.dependency_error(
                            at,
                            "dependency cwd must be known absolute and not deleted",
                        ),
                    }
                }
                _ => self.dependency_error(at, "input read is not a dependency input"),
            }
        }
        if via == SearchRule::LdLibraryPath && !has_library_path {
            self.dependency_error(
                at,
                "LdLibraryPath requires a Known initial LD_LIBRARY_PATH input",
            );
        }
        // A relative DirectPath can use exactly one qualified Cwd input of this full process.
        // Multiple rows cannot silently choose the first/last cwd; duplicate IDs also retain
        // the existing repeated-input error above. Absolute DirectPath needs no Cwd input.
        if cwd_count != 1 {
            cwd = None;
            cwd_id = None;
        }
        let lookup_path = if via == SearchRule::DirectPath {
            let Some(owner) = self
                .index
                .instances
                .get(context.requester.as_str())
                .copied()
            else {
                return;
            };
            match crate::dependency_path::direct_lookup_path(
                needed.as_bytes(),
                owner.path.as_bytes(),
                cwd,
            ) {
                Ok(path) => {
                    if crate::dependency_path::parent(&path) != context.search_dir.as_bytes() {
                        self.dependency_error(
                            at,
                            "DirectPath search_dir does not match the expanded dependency parent",
                        );
                    }
                    path
                }
                Err(why) => {
                    self.dependency_error(at, why);
                    return;
                }
            }
        } else {
            // Slash qualification is on the original DT_NEEDED bytes. A slash-free token
            // cannot turn into a DirectPath merely because its expansion contains a slash.
            if needed.as_bytes().contains(&b'$') && !needed.as_bytes().contains(&b'/') {
                self.dependency_error(at, "slash-free dependency token is not modeled");
                return;
            }
            match crate::dependency_path::checked_join(
                context.search_dir.as_bytes(),
                needed.as_bytes(),
            ) {
                Ok(path) => path,
                Err(gap) => {
                    self.dependency_error(at, gap.message());
                    return;
                }
            }
        };
        match self.index.dependency_paths.reaches(&lookup_path, candidate) {
            Ok(true) => {}
            Ok(false) => self.dependency_error(
                at,
                "dependency lookup does not reach the recorded candidate",
            ),
            Err(gap) => self.dependency_error(at, gap.message()),
        }
        let qualified_cwd = cwd_id.zip(cwd);
        if let Err(why) = self.dependency_search_rule(needed, via, context, qualified_cwd) {
            self.dependency_error(at, why);
        }
    }

    fn components(&mut self) {
        let s = self.s;
        let index = RowIndex::new(s);
        for claim in &s.components {
            let at = format_args!("components[{} on {}]", claim.component, claim.subject);
            self.slice(&claim.subject, &at);
            // A self-name, an embedded value, or a `Required` name.
            let mut named = false;
            let mut code_match = false;
            let mut hash_match = false;
            // Identity assertions: every kind but `Signature`.
            let mut evidence = 0;
            for assertion in &claim.assertions {
                match assertion {
                    IdentityAssertion::SelfName { at: e, .. }
                    | IdentityAssertion::Embedded { at: e, .. } => {
                        named = true;
                        evidence += 1;
                        self.evidence(e, &at);
                    }
                    IdentityAssertion::Required { by, .. } => {
                        named = true;
                        evidence += 1;
                        self.slice(by, &at);
                    }
                    IdentityAssertion::CodeCheck {
                        profile,
                        check,
                        result,
                        at: locations,
                    } => {
                        evidence += 1;
                        self.profile(profile, &at);
                        self.check_result(&claim.subject, result, &at);
                        self.check_agrees(profile, &claim.subject, check, result, &at);
                        for e in locations {
                            self.evidence(e, &at);
                        }
                        code_match |= matches!(result, CheckResult::Match);
                    }
                    IdentityAssertion::KnownHash {
                        reference,
                        release,
                        member,
                        matched,
                    } => {
                        evidence += 1;
                        self.refset(reference.as_str(), &at);
                        self.known_hash(&index, claim, reference, release, member, *matched);
                        hash_match |= *matched;
                    }
                    IdentityAssertion::Signature { .. } => {}
                }
            }
            for version in &claim.versions {
                self.evidence(&version.at, &at);
            }
            // Exactly one of the last four fits any claim; `Conflicting` needs the database, so
            // the engine decides it, and `validate` only asks for two sources.
            let supported = match claim.status {
                IdentityStatus::Conflicting => evidence + claim.versions.len() >= 2,
                IdentityStatus::ReferenceMatched => hash_match,
                IdentityStatus::Corroborated => code_match && !hash_match,
                IdentityStatus::NameOnly => named && !hash_match && !code_match,
                IdentityStatus::Unidentified => !named && !hash_match && !code_match,
            };
            if !supported {
                self.errors.push(ValidationError::StatusUnsupported {
                    subject: claim.subject.clone(),
                    component: claim.component.clone(),
                    status: claim.status,
                });
            }
        }
    }

    /// I1 (PR-4c-1): a `KnownHash` is the reference row, with the same reference, release, and
    /// member, of a placement of the claim's artifact, and `matched` is that row's result.
    fn known_hash(
        &mut self,
        index: &RowIndex<'_>,
        claim: &ComponentClaim,
        reference: &RefSetId,
        release: &str,
        member: &str,
        matched: bool,
    ) {
        let artifact = claim.subject.artifact();
        // The first row with that key, in session order, whose placement holds the artifact.
        let row = index
            .rows
            .get(&(reference, release, member))
            .and_then(|rows| {
                rows.iter().find(|r| {
                    let placement = r.instance.as_ref();
                    placement.is_some_and(|i| index.held.contains(&(i, &artifact)))
                })
            });
        let why = match row {
            None => Some("no reference row of a placement of the claim's artifact"),
            Some(r) if r.result.matches() != matched => {
                Some("matched disagrees with the row's result")
            }
            Some(_) => None,
        };
        if let Some(why) = why {
            self.errors.push(ValidationError::KnownHashDisagrees {
                subject: claim.subject.clone(),
                component: claim.component.clone(),
                release: release.to_string(),
                member: member.to_string(),
                why,
            });
        }
    }

    /// V1–V11 (PR-4a): reference rows against their placements, the release claim, and coverage.
    fn reference_matches(&mut self) {
        let s = self.s;
        let install = RootId::new(INSTALL_ROOT).ok();
        let root_path: Option<Vec<u8>> = s
            .request
            .roots
            .iter()
            .find(|r| Some(&r.id) == install.as_ref())
            .map(|r| r.path.as_bytes().to_vec());
        let path_of = |member: &str| -> Option<Vec<u8>> {
            root_path.as_ref().map(|root| {
                let mut path = root.clone();
                path.push(b'/');
                path.extend_from_slice(member.as_bytes());
                path
            })
        };
        let placements: Vec<&FileInstance> = s
            .instances
            .iter()
            .filter(|i| Some(&i.root) == install.as_ref())
            .collect();
        let mut placements_by_id = HashMap::new();
        let mut placement_paths = HashSet::new();
        for i in &placements {
            placements_by_id.entry(&i.id).or_insert(*i);
            placement_paths.insert(i.path.as_bytes());
        }
        let state = |check: &str| {
            s.coverage
                .iter()
                .find(|c| c.check.as_str() == check)
                .map(|c| &c.state)
        };
        let discovery_complete =
            matches!(state(ARTIFACTS_DISCOVERY), Some(CoverageState::Complete));
        let mut seen = HashSet::new();
        for row in &s.reference_matches {
            let error = |why| ValidationError::ReferenceRow {
                release: row.release.clone(),
                member: row.member.clone(),
                why,
            };
            self.refset(
                row.reference.as_str(),
                &format!("reference_matches[{} {}]", row.release, row.member),
            ); // V1
            if !seen.insert((&row.reference, &row.release, &row.member)) {
                self.errors.push(ValidationError::DuplicateId {
                    kind: "reference match",
                    id: format!("{} {} {}", row.reference, row.release, row.member),
                }); // V9
            }
            let at_member = path_of(&row.member);
            let absent = matches!(row.result, MemberResult::Absent { .. });
            match (&row.instance, absent) {
                (None, true) => {
                    if !discovery_complete {
                        self.errors
                            .push(error("Absent while discovery is not complete"));
                        // V8
                    }
                    if at_member
                        .as_deref()
                        .is_some_and(|path| placement_paths.contains(path))
                    {
                        self.errors
                            .push(error("Absent, but a placement is at the member's path"));
                        // V8
                    }
                }
                (Some(id), false) => {
                    let Some(i) = placements_by_id.get(id) else {
                        self.errors
                            .push(error("the instance is not a placement of the install root")); // V2
                        continue;
                    };
                    if Some(i.path.as_bytes()) != at_member.as_deref() {
                        self.errors
                            .push(error("the member is not the placement's path"));
                        // V2
                    }
                    if let Some(why) = row_disagrees(&row.result, i) {
                        self.errors.push(error(why)); // V3–V7
                    }
                }
                _ => self.errors.push(error(
                    "an instance is given exactly for rows that are not Absent",
                )), // V2
            }
        }
        self.release_by_rows(&placements, discovery_complete, &path_of);
        if let Some(release) = state(ARTIFACTS_RELEASE) {
            let complete = matches!(release, CoverageState::Complete);
            let claimed: Vec<&crate::identity::ReleaseClaim> = s
                .releases
                .iter()
                .filter(|c| matches!(c.basis, ReleaseBasis::ReferenceMatches { .. }))
                .collect();
            let nothing_absent = claimed.iter().all(|c| {
                !s.reference_matches.iter().any(|r| {
                    matches!(r.result, MemberResult::Absent { .. })
                        && c.candidates.contains(&r.release)
                })
            });
            let holds = !claimed.is_empty() && discovery_complete && nothing_absent;
            if complete != holds {
                self.errors
                    .push(ValidationError::ReleaseCoverage { complete }); // V11
            }
        }
    }

    /// B1–B8 (PR-4b-1), B11 (PR-4c-2b), and B12 (PR-4c-3b): binary facts against the session.
    /// The facts themselves are the parser's observations: `validate` checks that the stored
    /// results agree with each other, not that the gaps are right (that is the parser's contract).
    fn binaries(&mut self) {
        use crate::binary::{
            macho_architecture, ContainerFacts, DataValue, MachOLibrary, ARTIFACTS_CONTAINER,
            FAT_CPU_MISMATCH_GAP, FAT_DUPLICATE_ARCH_GAP, LOAD_DYLIB_GAP_PREFIX, MH_OBJECT,
        };
        use crate::relation::DeclKind;
        let s = self.s;
        let state = |check: &str| {
            s.coverage
                .iter()
                .find(|c| c.check.as_str() == check)
                .map(|c| &c.state)
        };
        let limit = s.request.budgets.get("binary_imports").copied();
        let mut seen = HashSet::new();
        for facts in &s.binaries {
            let mut why = vec![];
            if !seen.insert(&facts.slice) {
                why.push("one record per slice".to_string()); // B1
            }
            let Some((artifact_position, artifact, slice)) =
                self.index.slices.get(facts.slice.as_str()).copied()
            else {
                why.push("not a slice of the session".to_string()); // B1
                self.binary_errors(facts.slice.as_str(), why);
                continue;
            };
            let declarations = self
                .index
                .declarations
                .get(facts.slice.as_str())
                .map(Vec::as_slice)
                .unwrap_or_default();
            match &facts.container {
                ContainerFacts::Elf(elf) => {
                    if !matches!(artifact.format, crate::artifact::Format::Elf { .. }) {
                        why.push("ELF facts of something that is not an ELF artifact".to_string());
                    }
                    let mut declared: Vec<&crate::text::UntrustedText> = declarations
                        .iter()
                        .filter_map(|(kind, needed)| {
                            (*kind == DeclKind::ElfNeeded).then_some(*needed)
                        })
                        .collect();
                    let total = declared.len();
                    declared.sort();
                    declared.dedup();
                    let mut needed: Vec<&crate::text::UntrustedText> = elf.needed.iter().collect();
                    needed.sort();
                    needed.dedup();
                    if total != declared.len() || declared != needed {
                        why.push(
                            "its Declares relations are not exactly one per distinct dependency name"
                                .to_string(),
                        );
                    }
                    if declarations
                        .iter()
                        .any(|(kind, _)| *kind != DeclKind::ElfNeeded)
                    {
                        why.push("a dependency relation has the wrong ELF kind".to_string());
                    }
                    if elf.imports.windows(2).any(|w| w[0] >= w[1]) {
                        why.push("imports are not sorted and unique".to_string());
                    }
                    if limit.is_some_and(|l| elf.imports.len() as u64 > l) {
                        why.push("more imports than binary_imports".to_string());
                    }
                    let mut symbols = BTreeSet::new();
                    for d in &elf.data {
                        if !symbols.insert(&d.symbol) {
                            why.push(format!("data symbol {} twice", d.symbol));
                        }
                        if let DataValue::Unknown { why: reason } = &d.value {
                            let gap = format!("{}: {reason}", d.symbol);
                            if !facts.gaps.contains(&gap) {
                                why.push(format!(
                                    "{} is Unknown without the gap {gap:?}",
                                    d.symbol
                                ));
                            }
                        }
                    }
                    // B11 (PR-4c-2b): the scan never looks for functions in a relocatable object.
                    if matches!(
                        artifact.format,
                        crate::artifact::Format::Elf {
                            kind: crate::artifact::ElfType::Rel
                        }
                    ) && !elf.returns.is_empty()
                    {
                        why.push("a relocatable object has no returns".to_string());
                    }
                    // B11 (PR-4c-2b): one return per function, sorted; a string with where it
                    // was read, an unknown value with its function alone; never a number. An
                    // unknown one's gap is the identity coverage's (S1, S2).
                    if elf
                        .returns
                        .windows(2)
                        .any(|w| w[0].function >= w[1].function)
                    {
                        why.push("returns are not sorted and unique by function".to_string());
                    }
                    for r in &elf.returns {
                        let symbol = Loc::Symbol(crate::text::UntrustedText::new(&r.function));
                        let shaped = match (&r.value, r.at.as_slice()) {
                            (DataValue::Text(_), [first, Loc::VAddr(_)]) => *first == symbol,
                            (DataValue::Unknown { .. }, [first]) => *first == symbol,
                            _ => false,
                        };
                        if !shaped {
                            why.push(format!(
                                "the return of {} is not a string at its symbol and address, or an unknown value at its symbol",
                                r.function
                            ));
                        }
                    }
                    let sections_gap = facts.gaps.iter().any(|g| g.starts_with("sections: "));
                    if elf.stripped.is_none() != sections_gap {
                        why.push(
                            "stripped is None exactly when a `sections: ` gap says why".to_string(),
                        );
                    }
                }
                ContainerFacts::MachO(macho) => {
                    if !matches!(
                        artifact.format,
                        crate::artifact::Format::MachO | crate::artifact::Format::MachOFat
                    ) {
                        why.push(
                            "Mach-O facts of something that is not a Mach-O artifact".to_string(),
                        );
                    }
                    let fat = artifact.format == crate::artifact::Format::MachOFat;
                    let any_fat = macho.fat_cpu_type.is_some()
                        || macho.fat_cpu_subtype.is_some()
                        || macho.fat_alignment.is_some();
                    let all_fat = macho.fat_cpu_type.is_some()
                        && macho.fat_cpu_subtype.is_some()
                        && macho.fat_alignment.is_some();
                    if (fat && !all_fat) || (!fat && any_fat) {
                        why.push(
                            "fat Mach-O table facts disagree with the artifact format".to_string(),
                        );
                    }
                    let cpu_type = (if fat {
                        macho.fat_cpu_type.unwrap_or(macho.cpu_type)
                    } else {
                        macho.cpu_type
                    }) as u32;
                    let expected_arch = match cpu_type {
                        0x0100_0007 => crate::artifact::Arch::X86_64,
                        0x0100_000c => crate::artifact::Arch::Aarch64,
                        _ => crate::artifact::Arch::Other,
                    };
                    if slice.arch != expected_arch {
                        why.push(
                            "Mach-O CPU type disagrees with the slice architecture".to_string(),
                        );
                    }
                    if !macho.fat_gaps.is_empty()
                        && (artifact.format != crate::artifact::Format::MachOFat
                            || !crate::code_coverage::valid_gaps(&macho.fat_gaps))
                    {
                        why.push("fat container gaps require a fat artifact and sorted unique nonempty diagnostics".into());
                    }
                    // A fat slice's own header names its table entry's architecture, and no other
                    // slice of the table names it, or the slice has the parser's gap.
                    if let Some((fat_type, fat_subtype)) =
                        macho.fat_cpu_type.zip(macho.fat_cpu_subtype)
                    {
                        let table = macho_architecture(fat_type, fat_subtype);
                        if macho_architecture(macho.cpu_type, macho.cpu_subtype) != table
                            && !facts.gaps.iter().any(|g| g == FAT_CPU_MISMATCH_GAP)
                        {
                            why.push(format!(
                                "its header disagrees with its fat table entry without the gap {FAT_CPU_MISMATCH_GAP:?}"
                            ));
                        }
                        let twice = self
                            .index
                            .fat_architectures
                            .get(&(artifact_position, table))
                            .is_some_and(|slices| slices.len() > 1);
                        if twice && !facts.gaps.iter().any(|g| g == FAT_DUPLICATE_ARCH_GAP) {
                            why.push(format!(
                                "its architecture listed twice in the fat table without the gap {FAT_DUPLICATE_ARCH_GAP:?}"
                            ));
                        }
                    }
                    if facts.go.is_some() {
                        why.push("Mach-O facts cannot contain Go build info".to_string());
                    }
                    let mut declared: Vec<&crate::text::UntrustedText> = declarations
                        .iter()
                        .filter_map(|(kind, needed)| {
                            (*kind == DeclKind::MachOLoadDylib).then_some(*needed)
                        })
                        .collect();
                    let total = declared.len();
                    declared.sort();
                    declared.dedup();
                    let mut needed: Vec<&crate::text::UntrustedText> =
                        macho.load_dylibs.iter().collect();
                    needed.sort();
                    needed.dedup();
                    if total != declared.len() || declared != needed {
                        why.push(
                            "its Declares relations are not exactly one per distinct dependency name"
                                .to_string(),
                        );
                    }
                    if declarations
                        .iter()
                        .any(|(kind, _)| *kind != DeclKind::MachOLoadDylib)
                    {
                        why.push("a dependency relation has the wrong Mach-O kind".to_string());
                    }
                    // B4
                    if macho.imports.windows(2).any(|w| w[0] >= w[1]) {
                        why.push("imports are not sorted and unique".to_string());
                    }
                    if limit.is_some_and(|l| macho.imports.len() as u64 > l) {
                        why.push("more imports than binary_imports".to_string());
                    }
                    // B12 (PR-4c-3b): an object file's imports are left for the linker, and only
                    // its; a dylib's ordinal is from 1, and its name is its ordinal's.
                    let object = macho.file_type == MH_OBJECT;
                    if macho
                        .imports
                        .iter()
                        .any(|i| (i.library == MachOLibrary::Unbound) != object)
                    {
                        why.push(
                            "an import is Unbound outside an object file (MH_OBJECT), or bound inside one"
                                .to_string(),
                        );
                    }
                    // Without a `load dylib: ` gap, every name was kept, in ordinal order:
                    // ordinal n is the n-th name, and none is unknown. With one, a name was kept
                    // at or before its ordinal's place (PR-4c-3b plan review P2).
                    let all_kept = !facts
                        .gaps
                        .iter()
                        .any(|g| g.starts_with(LOAD_DYLIB_GAP_PREFIX));
                    let mut load_positions = HashMap::new();
                    for (position, name) in macho.load_dylibs.iter().enumerate() {
                        load_positions.entry(name).or_insert(position);
                    }
                    let misplaced = |ordinal: u32, name: Option<&crate::text::UntrustedText>| {
                        let at = ordinal as usize;
                        at == 0
                            || match name {
                                Some(n) if all_kept => macho.load_dylibs.get(at - 1) != Some(n),
                                Some(n) => {
                                    load_positions.get(n).is_none_or(|position| *position >= at)
                                }
                                None => all_kept,
                            }
                    };
                    if macho.imports.iter().any(|i| {
                        matches!(&i.library, MachOLibrary::Dylib { ordinal, name }
                            if misplaced(*ordinal, name.as_ref()))
                    }) {
                        why.push(
                            "a dylib import's ordinal is 0, or its name is not its ordinal's dylib, \
                             or unknown without a `load dylib: ` gap"
                                .to_string(),
                        );
                    }
                }
            }
            // B6
            if facts
                .go
                .as_ref()
                .is_some_and(|g| g.version.as_bytes().is_empty())
            {
                why.push("an empty Go version".to_string());
            }
            self.binary_errors(facts.slice.as_str(), why);
        }
        // B7
        if matches!(state(ARTIFACTS_CONTAINER), Some(CoverageState::Complete)) {
            let discovery = matches!(state(ARTIFACTS_DISCOVERY), Some(CoverageState::Complete));
            let install = RootId::new(INSTALL_ROOT).ok();
            let install_binaries: Vec<_> = s
                .instances
                .iter()
                .filter(|i| Some(&i.root) == install.as_ref())
                .filter_map(|i| match &i.content {
                    InstanceContent::Read { artifact } => Some(artifact),
                    _ => None,
                })
                .filter_map(|id| self.index.artifacts.get(id.as_str()).copied())
                .filter(|a| {
                    matches!(
                        a.format,
                        crate::artifact::Format::Elf { .. }
                            | crate::artifact::Format::MachO
                            | crate::artifact::Format::MachOFat
                    )
                })
                .collect();
            let has_slices = install_binaries
                .iter()
                .all(|artifact| !artifact.slices.is_empty());
            let slices: BTreeSet<&SliceId> = install_binaries
                .iter()
                .flat_map(|artifact| artifact.slices.iter().map(|slice| &slice.id))
                .collect();
            let covered = has_slices
                && slices
                    .iter()
                    .all(|slice| self.index.binaries.contains_key(slice.as_str()));
            let clean = s
                .binaries
                .iter()
                .all(|f| f.container_gaps().next().is_none());
            if !(discovery && covered && clean) {
                self.errors.push(ValidationError::Binary {
                    slice: "*".to_string(),
                    why: format!(
                        "{ARTIFACTS_CONTAINER} is Complete, but discovery is not Complete, an install binary has no slices or a slice has no facts, or a gap remains"
                    ),
                });
            }
        }
    }

    fn binary_errors(&mut self, slice: &str, why: Vec<String>) {
        for why in why {
            self.errors.push(ValidationError::Binary {
                slice: slice.to_string(),
                why,
            });
        }
    }

    fn input_error(&mut self, at: &(impl fmt::Display + ?Sized), why: impl Into<String>) {
        self.errors.push(ValidationError::BinaryInput {
            at: at.to_string(),
            why: why.into(),
        });
    }

    /// B9: each input has exactly one `binary.container` entry, scoped to its instance, in the
    /// state the input implies (`ExpectedContainer::admits`: exactly, but for `BudgetExceeded`,
    /// whose `used` is at most the limit). B10: a session with a binary root is a binary
    /// inspection. Also: the `binary-` root prefix is reserved for `binary-<n>` (PR-4b-2a).
    fn binary_inputs(&mut self) {
        use crate::artifact::DiscoverySource;
        use crate::binary_input::{
            container, is_binary_inspection, is_binary_root, ExpectedContainer, BINARY_CONTAINER,
            BINARY_ROOT_PREFIX,
        };
        use crate::render::{coverage_state, subject};
        use crate::session::Mode;
        let s = self.s;
        let lookup = SessionLookup {
            session: s,
            index: Some(self.index),
        };
        for root in &s.request.roots {
            if root.id.as_str().starts_with(BINARY_ROOT_PREFIX) && !is_binary_root(&root.id) {
                self.input_error(
                    root.id.as_str(),
                    "the root ID prefix `binary-` is reserved for binary-<n>",
                );
            }
        }
        // B9: every entry is scoped to the instance of a binary root.
        for c in s
            .coverage
            .iter()
            .filter(|c| c.check.as_str() == BINARY_CONTAINER)
        {
            let Ref::Instance(at) = &c.scope else {
                self.input_error(
                    &format!("coverage[{BINARY_CONTAINER} on {}]", subject(&c.scope)),
                    "binary.container must be scoped to an input's instance",
                );
                continue;
            };
            match self.index.last_instances.get(at.as_str()) {
                Some(i) if is_binary_root(&i.root) => {}
                _ => self.input_error(
                    at.as_str(),
                    "binary.container on something that is not a binary input",
                ),
            }
        }
        if !is_binary_inspection(&s.request) {
            return;
        }
        // B10
        let r = &s.request;
        if !r.roots.iter().all(|root| is_binary_root(&root.id)) {
            self.input_error("request", "a binary inspection has only binary roots");
        }
        if r.mode != Mode::Static {
            self.input_error("request", "a binary inspection is static");
        }
        if !r.active.is_empty() {
            self.input_error("request", "a binary inspection has no active feature");
        }
        if r.model_filter.is_some() {
            self.input_error("request", "a binary inspection has no model filter");
        }
        if r.observe_env {
            self.input_error(
                "request",
                "a binary inspection reads no process environment",
            );
        }
        if !s.models.is_empty() {
            self.input_error("models", "a binary inspection has no model");
        }
        for root in r.roots.iter().filter(|root| is_binary_root(&root.id)) {
            let inputs = self.index.by_root.get(root.id.as_str());
            let Some(i) = inputs.and_then(|entries| entries.unique()) else {
                self.input_error(
                    root.id.as_str(),
                    format!(
                        "{} instances; a binary root has exactly one",
                        inputs.map_or(0, |entries| entries.count)
                    ),
                );
                continue;
            };
            let at = i.id.as_str();
            if i.path != root.path {
                self.input_error(at, "the input is not at its root's path");
            }
            if i.discovered_by != [DiscoverySource::Argument] {
                self.input_error(at, "an input is discovered by Argument only");
            }
            // B9: exactly one entry, in the state the input implies.
            let entries = self
                .index
                .last_instances
                .get(i.id.as_str())
                .filter(|i| is_binary_root(&i.root))
                .and_then(|_| self.index.containers.get(i.id.as_str()));
            let Some(c) = entries.and_then(|entries| entries.unique()) else {
                self.input_error(
                    at,
                    format!(
                        "{} binary.container entries; an input has exactly one",
                        entries.map_or(0, |entries| entries.count)
                    ),
                );
                continue;
            };
            let shown = |state: &CoverageState| coverage_state(state).terminal();
            match container(&lookup, i) {
                Err(why) => self.input_error(at, why),
                Ok(expected) if !expected.admits(&c.state) => {
                    let why = match &expected {
                        ExpectedContainer::Exactly(state) => format!(
                            "binary.container is {}, but the input implies {}",
                            shown(&c.state),
                            shown(state)
                        ),
                        ExpectedContainer::OverBytes { limit } => format!(
                            "binary.container is {}, but the input is over binary_bytes ({limit})",
                            shown(&c.state)
                        ),
                    };
                    self.input_error(at, why);
                }
                Ok(_) => {}
            }
        }
    }

    /// PR-4d-1: the unit given, and the executable it names. A `service-unit` root comes with an
    /// `install` root and holds exactly one instance: at the root's path, discovered by
    /// `Argument` only, read; the session then has exactly one `ServiceUnit` source, naming it
    /// (as B10 checks a binary input's provenance). A `ServiceUnit` source names an instance of
    /// that root, the key `ExecStart`, and a line from 1, and only the install root's
    /// `bin/ollama` (at the root's path plus `/bin/ollama`) carries one.
    fn service_units(&mut self) {
        use crate::artifact::DiscoverySource;
        use crate::evidence::ConfigRef;
        let s = self.s;
        let sources: Vec<(&FileInstance, &ConfigRef)> = s
            .instances
            .iter()
            .flat_map(|i| {
                i.discovered_by.iter().filter_map(move |d| match d {
                    DiscoverySource::ServiceUnit { config } => Some((i, config)),
                    _ => None,
                })
            })
            .collect();
        let install = self.index.roots.get(INSTALL_ROOT).copied();
        if let Some(root) = self.index.roots.get(SERVICE_UNIT_ROOT).copied() {
            if install.is_none() {
                self.unit_error(
                    "request.roots",
                    "a service-unit root comes with an install root",
                );
            }
            let units = self.index.by_root.get(SERVICE_UNIT_ROOT);
            if let Some(unit) = units.and_then(|entries| entries.unique()) {
                let at = format!("instances[{}]", unit.id);
                if unit.discovered_by != [DiscoverySource::Argument] {
                    self.unit_error(&at, "a unit is discovered by Argument only");
                }
                if unit.path != root.path {
                    self.unit_error(&at, "the unit is not at the service-unit root's path");
                }
                if !matches!(unit.content, InstanceContent::Read { .. }) {
                    self.unit_error(&at, "the unit was not read");
                }
                if sources.len() != 1 {
                    self.unit_error(
                        &at,
                        format!(
                            "{} ServiceUnit sources; a service-unit root has exactly one",
                            sources.len()
                        ),
                    );
                }
            } else {
                self.unit_error(
                    "request.roots",
                    format!(
                        "the service-unit root holds {} instances; it holds exactly one",
                        units.map_or(0, |entries| entries.count)
                    ),
                );
            }
        }
        for (instance, config) in &sources {
            let at = format!("instances[{}]", instance.id);
            // A dangling `config.file` is reported by `config`.
            if let Some(file) = self.index.instances.get(config.file.as_str()) {
                if file.root.as_str() != SERVICE_UNIT_ROOT {
                    self.unit_error(
                        &at,
                        "the source's file is not the service-unit root's instance",
                    );
                }
            }
            if config.key.as_bytes() != b"ExecStart" {
                self.unit_error(&at, "the key is not ExecStart");
            }
            if config.line == 0 {
                self.unit_error(&at, "the line is 0; lines count from 1");
            }
            let carrier = instance.root.as_str() == INSTALL_ROOT
                && install.and_then(|r| instance.path.as_bytes().strip_prefix(r.path.as_bytes()))
                    == Some(&b"/bin/ollama"[..]);
            if !carrier {
                self.unit_error(
                    &at,
                    "a ServiceUnit source is carried by only the install root's bin/ollama",
                );
            }
        }
    }

    fn unit_error(&mut self, at: &(impl fmt::Display + ?Sized), why: impl Into<String>) {
        self.errors.push(ValidationError::ServiceUnit {
            at: at.to_string(),
            why: why.into(),
        });
    }

    /// PR-4d-2.
    /// - P1: an executable and its instance name each other. A `ProcessExe` source names a
    ///   recorded process whose `exe` is that instance, once. A process whose `exe` is an
    ///   instance is named by that instance's `ProcessExe` source.
    /// - P2: a mapping's instance has the mapping's `dev:ino`.
    /// - P3: `processes.observed` is scoped to the audit or to a recorded process, once each.
    /// - P4: a process is recorded once.
    /// - P5: a required `processes.observed` has an entry for the audit and for each recorded
    ///   process. The runtime's entry is never `OutOfScope`, required or not.
    /// - P6: `maps_read` agrees with `mappings` and with the process's entry: `NotRead` has no
    ///   mapping, `Part` at least one; a `Complete` entry is about a process read `Whole`; an
    ///   `Unavailable` or `OutOfScope` one about a process whose `maps` was `NotRead` and whose
    ///   executable is not linked; an `OutOfScope` one about a listener's holder.
    fn process_links(&mut self) {
        use crate::artifact::DiscoverySource;
        use crate::listener::ListenerOwner;
        let s = self.s;
        let index = self.index;
        let mut recorded: HashMap<&ProcessRef, &ProcessObs> = HashMap::new();
        for obs in &s.processes {
            if recorded.insert(&obs.process, obs).is_some() {
                self.process_error(&format!("processes[{}]", obs.process.pid), "recorded twice");
            }
        }
        for inst in &s.instances {
            let at = format!("instances[{}]", inst.id);
            let mut named = HashSet::new();
            for d in &inst.discovered_by {
                let DiscoverySource::ProcessExe { process } = d else {
                    continue;
                };
                if !named.insert(process) {
                    self.process_error(&at, format!("names process {} twice", process.pid));
                }
                // A process that is not recorded is reported by `process`.
                if let Some(obs) = recorded.get(process) {
                    let linked = match &obs.exe {
                        ProcessExe::Instance { instance } => *instance == inst.id,
                        _ => false,
                    };
                    if !linked {
                        let why = format!(
                            "a ProcessExe source names process {}, whose executable is not this instance",
                            process.pid
                        );
                        self.process_error(&at, why);
                    }
                }
            }
        }
        for obs in &s.processes {
            let at = format!("processes[{}]", obs.process.pid);
            if let ProcessExe::Instance { instance } = &obs.exe {
                if let Some(inst) = index.instances.get(instance.as_str()) {
                    let named = inst.discovered_by.iter().any(|d| match d {
                        DiscoverySource::ProcessExe { process } => *process == obs.process,
                        _ => false,
                    });
                    if !named {
                        self.process_error(
                            &at,
                            format!("its executable {instance} has no ProcessExe source naming it"),
                        );
                    }
                }
            }
            for m in &obs.mappings {
                let Some(instance) = &m.instance else {
                    continue;
                };
                if let Some(inst) = index.instances.get(instance.as_str()) {
                    if (inst.stat.dev, inst.stat.ino) != (m.dev, m.ino) {
                        self.process_error(
                            &at,
                            format!(
                                "mapping {}:{} is linked to {instance}, whose stat is {}:{}",
                                m.dev, m.ino, inst.stat.dev, inst.stat.ino
                            ),
                        );
                    }
                }
            }
            // P6 (code review of PR-4d-2, R-A): the entry's state alone cannot tell `maps` not
            // read from `maps` read in part, so `maps_read` says it, and agrees with both.
            if obs.maps_read == MapsRead::NotRead && !obs.mappings.is_empty() {
                self.process_error(&at, "maps_read is NotRead, but it has mappings");
            }
            // A read in part that kept no mapping is `NotRead` (review of R1).
            if obs.maps_read == MapsRead::Part && obs.mappings.is_empty() {
                self.process_error(&at, "maps_read is Part, but it has no mapping");
            }
        }
        let holders: HashSet<&ProcessRef> = s
            .listeners
            .iter()
            .filter_map(|l| match &l.owner {
                ListenerOwner::Process { process } => Some(process),
                _ => None,
            })
            .collect();
        // P3, and each entry about a recorded process against that process (P5, P6).
        let mut scoped = HashSet::new();
        let mut audit = false;
        for c in s
            .coverage
            .iter()
            .filter(|c| c.check.as_str() == crate::PROCESSES_OBSERVED)
        {
            let p = match &c.scope {
                Ref::Audit => {
                    audit = true;
                    continue;
                }
                Ref::Process(p) => p,
                _ => {
                    self.process_error(
                        &format!("coverage[{}]", c.check),
                        "is scoped to neither the audit nor a process",
                    );
                    continue;
                }
            };
            let at = format!("coverage[{} on process {}]", c.check, p.pid);
            let obs = recorded.get(p);
            if obs.is_none() {
                self.process_error(&at, "is about a process that is not recorded");
            }
            if !scoped.insert(p) {
                self.process_error(&at, "is about this process twice");
            }
            if let Some(obs) = obs {
                for why in Self::entry_contradictions(&c.state, obs, holders.contains(p)) {
                    self.process_error(&at, why);
                }
            }
        }
        // P5 (external plan review; code review of PR-4d-2, R-C): a required check has its audit
        // entry, and an entry for every recorded process, whatever it is. The engine gives one to
        // each: a listener's holder outside the runtime's tree has `OutOfScope`.
        let required = s
            .request
            .required_checks
            .iter()
            .any(|c| c.as_str() == crate::PROCESSES_OBSERVED);
        if required {
            if !audit {
                self.process_error(
                    "coverage[processes.observed on audit]",
                    "processes.observed is required but has no entry for the audit",
                );
            }
            for obs in &s.processes {
                if !scoped.contains(&obs.process) {
                    self.process_error(
                        &format!("processes[{}]", obs.process.pid),
                        "processes.observed is required but has no entry for this process",
                    );
                }
            }
        }
    }

    /// What a `processes.observed` entry in `state` contradicts about its process (P5's runtime
    /// term, P6). `holds` is whether the process holds a recorded listener.
    fn entry_contradictions(state: &CoverageState, obs: &ProcessObs, holds: bool) -> Vec<String> {
        let (name, read) = match state {
            CoverageState::Complete => ("Complete", MapsRead::Whole),
            CoverageState::Unavailable { .. } => ("Unavailable", MapsRead::NotRead),
            CoverageState::OutOfScope { .. } => ("OutOfScope", MapsRead::NotRead),
            _ => return vec![],
        };
        let mut why = vec![];
        if obs.maps_read != read {
            why.push(format!(
                "is {name}, but the process's maps_read is {:?}",
                obs.maps_read
            ));
        }
        // Linking an executable takes its identity, which neither an unavailable nor an
        // out-of-scope process had read.
        let unread = matches!(
            state,
            CoverageState::Unavailable { .. } | CoverageState::OutOfScope { .. }
        );
        if unread && matches!(obs.exe, ProcessExe::Instance { .. }) {
            why.push(format!(
                "is {name}, but the process's executable is linked to an instance"
            ));
        }
        if let CoverageState::OutOfScope { .. } = state {
            // P5: the runtime is what the check is about.
            if obs.roles.iter().any(|r| r.as_str() == crate::RUNTIME_ROLE) {
                why.push("is OutOfScope, but the process is the runtime".to_string());
            }
            // The engine records a process outside the runtime's tree only as a listener's holder.
            if !holds {
                why.push("is OutOfScope, but the process holds no recorded listener".to_string());
            }
        }
        why
    }

    fn process_error(&mut self, at: &(impl fmt::Display + ?Sized), why: impl Into<String>) {
        self.errors.push(ValidationError::Process {
            at: at.to_string(),
            why: why.into(),
        });
    }

    fn code_error(&mut self, at: &(impl fmt::Display + ?Sized), why: impl Into<String>) {
        self.errors.push(ValidationError::code(at, why));
    }

    /// C1–C4 (PR-5a spec §5.2): code facts and `binary.code` agree with the request and the
    /// inputs. C5 is checked on each value by [`Validator::arg`], C6 by
    /// [`Validator::import_hints`].
    ///
    /// - C1: a binary inspection has code facts only with `request.code`; code requests are for
    ///   a binary or installation inspection, with a `binary_code_bytes` budget.
    /// - C2: with `request.code`, each binary input has exactly one `binary.code` entry, scoped to its
    ///   instance; without it, there is none.
    /// - C3: each entry is in the state its input implies ([`expected_binary_code`]).
    /// - C4: a binary inspection's code facts are of slices whose input's `binary.code` is
    ///   `Complete` or `Partial`.
    ///
    /// Installation-specific code invariants are checked by `install_code_coverage`; older
    /// installation examples can have code facts without a request.
    ///
    /// [`expected_binary_code`]: crate::binary_input::expected_binary_code
    fn code_coverage(&mut self) {
        use crate::binary_input::{code, is_binary_inspection, BINARY_CODE, BINARY_CODE_BYTES};
        use crate::render::subject;
        let s = self.s;
        let lookup = SessionLookup {
            session: s,
            index: Some(self.index),
        };
        let binary = is_binary_inspection(&s.request);
        // C1
        let install = s
            .request
            .roots
            .iter()
            .any(|r| r.id.as_str() == INSTALL_ROOT);
        if s.request.code && !binary && !install {
            self.code_error(
                "request",
                "request.code needs a binary or installation inspection",
            );
        }
        if binary && !s.request.code && !s.code.is_empty() {
            self.code_error("code", "a binary inspection's code facts need request.code");
        }
        // C2: every entry needs request.code, and is scoped to an input's instance.
        for c in s
            .coverage
            .iter()
            .filter(|c| c.check.as_str() == BINARY_CODE)
        {
            if !s.request.code {
                self.code_error(
                    &format_args!("coverage[{BINARY_CODE} on {}]", subject(&c.scope)),
                    "binary.code without request.code",
                );
                continue;
            }
            match &c.scope {
                Ref::Instance(i) if self.index.binary_inputs.contains_key(i.as_str()) => {}
                _ => self.code_error(
                    &format_args!("coverage[{BINARY_CODE} on {}]", subject(&c.scope)),
                    "binary.code must be scoped to an input's instance",
                ),
            }
        }
        self.install_code_coverage(install && !binary);
        if !(binary && s.request.code) {
            return;
        }
        if !s.request.budgets.contains_key(BINARY_CODE_BYTES) {
            self.code_error(
                "request",
                format!("request.code without a {BINARY_CODE_BYTES} budget"),
            );
        }
        let mut analyzed_artifacts = HashSet::with_capacity(self.index.binary_inputs.len());
        for i in &self.index.ordered_binary_inputs {
            let at = format_args!("coverage[{BINARY_CODE} on {}]", i.id);
            // C2: exactly one entry.
            let entries = self.index.code_coverage.get(i.id.as_str());
            let Some(c) = entries.and_then(|entries| entries.unique()) else {
                self.code_error(
                    &at,
                    format!(
                        "{} binary.code entries; an input has exactly one",
                        entries.map_or(0, |entries| entries.count)
                    ),
                );
                continue;
            };
            // C3. An input that cannot be judged has its error from B9 or the budget above.
            if let Ok(expected) = code(&lookup, i) {
                if let Err(why) = expected.admits(c) {
                    self.code_error(&at, why);
                }
            }
            if matches!(
                c.state,
                CoverageState::Complete | CoverageState::Partial { .. }
            ) {
                if let InstanceContent::Read { artifact } = &i.content {
                    analyzed_artifacts.insert(artifact.as_str());
                }
            }
        }
        // C4 includes slices of all artifacts with an analyzed ID, including duplicates.
        let analyzed: HashSet<&SliceId> = s
            .artifacts
            .iter()
            .filter(|a| analyzed_artifacts.contains(a.id.as_str()))
            .flat_map(|a| a.slices.iter().map(|slice| &slice.id))
            .collect();
        // C4
        for facts in &s.code {
            if !analyzed.contains(&facts.slice) {
                self.code_error(
                    &format!("code[{}]", facts.slice),
                    "a slice whose input was not analyzed",
                );
            }
        }
    }

    /// Installation code coverage is scoped to the walk and each distinct binary content.
    /// Old installation sessions did not have this check and may contain code facts without a
    /// code request, so these invariants apply only to the new check and request.
    fn install_code_coverage(&mut self, installation: bool) {
        use crate::{ARTIFACTS_CODE, BINARY_CODE_BYTES, CODE_UNSUPPORTED};
        let s = self.s;
        let entries: Vec<_> = self.index.coverage_for_check(ARTIFACTS_CODE).collect();
        if !installation || !s.request.code {
            if !entries.is_empty() {
                self.code_error(
                    "coverage[artifacts.code]",
                    "installation code coverage needs an installation code request",
                );
            }
            return;
        }
        let limit = s.request.budgets.get(BINARY_CODE_BYTES).copied();
        if limit.is_none() {
            self.code_error("request", "request.code without a binary_code_bytes budget");
        }
        let mut contents = BTreeMap::<&ArtifactId, bool>::new();
        for instance in s
            .instances
            .iter()
            .filter(|i| i.root.as_str() == INSTALL_ROOT)
        {
            if let InstanceContent::Read { artifact } = &instance.content {
                if self
                    .index
                    .artifacts
                    .get(artifact.as_str())
                    .is_some_and(|a| {
                        matches!(
                            a.format,
                            Format::Elf { .. } | Format::MachO | Format::MachOFat
                        )
                    })
                {
                    let stable = contents.entry(artifact).or_default();
                    *stable |= instance.stability == Stability::NoChangeDetected;
                }
            }
        }
        let mut by_artifact = BTreeMap::new();
        let mut root = None;
        for c in entries {
            match &c.scope {
                Ref::Root(id) if id.as_str() == INSTALL_ROOT && root.is_none() => root = Some(c),
                Ref::Artifact(id) if contents.contains_key(id) && !by_artifact.contains_key(id) => {
                    by_artifact.insert(id, c);
                }
                _ => self.code_error(
                    "coverage[artifacts.code]",
                    "unexpected or duplicate installation code scope",
                ),
            }
        }
        let Some(root) = root else {
            self.code_error(
                "coverage[artifacts.code]",
                "missing installation root coverage",
            );
            return;
        };
        if root.budget.is_some() {
            self.code_error(
                "coverage[artifacts.code]",
                "root summary must not have a budget",
            );
        }
        let mut analyzed = HashSet::new();
        for (id, stable) in &contents {
            let Some(c) = by_artifact.get(id) else {
                self.code_error(
                    &format_args!("coverage[artifacts.code on {id}]"),
                    "missing binary content coverage",
                );
                continue;
            };
            let Some(a) = self.index.artifacts.get(id.as_str()).copied() else {
                continue;
            };
            let unsupported = !matches!(a.format, Format::Elf { .. })
                || a.slices.iter().any(|slice| slice.arch != Arch::X86_64)
                || a.slices.iter().any(|slice| {
                    self.index.binaries.get(slice.id.as_str()).is_some_and(|facts| {
                        matches!(&facts.container, ContainerFacts::Elf(elf) if elf.abi.is_some_and(|abi| !abi.is_64 || !abi.little_endian || abi.machine != 62))
                    })
                });
            let parsed = !a.slices.is_empty()
                && a.slices
                    .iter()
                    .all(|slice| self.index.binaries.contains_key(slice.id.as_str()));
            let at = format_args!("coverage[artifacts.code on {id}]");
            match &c.state {
                CoverageState::Unsupported { what }
                    if what == CODE_UNSUPPORTED && c.budget.is_none() => {}
                CoverageState::Complete | CoverageState::Partial { .. } if !unsupported => {
                    if c.budget.as_ref().is_none_or(|b| {
                        b.budget != BINARY_CODE_BYTES || Some(b.limit) != limit || b.used > b.limit
                    }) {
                        self.code_error(
                            &at,
                            "analyzed content needs a valid binary_code_bytes budget",
                        );
                    }
                    if matches!(c.state, CoverageState::Complete) && (!stable || !parsed) {
                        self.code_error(&at, "complete code coverage needs stable parsed content");
                    }
                    if (!stable || !parsed)
                        && (!matches!(&c.state, CoverageState::Partial { missing } if missing == &[crate::BINARY_NOT_PARSED.to_string()])
                            || c.budget.as_ref().is_some_and(|b| b.used != 0))
                    {
                        self.code_error(&at, "unparsed or unstable content needs an unparsed gap with zero code bytes");
                    }
                    if *stable && parsed {
                        analyzed.insert(*id);
                    }
                }
                _ => self.code_error(&at, "invalid code coverage for this content"),
            }
        }
        let discovery = self
            .index
            .coverage_for_check(ARTIFACTS_DISCOVERY)
            .find(|c| matches!(&c.scope, Ref::Root(id) if id.as_str() == INSTALL_ROOT));
        let expected = discovery.map(|discovery| match &discovery.state {
            state @ (CoverageState::Unavailable { .. }
            | CoverageState::BudgetExceeded { .. }
            | CoverageState::Error { .. }) => state.clone(),
            state => {
                let mut missing = vec![];
                if *state != CoverageState::Complete {
                    missing.push("discovery incomplete".to_string());
                }
                if by_artifact.len() != contents.len()
                    || by_artifact.values().any(|c| !c.state.can_close())
                {
                    missing.push(
                        "one or more binary contents have incomplete code coverage".to_string(),
                    );
                }
                if missing.is_empty() {
                    CoverageState::Complete
                } else {
                    CoverageState::Partial { missing }
                }
            }
        });
        if expected.as_ref() != Some(&root.state) {
            self.code_error(
                "coverage[artifacts.code]",
                "summary disagrees with discovery or binary content coverage",
            );
        }
        for code in &s.code {
            if !analyzed.contains(&code.slice.artifact()) {
                self.code_error(
                    &format_args!("code[{}]", code.slice),
                    "installation slice has no analyzed content coverage",
                );
            }
        }
    }

    /// C6 (PR-5a spec §5.2): an `Import` hint names an import of its slice, at `Symbol(value)`.
    /// On a Mach-O slice (PR-4c-3b, #105), the import's library must be looked up for the hint's
    /// feature ([`MachOLibrary::looked_up`]): libSystem's, flat lookup's, and an object file's for
    /// any feature, libc++'s for a `cxx.*` one. C6 does not check that the capability table maps
    /// the name to the feature: the table is the engine's, and evaluation refuses, under a
    /// capability denial, a session whose hints are not the ones the table gives (#51).
    ///
    /// [`MachOLibrary::looked_up`]: crate::binary::MachOLibrary::looked_up
    fn import_hints(&mut self) {
        use crate::binary::LookedUp;
        use crate::hint::Signal;
        let s = self.s;
        for hint in s.hints.iter().filter(|h| h.signal == Signal::Import) {
            let at = format_args!("hints[{} on {}]", hint.feature, hint.subject);
            if !matches!(&hint.at, Loc::Symbol(value) if value == &hint.value) {
                self.code_error(&at, "an import hint's at must be Symbol(value)");
            }
            // Whether the value is an import of the slice, and, on a Mach-O slice, one whose
            // library is looked up for the hint's feature.
            match self
                .index
                .imports
                .get(&(hint.subject.as_str(), &hint.value))
                .copied()
            {
                None => self.code_error(&at, "the value is not an import of its slice"),
                Some(LookedUp::No) => self.code_error(
                    &at,
                    "the value is a Mach-O import whose library is not looked up (only libSystem's, \
                     libc++'s for cxx.* features, flat lookup's, and an object file's are)",
                ),
                Some(LookedUp::Cxx) if !LookedUp::Cxx.admits(&hint.feature) => self.code_error(
                    &at,
                    "the value is a Mach-O import of libc++, which supports only cxx.* hints",
                ),
                Some(LookedUp::Cxx | LookedUp::All) => {}
            }
        }
    }

    /// S1 and S2 (PR-4c-2a spec §5, §6): the identity coverage agrees with the session.
    ///
    /// - S1: a `binary.identity` entry is scoped to the instance of an input of a binary
    ///   inspection. An input has exactly one in a session with a `binary_scan_bytes` budget
    ///   (every session since PR-4c-2a), and at most one otherwise (a session written before has
    ///   none), in a state [`expected_binary_identity`] admits, without a budget.
    /// - S2: a session has at most one `artifacts.identity` entry, scoped to the install root:
    ///   `Complete` only as [`install_scanned`] says, `Partial` with its gaps, or the discovery's
    ///   own state when discovery could not finish (`Unavailable`, `BudgetExceeded`, `Error`);
    ///   or, in a session without an install, `Skipped` for `--install-dir`, scoped to the audit
    ///   (P-i, P-m). No other state closes it.
    ///
    /// [`expected_binary_identity`]: crate::binary_input::expected_binary_identity
    fn identity_coverage(&mut self) {
        use crate::binary::ARTIFACTS_IDENTITY;
        use crate::binary_input::{
            container, identity, ExpectedContainer, BINARY_IDENTITY, BINARY_SCAN_BYTES,
        };
        use crate::coverage::{Coverage, SkipReason};
        use crate::render::{coverage_state, subject};
        let s = self.s;
        let lookup = SessionLookup {
            session: s,
            index: Some(self.index),
        };
        // S1. An instance of a binary root makes the session a binary inspection (B10).
        for c in s
            .coverage
            .iter()
            .filter(|c| c.check.as_str() == BINARY_IDENTITY)
        {
            match &c.scope {
                Ref::Instance(i) if self.index.binary_inputs.contains_key(i.as_str()) => {}
                _ => self.input_error(
                    &format!("coverage[{BINARY_IDENTITY} on {}]", subject(&c.scope)),
                    "binary.identity must be scoped to an input's instance",
                ),
            }
        }
        // Every session since PR-4c-2a records `binary_scan_bytes` and an entry for each input;
        // one written before has neither.
        let scanned = s.request.budgets.contains_key(BINARY_SCAN_BYTES);
        for i in &self.index.ordered_binary_inputs {
            let at = format_args!("coverage[{BINARY_IDENTITY} on {}]", i.id);
            let entries = self.index.identity_coverage.get(i.id.as_str());
            let c = match entries.and_then(|entries| entries.unique()) {
                Some(c) => c,
                None if entries.is_none() && !scanned => continue,
                _ => {
                    self.input_error(
                        &at,
                        format!(
                            "{} binary.identity entries; an input has {}",
                            entries.map_or(0, |entries| entries.count),
                            if scanned {
                                "exactly one"
                            } else {
                                "at most one"
                            }
                        ),
                    );
                    continue;
                }
            };
            match identity(&lookup, i) {
                Ok(expected) => {
                    if let Err(why) = expected.admits(c) {
                        self.input_error(&at, why);
                    }
                }
                // B9 reports an input whose container it cannot judge, and an input over
                // `binary_bytes` whose `binary.container` entry it does not admit.
                Err(why) if matches!(container(&lookup, i), Ok(ExpectedContainer::Exactly(_))) => {
                    self.input_error(&at, why)
                }
                Err(_) => {}
            }
        }
        // S2
        let install = RootId::new(INSTALL_ROOT).ok();
        let with_install = s
            .request
            .roots
            .iter()
            .any(|r| Some(&r.id) == install.as_ref());
        let at_install = install.map(Ref::Root);
        let discovery = s
            .coverage
            .iter()
            .find(|c| c.check.as_str() == ARTIFACTS_DISCOVERY)
            .map(|c| &c.state);
        let entries: Vec<&Coverage> = s
            .coverage
            .iter()
            .filter(|c| c.check.as_str() == ARTIFACTS_IDENTITY)
            .collect();
        let mut why = vec![];
        if entries.len() > 1 {
            why.push(format!(
                "{} {ARTIFACTS_IDENTITY} entries; a session has at most one",
                entries.len()
            ));
        }
        for c in entries {
            let shown = coverage_state(&c.state).terminal();
            match &c.state {
                CoverageState::Skipped { by } if c.scope == Ref::Audit => {
                    let flag = matches!(by, SkipReason::Flag { flag } if flag == "--install-dir");
                    if !flag || with_install {
                        why.push(format!(
                            "{ARTIFACTS_IDENTITY} is {shown}, but only a session without an install skips it, for --install-dir"
                        ));
                    }
                }
                _ if Some(&c.scope) != at_install.as_ref() => why.push(format!(
                    "{ARTIFACTS_IDENTITY} must be scoped to the install root"
                )),
                CoverageState::Complete => {
                    if !install_scanned(&lookup) {
                        why.push(format!(
                            "{ARTIFACTS_IDENTITY} is Complete, but discovery is not Complete, an install binary is a Mach-O, a slice has no facts, a Go ELF has no section headers, a linked ELF's dynamic symbols were not read, or a returned value was not read"
                        ));
                    }
                }
                CoverageState::Partial { missing } if !missing.is_empty() => {}
                state @ (CoverageState::Unavailable { .. }
                | CoverageState::BudgetExceeded { .. }
                | CoverageState::Error { .. })
                    if discovery == Some(state) => {}
                _ => why.push(format!(
                    "{ARTIFACTS_IDENTITY} is {shown}, but it is complete, partial, the discovery's state when discovery did not finish, or skipped without an install"
                )),
            }
        }
        self.binary_errors("*", why);
    }

    /// S3 (PR-4c-2a spec §6): a signature hint is of an ELF slice, where its kind is found. An
    /// `Export` hint is at `Symbol(value)`; a `GoFunction` hint in `.gopclntab`, of a slice with
    /// Go build info; a `String` hint in `.rodata`, `.rodata.*`, or `.lrodata`. A slice of an
    /// input whose `binary.identity` is `OutOfScope` was never scanned (ADR-010): it has none.
    fn signature_hints(&mut self) {
        use crate::binary::ContainerFacts;
        use crate::binary_input::BINARY_IDENTITY;
        use crate::hint::Signal;
        let s = self.s;
        // The slices of the inputs not scanned.
        let unscanned: HashSet<&SliceId> = s
            .coverage
            .iter()
            .filter(|c| {
                c.check.as_str() == BINARY_IDENTITY
                    && matches!(c.state, CoverageState::OutOfScope { .. })
            })
            .filter_map(|c| match &c.scope {
                Ref::Instance(id) => self.index.instances.get(id.as_str()).copied(),
                _ => None,
            })
            .filter_map(|i| match &i.content {
                InstanceContent::Read { artifact } => {
                    self.index.artifacts.get(artifact.as_str()).copied()
                }
                InstanceContent::NotRead { .. } => None,
            })
            .flat_map(|a| a.slices.iter().map(|x| &x.id))
            .collect();
        for hint in &s.hints {
            let at = format_args!("hints[{} on {}]", hint.feature, hint.subject);
            let facts = self.index.binaries.get(hint.subject.as_str());
            let elf = facts.is_some_and(|b| matches!(b.container, ContainerFacts::Elf(_)));
            let section = match &hint.at {
                Loc::Section { name, .. } => Some(name.as_bytes()),
                _ => None,
            };
            let why = match hint.signal {
                Signal::Export if !matches!(&hint.at, Loc::Symbol(value) if value == &hint.value) => {
                    Some("an export hint's at must be Symbol(value)")
                }
                Signal::GoFunction if section != Some(b".gopclntab") => {
                    Some("a Go function hint's at must be in .gopclntab")
                }
                Signal::GoFunction if facts.is_none_or(|b| b.go.is_none()) => {
                    Some("a Go function hint needs Go build info in its slice")
                }
                Signal::String
                    if !section.is_some_and(|n| {
                        n == b".rodata" || n == b".lrodata" || n.starts_with(b".rodata.")
                    }) =>
                {
                    Some("a string hint's at must be in .rodata, .rodata.*, or .lrodata")
                }
                Signal::Export | Signal::GoFunction | Signal::String if !elf => {
                    Some("a signature hint needs ELF facts for its slice")
                }
                Signal::Export | Signal::GoFunction | Signal::String
                    if unscanned.contains(&hint.subject) =>
                {
                    Some("a signature hint of a slice whose input was not scanned (ADR-010)")
                }
                _ => None,
            };
            if let Some(why) = why {
                self.code_error(&at, why);
            }
        }
    }

    /// V12 (PR-4c-2c): one release claim per product, with unique candidates. An open claim is
    /// made only for an install, with a reference set in `knowledge` (the set the engine's
    /// verifier recomputes it with; plan review P2), never beside a claim by reference matches,
    /// and rests on commits that are the session's own `Embedded` assertions. `validate` cannot
    /// tell which releases report a commit: the verifier recomputes the candidates.
    fn release_claims(&mut self) {
        let s = self.s;
        let install = s
            .request
            .roots
            .iter()
            .any(|r| r.id.as_str() == INSTALL_ROOT);
        let named = s
            .knowledge
            .iter()
            .any(|k| k.kind == KnowledgeKind::ReferenceManifest);
        let embedded = |c: &ReportedCommit| {
            s.components.iter().flat_map(|x| &x.assertions).any(|a| {
                matches!(a, IdentityAssertion::Embedded { field, value, at, .. }
                    if *field == c.field && *value == c.value && *at == c.at)
            })
        };
        let mut products = BTreeSet::new();
        for claim in &s.releases {
            let mut why = vec![];
            if !products.insert(&claim.product) {
                why.push("one release claim per product");
            }
            let mut seen = BTreeSet::new();
            if !claim.candidates.iter().all(|c| seen.insert(c)) {
                why.push("the candidates are unique");
            }
            if let ReleaseBasis::SelfReportedCommit { commits } = &claim.basis {
                if !install {
                    why.push("an open claim is made only for an install");
                }
                if !named {
                    why.push("an open claim needs a reference set in knowledge");
                }
                // A closed and an open claim of one product already break "one release claim per
                // product"; this check names the case.
                let closed = s.releases.iter().any(|c| {
                    c.product == claim.product
                        && matches!(c.basis, ReleaseBasis::ReferenceMatches { .. })
                });
                if closed {
                    why.push("an open claim is never beside a claim by reference matches");
                }
                if commits.is_empty() {
                    why.push("an open claim rests on at least one commit");
                }
                for (k, c) in commits.iter().enumerate() {
                    if commits[..k].contains(c) {
                        why.push("each commit is listed once");
                    }
                    if !is_commit(c.value.as_bytes()) {
                        why.push("a commit is 7 to 40 lowercase hex digits");
                    }
                    if !embedded(c) {
                        why.push("a commit is an Embedded assertion of a claim");
                    }
                }
            }
            // Each reason once, in the order found.
            let mut once = BTreeSet::new();
            why.retain(|w| once.insert(*w));
            for why in why {
                self.errors.push(ValidationError::Release {
                    product: claim.product.clone(),
                    why,
                });
            }
        }
    }

    /// V10: a claim by reference matches covers every placement, and its candidates are exactly
    /// the releases that every placement matches.
    fn release_by_rows(
        &mut self,
        placements: &[&FileInstance],
        discovery_complete: bool,
        path_of: &dyn Fn(&str) -> Option<Vec<u8>>,
    ) {
        let s = self.s;
        for claim in &s.releases {
            let ReleaseBasis::ReferenceMatches { reference, files } = &claim.basis else {
                continue;
            };
            let mut all: Vec<&str> = placements.iter().map(|i| i.id.as_str()).collect();
            all.sort_unstable();
            let mut listed: Vec<&str> = files.iter().map(|f| f.as_str()).collect();
            listed.sort_unstable();
            if listed != all || !discovery_complete {
                self.errors.push(ValidationError::ReleaseBasisIncomplete {
                    product: claim.product.clone(),
                });
            }
            let releases: BTreeSet<&String> = s
                .reference_matches
                .iter()
                .filter(|r| r.reference == *reference)
                .map(|r| &r.release)
                .collect();
            let matched = |release: &String, i: &FileInstance| {
                s.reference_matches.iter().any(|r| {
                    r.reference == *reference
                        && r.release == *release
                        && r.instance.as_ref() == Some(&i.id)
                        && path_of(&r.member).as_deref() == Some(i.path.as_bytes())
                        && r.result.matches()
                })
            };
            let derived: Vec<String> = releases
                .into_iter()
                .filter(|r| !placements.is_empty() && placements.iter().all(|i| matched(r, i)))
                .cloned()
                .collect();
            let mut recorded = claim.candidates.clone();
            recorded.sort();
            if recorded != derived {
                self.errors.push(ValidationError::ReleaseCandidates {
                    product: claim.product.clone(),
                    recorded,
                    derived,
                });
            }
        }
    }

    /// Resolves the calls `value` names, and checks its shape (C5), at every level. Every value
    /// in code facts goes through here: call arguments, indirect targets, predicate-check atoms,
    /// and guard comparisons.
    fn arg(&mut self, slice: &SliceId, value: &ArgValue, at: &(impl fmt::Display + ?Sized)) {
        self.multiarch_arg(slice, value, at);
        for why in c5(value) {
            self.code_error(at, why);
        }
        match value {
            ArgValue::ReturnOf { call, .. } => self.call_ref(slice, call.as_str(), at),
            ArgValue::Load { base, .. } => self.arg(slice, base, at),
            ArgValue::Low { value, .. } => self.arg(slice, value, at),
            ArgValue::Set { members, .. } => {
                for member in members {
                    self.arg(slice, member, at);
                }
            }
            ArgValue::ConstStr { .. }
            | ArgValue::ConstInt { .. }
            | ArgValue::Param { .. }
            | ArgValue::Unknown { .. } => {}
        }
    }

    fn check_result(
        &mut self,
        slice: &SliceId,
        result: &CheckResult,
        at: &(impl fmt::Display + ?Sized),
    ) {
        if let CheckResult::Unknown { reason } = result {
            match reason {
                CheckUnknown::DecodeFailure(loc) | CheckUnknown::UnresolvedIndirectJump(loc) => {
                    self.loc(slice, loc, at)
                }
                CheckUnknown::UnidentifiedIndirectCall(call)
                | CheckUnknown::NoZeroTestAfterOpen(call) => {
                    self.call_ref(slice, call.as_str(), at)
                }
                _ => {}
            }
        }
    }

    fn code_facts(&mut self, facts: &CodeFacts) {
        let slice = &facts.slice;
        let at = format_args!("code[{slice}]");
        self.slice(slice, &at);
        for call in &facts.call_sites {
            let at = format_args!("code[{slice}].call_sites[{}]", call.id);
            self.function(slice, call.caller.as_str(), &at);
            for arg in &call.args {
                self.arg(slice, arg, &at);
            }
            if let CallTarget::Indirect { value } = &call.target {
                self.arg(slice, value, &at);
            }
        }
        for check in &facts.predicate_checks {
            let at = format_args!("code[{slice}].predicate_checks[{}]", check.function);
            self.function(slice, check.function.as_str(), &at);
            for call in check.iteration_calls.iter().chain(&check.target_calls) {
                self.call_ref(slice, call.as_str(), &at);
            }
            for atom in &check.atoms {
                self.arg(slice, &atom.value, &at);
            }
            self.profile(&check.expect.profile, &at);
            self.check_result(slice, &check.result, &at);
            self.check_agrees(
                &check.expect.profile,
                slice,
                &check.expect.obligation,
                &check.result,
                &at,
            );
        }
        for check in &facts.close_checks {
            let at = format_args!("code[{slice}].close_checks[{}]", check.function);
            self.function(slice, check.function.as_str(), &at);
            for list in [
                &check.open_calls,
                &check.close_calls,
                &check.iteration_calls,
            ] {
                for call in list {
                    self.call_ref(slice, call.as_str(), &at);
                }
            }
            self.check_result(slice, &check.result, &at);
        }
        for region in &facts.guard_regions {
            let at = format_args!(
                "code[{slice}].guard_regions[{} -> {}]",
                region.function, region.to
            );
            self.function(slice, region.function.as_str(), &at);
            self.loc(slice, &region.from, &at);
            self.call_ref(slice, region.to.as_str(), &at);
            for call in &region.indirect {
                self.call_ref(slice, call.as_str(), &at);
            }
            for guard in &region.guards {
                if let crate::code::GuardCond::Compare { value, .. } = &guard.cond {
                    self.arg(slice, value, &at);
                }
            }
        }
        for mapping in &facts.param_mappings {
            let at = format_args!("code[{slice}].param_mappings[{}]", mapping.function);
            self.function(slice, mapping.function.as_str(), &at);
            self.multiarch_param(slice, &mapping.binary, &at);
            for e in &mapping.evidence {
                self.evidence(e, &at);
            }
        }
    }

    fn relation(&mut self, relation: &Relation) {
        match relation {
            Relation::Declares { from, .. } => {
                self.slice(from, &format!("relations[Declares from {from}]"))
            }
            Relation::Candidate {
                from,
                needed,
                candidate,
                via,
                context,
            } => {
                let at = format_args!("relations[Candidate {candidate} for {from}]");
                self.slice(from, &at);
                self.instance(candidate, &at);
                if let Some(context) = context {
                    self.dependency_context(from, needed, candidate, *via, context, &at);
                }
            }
            Relation::SymbolCandidate { site, definer, .. } => {
                let at = format_args!("relations[SymbolCandidate {}]", site.call);
                self.call_ref(&site.slice, site.call.as_str(), &at);
                self.slice(&definer.slice, &at);
                self.function(&definer.slice, definer.function.as_str(), &at);
            }
            Relation::ProfileMatch {
                profile,
                slice,
                obligations,
            } => {
                let at = format_args!("relations[ProfileMatch {profile} on {slice}]");
                self.profile(profile, &at);
                self.slice(slice, &at);
                for obligation in obligations {
                    let at = format_args!("{at}.obligations[{}]", obligation.id);
                    if obligation.result == ObligationState::Pass && obligation.at.is_empty() {
                        self.empty("ObligationResult.at", &at);
                    }
                    for loc in &obligation.at {
                        self.loc(slice, loc, &at);
                    }
                }
            }
            Relation::SearchPath {
                role,
                search_path,
                rule,
                dir,
                basis,
                unresolved,
            } => {
                let at = format_args!("relations[SearchPath {search_path} @ {role}]");
                self.profile_rule(rule, &at);
                self.same_rule(rule, basis, &at);
                match dir {
                    SearchDir::ExeDir { instance } => self.instance(instance, &at),
                    SearchDir::Value { value } => self.value(value.as_str(), &at),
                    SearchDir::Unknown { reason } => self.reason(reason, &at),
                }
                self.premises(basis, unresolved, &at);
            }
            Relation::Spawns {
                parent,
                child,
                rule,
                basis,
                unresolved,
            } => {
                let at = format_args!("relations[Spawns {parent} -> {child}]");
                self.profile_rule(rule, &at);
                self.same_rule(rule, basis, &at);
                self.premises(basis, unresolved, &at);
            }
        }
    }

    /// The result recorded for `obligation` of `profile` on `slice`. Results are unique per key
    /// (duplicates are reported), so the first is the only one.
    fn obligation_state(
        &self,
        profile: &ProfileRef,
        slice: &SliceId,
        obligation: &ObligationId,
    ) -> Option<ObligationState> {
        self.s.relations.iter().find_map(|r| match r {
            Relation::ProfileMatch {
                profile: p,
                slice: sl,
                obligations,
            } if p == profile && sl == slice => obligations
                .iter()
                .find(|o| o.id == *obligation)
                .map(|o| o.result),
            _ => None,
        })
    }

    fn passed(&self, profile: &ProfileRef, slice: &SliceId, obligation: &ObligationId) -> bool {
        self.obligation_state(profile, slice, obligation) == Some(ObligationState::Pass)
    }

    /// `obligation` is recorded with `expected` for `profile` on `slice`.
    fn agrees(
        &mut self,
        profile: &ProfileRef,
        slice: &SliceId,
        obligation: &ObligationId,
        expected: ObligationState,
        at: &(impl fmt::Display + ?Sized),
    ) {
        if self.obligation_state(profile, slice, obligation) != Some(expected) {
            self.errors
                .push(ValidationError::ObligationResultDisagrees {
                    at: at.to_string(),
                    profile: profile.clone(),
                    slice: slice.clone(),
                    obligation: obligation.clone(),
                });
        }
    }

    /// A check that decides `obligation` agrees with the obligation's result, if one is recorded.
    fn check_agrees(
        &mut self,
        profile: &ProfileRef,
        slice: &SliceId,
        obligation: &ObligationId,
        result: &CheckResult,
        at: &(impl fmt::Display + ?Sized),
    ) {
        let expected = match result {
            CheckResult::Match => ObligationState::Pass,
            CheckResult::Mismatch { .. } => ObligationState::Fail,
            CheckResult::Unknown { .. } => ObligationState::Unknown,
        };
        if self
            .obligation_state(profile, slice, obligation)
            .is_some_and(|state| state != expected)
        {
            self.agrees(profile, slice, obligation, expected, at);
        }
    }

    // --- claims -------------------------------------------------------------------------------

    /// The only place a `Support` is recorded, so the only place its claims are checked.
    fn rule_support(&mut self, record: &RuleSupport) {
        let RuleSupport {
            profile,
            rule,
            slice,
            support,
        } = record;
        let at = format_args!("rule_support[{profile} {rule} on {slice}]");
        self.profile(profile, &at);
        self.slice(slice, &at);
        let must_pass: &[ObligationId] = match support {
            Support::TargetVerified { obligations } => {
                if obligations.is_empty() {
                    self.empty("TargetVerified.obligations", &at);
                }
                obligations
            }
            Support::FeatureMatch {
                matched,
                unverified,
            } => {
                if unverified.is_empty() {
                    self.empty("FeatureMatch.unverified", &at);
                }
                matched
            }
            Support::ReferenceVerified {
                reference,
                rule: verified_rule,
                ..
            } => {
                if slice.artifact() != *reference {
                    self.errors.push(ValidationError::NotTheReference {
                        slice: slice.clone(),
                        reference: reference.clone(),
                    });
                }
                if verified_rule != rule {
                    self.errors
                        .push(ValidationError::RuleMismatch { at: at.to_string() });
                }
                &[]
            }
            Support::Assumed { assumption } => {
                self.assumption(assumption, &at);
                &[]
            }
        };
        for obligation in must_pass {
            if !self.passed(profile, slice, obligation) {
                self.errors.push(ValidationError::ObligationNotPassed {
                    profile: profile.clone(),
                    slice: slice.clone(),
                    obligation: obligation.clone(),
                });
            }
        }
    }

    /// The rule support `key` names.
    fn rule_support_of(
        &mut self,
        key: &RuleSupportRef,
        at: &(impl fmt::Display + ?Sized),
    ) -> Option<&'a RuleSupport> {
        let s = self.s;
        let record = s.rule_support_of(key);
        if record.is_none() {
            self.dangling("rule support", &rule_support_key(key), at);
        }
        record
    }

    fn basis(&mut self, basis: &Basis, at: &(impl fmt::Display + ?Sized)) {
        match basis {
            Basis::Observed { .. } => {}
            Basis::Derived { inputs, .. } => {
                if inputs.is_empty() {
                    self.empty("Derived.inputs", at);
                }
                for input in inputs {
                    self.evidence(input, at);
                }
            }
            Basis::Modeled(key) => {
                self.rule_support_of(key, at);
            }
            Basis::Assumed { assumption } => self.assumption(assumption, at),
        }
    }

    /// Weakest link (plan §4.4.7, AC-12): a fact resting on a `FeatureMatch` carries its
    /// unverified premises as unresolved, so it is never stronger than the support.
    fn premises(
        &mut self,
        basis: &Basis,
        unresolved: &[PremiseId],
        at: &(impl fmt::Display + ?Sized),
    ) {
        self.basis(basis, at);
        if let Basis::Modeled(key) = basis {
            if let Some(record) = self.s.rule_support_of(key) {
                self.carried(&record.support, unresolved, at);
            }
        }
    }

    /// Every unverified premise of a `FeatureMatch` is among `unresolved`.
    fn carried(
        &mut self,
        support: &Support,
        unresolved: &[PremiseId],
        at: &(impl fmt::Display + ?Sized),
    ) {
        if let Support::FeatureMatch { unverified, .. } = support {
            self.all_carried(unverified, unresolved, at);
        }
    }

    fn all_carried(
        &mut self,
        premises: &[PremiseId],
        unresolved: &[PremiseId],
        at: &(impl fmt::Display + ?Sized),
    ) {
        for premise in premises {
            if !unresolved.contains(premise) {
                self.errors.push(ValidationError::PremiseDropped {
                    at: at.to_string(),
                    premise: premise.clone(),
                });
            }
        }
    }

    /// A relation that names a profile rule and rests on a modeled basis names one rule.
    fn same_rule(
        &mut self,
        rule: &ProfileRuleRef,
        basis: &Basis,
        at: &(impl fmt::Display + ?Sized),
    ) {
        if let Basis::Modeled(key) = basis {
            if key.profile != rule.profile || key.rule != rule.rule {
                self.errors
                    .push(ValidationError::RuleMismatch { at: at.to_string() });
            }
        }
    }

    /// Whether a basis is verified, for the "never stronger than" rule: observed, derived, or a
    /// verified rule support. Acceptance of an assumption does not make it verified.
    fn verified(&self, basis: &Basis) -> bool {
        match basis {
            Basis::Observed { .. } | Basis::Derived { .. } => true,
            Basis::Modeled(key) => self
                .s
                .rule_support_of(key)
                .is_some_and(|r| r.support.is_verified()),
            Basis::Assumed { .. } => false,
        }
    }

    fn tri<T>(&mut self, tri: &Tri<T>, at: &(impl fmt::Display + ?Sized)) {
        match tri {
            Tri::Yes {
                basis, unresolved, ..
            }
            | Tri::No { basis, unresolved } => self.premises(basis, unresolved, at),
            Tri::Unknown { reason } => self.reason(reason, at),
        }
    }

    fn binding_state(&mut self, state: &BindingState, at: &(impl fmt::Display + ?Sized)) {
        match state {
            BindingState::Verified { scope } => {
                for instance in scope {
                    self.instance(instance, at);
                }
            }
            BindingState::Assumed { assumption } => self.assumption(assumption, at),
            BindingState::Unknown { reason } => self.reason(reason, at),
            BindingState::Mismatch { first_definer } => self.instance(first_definer, at),
        }
    }

    fn loads(&mut self) {
        let s = self.s;
        for load in &s.loads {
            let at = format_args!("loads[{} @ {}]", load.instance, load.context.process_role);
            self.instance(&load.instance, &at);
            self.tri(&load.candidate, &format!("{at}.candidate"));
            self.tri(&load.would_evaluate, &format!("{at}.would_evaluate"));
            self.tri(&load.selectable, &format!("{at}.selectable"));
            self.tri(
                &load.used_for_inference,
                &format!("{at}.used_for_inference"),
            );
            for mapping in &load.mapped {
                if mapping.instance.as_ref() != Some(&load.instance) {
                    self.errors.push(ValidationError::MappingOfAnotherFile {
                        instance: load.instance.clone(),
                    });
                }
                let recorded = s
                    .processes
                    .iter()
                    .any(|p| p.process == mapping.process && p.mappings.contains(mapping));
                if !recorded {
                    self.dangling(
                        "mapping observation",
                        &format!("pid {} at {}", mapping.process.pid, mapping.at),
                        &at,
                    );
                }
            }
            if !load.mapped.is_empty()
                && matches!(load.mapping_observability, Observability::NotObservable(_))
            {
                self.errors.push(ValidationError::MappedButNotObservable {
                    instance: load.instance.clone(),
                });
            }
            if let Tri::Yes {
                basis: evaluate_basis,
                unresolved: evaluate_unresolved,
                ..
            } = &load.would_evaluate
            {
                let stronger = match &load.candidate {
                    Tri::Yes {
                        basis: candidate_basis,
                        unresolved: candidate_unresolved,
                        ..
                    } => {
                        candidate_unresolved
                            .iter()
                            .any(|p| !evaluate_unresolved.contains(p))
                            || (!self.verified(candidate_basis) && self.verified(evaluate_basis))
                    }
                    Tri::No { .. } | Tri::Unknown { .. } => true,
                };
                if stronger {
                    self.errors
                        .push(ValidationError::WouldEvaluateStrongerThanCandidate {
                            instance: load.instance.clone(),
                            role: load.context.process_role.clone(),
                        });
                }
            }
        }
    }

    /// What `evidence` settles, reporting what it names that the session does not contain, and
    /// that the condition carries the unresolved premises of what it rests on.
    fn cond_evidence(
        &mut self,
        evidence: &CondEvidence,
        condition: &Condition,
        at: &(impl fmt::Display + ?Sized),
    ) -> Option<Settles> {
        let s = self.s;
        let at_condition = format_args!("{at}.conditions[{}]", condition.id);
        match evidence {
            CondEvidence::Behavior(key) => {
                if let Some(record) = self.rule_support_of(key, at) {
                    self.carried(&record.support, &condition.unresolved, &at_condition);
                }
            }
            CondEvidence::Load {
                instance,
                context,
                fact,
            } => {
                let premises = s
                    .loads
                    .iter()
                    .find(|l| l.instance == *instance && l.context == *context)
                    .and_then(|l| l.fact(*fact))
                    .map(|(_, _, unresolved)| unresolved);
                if let Some(premises) = premises {
                    self.all_carried(premises, &condition.unresolved, &at_condition);
                }
            }
            CondEvidence::Observed { facts } => {
                for fact in facts {
                    self.evidence(fact, at);
                }
            }
            CondEvidence::Access { .. }
            | CondEvidence::Value { .. }
            | CondEvidence::Binding { .. }
            | CondEvidence::Identity { .. } => {}
        }
        match s.resolve(evidence) {
            Ok(settles) => Some(settles),
            Err(missing) => {
                // A missing rule support was reported above.
                if !matches!(evidence, CondEvidence::Behavior(_)) {
                    self.dangling(missing.kind, &missing.id, at);
                }
                None
            }
        }
    }

    fn condition(&mut self, condition: &Condition, at: &(impl fmt::Display + ?Sized)) {
        let error = |make: fn(String, CondId) -> ValidationError| {
            make(at.to_string(), condition.id.clone())
        };
        match &condition.state {
            CondState::Met { evidence } | CondState::NotMet { evidence } => {
                let met = matches!(condition.state, CondState::Met { .. });
                let settles = self.cond_evidence(evidence, condition, at);
                let problem = match settles {
                    None | Some(Settles::Either) => None,
                    Some(Settles::Met) if met => None,
                    Some(Settles::NotMet) if !met => None,
                    Some(Settles::Neither) => Some(error(|at, condition| {
                        ValidationError::InsufficientEvidence { at, condition }
                    })),
                    Some(Settles::Met | Settles::NotMet) => Some(error(|at, condition| {
                        ValidationError::ContradictedByEvidence { at, condition }
                    })),
                };
                self.errors.extend(problem);
                if !condition.unresolved.is_empty() {
                    self.errors.push(error(|at, condition| {
                        ValidationError::DecidedWithUnresolved { at, condition }
                    }));
                }
            }
            CondState::Unknown { reason, evidence } => {
                self.reason(reason, at);
                let settles = evidence
                    .as_ref()
                    .and_then(|e| self.cond_evidence(e, condition, at));
                let inconsistent = match reason {
                    // Evidence is named, and it settles neither way.
                    UnknownReason::InsufficientEvidence => match (evidence, settles) {
                        (None, _) => true,
                        (Some(_), settles) => settles.is_some_and(|s| s != Settles::Neither),
                    },
                    UnknownReason::PremiseUnresolved => condition.unresolved.is_empty(),
                    _ => false,
                };
                if inconsistent {
                    self.errors.push(error(|at, condition| {
                        ValidationError::UnknownReasonInconsistent { at, condition }
                    }));
                }
            }
        }
    }

    fn conditions(&mut self, conditions: &[Condition], at: &(impl fmt::Display + ?Sized)) {
        if conditions.is_empty() {
            self.empty("conditions", at);
        }
        unique(
            &mut self.errors,
            "condition",
            conditions.iter().map(|c| c.id.as_str()),
        );
        for condition in conditions {
            self.condition(condition, at);
        }
    }

    fn decision(&mut self, decision: &PolicyDecision, at: &(impl fmt::Display + ?Sized)) {
        if decision.action == Action::Ignore
            && decision
                .reason
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            self.errors
                .push(ValidationError::IgnoreWithoutReason { at: at.to_string() });
        }
    }

    fn findings_and_questions(&mut self) {
        let s = self.s;
        for finding in &s.findings {
            let at = format_args!("findings[{}]", finding.id);
            self.subject(&finding.subject, &at);
            self.conditions(&finding.conditions, &at);
            for condition in &finding.conditions {
                if !matches!(condition.state, CondState::Met { .. })
                    || !condition.unresolved.is_empty()
                {
                    self.errors.push(ValidationError::FindingNotEstablished {
                        finding: finding.id.clone(),
                        condition: condition.id.clone(),
                    });
                }
            }
            if finding.evidence.is_empty() {
                self.empty("Finding.evidence", &at);
            }
            for e in &finding.evidence {
                self.evidence(e, &at);
            }
            self.decision(&finding.decision, &at);
        }
        for question in &s.open_questions {
            let at = format_args!("open_questions[{}]", question.id);
            self.subject(&question.subject, &at);
            self.conditions(&question.conditions, &at);
            for condition in &question.conditions {
                if matches!(condition.state, CondState::NotMet { .. }) {
                    self.errors.push(ValidationError::OpenQuestionRefuted {
                        question: question.id.clone(),
                        condition: condition.id.clone(),
                    });
                }
            }
            let settled = question
                .conditions
                .iter()
                .all(|c| matches!(c.state, CondState::Met { .. }) && c.unresolved.is_empty());
            if settled && !question.conditions.is_empty() {
                self.errors.push(ValidationError::OpenQuestionSettled {
                    question: question.id.clone(),
                });
            }
            for e in &question.evidence {
                self.evidence(e, &at);
            }
            let d = &question.decision;
            if d.treatment == OqTreatment::Ignore
                && d.reason.as_deref().is_none_or(|r| r.trim().is_empty())
            {
                self.errors
                    .push(ValidationError::IgnoreWithoutReason { at: at.to_string() });
            }
        }
        for violation in &s.policy_violations {
            let at = format_args!("policy_violations[{}]", violation.policy_rule);
            self.subject(&violation.subject, &at);
            for e in &violation.evidence {
                self.evidence(e, &at);
            }
            self.decision(&violation.decision, &at);
        }
    }

    fn capability_error(&mut self, at: &(impl fmt::Display + ?Sized), why: impl Into<String>) {
        self.errors.push(ValidationError::Capability {
            at: at.to_string(),
            why: why.into(),
        });
    }

    /// P1 and P2 (#51): a capability violation (policy rule `policy:capabilities.deny.<feature>`)
    /// cites every direct call site of the imports that its slice's `Import` hints give that
    /// feature, each once, and nothing else; a capability open question (rule
    /// `binary.capability_call`) cites every such import, each once, of a slice that calls none of
    /// them directly. Legacy and ELF decisions use the session's hints and code facts; marked
    /// Mach-O decisions also use the archived capability table's symbol and library mapping.
    /// Both need the session to record the table it was analyzed with. Whether
    /// the policy gave exactly these results is not the model's to say: `policy::verify` in the
    /// engine re-evaluates the session under the policy.
    fn capabilities(&mut self) {
        use crate::finding::{
            CAPABILITY_CONDITION_PREFIX, CAPABILITY_DENY_PREFIX, CAPABILITY_RULE,
            CAPABILITY_TABLE_ID,
        };
        use crate::hint::Signal;
        use crate::session::KnowledgeKind;
        use crate::text::UntrustedText;
        let s = self.s;
        // A capability result is judged by the table the binaries were analyzed with, so the
        // session records it (plan review P2-1).
        let results = s
            .policy_violations
            .iter()
            .any(|v| v.policy_rule.as_str().starts_with(CAPABILITY_DENY_PREFIX))
            || s.open_questions
                .iter()
                .any(|q| q.rule.as_str() == CAPABILITY_RULE);
        let tables = s
            .knowledge
            .iter()
            .filter(|k| k.kind == KnowledgeKind::SignatureDb && k.id == CAPABILITY_TABLE_ID)
            .count();
        if results && tables != 1 {
            self.capability_error(
                "knowledge",
                format!(
                    "a capability result needs the one capability table the binaries were \
                     analyzed with (SignatureDb {CAPABILITY_TABLE_ID}); the session records {tables}"
                ),
            );
        }
        let macho_calls = crate::capability_calls::CapabilityCalls::new(s);
        // The imports that each slice's `Import` hints give a feature.
        let mut imports: HashMap<(&SliceId, &str), OrderedMap<&UntrustedText, ()>> =
            HashMap::with_capacity(s.hints.len());
        for h in s.hints.iter().filter(|h| h.signal == Signal::Import) {
            imports
                .entry((&h.subject, h.feature.as_str()))
                .or_default()
                .insert(&h.value, ());
        }
        // Each slice's call sites of an import, by ID, gathered once: walking every slice's code
        // for each result would grow with the square of the slices.
        let mut by_slice: HashMap<&SliceId, OrderedMap<&str, &UntrustedText>> =
            HashMap::with_capacity(s.code.len());
        for facts in &s.code {
            for c in &facts.call_sites {
                if let CallTarget::Import { symbol, .. } = &c.target {
                    by_slice
                        .entry(&facts.slice)
                        .or_default()
                        .insert(c.id.as_str(), symbol);
                }
            }
        }
        let no_calls = OrderedMap::default();
        let calls = |slice: &SliceId| by_slice.get(slice).unwrap_or(&no_calls);
        let none = OrderedMap::default();
        let mut violated: HashSet<(&SliceId, &str)> =
            HashSet::with_capacity(s.policy_violations.len());
        for v in &s.policy_violations {
            let Some(feature) = v.policy_rule.as_str().strip_prefix(CAPABILITY_DENY_PREFIX) else {
                continue;
            };
            let at = format_args!("policy_violations[{}]", v.policy_rule);
            let Ref::Slice(slice) = &v.subject else {
                self.capability_error(&at, "a capability violation's subject is a slice");
                continue;
            };
            // Call site IDs are addresses, the same in many files: the slice tells them apart.
            let at = format_args!("policy_violations[{} on {slice}]", v.policy_rule);
            if !violated.insert((slice, feature)) {
                self.capability_error(&at, format!("a second violation of {feature} on {slice}"));
            }
            if macho_calls.marked_macho(slice) {
                if !macho_calls.mapping_supported() {
                    self.capability_error(&at, "marked Mach-O capability decisions require an archived capability table hash");
                }
                let expected = macho_calls.evidence(slice, feature).admitted;
                if expected.is_empty()
                    || !crate::capability_calls::same_evidence(&expected, &v.evidence)
                {
                    self.capability_error(&at, "must cite every admitted direct call site of the feature's imports exactly once, and nothing else");
                }
                continue;
            }
            if v.evidence.is_empty() {
                self.capability_error(&at, "cites no call site");
            }
            let names = imports.get(&(slice, feature)).unwrap_or(&none);
            let calls = calls(slice);
            let mut cited = IdSet::default();
            for e in &v.evidence {
                match e {
                    EvidenceRef::Code {
                        slice: of,
                        loc: Loc::CallSite(id),
                    } if of == slice => {
                        if !cited.insert(id.as_str()) {
                            self.capability_error(&at, format!("cites {id} twice"));
                        }
                        match calls.get(id.as_str()) {
                            Some(symbol) if names.get(symbol).is_some() => {}
                            Some(_) => self.capability_error(
                                &at,
                                format!(
                                    "cites {id}, a call of an import that is not a {feature} one"
                                ),
                            ),
                            None => self.capability_error(
                                &at,
                                format!("cites {id}, which is not a call site of an import"),
                            ),
                        }
                    }
                    _ => self.capability_error(
                        &at,
                        "cites something other than a call site of its slice",
                    ),
                }
            }
            // Every direct call of the feature's imports, each once (plan review P2-2).
            for (id, symbol) in calls.iter() {
                if names.get(symbol).is_some() && !cited.contains(id) {
                    self.capability_error(
                        &at,
                        format!("does not cite {id}, a call of a {feature} import"),
                    );
                }
            }
        }
        let applicable = if crate::is_binary_inspection(&s.request) {
            crate::BINARY_CODE
        } else {
            crate::ARTIFACTS_CODE
        };
        let slice_states: HashMap<_, _> = s
            .coverage
            .iter()
            .filter_map(|c| {
                if c.check.as_str() != applicable {
                    return None;
                }
                let Ref::Slice(slice) = &c.scope else {
                    return None;
                };
                Some((slice, &c.state))
            })
            .collect();
        let mut asked: HashSet<(&SliceId, &str)> = HashSet::with_capacity(s.open_questions.len());
        for q in s
            .open_questions
            .iter()
            .filter(|q| q.rule.as_str() == CAPABILITY_RULE)
        {
            let at = format_args!("open_questions[{}]", q.id);
            let Ref::Slice(slice) = &q.subject else {
                self.capability_error(&at, "a capability open question's subject is a slice");
                continue;
            };
            let feature = match q.conditions.as_slice() {
                [c] if matches!(c.state, CondState::Unknown { .. }) => {
                    match c.id.as_str().strip_prefix(CAPABILITY_CONDITION_PREFIX) {
                        Some(feature) if !feature.is_empty() => feature,
                        _ => {
                            self.capability_error(
                                &at,
                                format!(
                                    "its condition is not {CAPABILITY_CONDITION_PREFIX}<feature>"
                                ),
                            );
                            continue;
                        }
                    }
                }
                _ => {
                    self.capability_error(
                        &at,
                        "a capability open question has exactly one condition, unknown",
                    );
                    continue;
                }
            };
            if macho_calls.marked_macho(slice) {
                if !macho_calls.mapping_supported() {
                    self.capability_error(&at, "marked Mach-O capability decisions require an archived capability table hash");
                }
                let evidence = macho_calls.evidence(slice, feature);
                let Ok(check) = CheckId::new(applicable) else {
                    continue;
                };
                let expected_reason =
                    evidence.question_reason(slice_states.get(slice).copied(), check);
                if !matches!(&q.conditions[0].state, CondState::Unknown { reason, .. } if *reason == expected_reason)
                {
                    self.capability_error(
                        &at,
                        "capability question reason must match its slice code coverage and binding",
                    );
                }
                if !asked.insert((slice, feature)) {
                    self.capability_error(
                        &at,
                        format!("a second open question of {feature} on {slice}"),
                    );
                }
                if evidence.unresolved.is_empty()
                    && (!evidence.admitted.is_empty() || violated.contains(&(slice, feature)))
                {
                    self.capability_error(
                        &at,
                        "slice calls a feature import: that is a violation, not a question",
                    );
                }
                if evidence.symbols.is_empty()
                    || !crate::capability_calls::same_evidence(
                        &evidence.question_evidence(),
                        &q.evidence,
                    )
                {
                    self.capability_error(&at, "must cite every relevant import and unresolved direct call site exactly once, and nothing else");
                }
                continue;
            }
            if s.request.code_analysis.is_some()
                && self
                    .index
                    .binaries
                    .get(slice.as_str())
                    .is_some_and(|b| matches!(b.container, ContainerFacts::Elf(_)))
            {
                let Ok(check) = CheckId::new(applicable) else {
                    self.capability_error(&at, "invalid code check identifier");
                    continue;
                };
                let expected = crate::code_coverage::unknown_capability_call(
                    slice_states.get(slice).copied(),
                    check,
                );
                if !matches!(&q.conditions[0].state, CondState::Unknown { reason, .. } if *reason == expected)
                {
                    self.capability_error(
                        &at,
                        "capability question reason must match its slice code coverage",
                    );
                }
            }
            if !asked.insert((slice, feature)) {
                self.capability_error(
                    &at,
                    format!("a second open question of {feature} on {slice}"),
                );
            }
            if violated.contains(&(slice, feature)) {
                self.capability_error(&at, format!("{slice} has a violation of {feature} too"));
            }
            let names = imports.get(&(slice, feature)).unwrap_or(&none);
            if names.is_empty() {
                self.capability_error(&at, format!("{slice} imports nothing of {feature}"));
            }
            if q.evidence.is_empty() {
                self.capability_error(&at, "cites no import");
            }
            let mut cited = BTreeSet::new();
            for e in &q.evidence {
                match e {
                    EvidenceRef::Code {
                        slice: of,
                        loc: Loc::Symbol(name),
                    } if of == slice && names.get(name).is_some() => {
                        if !cited.insert(name) {
                            self.capability_error(
                                &at,
                                format!("cites the import {} twice", name.terminal_line()),
                            );
                        }
                    }
                    _ => self.capability_error(
                        &at,
                        format!("cites something other than a {feature} import of its slice"),
                    ),
                }
            }
            // Every import of the feature, each once (plan review P2-2).
            for (name, ()) in names.iter() {
                if !cited.contains(name) {
                    self.capability_error(
                        &at,
                        format!(
                            "does not cite {}, a {feature} import of its slice",
                            name.terminal_line()
                        ),
                    );
                }
            }
            for (id, symbol) in calls(slice).iter() {
                if names.get(symbol).is_some() {
                    self.capability_error(
                        &at,
                        format!(
                            "{slice} calls a {feature} import at {id}: that is a violation, not a question"
                        ),
                    );
                }
            }
        }
    }

    // --- outcome ------------------------------------------------------------------------------

    fn outcome(&mut self) {
        let s = self.s;
        let outcome = &s.outcome;
        let from_action = |a: Action| match a {
            Action::Fail => Some(Verdict::Fail),
            Action::Warn => Some(Verdict::Warn),
            Action::Ignore => None,
        };
        let expected = s
            .findings
            .iter()
            .map(|f| from_action(f.decision.action))
            .chain(
                s.policy_violations
                    .iter()
                    .map(|v| from_action(v.decision.action)),
            )
            .chain(s.open_questions.iter().map(|q| match q.decision.treatment {
                OqTreatment::Fail => Some(Verdict::Fail),
                OqTreatment::Warn => Some(Verdict::Warn),
                OqTreatment::CountAsGap | OqTreatment::Ignore => None,
            }))
            .flatten()
            .max()
            .unwrap_or(Verdict::Pass);
        if outcome.verdict != expected {
            self.errors.push(ValidationError::VerdictInconsistent {
                recorded: outcome.verdict,
                expected,
            });
        }
        let count = |action| {
            u32::try_from(
                s.findings
                    .iter()
                    .filter(|f| f.decision.action == action)
                    .count(),
            )
            .unwrap_or(u32::MAX)
        };
        for (field, recorded, expected) in [
            (
                "confirmed_failures",
                outcome.confirmed_failures,
                count(Action::Fail),
            ),
            (
                "confirmed_warnings",
                outcome.confirmed_warnings,
                count(Action::Warn),
            ),
        ] {
            if recorded != expected {
                self.errors.push(ValidationError::CountInconsistent {
                    field,
                    recorded,
                    expected,
                });
            }
        }

        let closed = |check: &CheckId| {
            states(s, check).count() > 0 && states(s, check).all(CoverageState::can_close)
        };
        let definitely_closed = |check: &CheckId| {
            states(s, check).count() > 0
                && states(s, check).all(|st| {
                    matches!(
                        st,
                        CoverageState::Complete | CoverageState::OutOfScope { .. }
                    )
                })
        };
        let open_checks: Vec<&CheckId> = s
            .request
            .required_checks
            .iter()
            .filter(|c| !closed(c))
            .collect();
        let gap_questions: Vec<&OpenQuestionId> = s
            .open_questions
            .iter()
            .filter(|q| q.decision.treatment == OqTreatment::CountAsGap)
            .map(|q| &q.id)
            .collect();
        let (listed_checks, listed_gaps): (&[CheckId], &[OpenQuestionId]) =
            match &outcome.completeness {
                Completeness::Complete => (&[], &[]),
                Completeness::Incomplete {
                    missing_required,
                    gaps,
                } => {
                    if missing_required.is_empty() && gaps.is_empty() {
                        self.errors.push(ValidationError::IncompleteWithoutReason);
                    }
                    (missing_required, gaps)
                }
            };
        for check in open_checks {
            if !listed_checks.contains(check) {
                self.errors.push(ValidationError::RequiredCheckNotClosed {
                    check: check.clone(),
                });
            }
        }
        for check in listed_checks {
            if !s.request.required_checks.contains(check) {
                self.errors.push(ValidationError::NotRequired {
                    check: check.clone(),
                });
            } else if definitely_closed(check) {
                self.errors.push(ValidationError::ListedCheckClosed {
                    check: check.clone(),
                });
            }
        }
        for question in &gap_questions {
            if !listed_gaps.contains(question) {
                self.errors.push(ValidationError::GapNotListed {
                    question: (*question).clone(),
                });
            }
        }
        for question in listed_gaps {
            if !gap_questions.contains(&question) {
                self.errors.push(ValidationError::GapNotCountAsGap {
                    question: question.clone(),
                });
            }
        }
    }
}

/// C5 (PR-5a spec §4.7): what one value may be, apart from the values inside it. A `Load` reads
/// 8, 16, 32, or 64 bits; a `Low` keeps 8, 16, or 32 bits of a value that is not a `Low`; a `Set`
/// has 2 to 4 members, none a `Set` or `Unknown`.
fn c5(value: &ArgValue) -> Vec<String> {
    let mut why = vec![];
    match value {
        ArgValue::Load { width, .. } => {
            if ![8, 16, 32, 64].contains(width) {
                why.push(format!("a Load width is 8, 16, 32, or 64, not {width}"));
            }
        }
        ArgValue::Low { value, bits, .. } => {
            if ![8, 16, 32].contains(bits) {
                why.push(format!("Low bits are 8, 16, or 32, not {bits}"));
            }
            if let ArgValue::Low { bits: inner, .. } = **value {
                why.push(format!(
                    "a Low's value is a Low (of {inner} bits): only the smaller width is kept"
                ));
            }
        }
        ArgValue::Set { members, .. } => {
            if !(2..=4).contains(&members.len()) {
                why.push(format!("a Set has 2 to 4 members, not {}", members.len()));
            }
            for (n, member) in members.iter().enumerate() {
                let kind = match member {
                    ArgValue::Set { .. } => "a Set",
                    ArgValue::Unknown { .. } => "Unknown",
                    _ => continue,
                };
                why.push(format!(
                    "a Set has no Set or Unknown member, but member {n} is {kind}"
                ));
            }
        }
        ArgValue::ConstStr { .. }
        | ArgValue::ConstInt { .. }
        | ArgValue::ReturnOf { .. }
        | ArgValue::Param { .. }
        | ArgValue::Unknown { .. } => {}
    }
    why
}

/// Whether an `artifacts.identity` of `Complete` holds (S2).
///
/// Discovery is `Complete`, and every install binary is an ELF with slices, each with facts, and
/// none a Go ELF without a section header table ([`NoSectionsGap::Must`]: its scan lists
/// [`SCAN_NO_SECTIONS`]), a linked ELF whose loader's dynamic symbols the parse did not read
/// (its scan lists [`SCAN_NAME_NOT_READ`]), or one with an `Unknown` return (its scan lists the
/// [`returned_value_gap`]; PR-4c-2b), unless an NVIDIA library (ADR-010), which is never scanned
/// and adds no gap.
///
/// That exception holds for any NVIDIA claim on a slice without returns (such a file is never
/// scanned, so it has none; a return proves the file was scanned, as S1 says): as for
/// `binary.identity`'s `OutOfScope` ([`ExpectedIdentity::Scanned`]), the model cannot tell a file
/// the engine excludes by its placement's file name from one whose SONAME alone is NVIDIA's,
/// which the engine scans. The engine is the source of truth, and its tests pin the exclusion.
///
/// [`ExpectedIdentity::Scanned`]: crate::binary_input::ExpectedIdentity::Scanned
/// [`NoSectionsGap::Must`]: crate::binary_input::NoSectionsGap::Must
/// [`SCAN_NO_SECTIONS`]: crate::binary_input::SCAN_NO_SECTIONS
/// [`SCAN_NAME_NOT_READ`]: crate::binary_input::SCAN_NAME_NOT_READ
/// [`returned_value_gap`]: crate::binary_input::returned_value_gap
fn install_scanned(lookup: &SessionLookup<'_>) -> bool {
    use crate::artifact::Format;
    use crate::binary_input::{
        any_returns, exports_unread, no_sections_gap, unread_returns, NoSectionsGap,
    };
    let s = lookup.session;
    let discovery = s
        .coverage
        .iter()
        .any(|c| c.check.as_str() == ARTIFACTS_DISCOVERY && c.state == CoverageState::Complete);
    let install = RootId::new(INSTALL_ROOT).ok();
    let binaries: Vec<_> = s
        .instances
        .iter()
        .filter(|i| Some(&i.root) == install.as_ref())
        .filter_map(|i| match &i.content {
            InstanceContent::Read { artifact } => Some(artifact),
            InstanceContent::NotRead { .. } => None,
        })
        .filter_map(|id| lookup.artifact(id))
        .filter(|a| {
            matches!(
                a.format,
                Format::Elf { .. } | Format::MachO | Format::MachOFat
            )
        })
        .collect();
    let scanned = binaries.iter().all(|a| {
        let Format::Elf { kind } = a.format else {
            return false;
        };
        !a.slices.is_empty()
            && a.slices.iter().all(|x| {
                lookup.binary(&x.id).is_some_and(|b| {
                    (no_sections_gap(b) != NoSectionsGap::Must
                        && !exports_unread(b, kind)
                        && unread_returns(b).is_empty())
                        || (lookup.name_and_hash_only(&x.id) && !any_returns(b))
                })
            })
    });
    discovery && scanned
}

/// The coverage states recorded for `check`.
fn states<'s>(s: &'s Session, check: &'s CheckId) -> impl Iterator<Item = &'s CoverageState> + 's {
    s.coverage
        .iter()
        .filter(move |c| c.check == *check)
        .map(|c| &c.state)
}

/// Why `result` cannot be a row for placement `i` (V3–V7), if it cannot.
fn row_disagrees(result: &MemberResult, i: &FileInstance) -> Option<&'static str> {
    let stable = i.stability == Stability::NoChangeDetected;
    let kind = i.entry_kind();
    let unread_file =
        kind == EntryKind::File && matches!(i.content, InstanceContent::NotRead { .. });
    let comparable = stable && !unread_file;
    let ok = match result {
        MemberResult::File { observed, .. } => {
            comparable
                && kind == EntryKind::File
                && matches!(&i.content, InstanceContent::Read { artifact }
                    if artifact.as_str().strip_prefix("sha256:") == Some(observed.as_str()))
        }
        MemberResult::Symlink { observed, .. } => {
            comparable
                && kind == EntryKind::Symlink
                && i.link_chain
                    .first()
                    .is_some_and(|hop| hop.target == *observed)
        }
        MemberResult::Directory => comparable && kind == EntryKind::Directory,
        MemberResult::KindDiffers { expected, observed } => {
            comparable && *observed == kind && kind.member() != Some(*expected)
        }
        MemberResult::NotCompared => !comparable,
        MemberResult::Absent { .. } => false,
    };
    (!ok).then_some(match result {
        MemberResult::File { .. } => {
            "a File row needs a stable, read regular file with that SHA-256"
        }
        MemberResult::Symlink { .. } => {
            "a Symlink row needs a stable symlink with that target text"
        }
        MemberResult::Directory => "a Directory row needs a stable directory",
        MemberResult::KindDiffers { .. } => {
            "KindDiffers must name the placement's own kind, which differs"
        }
        MemberResult::NotCompared => {
            "NotCompared is only for an unstable placement or an unread file"
        }
        MemberResult::Absent { .. } => "Absent has no instance",
    })
}

#[cfg(test)]
mod dependency_index_tests {
    use super::*;
    use crate::*;

    fn fixture() -> Session {
        serde_json::from_str(include_str!(
            "../../../schemas/examples/session-v1/20-observed-processes.json"
        ))
        .unwrap()
    }

    #[test]
    fn repeated_saved_candidates_do_not_scan_oversized_shared_cwd() {
        let mut s: Session = serde_json::from_str(include_str!(
            "../../../schemas/examples/session-v1/21-deps-values.json"
        ))
        .unwrap();
        s.validate().unwrap();
        let value_index = s
            .values
            .iter()
            .position(|v| matches!(v.key, ValueKey::Cwd) && matches!(v.value, TriValue::Known(_)))
            .unwrap();
        let id = s.values[value_index].id.clone();
        let mut relation = s
            .relations
            .iter()
            .find(|r| {
                matches!(r,
            Relation::Candidate { via: SearchRule::Runpath, context: Some(c), .. }
                if c.process.is_some())
            })
            .unwrap()
            .clone();
        let Relation::Candidate {
            context: Some(context),
            ..
        } = &mut relation
        else {
            unreachable!()
        };
        context.values.push(id);
        let owner_bytes = s
            .instances
            .iter()
            .find(|f| f.id == context.requester)
            .unwrap()
            .path
            .as_bytes()
            .len();
        s.relations
            .retain(|r| !matches!(r, Relation::Candidate { .. }));
        for _ in 0..128 {
            s.relations.push(relation.clone());
        }
        if let Relation::Candidate { from, .. } = &relation {
            let binary = s.binaries.iter_mut().find(|b| b.slice == *from).unwrap();
            if let ContainerFacts::Elf(elf) = &mut binary.container {
                elf.runpath = vec!["".into()];
            }
        }
        s.validate().unwrap();
        s.values[value_index].value = TriValue::Known(format!("/{}", "x".repeat(1_048_576)).into());
        crate::dependency_path::CONTEXT_SCAN_BYTES.set(0);
        let errors = s.validate().unwrap_err();
        assert_eq!(
            errors
                .iter()
                .filter(
                    |e| matches!(e, ValidationError::DependencyContext { why, .. }
            if why.contains("lookup byte limit"))
                )
                .count(),
            128
        );
        assert_eq!(
            crate::dependency_path::CONTEXT_SCAN_BYTES.get(),
            128 * owner_bytes,
            "only bounded owner paths may be scanned; shared cwd must not be scanned"
        );
    }

    fn coverage(check: &str, scope: Ref, state: CoverageState) -> Coverage {
        Coverage {
            check: CheckId::new(check).unwrap(),
            scope,
            state,
            budget: None,
        }
    }

    fn observed(process: &ProcessRef, id: &str, key: ValueKey) -> ProcessValue {
        ProcessValue {
            id: ValueId::new(id).unwrap(),
            process_role: ProcessRole::new(RUNTIME_ROLE).unwrap(),
            key,
            value: TriValue::Known(UntrustedText::new("/")),
            origin: ValueOrigin::ObservedProcess {
                process: process.clone(),
                source: ObsSource::Proc,
                read: Some(ProcessValueRead::Cwd),
            },
            applies_to: vec![],
        }
    }

    #[test]
    fn first_records_and_full_process_identity_are_retained() {
        let mut s = fixture();
        s.values.clear();
        let process = s.processes[0].process.clone();
        let mut duplicate = s.processes[0].clone();
        duplicate.roles = vec![ProcessRole::new("duplicate-only role").unwrap()];
        s.processes.push(duplicate);
        s.values
            .push(observed(&process, "value:first", ValueKey::Cwd));
        let mut duplicate = s.values[0].clone();
        duplicate.value = TriValue::Unknown {
            reason: UnknownReason::InsufficientEvidence,
        };
        s.values.push(duplicate);
        let index = SessionIndex::new(&s);
        assert!(std::ptr::eq(
            index.process_observation(&process).unwrap(),
            &s.processes[0]
        ));
        assert!(
            !index.process_has_role(&process, &ProcessRole::new("duplicate-only role").unwrap())
        );
        assert!(std::ptr::eq(
            index.process_value("value:first").unwrap(),
            &s.values[0]
        ));
        let summary = index.observed_values.get(&process).unwrap();
        assert_eq!(summary.count, 2);
        assert!(summary.has_unknown);
        assert_eq!(
            summary
                .keys
                .get(&crate::index::ObservedKey::Cwd)
                .unwrap()
                .count,
            2
        );
        assert!(summary
            .keys
            .get(&crate::index::ObservedKey::Cwd)
            .unwrap()
            .unique()
            .is_none());
        for altered in [
            ProcessRef {
                start_ticks: process.start_ticks + 1,
                ..process.clone()
            },
            ProcessRef {
                boot_id: "different-boot".into(),
                ..process.clone()
            },
        ] {
            assert!(index.process_observation(&altered).is_none());
            assert!(!index.observed_values.contains_key(&altered));
        }
    }

    #[test]
    fn coverage_occurrences_preserve_duplicate_diagnostics_and_first_prerequisite() {
        let mut s = fixture();
        let scope = Ref::Process(s.processes[0].process.clone());
        s.coverage = vec![
            coverage(VALUES_OBSERVED, scope.clone(), CoverageState::Complete),
            coverage(VALUES_OBSERVED, Ref::Audit, CoverageState::Complete),
            coverage(
                VALUES_OBSERVED,
                scope.clone(),
                CoverageState::Partial {
                    missing: vec!["duplicate".into()],
                },
            ),
        ];
        let index = SessionIndex::new(&s);
        let occurrence = index.coverage_occurrence(VALUES_OBSERVED, &scope).unwrap();
        assert_eq!(occurrence.count, 2);
        assert!(std::ptr::eq(occurrence.first, &s.coverage[0]));
        assert!(occurrence.unique().is_none());
        assert!(index
            .coverage_occurrence(VALUES_OBSERVED, &Ref::Audit)
            .unwrap()
            .unique()
            .is_some());
        assert!(index
            .coverage_occurrence(VALUES_CONFIGURED, &scope)
            .is_none());
        let ordered: Vec<_> = index.coverage_for_check(VALUES_OBSERVED).collect();
        assert!(ordered
            .iter()
            .zip(&s.coverage)
            .all(|(a, b)| std::ptr::eq(*a, b)));
        let mut validator = Validator::new(&s, &index);
        assert!(validator.errors.iter().any(|e| matches!(
            e,
            ValidationError::DuplicateId {
                kind: "coverage",
                ..
            }
        )));
        let before = validator.errors.len();
        assert!(validator.new_coverage(VALUES_OBSERVED, &scope).is_none());
        assert!(validator.new_coverage(VALUES_CONFIGURED, &scope).is_none());
        assert_eq!(validator.errors.len(), before + 2);
        assert!(validator.errors[before..].iter().all(|e| e
            .to_string()
            .contains("requires exactly one coverage entry")));
    }

    #[test]
    fn required_or_present_check_activation_is_exact() {
        let mut s = fixture();
        s.coverage.clear();
        s.request.required_checks.clear();
        s.request
            .required_checks
            .push(CheckId::new(VALUES_OBSERVED).unwrap());
        s.coverage.push(coverage(
            BINARY_DEPENDENCIES,
            Ref::Audit,
            CoverageState::Complete,
        ));
        let index = SessionIndex::new(&s);
        assert!(index.new_check(VALUES_OBSERVED));
        assert!(index.new_check(BINARY_DEPENDENCIES));
        assert!(!index.new_check(VALUES_CONFIGURED));
        assert!(!index.new_check(ARTIFACTS_DEPENDENCIES));
    }

    fn counted_queries(n: usize) -> (usize, usize) {
        let mut s = fixture();
        let template = s.processes[0].clone();
        let from = s.artifacts[0].slices[0].id.clone();
        s.processes.clear();
        s.values.clear();
        s.coverage.clear();
        s.relations.clear();
        s.listeners.clear();
        s.request.required_checks.clear();
        // These are forged in-memory saved-session tables, intentionally independent of the
        // producer's process_values/dependency_* budgets. Queries target the final row.
        for i in 0..n {
            let mut obs = template.clone();
            obs.process.pid = 100_000 + i as u32;
            let value = observed(&obs.process, &format!("value:scaled-{i}"), ValueKey::Cwd);
            s.coverage.push(coverage(
                VALUES_OBSERVED,
                Ref::Process(obs.process.clone()),
                CoverageState::Complete,
            ));
            s.relations.push(Relation::Declares {
                from: from.clone(),
                needed: UntrustedText::new(format!("library-{i}.so")),
                kind: DeclKind::ElfNeeded,
            });
            s.values.push(value);
            s.processes.push(obs);
        }
        let index = SessionIndex::new(&s);
        // The additional indexing pass visits each source record once. Existing index passes
        // are unchanged. Each wrapper below applies a fixed nominal query charge; this
        // isolated test verifies getter accounting/semantics, not total CPU work.
        assert_eq!(index.dependency_work.build_rows, 4 * n);
        let mut validator = Validator::new(&s, &index);
        let process = &s.processes[n - 1].process;
        let scope = Ref::Process(process.clone());
        let needed = UntrustedText::new(format!("library-{}.so", n - 1));
        let value_id = format!("value:scaled-{}", n - 1);
        let before = index.dependency_work.lookup_steps.get();
        for _ in 0..n {
            assert!(index.process_observation(process).is_some());
            assert!(index.process_value(&value_id).is_some());
            assert!(index.has_elf_declaration(from.as_str(), &needed));
            assert!(validator.new_check(VALUES_OBSERVED));
            assert!(validator.new_coverage(VALUES_OBSERVED, &scope).is_some());
            assert!(validator.new_coverage(VALUES_CONFIGURED, &scope).is_none());
        }
        let steps = index.dependency_work.lookup_steps.get() - before;
        assert_eq!(steps, 10 * n);
        (index.dependency_work.build_rows, steps)
    }

    #[test]
    fn adversarial_tables_scale_with_index_input_and_query_count() {
        let small = counted_queries(1_024);
        let large = counted_queries(8_192);
        assert_eq!(large, (small.0 * 8, small.1 * 8));
    }

    fn context_path_query_charges(n: usize) -> usize {
        let mut s = fixture();
        let requester = InstanceId::new("inst:install/bin/ollama").unwrap();
        let candidate = InstanceId::new("inst:install/lib/ollama/libggml-cpu-haswell.so").unwrap();
        let needed = UntrustedText::new("libggml-cpu-haswell.so");
        let owner_artifact = match &s
            .instances
            .iter()
            .find(|i| i.id == requester)
            .unwrap()
            .content
        {
            InstanceContent::Read { artifact } => artifact.clone(),
            _ => unreachable!(),
        };
        let target_artifact = match &s
            .instances
            .iter()
            .find(|i| i.id == candidate)
            .unwrap()
            .content
        {
            InstanceContent::Read { artifact } => artifact.clone(),
            _ => unreachable!(),
        };
        let from = s
            .artifacts
            .iter()
            .find(|a| a.id == owner_artifact)
            .unwrap()
            .slices[0]
            .id
            .clone();
        let target_slice = s
            .artifacts
            .iter()
            .find(|a| a.id == target_artifact)
            .unwrap()
            .slices[0]
            .id
            .clone();
        let facts = |slice: &SliceId, needed: Vec<&str>| -> BinaryFacts {
            serde_json::from_value(serde_json::json!({
                "slice": slice, "container": {"Elf": {
                    "abi": {"is_64": true, "little_endian": true, "machine": 62},
                    "interp": null, "soname": null, "needed": needed,
                    "rpath": [], "runpath": [], "build_id": null, "comment": [],
                    "stripped": false, "exports": 0, "imports": [], "data": []
                }}, "go": null, "gaps": []
            }))
            .unwrap()
        };
        s.binaries = vec![
            facts(&from, vec!["libggml-cpu-haswell.so"]),
            facts(&target_slice, vec![]),
        ];
        if let ContainerFacts::Elf(elf) = &mut s.binaries[0].container {
            elf.runpath = vec![UntrustedText::new("usr/local/lib/ollama")];
        }
        let target = s.instances.iter_mut().find(|i| i.id == candidate).unwrap();
        target.path_proof = Some(RecordedPathProof {
            root_dev: 2049,
            root_ino: 49,
            parents: vec![
                RecordedDirectory {
                    name: UntrustedText::new("lib"),
                    dev: 2049,
                    ino: 50,
                },
                RecordedDirectory {
                    name: UntrustedText::new("ollama"),
                    dev: 2049,
                    ino: 51,
                },
            ],
        });
        let template = s.processes[0].clone();
        s.processes.clear();
        s.values.clear();
        s.coverage.clear();
        s.relations.clear();
        s.listeners.clear();
        s.request.required_checks.clear();
        s.request.mode = Mode::Observe;
        s.request.observe_env = false;
        s.observation.mnt_ns = Some(1234);
        for i in 0..n {
            let mut obs = template.clone();
            obs.process.pid = 200_000 + i as u32;
            obs.mnt_ns = Some(NsInode::Inode(1234));
            obs.mappings.clear();
            obs.roles = vec![ProcessRole::new(RUNTIME_ROLE).unwrap()];
            s.values.push(observed(
                &obs.process,
                &format!("value:context-query-{i}"),
                ValueKey::Cwd,
            ));
            s.coverage.push(coverage(
                VALUES_OBSERVED,
                Ref::Process(obs.process.clone()),
                CoverageState::Complete,
            ));
            s.relations.push(Relation::Declares {
                from: from.clone(),
                needed: if i + 1 == n {
                    needed.clone()
                } else {
                    UntrustedText::new(format!("unused-{i}.so"))
                },
                kind: DeclKind::ElfNeeded,
            });
            s.processes.push(obs);
        }
        let index = SessionIndex::new(&s);
        let mut validator = Validator::new(&s, &index);
        assert!(validator.errors.is_empty());
        let value = &s.values[n - 1];
        let ValueOrigin::ObservedProcess { process, .. } = &value.origin else {
            unreachable!()
        };
        let context = DependencyContext {
            search: crate::DependencySearch::Runpath {
                entry: 0,
                component: 0,
            },
            requester: requester.clone(),
            search_dir: UntrustedText::new("/usr/local/lib/ollama"),
            process: Some(process.clone()),
            values: vec![value.id.clone()],
            loader_chain: vec![requester],
        };
        let before = index.dependency_work.lookup_steps.get();
        for _ in 0..n {
            validator.process_value(value, &"indexed context workload");
            validator.dependency_context(
                &from,
                &needed,
                &candidate,
                SearchRule::Runpath,
                &context,
                &"indexed context workload",
            );
        }
        assert!(validator.errors.is_empty(), "{:?}", validator.errors);
        let charges = index.dependency_work.lookup_steps.get() - before;
        // Fixed query charges: provenance 2(check)+1(observation)+1(role), context
        // 2(declaration)+1(process reference)+1(value ID)+1(cwd observation) = 9.
        assert_eq!(
            charges,
            9 * n,
            "indexed context query lower bound and exact charge"
        );
        charges
    }

    #[test]
    fn context_path_indexed_query_lower_bound() {
        let small = context_path_query_charges(1_024);
        let large = context_path_query_charges(8_192);
        assert_eq!(large, small * 8);
    }
}

#[cfg(test)]
mod deps_values_coverage_query_tests {
    use super::*;
    use crate::*;

    fn coverage_path_query_charges(n: usize) -> usize {
        assert_eq!(n % 2, 0);
        let mut s: Session = serde_json::from_str(include_str!(
            "../../../schemas/examples/session-v1/20-observed-processes.json"
        ))
        .unwrap();
        let template = s.processes[0].clone();
        s.processes.clear();
        s.values.clear();
        s.coverage.clear();
        s.relations.clear();
        s.listeners.clear();
        s.request.required_checks = vec![
            CheckId::new(VALUES_OBSERVED).unwrap(),
            CheckId::new(ARTIFACTS_DEPENDENCIES).unwrap(),
        ];
        s.request.mode = Mode::Observe;
        s.request.observe_env = false;
        let entry = |scope, state| Coverage {
            check: CheckId::new(VALUES_OBSERVED).unwrap(),
            scope,
            state,
            budget: None,
        };
        s.coverage.push(entry(Ref::Audit, CoverageState::Complete));
        s.coverage.push(Coverage {
            check: CheckId::new(ARTIFACTS_DEPENDENCIES).unwrap(),
            scope: Ref::Root(RootId::new(INSTALL_ROOT).unwrap()),
            state: CoverageState::Partial {
                missing: vec!["unmodeled loader stages".into()],
            },
            budget: None,
        });
        let requester = InstanceId::new("inst:install/bin/ollama").unwrap();
        let candidate = InstanceId::new("inst:install/lib/ollama/libggml-cpu-haswell.so").unwrap();
        let from = s.artifacts[0].slices[0].id.clone();
        for i in 0..n {
            let mut obs = template.clone();
            obs.process.pid = 300_000 + i as u32;
            obs.roles.clear();
            obs.mappings.clear();
            let state = if i % 2 == 0 {
                for (key, read, name) in [
                    (ValueKey::Cwd, ProcessValueRead::Cwd, "cwd"),
                    (ValueKey::User, ProcessValueRead::EffectiveUid, "user"),
                    (ValueKey::Group, ProcessValueRead::EffectiveGid, "group"),
                ] {
                    s.values.push(ProcessValue {
                        id: ValueId::new(format!("value:coverage-query-{i}-{name}")).unwrap(),
                        process_role: ProcessRole::new(RUNTIME_ROLE).unwrap(),
                        key,
                        value: TriValue::Known(UntrustedText::new("/")),
                        origin: ValueOrigin::ObservedProcess {
                            process: obs.process.clone(),
                            source: ObsSource::Proc,
                            read: Some(read),
                        },
                        applies_to: vec![],
                    });
                }
                CoverageState::Complete
            } else {
                let inode = 900_000 + i as u64;
                s.listeners.push(Listener {
                    id: ListenerId::new(format!("listener:tcp/127.0.0.1:11434#{inode}")).unwrap(),
                    protocol: Protocol::Tcp,
                    address: "127.0.0.1".into(),
                    port: 11434,
                    socket_inode: inode,
                    owner: ListenerOwner::Process {
                        process: obs.process.clone(),
                    },
                });
                CoverageState::OutOfScope {
                    why: "outside holder fixture".into(),
                }
            };
            s.coverage
                .push(entry(Ref::Process(obs.process.clone()), state));
            s.processes.push(obs);
            // Candidate coverage commitments run once per recorded contextual relation.
            s.relations.push(Relation::Candidate {
                from: from.clone(),
                needed: UntrustedText::new("libggml-cpu-haswell.so"),
                candidate: candidate.clone(),
                via: SearchRule::DefaultDir,
                context: Some(DependencyContext {
                    search: DependencySearch::DefaultDir { index: 0 },
                    requester: requester.clone(),
                    search_dir: UntrustedText::new("/usr/local/lib/ollama"),
                    process: None,
                    values: vec![],
                    loader_chain: vec![requester.clone()],
                }),
            });
        }
        let index = SessionIndex::new(&s);
        let mut validator = Validator::new(&s, &index);
        assert!(validator.errors.is_empty());
        let before = index.dependency_work.lookup_steps.get();
        // Invoke the actual production coverage guard once over every forged process row.
        validator.deps_values_coverage();
        assert!(validator.errors.is_empty(), "{:?}", validator.errors);
        let charges = index.dependency_work.lookup_steps.get() - before;
        // Four check activations + Audit and install coverage cost 12 fixed charges.
        // Each Complete process costs 2(coverage)+1(summary)+3*2(keys)=9;
        // each outside holder costs 2(coverage)+1(summary)+1(listener)=4.
        // Each contextual relation costs 2(check activation)+2(coverage occurrence)=4.
        assert_eq!(
            charges,
            12 + 21 * n / 2,
            "indexed process/candidate coverage query lower bound and exact charge"
        );
        charges
    }

    #[test]
    fn coverage_path_indexed_query_lower_bound() {
        let small = coverage_path_query_charges(1_024);
        let large = coverage_path_query_charges(8_192);
        assert_eq!(large - 12, (small - 12) * 8);
    }
}
