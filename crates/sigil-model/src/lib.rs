//! `sigil-model`: the analysis-session model of SIGIL v2 (plan §4.4).
//!
//! A pure data crate. It does no I/O, no parsing of binaries or `/proc`, no policy or profile
//! evaluation, and no analysis. It defines what later stages may **say**, and keeps apart the
//! things that must not be confused:
//!
//! ```text
//! Artifact != FileInstance            Present != Candidate != Mapped != Selected
//! FeatureHint != CallSite             CallSite != Behavior (Support)
//! Behavior != Finding                 Finding != PolicyDecision
//! Verdict != Completeness             Unknown != Pass
//! Unsupported != NotPresent           Configured != Predicted != Observed
//! ReferenceVerified != TargetVerified != FeatureMatch
//! ```
//!
//! [`Session::validate`] checks the invariants the types alone cannot express. See
//! `docs/session-model.md`.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod access;
pub mod artifact;
pub mod binary;
pub mod binary_input;
pub mod canonical;
pub mod capability_calls;
pub mod capability_mapping;
pub mod code;
pub mod code_abi;
pub mod code_coverage;
pub mod coverage;
pub mod dependency_accounting;
pub mod dependency_path;
pub mod dependency_search;
pub mod diff;
pub mod evidence;
pub mod finding;
pub mod hint;
pub mod id;
pub mod identity;
mod index;
pub mod listener;
pub mod load;
pub mod model;
pub mod probe;
pub mod reference;
pub mod relation;
pub mod render;
pub mod session;
pub mod text;
pub mod validate;

pub use access::{
    AccessConclusion, AclEntry, AclState, AclTag, CapabilityAccess, Grant, NodeAccess, Principal,
    PrincipalClaim, WriteAccess, WriteCapability,
};
pub use artifact::{
    Arch, Artifact, CodeSliceInventory, DiscoverySource, ElfType, FileInstance, Format,
    InstanceContent, LinkHop, MappingObs, MapsRead, NotReadReason, NsInode, ProcessExe, ProcessObs,
    ProcessRef, RecordedDirectory, RecordedPathProof, Slice, Stability, StatInfo,
    PROCESSES_OBSERVED, RUNTIME_ROLE,
};
pub use binary::{
    imports_over_gap, macho_architecture, BinaryFacts, ContainerFacts, DataSymbol, DataValue,
    ElfAbi, ElfFacts, ElfImport, FunctionReturn, GoBuildInfo, GoModule, GoSetting, LookedUp,
    MachOFacts, MachOImport, MachOLibrary, ARTIFACTS_CODE, ARTIFACTS_CONTAINER, ARTIFACTS_IDENTITY,
    DYNSYM_UNREAD_GAPS, FAT_CPU_MISMATCH_GAP, FAT_DUPLICATE_ARCH_GAP, IMPORTS_OVER_GAP, LIBCXX,
    LIBSYSTEM, LOAD_DYLIB_GAP_PREFIX, MH_OBJECT, SYMBOLS_NO_DYNSYM_GAP, SYMBOLS_NO_SECTIONS_GAP,
    SYMBOLS_UNREADABLE_SECTIONS_GAP,
};
pub use binary_input::{
    binary_root, binary_root_index, expected_binary_code, expected_binary_container,
    expected_binary_identity, is_binary_inspection, is_binary_root, is_scan_gap,
    returned_value_gap, scan_over_gap, ExpectedCode, ExpectedContainer, ExpectedIdentity,
    NoSectionsGap, BINARY_BYTES, BINARY_CHANGED, BINARY_CODE, BINARY_CODE_BYTES, BINARY_CONTAINER,
    BINARY_IDENTITY, BINARY_NOT_PARSED, BINARY_ROOT_PREFIX, BINARY_SCAN_BYTES, BINARY_UNSUPPORTED,
    BINARY_VANISHED, CODE_UNSUPPORTED, NAME_AND_HASH_ONLY, NAME_AND_HASH_ONLY_WHY, SCAN_ELF_ONLY,
    SCAN_GOPCLNTAB_HEADER, SCAN_GOPCLNTAB_NOT_MAPPED, SCAN_NAME_NOT_READ, SCAN_NO_GOPCLNTAB,
    SCAN_NO_SECTIONS, SCAN_READ_FAILED,
};
pub use code::{
    ArgValue, ArgumentLayout, Atom, BinaryParam, BoundsSource, CallKind, CallRef, CallSite,
    CallTarget, CheckResult, CheckUnknown, CloseCheck, CmpOp, CodeFacts, ExitKind, FnRef, Function,
    GuardBranch, GuardCond, GuardRegion, ImportVia, ObligationRef, ParamMapping, PredicateCheck,
    Reg, RegionKind, SourceParamRef, ValueUnknown,
};
pub use coverage::{AbsenceBasis, BudgetUse, Coverage, CoverageState, SkipReason, Unavailability};
pub use evidence::{
    Assumption, AssumptionAcceptance, Basis, ConfigRef, EvidenceRef, Loc, NotObservable, ObsSource,
    Observability, ProfileRuleRef, Ref, Support, Tri, TriState, UnknownReason,
};
pub use finding::{
    Action, Completeness, CondEvidence, CondState, Condition, Finding, FindingKind, OpenQuestion,
    OpenQuestionDecision, OqTreatment, Outcome, PolicyDecision, PolicyViolation, Settles, Severity,
    ValueNeed, Verdict, CAPABILITY_CONDITION_PREFIX, CAPABILITY_DENY_PREFIX, CAPABILITY_RULE,
    CAPABILITY_TABLE_ID,
};
pub use hint::{FeatureHint, Signal};
pub use id::{
    AccessId, AnalyzerRef, ArtifactId, AssumptionId, AtomName, AuditScope, CallId, CheckId,
    ComponentKey, CondId, Date, FeatureKey, FindingId, FnId, GroundTruthRef, IdError, IdProblem,
    InstanceId, ListenerId, ModelId, ObligationId, OpenQuestionId, PolicyRuleRef, PremiseId,
    ProbeId, ProcessRole, ProfileRef, ProfileRuleId, RefSetId, RootId, RuleId, Sha256Hex, SliceId,
    Timestamp, ValueId,
};
pub use identity::{
    is_commit, ComponentClaim, ExtractMethod, IdentityAssertion, IdentityStatus, NameKind,
    ReleaseBasis, ReleaseClaim, ReportedCommit, SigState, VersionAssertion, VersionSource,
};
pub use listener::{bind_class, BindClass, Listener, ListenerOwner, Protocol};
pub use load::{
    allowlisted_env_name, CandidateWhy, EffectWhy, LoadContext, LoadFact, LoadFacts, LoaderPhase,
    ProcessValue, ProcessValueRead, TriValue, ValueKey, ValueOrigin, VALUES_CONFIGURED,
    VALUES_OBSERVED,
};
pub use model::{
    digest_hex, BlobLookup, LayerRole, LicenseText, Model, ModelLayer, ModelProvenance,
    LICENSE_MEDIA_TYPE,
};
pub use probe::{is_loopback, target, ActiveFeature, ApiProbe, ProbePhase, ProbeResult};
pub use reference::{
    EntryKind, MemberKind, MemberResult, ReferenceMatch, ARTIFACTS_DISCOVERY, ARTIFACTS_RELEASE,
    INSTALL_ROOT, SERVICE_UNIT_ROOT,
};
pub use relation::{
    BindingPremise, BindingState, DeclKind, DependencyContext, DependencySearch, ObligationResult,
    ObligationState, Relation, RuleSupport, RuleSupportRef, SearchDir, SearchRule,
    ARTIFACTS_DEPENDENCIES, ARTIFACTS_DEPENDENCY_RESOLUTION, BINARY_DEPENDENCIES,
    BINARY_DEPENDENCY_RESOLUTION,
};
pub use render::aibom::AiBom;
pub use session::{
    CodeAnalysis, KnowledgeKind, KnowledgeRef, Mode, ObservationMeta, RunRequest, ScanRoot,
    SchemaVersion, Session, ToolInfo,
};
pub use text::UntrustedText;
pub use validate::{ValidatedSession, ValidationError};
