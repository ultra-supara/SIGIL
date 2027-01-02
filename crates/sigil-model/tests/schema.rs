//! `schemas/session-v1.schema.json` corresponds to the Rust model.
//!
//! - **Names:** for every registered type, the fields and variants serde accepts (read from
//!   serde's own "unknown field / unknown variant, expected …" errors) equal the schema's
//!   properties and variants, and every struct and struct variant rejects unknown fields.
//! - **Registration:** every schema definition is registered (or is a string/ID type).
//! - **Types:** every enum variant has a sample built from a Rust value that validates against
//!   the schema (the examples, plus `gallery()` for variants the examples do not use).
//! - **Rejections:** unknown fields, unknown variants, malformed IDs, and a wrong schema version
//!   are rejected by both serde and the schema.

mod common;
#[macro_use]
#[path = "support/schema_check.rs"]
mod schema_check;

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::{json, Value};
use sigil_model::*;

use common::*;
use schema_check::{assert_valid_against, defs, object_keys, validator_for, walk};

fn schema() -> Value {
    schema_check::load("session-v1.schema.json")
}

#[test]
fn the_schema_compiles_against_draft_2020_12() {
    let _ = validator_for(&schema(), "Session");
}

#[test]
fn every_example_validates_against_the_schema() {
    let schema = schema();
    let session = validator_for(&schema, "Session");
    let excerpt = validator_for(&schema, "SessionExcerpt");
    for (name, s) in examples() {
        let value = serde_json::to_value(&s).unwrap();
        assert_valid_against(&session, &value, name);
        assert_valid_against(&excerpt, &value, name);
    }
}

#[test]
fn fat_container_gaps_are_optional_and_preserved_by_serde_and_schema() {
    let mut value = gallery()
        .into_iter()
        .find(|(name, _)| *name == "MachOFacts")
        .unwrap()
        .1;
    assert!(value.get("fat_gaps").is_none());
    let old: MachOFacts = serde_json::from_value(value.clone()).unwrap();
    assert!(old.fat_gaps.is_empty());
    value["fat_gaps"] = json!(["binary_parse_bytes: 1920 exceeded"]);
    let validator = validator_for(&schema(), "MachOFacts");
    assert!(validator.is_valid(&value));
    let parsed: MachOFacts = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(parsed.fat_gaps, ["binary_parse_bytes: 1920 exceeded"]);
    assert_eq!(serde_json::to_value(parsed).unwrap(), value);
    value["fat_gaps"] = Value::Null;
    assert!(!validator.is_valid(&value));
    assert!(serde_json::from_value::<MachOFacts>(value).is_err());
}

// --- names: serde probes vs. schema ---------------------------------------------------------

fn registered() -> Vec<(&'static str, schema_check::Probe)> {
    registry![
        CodeAnalysis => "CodeAnalysis", ArgumentLayout => "ArgumentLayout", CodeSliceInventory => "CodeSliceInventory",
        ElfAbi => "ElfAbi", ProcessValueRead => "ProcessValueRead", DependencyContext => "DependencyContext", DependencySearch => "DependencySearch",
        RecordedPathProof => "RecordedPathProof", RecordedDirectory => "RecordedDirectory",
        Session => "Session", SchemaVersion => "SchemaVersion", ToolInfo => "ToolInfo",
        KnowledgeRef => "KnowledgeRef", KnowledgeKind => "KnowledgeKind", RunRequest => "RunRequest",
        Mode => "Mode", ScanRoot => "ScanRoot", ObservationMeta => "ObservationMeta",
        Artifact => "Artifact", Format => "Format", ElfType => "ElfType", Slice => "Slice", Arch => "Arch",
        FileInstance => "FileInstance", InstanceContent => "InstanceContent", NotReadReason => "NotReadReason",
        LinkHop => "LinkHop", StatInfo => "StatInfo", Stability => "Stability",
        DiscoverySource => "DiscoverySource", ProcessRef => "ProcessRef", ProcessObs => "ProcessObs",
        ProcessExe => "ProcessExe", MappingObs => "MappingObs", MapsRead => "MapsRead",
        Basis => "Basis", ObsSource => "ObsSource", EvidenceRef => "EvidenceRef", Loc => "Loc",
        ConfigRef => "ConfigRef", ProfileRuleRef => "ProfileRuleRef", Support => "Support",
        Assumption => "Assumption", AssumptionAcceptance => "AssumptionAcceptance",
        Tri<CandidateWhy> => "Tri_CandidateWhy", Tri<EffectWhy> => "Tri_EffectWhy", Tri<()> => "Tri_Unit",
        TriState => "TriState", UnknownReason => "UnknownReason", NotObservable => "NotObservable",
        Observability => "Observability", Ref => "Ref",
        ComponentClaim => "ComponentClaim", IdentityAssertion => "IdentityAssertion", NameKind => "NameKind",
        ExtractMethod => "ExtractMethod", SigState => "SigState", IdentityStatus => "IdentityStatus",
        VersionAssertion => "VersionAssertion", VersionSource => "VersionSource", ReleaseClaim => "ReleaseClaim",
        ReleaseBasis => "ReleaseBasis", ReportedCommit => "ReportedCommit",
        FeatureHint => "FeatureHint", Signal => "Signal",
        ReferenceMatch => "ReferenceMatch", MemberResult => "MemberResult", MemberKind => "MemberKind",
        EntryKind => "EntryKind",
        BinaryFacts => "BinaryFacts", ContainerFacts => "ContainerFacts", ElfFacts => "ElfFacts",
        MachOFacts => "MachOFacts", MachOImport => "MachOImport", MachOLibrary => "MachOLibrary",
        ElfImport => "ElfImport", DataSymbol => "DataSymbol", DataValue => "DataValue",
        FunctionReturn => "FunctionReturn",
        GoBuildInfo => "GoBuildInfo", GoModule => "GoModule", GoSetting => "GoSetting",
        CodeFacts => "CodeFacts", CallRef => "CallRef", FnRef => "FnRef", Function => "Function",
        BoundsSource => "BoundsSource", CallSite => "CallSite", CallKind => "CallKind", CallTarget => "CallTarget",
        ImportVia => "ImportVia", Reg => "Reg", ArgValue => "ArgValue", ValueUnknown => "ValueUnknown",
        ObligationRef => "ObligationRef", PredicateCheck => "PredicateCheck", Atom => "Atom",
        CloseCheck => "CloseCheck", CheckResult => "CheckResult", CheckUnknown => "CheckUnknown",
        GuardRegion => "GuardRegion", RegionKind => "RegionKind", GuardBranch => "GuardBranch",
        GuardCond => "GuardCond", CmpOp => "CmpOp", ExitKind => "ExitKind",
        ParamMapping => "ParamMapping", SourceParamRef => "SourceParamRef", BinaryParam => "BinaryParam",
        Relation => "Relation", DeclKind => "DeclKind", SearchRule => "SearchRule", SearchDir => "SearchDir",
        ObligationResult => "ObligationResult", ObligationState => "ObligationState", RuleSupport => "RuleSupport",
        RuleSupportRef => "RuleSupportRef",
        BindingPremise => "BindingPremise", BindingState => "BindingState",
        LoadFacts => "LoadFacts", LoadFact => "LoadFact", LoadContext => "LoadContext", CandidateWhy => "CandidateWhy",
        EffectWhy => "EffectWhy", LoaderPhase => "LoaderPhase", ProcessValue => "ProcessValue",
        ValueKey => "ValueKey", TriValue => "TriValue", ValueOrigin => "ValueOrigin",
        WriteAccess => "WriteAccess", PrincipalClaim => "PrincipalClaim", NodeAccess => "NodeAccess",
        AclState => "AclState", AclEntry => "AclEntry", AclTag => "AclTag", WriteCapability => "WriteCapability",
        CapabilityAccess => "CapabilityAccess", AccessConclusion => "AccessConclusion", Principal => "Principal",
        Grant => "Grant",
        Coverage => "Coverage", CoverageState => "CoverageState", AbsenceBasis => "AbsenceBasis",
        SkipReason => "SkipReason", Unavailability => "Unavailability", BudgetUse => "BudgetUse",
        Condition => "Condition", CondState => "CondState", CondEvidence => "CondEvidence", ValueNeed => "ValueNeed",
        Finding => "Finding",
        FindingKind => "FindingKind", Severity => "Severity", OpenQuestion => "OpenQuestion",
        PolicyViolation => "PolicyViolation", PolicyDecision => "PolicyDecision", Action => "Action",
        OpenQuestionDecision => "OpenQuestionDecision", OqTreatment => "OqTreatment", Outcome => "Outcome",
        Verdict => "Verdict", Completeness => "Completeness",
        Model => "Model", ModelProvenance => "ModelProvenance", ModelLayer => "ModelLayer",
        LayerRole => "LayerRole", LicenseText => "LicenseText", BlobLookup => "BlobLookup",
        Listener => "Listener", ListenerOwner => "ListenerOwner", NsInode => "NsInode",
        Protocol => "Protocol",
        ActiveFeature => "ActiveFeature", ApiProbe => "ApiProbe", ProbeResult => "ProbeResult",
        ProbePhase => "ProbePhase",
    ]
}

/// Fields added to `sigil-session/1` after sessions without them were written (PR-3b-2, PR-4a,
/// PR-4b-1, PR-5a, PR-4c-2b, PR-4c-3b, PR-4d-2). They are optional on read, where a missing list
/// is empty, a missing `code` is false, and a missing `maps_read` is `NotRead`. `active`,
/// `probes`, `code`, and `maps_read` are always written;
/// `reference_matches`, `binaries`, an ELF's `returns`, and a Mach-O's `imports` only when
/// non-empty, so sessions without them keep their bytes.
const OPTIONAL_ON_READ: &[(&str, &str)] = &[
    ("RunRequest", "code_analysis"),
    ("CallSite", "args_layout"),
    ("Artifact", "code_slice_inventory"),
    ("RunRequest", "active"),
    ("RunRequest", "code"),
    ("Session", "probes"),
    ("Session", "reference_matches"),
    ("Session", "binaries"),
    ("ElfFacts", "returns"),
    ("MachOFacts", "imports"),
    ("MachOFacts", "little_endian"),
    ("MachOFacts", "fat_gaps"),
    ("ProcessObs", "maps_read"),
    ("ElfFacts", "abi"),
    ("ProcessObs", "mnt_ns"),
    ("ObservationMeta", "ipv6_absent"),
    ("FileInstance", "path_proof"),
    ("Model", "more_licenses"),
];

/// Definitions that are strings (IDs, timestamps, text) or have no Rust type of their own.
const MODEL: &str = "model:models/registry.ollama.ai/library/m/latest";
const LISTENER: &str = "listener:tcp6/:::11434#7001";
const PROBE: &str = "probe:api/[::1]:11434";

const SCALAR_DEFS: &[&str] = &[
    "ArtifactId",
    "SliceId",
    "InstanceId",
    "RootId",
    "ModelId",
    "ListenerId",
    "ProbeId",
    "FnId",
    "CallId",
    "ValueId",
    "AccessId",
    "FindingId",
    "OpenQuestionId",
    "CondId",
    "CheckId",
    "ObligationId",
    "PremiseId",
    "RuleId",
    "ProfileRuleId",
    "ProfileRef",
    "RefSetId",
    "AssumptionId",
    "ComponentKey",
    "FeatureKey",
    "ProcessRole",
    "AtomName",
    "PolicyRuleRef",
    "AuditScope",
    "AnalyzerRef",
    "GroundTruthRef",
    "Sha256Hex",
    "Timestamp",
    "Date",
    "UntrustedText",
    "SessionExcerpt",
];

#[test]
fn rust_field_and_variant_names_equal_the_schema() {
    let problems = schema_check::name_problems(&schema(), registered(), OPTIONAL_ON_READ);
    assert!(
        problems.is_empty(),
        "schema drift:\n{}",
        problems.join("\n")
    );
}

#[test]
fn every_schema_definition_is_registered() {
    let schema = schema();
    let registered: BTreeSet<&str> = registered().into_iter().map(|(name, _)| name).collect();
    let defined: BTreeSet<&str> = defs(&schema).keys().map(String::as_str).collect();
    let unregistered: Vec<_> = defined
        .iter()
        .filter(|d| !registered.contains(*d) && !SCALAR_DEFS.contains(d))
        .collect();
    let missing: Vec<_> = registered
        .iter()
        .filter(|r| !defined.contains(*r))
        .collect();
    assert!(
        unregistered.is_empty() && missing.is_empty(),
        "unregistered: {unregistered:?}; not in schema: {missing:?}"
    );
}

#[test]
fn the_excerpt_has_the_session_fields_and_requires_none() {
    let schema = schema();
    let defs = defs(&schema);
    assert_eq!(
        object_keys(&defs["SessionExcerpt"]),
        object_keys(&defs["Session"])
    );
    assert_eq!(defs["SessionExcerpt"]["required"], json!([]));
    let excerpt = validator_for(&schema, "SessionExcerpt");
    let outcome = serde_json::to_value(&fail_incomplete().outcome).unwrap();
    assert!(excerpt.is_valid(&json!({ "outcome": outcome })));
    assert!(!excerpt.is_valid(&json!({ "outcome": outcome, "extra": 1 })));
}

#[test]
fn fields_added_later_are_optional_on_read_and_always_written() {
    let schema = schema();
    let session = validator_for(&schema, "Session");
    // A session written before PR-3b-2: no `request.active`, no `probes`, no `request.code`.
    let mut old = serde_json::to_value(fail_incomplete()).unwrap();
    old["request"].as_object_mut().unwrap().remove("active");
    old["request"].as_object_mut().unwrap().remove("code");
    old.as_object_mut().unwrap().remove("probes");
    assert_valid_against(
        &session,
        &old,
        "a session without the PR-3b-2 and PR-5a fields",
    );
    let read: Session = serde_json::from_value(old).unwrap();
    assert!(read.request.active.is_empty() && read.probes.is_empty() && !read.request.code);
    assert_valid(&read);
    assert_eq!(read, fail_incomplete());
    // Written again, all three are explicit.
    let written = serde_json::to_value(&read).unwrap();
    assert_eq!(written["request"]["active"], json!([]));
    assert_eq!(written["request"]["code"], json!(false));
    assert_eq!(written["probes"], json!([]));
    // The other fields stay required by both.
    for (outer, field) in [(Some("request"), "observe_env"), (None, "listeners")] {
        let mut v = serde_json::to_value(fail_incomplete()).unwrap();
        let object = match outer {
            Some(o) => v[o].as_object_mut().unwrap(),
            None => v.as_object_mut().unwrap(),
        };
        object.remove(field);
        assert!(
            !session.is_valid(&v),
            "the schema accepted a session without {field}"
        );
        assert!(
            serde_json::from_value::<Session>(v).is_err(),
            "serde accepted a session without {field}"
        );
    }
}

// --- types: every variant has a validated sample --------------------------------------------

fn sample<T: Serialize>(def: &'static str, value: T) -> (&'static str, Value) {
    (def, serde_json::to_value(value).unwrap())
}

/// Values for the variants the examples do not use, built from Rust values.
fn gallery() -> Vec<(&'static str, Value)> {
    let artifact: ArtifactId = id(&format!("sha256:{}", hex(0x11)));
    let slice = SliceId::from_parts(&artifact, Arch::X86_64, 0);
    let process = ProcessRef {
        pid: 7,
        start_ticks: 70,
        boot_id: "b".to_string(),
    };
    let call: CallId = id("cs:0x10");
    let assignment = std::collections::BTreeMap::from([(id::<AtomName>("T"), 3)]);
    let reason = UnknownReason::CheckIncomplete {
        check: id("loader.identify"),
    };
    vec![
        sample(
            "ElfAbi",
            ElfAbi {
                is_64: true,
                little_endian: true,
                machine: 62,
            },
        ),
        sample(
            "ProcessValueRead",
            [
                ProcessValueRead::Cwd,
                ProcessValueRead::EffectiveUid,
                ProcessValueRead::EffectiveGid,
                ProcessValueRead::InitialEnvironment,
            ],
        ),
        sample(
            "DependencySearch",
            [
                DependencySearch::DirectPath,
                DependencySearch::DefaultDir { index: 0 },
                DependencySearch::Runpath {
                    entry: 0,
                    component: 0,
                },
                DependencySearch::Rpath {
                    owner: id("inst:install/bin/ollama"),
                    entry: 0,
                    component: 0,
                },
                DependencySearch::LdLibraryPath {
                    value: id("value:environment"),
                    component: 0,
                },
            ],
        ),
        sample(
            "DependencyContext",
            DependencyContext {
                search: DependencySearch::LdLibraryPath {
                    value: id("value:environment"),
                    component: 0,
                },
                requester: id("inst:install/bin/ollama"),
                search_dir: t("/usr/local/lib/ollama"),
                process: Some(process.clone()),
                values: vec![id("value:environment")],
                loader_chain: vec![id("inst:install/bin/ollama")],
            },
        ),
        sample(
            "RecordedDirectory",
            RecordedDirectory {
                name: t("bin"),
                dev: 2049,
                ino: 52,
            },
        ),
        sample(
            "RecordedPathProof",
            RecordedPathProof {
                root_dev: 2049,
                root_ino: 49,
                parents: vec![RecordedDirectory {
                    name: t("bin"),
                    dev: 2049,
                    ino: 52,
                }],
            },
        ),
        sample("FileInstance", {
            let mut file = observed_processes()
                .instances
                .into_iter()
                .find(|file| file.id.as_str() == "inst:install/bin/ollama")
                .unwrap();
            file.path_proof = Some(RecordedPathProof {
                root_dev: 2049,
                root_ino: 49,
                parents: vec![RecordedDirectory {
                    name: t("bin"),
                    dev: 2049,
                    ino: 52,
                }],
            });
            file
        }),
        sample(
            "ValueOrigin",
            ValueOrigin::ObservedProcess {
                process: process.clone(),
                source: ObsSource::Proc,
                read: Some(ProcessValueRead::InitialEnvironment),
            },
        ),
        sample("Format", Format::MachO),
        sample("Format", Format::MachOFat),
        sample("Format", Format::Other),
        sample(
            "ContainerFacts",
            ContainerFacts::MachO(MachOFacts {
                little_endian: None,
                is_64: true,
                cpu_type: 0x0100_000c,
                cpu_subtype: 0,
                fat_cpu_type: Some(0x0100_000c),
                fat_cpu_subtype: Some(0),
                fat_alignment: Some(14),
                fat_gaps: vec![],
                file_type: 6,
                flags: 0x200085,
                uuid: Some("00112233445566778899aabbccddeeff".to_string()),
                id_dylib: Some(t("@rpath/libsample.dylib")),
                load_dylibs: vec![t("/usr/lib/libSystem.B.dylib")],
                rpaths: vec![t("@loader_path/../Frameworks")],
                dylinker: Some(t("/usr/lib/dyld")),
                imports: vec![],
            }),
        ),
        sample(
            "MachOFacts",
            MachOFacts {
                little_endian: None,
                is_64: true,
                cpu_type: 0x0100_000c,
                cpu_subtype: 0,
                fat_cpu_type: None,
                fat_cpu_subtype: None,
                fat_alignment: None,
                fat_gaps: vec![],
                file_type: 6,
                flags: 0x200085,
                uuid: None,
                id_dylib: None,
                load_dylibs: vec![t("/usr/lib/libSystem.B.dylib")],
                rpaths: vec![],
                dylinker: None,
                // Shapes only: ordinal 2 has no loaded dylib here (B12 is the validator's).
                imports: vec![
                    MachOImport {
                        name: t("_connect"),
                        library: MachOLibrary::Dylib {
                            ordinal: 1,
                            name: Some(t("/usr/lib/libSystem.B.dylib")),
                        },
                        weak: false,
                    },
                    MachOImport {
                        name: t("_socket"),
                        library: MachOLibrary::Dylib {
                            ordinal: 2,
                            name: None,
                        },
                        weak: true,
                    },
                ],
            },
        ),
        sample("MachOLibrary", MachOLibrary::SelfImage),
        sample("MachOLibrary", MachOLibrary::MainExecutable),
        sample("MachOLibrary", MachOLibrary::FlatLookup),
        sample("MachOLibrary", MachOLibrary::WeakLookup),
        sample("MachOLibrary", MachOLibrary::Unbound),
        sample("ElfType", ElfType::Exec),
        sample("ElfType", ElfType::Rel),
        sample("Arch", Arch::Other),
        sample(
            "InstanceContent",
            InstanceContent::NotRead {
                why: NotReadReason::OutsideScanRoots,
            },
        ),
        sample("NotReadReason", NotReadReason::PermissionDenied),
        sample("NotReadReason", NotReadReason::NotRegularFile),
        sample("NotReadReason", NotReadReason::Vanished),
        sample("NotReadReason", NotReadReason::BudgetExceeded),
        sample("NotReadReason", NotReadReason::NotFollowed),
        sample("NotReadReason", NotReadReason::Directory),
        sample(
            "MemberResult",
            MemberResult::File {
                expected: Sha256Hex::new("a".repeat(64)).unwrap(),
                observed: Sha256Hex::new("a".repeat(64)).unwrap(),
            },
        ),
        sample(
            "MemberResult",
            MemberResult::Symlink {
                expected: UntrustedText::new("libggml.so.0"),
                observed: UntrustedText::new("libggml.so.0"),
            },
        ),
        sample("MemberResult", MemberResult::Directory),
        sample(
            "MemberResult",
            MemberResult::KindDiffers {
                expected: MemberKind::File,
                observed: EntryKind::Special,
            },
        ),
        sample("MemberResult", MemberResult::NotCompared),
        sample(
            "MemberResult",
            MemberResult::Absent {
                kind: MemberKind::Symlink,
            },
        ),
        sample("MemberKind", MemberKind::Directory),
        sample("EntryKind", EntryKind::File),
        sample("EntryKind", EntryKind::Symlink),
        sample("EntryKind", EntryKind::Directory),
        sample(
            "BinaryFacts",
            BinaryFacts {
                slice: id(&format!("sha256:{}#x86_64@0", "a".repeat(64))),
                container: ContainerFacts::Elf(ElfFacts {
                    abi: None,
                    interp: Some(t("/lib64/ld-linux-x86-64.so.2")),
                    soname: None,
                    needed: vec![t("libc.so.6")],
                    rpath: vec![t("/opt/lib")],
                    runpath: vec![],
                    build_id: Some("0a1b".into()),
                    comment: vec![t("GCC: (GNU) 11.2.1")],
                    stripped: None,
                    exports: 3,
                    imports: vec![ElfImport {
                        name: t("connect"),
                        version: Some(t("GLIBC_2.2.5")),
                        weak: true,
                    }],
                    data: vec![DataSymbol {
                        symbol: "LLAMA_COMMIT".into(),
                        value: DataValue::Text(t("6f3a9f3de")),
                        at: vec![Loc::Symbol(t("LLAMA_COMMIT")), Loc::VAddr(0x2000)],
                    }],
                    returns: vec![
                        FunctionReturn {
                            function: "ggml_commit".into(),
                            value: DataValue::Unknown {
                                why: "returns no constant string address".into(),
                            },
                            at: vec![Loc::Symbol(t("ggml_commit"))],
                        },
                        FunctionReturn {
                            function: "ggml_version".into(),
                            value: DataValue::Text(t("0.13.1")),
                            at: vec![Loc::Symbol(t("ggml_version")), Loc::VAddr(0x9d160)],
                        },
                    ],
                }),
                go: Some(GoBuildInfo {
                    at: Loc::VAddr(0x40_0000),
                    version: t("go1.26.0"),
                    path: Some(t("github.com/ollama/ollama")),
                    main: None,
                    deps: vec![GoModule {
                        path: t("example.com/dep"),
                        version: t("v1.0.0"),
                        sum: Some(t("h1:abc=")),
                        replace: Some(Box::new(GoModule {
                            path: t("./dep"),
                            version: t("(devel)"),
                            sum: None,
                            replace: None,
                        })),
                    }],
                    settings: vec![GoSetting {
                        key: t("CGO_ENABLED"),
                        value: t("1"),
                    }],
                }),
                gaps: vec!["sections: no section header table".into()],
            },
        ),
        sample("DataValue", DataValue::Int(1)),
        sample(
            "DataValue",
            DataValue::Unknown {
                why: "relocated by R_X86_64_64".into(),
            },
        ),
        sample("Stability", Stability::ChangedDuringRead),
        sample("Stability", Stability::Vanished),
        sample("DiscoverySource", DiscoverySource::Argument),
        sample(
            "DiscoverySource",
            DiscoverySource::ServiceUnit {
                config: ConfigRef {
                    file: id("inst:ollama.service"),
                    key: t("ExecStart"),
                    line: 9,
                },
            },
        ),
        sample(
            "DiscoverySource",
            DiscoverySource::ProcessExe {
                process: process.clone(),
            },
        ),
        sample(
            "DiscoverySource",
            DiscoverySource::Manifest {
                manifest: id("inst:models/manifests/registry.ollama.ai/library/m/latest"),
            },
        ),
        sample(
            "ProcessExe",
            ProcessExe::Instance {
                instance: id("inst:bin/ollama"),
            },
        ),
        sample(
            "ProcessExe",
            ProcessExe::NotObservable(NotObservable::NoProcess),
        ),
        sample("MapsRead", MapsRead::Part),
        sample(
            "Basis",
            Basis::Observed {
                source: ObsSource::File,
            },
        ),
        sample(
            "Basis",
            Basis::Derived {
                analyzer: id("sigil-engine/code@0.2.0"),
                inputs: vec![EvidenceRef::Artifact {
                    artifact: artifact.clone(),
                }],
            },
        ),
        sample(
            "Basis",
            Basis::Assumed {
                assumption: id("A-3"),
            },
        ),
        sample("ObsSource", ObsSource::Config),
        sample(
            "EvidenceRef",
            EvidenceRef::Artifact {
                artifact: artifact.clone(),
            },
        ),
        sample(
            "EvidenceRef",
            EvidenceRef::Config(ConfigRef {
                file: id("inst:ollama.service"),
                key: t("User"),
                line: 7,
            }),
        ),
        sample(
            "EvidenceRef",
            EvidenceRef::Process {
                process: process.clone(),
            },
        ),
        sample(
            "EvidenceRef",
            EvidenceRef::ProfileRule(ProfileRuleRef {
                profile: id(PROFILE),
                rule: id("filter"),
            }),
        ),
        sample("EvidenceRef", EvidenceRef::Model { model: id(MODEL) }),
        sample("Loc", Loc::FileOffset(64)),
        sample("Loc", Loc::Symbol(t("ggml_backend_load_all"))),
        // Example 12 had the only string-scan location before PR-4c-2b.
        sample(
            "Loc",
            Loc::Section {
                name: t(".rodata"),
                offset: 0x1f40,
            },
        ),
        sample(
            "Support",
            Support::Assumed {
                assumption: id("A-3"),
            },
        ),
        sample(
            "AssumptionAcceptance",
            AssumptionAcceptance::Accepted {
                source: id("policy:assumptions.accept"),
            },
        ),
        sample(
            "Tri_CandidateWhy",
            Tri::<CandidateWhy>::No {
                basis: Basis::Observed {
                    source: ObsSource::File,
                },
                unresolved: vec![],
            },
        ),
        sample(
            "Tri_CandidateWhy",
            Tri::<CandidateWhy>::Unknown {
                reason: reason.clone(),
            },
        ),
        sample(
            "Tri_EffectWhy",
            Tri::<EffectWhy>::No {
                basis: Basis::Observed {
                    source: ObsSource::File,
                },
                unresolved: vec![],
            },
        ),
        sample(
            "Tri_EffectWhy",
            Tri::<EffectWhy>::Unknown {
                reason: reason.clone(),
            },
        ),
        sample(
            "Tri_Unit",
            Tri::<()>::No {
                basis: Basis::Observed {
                    source: ObsSource::Proc,
                },
                unresolved: vec![],
            },
        ),
        sample("TriState", TriState::Yes),
        sample(
            "UnknownReason",
            UnknownReason::NotObservable(NotObservable::PermissionDenied),
        ),
        sample("UnknownReason", reason.clone()),
        sample("NotObservable", NotObservable::NoProcess),
        sample("NotObservable", NotObservable::NamespaceMismatch),
        sample("NotObservable", NotObservable::ReadIncomplete),
        sample("Ref", Ref::Root(id("install"))),
        sample(
            "Ref",
            Ref::Component {
                slice: slice.clone(),
                component: id("ggml"),
            },
        ),
        sample("Ref", Ref::Process(process.clone())),
        sample("Ref", Ref::Model(id(MODEL))),
        sample("Ref", Ref::Listener(id(LISTENER))),
        sample(
            "EvidenceRef",
            EvidenceRef::Listener {
                listener: id(LISTENER),
            },
        ),
        sample(
            "Listener",
            Listener {
                id: id(LISTENER),
                protocol: Protocol::Tcp6,
                address: "::".to_string(),
                port: 11434,
                socket_inode: 7001,
                owner: ListenerOwner::Process {
                    process: process.clone(),
                },
            },
        ),
        sample(
            "Listener",
            Listener {
                id: id("listener:tcp/0.0.0.0:22#7002"),
                protocol: Protocol::Tcp,
                address: "0.0.0.0".to_string(),
                port: 22,
                socket_inode: 7002,
                owner: ListenerOwner::Unknown {
                    why: NotObservable::PermissionDenied,
                },
            },
        ),
        sample("ListenerOwner", ListenerOwner::Unheld),
        sample("NsInode", NsInode::Inode(4026531840)),
        sample(
            "NsInode",
            NsInode::NotObservable(NotObservable::PermissionDenied),
        ),
        sample("Ref", Ref::Probe(id(PROBE))),
        sample("EvidenceRef", EvidenceRef::Probe { probe: id(PROBE) }),
        sample("AbsenceBasis", AbsenceBasis::ConnectionRefused),
        sample(
            "ActiveFeature",
            ActiveFeature::ApiProbe {
                address: "::1".to_string(),
                port: 11434,
                allow_remote: false,
            },
        ),
        sample(
            "ApiProbe",
            ApiProbe {
                id: id(PROBE),
                address: "::1".to_string(),
                port: 11434,
                at: ts("2026-10-07T07:00:01Z"),
                result: ProbeResult::Refused,
            },
        ),
        sample(
            "ProbeResult",
            ProbeResult::Answered {
                status: 200,
                version: Some(t("0.12.3")),
            },
        ),
        sample(
            "ProbeResult",
            ProbeResult::Answered {
                status: 404,
                version: None,
            },
        ),
        sample(
            "ProbeResult",
            ProbeResult::TimedOut {
                phase: ProbePhase::Connect,
            },
        ),
        sample("ProbePhase", ProbePhase::Write),
        sample("ProbePhase", ProbePhase::Read),
        sample("ProbeResult", ProbeResult::TooLarge { limit: 65536 }),
        sample(
            "ProbeResult",
            ProbeResult::Malformed {
                why: "transfer-encoding not supported".to_string(),
            },
        ),
        sample(
            "ProbeResult",
            ProbeResult::Failed {
                message: t("Connection reset by peer (os error 104)"),
            },
        ),
        sample("BlobLookup", BlobLookup::Absent),
        sample(
            "BlobLookup",
            BlobLookup::Unresolved {
                why: t("more than 40 symlink hops"),
            },
        ),
        sample(
            "Model",
            Model {
                id: id(MODEL),
                name: t("m:latest"),
                manifest: id("inst:models/manifests/registry.ollama.ai/library/m/latest"),
                provenance: ModelProvenance {
                    registry: t("registry.ollama.ai"),
                    namespace: Some(t("library")),
                    model: t("m"),
                    tag: t("latest"),
                },
                layers: vec![
                    ModelLayer {
                        role: LayerRole::Config,
                        media_type: None,
                        digest: t(&format!("sha256:{}", hex(0x11))),
                        blob: BlobLookup::Found {
                            instance: id(&format!("inst:models/blobs/sha256-{}", hex(0x11))),
                        },
                    },
                    ModelLayer {
                        role: LayerRole::Layer,
                        media_type: Some(t(LICENSE_MEDIA_TYPE)),
                        digest: t("sha256:FOO"),
                        blob: BlobLookup::NotLookedUp,
                    },
                ],
                license: Some(LicenseText {
                    artifact: id(&format!("sha256:{}", hex(0x13))),
                    spdx: Some("MIT".to_string()),
                    excerpt: t("MIT"),
                }),
                more_licenses: vec![
                    None,
                    Some(LicenseText {
                        artifact: id(&format!("sha256:{}", hex(0x14))),
                        spdx: None,
                        excerpt: t("Use policy"),
                    }),
                ],
            },
        ),
        sample(
            "IdentityAssertion",
            IdentityAssertion::Required {
                by: slice.clone(),
                needed: t("libggml-base.so"),
            },
        ),
        sample(
            "IdentityAssertion",
            IdentityAssertion::CodeCheck {
                profile: id(PROFILE),
                check: id("applicability.exports"),
                result: CheckResult::Match,
                at: vec![],
            },
        ),
        sample("NameKind", NameKind::Soname),
        sample("NameKind", NameKind::InstallName),
        sample("NameKind", NameKind::VersionString),
        sample(
            "ExtractMethod",
            ExtractMethod::DataSymbolPointer {
                symbol: t("LLAMA_COMMIT"),
            },
        ),
        sample("ExtractMethod", ExtractMethod::GoBuildInfo),
        sample("ExtractMethod", ExtractMethod::StringScan),
        sample(
            "ExtractMethod",
            ExtractMethod::FunctionReturn {
                function: t("ggml_version"),
            },
        ),
        sample("IdentityStatus", IdentityStatus::Corroborated),
        sample("IdentityStatus", IdentityStatus::Unidentified),
        sample(
            "ReleaseBasis",
            ReleaseBasis::SelfReportedCommit {
                commits: vec![ReportedCommit {
                    field: "LLAMA_COMMIT".to_string(),
                    value: t("6f3a9f3"),
                    at: EvidenceRef::Artifact {
                        artifact: artifact.clone(),
                    },
                }],
            },
        ),
        sample("Signal", Signal::Export),
        sample("Signal", Signal::Import),
        sample("Signal", Signal::String),
        sample("Signal", Signal::Needed),
        sample("Signal", Signal::GoFunction),
        sample("CodeAnalysis", CodeAnalysis::MultiarchV1),
        sample("ArgumentLayout", ArgumentLayout::Complete),
        sample(
            "ArgumentLayout",
            ArgumentLayout::Partial {
                reason: t("variadic positions not modeled"),
            },
        ),
        sample("CodeSliceInventory", CodeSliceInventory::Complete),
        sample(
            "CodeSliceInventory",
            CodeSliceInventory::Partial {
                missing: vec!["code: slice inventory incomplete".into()],
            },
        ),
        sample("BoundsSource", BoundsSource::MachOCompactUnwind),
        sample("ImportVia", ImportVia::MachOStub),
        sample("ImportVia", ImportVia::MachOGot),
        sample("ImportVia", ImportVia::MachOReloc),
        sample("CallKind", CallKind::TailJump),
        sample("ImportVia", ImportVia::PltSec),
        sample("ImportVia", ImportVia::Got),
        sample("ImportVia", ImportVia::Reloc),
        sample(
            "Reg",
            vec![
                Reg::Rax,
                Reg::Rbx,
                Reg::Rcx,
                Reg::Rdx,
                Reg::Rsi,
                Reg::Rdi,
                Reg::Rbp,
                Reg::Rsp,
                Reg::R8,
                Reg::R9,
                Reg::R10,
                Reg::R11,
                Reg::R12,
                Reg::R13,
                Reg::R14,
                Reg::R15,
                Reg::X0,
                Reg::X1,
                Reg::X2,
                Reg::X3,
                Reg::X4,
                Reg::X5,
                Reg::X6,
                Reg::X7,
                Reg::X8,
                Reg::X9,
                Reg::X10,
                Reg::X11,
                Reg::X12,
                Reg::X13,
                Reg::X14,
                Reg::X15,
                Reg::X16,
                Reg::X17,
                Reg::X18,
                Reg::X19,
                Reg::X20,
                Reg::X21,
                Reg::X22,
                Reg::X23,
                Reg::X24,
                Reg::X25,
                Reg::X26,
                Reg::X27,
                Reg::X28,
                Reg::X29,
                Reg::X30,
                Reg::Sp,
            ],
        ),
        sample(
            "ArgValue",
            ArgValue::ConstInt {
                reg: Reg::Rdx,
                value: -1,
            },
        ),
        sample(
            "ArgValue",
            ArgValue::Low {
                reg: Reg::Rax,
                value: Box::new(ArgValue::ReturnOf {
                    reg: Reg::Rax,
                    call: call.clone(),
                }),
                bits: 8,
            },
        ),
        sample(
            "ArgValue",
            ArgValue::Set {
                reg: Reg::Rax,
                members: vec![
                    ArgValue::ConstInt {
                        reg: Reg::Rax,
                        value: 0,
                    },
                    ArgValue::ConstInt {
                        reg: Reg::Rax,
                        value: 1,
                    },
                ],
            },
        ),
        sample(
            "ValueUnknown",
            [
                ValueUnknown::ClobberedByCall,
                ValueUnknown::MergedDisagreeing,
                ValueUnknown::NotModeled,
            ],
        ),
        sample(
            "CheckResult",
            CheckResult::Mismatch {
                counterexample: Some(assignment.clone()),
                detail: "T == 2 reaches the call".to_string(),
            },
        ),
        sample(
            "CheckResult",
            vec![
                CheckResult::Unknown {
                    reason: CheckUnknown::NoFde,
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::DecodeFailure(Loc::VAddr(0x10)),
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::UnidentifiedIndirectCall(call.clone()),
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::UnresolvedIndirectJump(Loc::VAddr(0x20)),
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::DecidedByUnnamedCondition { assignment },
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::AtomAliasing { atom: id("T") },
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::AtomInsideLoop { atom: id("S") },
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::NoZeroTestAfterOpen(call.clone()),
                },
                CheckResult::Unknown {
                    reason: CheckUnknown::Budget {
                        what: "instructions".to_string(),
                        limit: 200_000,
                    },
                },
            ],
        ),
        sample("RegionKind", RegionKind::Acyclic),
        sample(
            "GuardBranch",
            GuardBranch {
                at: 0x30,
                cond: GuardCond::Compare {
                    value: ArgValue::ReturnOf {
                        reg: Reg::Rax,
                        call: call.clone(),
                    },
                    op: CmpOp::Eq,
                    constant: 0,
                },
                dominates_to: false,
                exit: ExitKind::Terminate {
                    callees: vec![t("_ZSt20__throw_length_errorPKc")],
                },
            },
        ),
        sample("ExitKind", ExitKind::Other),
        sample(
            "CmpOp",
            [
                CmpOp::Ne,
                CmpOp::LtS,
                CmpOp::LeS,
                CmpOp::GtS,
                CmpOp::GeS,
                CmpOp::LtU,
                CmpOp::LeU,
                CmpOp::GtU,
                CmpOp::GeU,
            ],
        ),
        sample(
            "BinaryParam",
            [BinaryParam::Stack { offset: 8 }, BinaryParam::Eliminated],
        ),
        sample(
            "Relation",
            Relation::Declares {
                from: slice.clone(),
                needed: t("libggml-base.so"),
                kind: DeclKind::ElfNeeded,
            },
        ),
        sample("DeclKind", DeclKind::MachOLoadDylib),
        sample(
            "Relation",
            Relation::Candidate {
                context: None,
                from: slice.clone(),
                needed: t("libggml-base.so"),
                candidate: id("inst:lib/ollama/libggml-base.so"),
                via: SearchRule::Runpath,
            },
        ),
        sample(
            "SearchRule",
            [
                SearchRule::Rpath,
                SearchRule::LdLibraryPath,
                SearchRule::DefaultDir,
                SearchRule::DirectPath,
            ],
        ),
        sample(
            "Relation",
            Relation::SymbolCandidate {
                site: CallRef {
                    slice: slice.clone(),
                    call: call.clone(),
                },
                symbol: t("ggml_backend_load_all"),
                definer: FnRef {
                    slice: slice.clone(),
                    function: id("fn:0x10"),
                },
            },
        ),
        sample(
            "Relation",
            Relation::SearchPath {
                role: id(ROLE),
                search_path: "exe_dir".to_string(),
                rule: ProfileRuleRef {
                    profile: id(PROFILE),
                    rule: id("search_paths"),
                },
                dir: SearchDir::ExeDir {
                    instance: id("inst:lib/ollama/llama-server"),
                },
                basis: Basis::Observed {
                    source: ObsSource::File,
                },
                unresolved: vec![],
            },
        ),
        sample(
            "SearchDir",
            [
                SearchDir::Value {
                    value: id("val:cwd"),
                },
                SearchDir::Unknown {
                    reason: reason.clone(),
                },
            ],
        ),
        sample(
            "Relation",
            Relation::Spawns {
                parent: id("ollama serve"),
                child: id(ROLE),
                rule: ProfileRuleRef {
                    profile: id("ollama.topology@1"),
                    rule: id("spawn_runner"),
                },
                basis: Basis::Assumed {
                    assumption: id("A-5"),
                },
                unresolved: vec![],
            },
        ),
        sample("ObligationState", [ObligationState::Unknown]),
        sample(
            "BindingState",
            [
                BindingState::Assumed {
                    assumption: id("A-4"),
                },
                BindingState::Mismatch {
                    first_definer: id("inst:x"),
                },
            ],
        ),
        sample(
            "LoaderPhase",
            [
                LoaderPhase::Select,
                LoaderPhase::Init,
                LoaderPhase::Register,
            ],
        ),
        sample(
            "ValueKey",
            [
                ValueKey::Env(t("GGML_BACKEND_PATH")),
                ValueKey::Cwd,
                ValueKey::Group,
            ],
        ),
        sample(
            "TriValue",
            [
                TriValue::Absent,
                TriValue::Unknown {
                    reason: reason.clone(),
                },
            ],
        ),
        sample(
            "ValueOrigin",
            [
                ValueOrigin::ObservedProcess {
                    read: None,
                    process: process.clone(),
                    source: ObsSource::Proc,
                },
                ValueOrigin::ChildDerived {
                    parent: id("ollama serve"),
                    child: id(ROLE),
                    by: ProfileRuleRef {
                        profile: id("ollama.topology@1"),
                        rule: id("cwd_inherited"),
                    },
                    from: vec![id("val:cwd")],
                },
            ],
        ),
        sample(
            "PrincipalClaim",
            PrincipalClaim::Unknown {
                reason: reason.clone(),
            },
        ),
        sample(
            "AclState",
            [
                AclState::Present {
                    entries: vec![
                        AclEntry {
                            tag: AclTag::UserObj,
                            perms: 7,
                        },
                        AclEntry {
                            tag: AclTag::User(1001),
                            perms: 6,
                        },
                        AclEntry {
                            tag: AclTag::GroupObj,
                            perms: 5,
                        },
                        AclEntry {
                            tag: AclTag::Group(100),
                            perms: 7,
                        },
                        AclEntry {
                            tag: AclTag::Mask,
                            perms: 7,
                        },
                        AclEntry {
                            tag: AclTag::Other,
                            perms: 5,
                        },
                    ],
                },
                AclState::NotReadable,
            ],
        ),
        sample(
            "WriteCapability",
            [
                WriteCapability::ModifyContent {
                    file: t("/x/libggml.so"),
                },
                WriteCapability::CreateEntry { dir: t("/tmp") },
            ],
        ),
        sample(
            "AccessConclusion",
            AccessConclusion::Undetermined {
                missing: vec!["ACL of /opt".to_string()],
            },
        ),
        sample(
            "Principal",
            [Principal::User { uid: 1001 }, Principal::Group { gid: 100 }],
        ),
        sample(
            "Grant",
            [
                Grant::ModeOwner,
                Grant::ModeGroup,
                Grant::Acl,
                Grant::Ownership,
            ],
        ),
        sample(
            "CoverageState",
            [
                CoverageState::NotPresent {
                    evidence: vec![EvidenceRef::Artifact {
                        artifact: artifact.clone(),
                    }],
                    scope: "dynsym of libggml".to_string(),
                    basis: AbsenceBasis::SymbolsAbsent {
                        names: vec!["ggml_backend_load_all".to_string()],
                    },
                },
                CoverageState::NotPresent {
                    evidence: vec![],
                    scope: "reference build".to_string(),
                    basis: AbsenceBasis::ReferenceBuild {
                        reference: artifact.clone(),
                    },
                },
                CoverageState::OutOfScope {
                    why: "exposure not requested".to_string(),
                },
                CoverageState::Skipped {
                    by: SkipReason::Flag {
                        flag: "--no-strings".to_string(),
                    },
                },
                CoverageState::Unavailable {
                    why: Unavailability::PermissionDenied,
                },
                CoverageState::Unavailable {
                    why: Unavailability::NotFound,
                },
                CoverageState::Unavailable {
                    why: Unavailability::PlatformUnsupported,
                },
                CoverageState::Error {
                    message: UntrustedText::from_bytes(vec![0xff, 0xfe]),
                },
            ],
        ),
        sample(
            "CondState",
            CondState::NotMet {
                evidence: CondEvidence::Observed {
                    facts: vec![EvidenceRef::Artifact { artifact }],
                },
            },
        ),
        sample(
            "CondEvidence",
            CondEvidence::Identity {
                slice: slice.clone(),
                component: id("ggml"),
            },
        ),
        sample("ValueNeed", ValueNeed::Absent),
        sample(
            "LoadFact",
            [
                LoadFact::Candidate,
                LoadFact::Selectable,
                LoadFact::UsedForInference,
            ],
        ),
        sample(
            "FindingKind",
            [
                FindingKind::Integrity,
                FindingKind::Exposure,
                FindingKind::Precondition,
            ],
        ),
        sample("Action", [Action::Warn, Action::Ignore]),
        sample(
            "OqTreatment",
            [OqTreatment::Warn, OqTreatment::Fail, OqTreatment::Ignore],
        ),
        sample("Verdict", Verdict::Warn),
        sample("Mode", Mode::Observe),
        sample(
            "KnowledgeKind",
            [KnowledgeKind::SignatureDb, KnowledgeKind::RuleSet],
        ),
        sample("Observability", Observability::Observed),
        sample("AccessConclusion", AccessConclusion::TrustedOnly),
        sample(
            "GuardBranch",
            GuardBranch {
                at: 0x40,
                cond: GuardCond::Unmodeled {
                    detail: "bit test".to_string(),
                },
                dominates_to: true,
                exit: ExitKind::Skip,
            },
        ),
        sample(
            "ProcessExe",
            ProcessExe::Path {
                path: t("/usr/local/lib/ollama/llama-server"),
                deleted: true,
            },
        ),
        sample("RegionKind", RegionKind::PerIteration),
        sample("Severity", Severity::Warn),
        sample("TriState", TriState::Unknown),
        sample(
            "Tri_Unit",
            Tri::<()>::Yes {
                why: (),
                basis: Basis::Observed {
                    source: ObsSource::Proc,
                },
                unresolved: vec![],
            },
        ),
    ]
}

#[test]
fn every_variant_has_a_sample_that_validates() {
    let schema = schema();
    let mut seen = BTreeSet::new();
    for (_, s) in examples() {
        let value = serde_json::to_value(&s).unwrap();
        walk(
            &schema,
            &json!({"$ref": "#/$defs/Session"}),
            None,
            &value,
            &mut seen,
        );
    }
    schema_check::walk_gallery(&schema, gallery(), &mut seen);
    let unsampled = schema_check::unsampled(&schema, &seen);
    assert!(
        unsampled.is_empty(),
        "variants without a validated sample: {unsampled:?}"
    );
}

// --- rejections -------------------------------------------------------------------------------

fn both_reject(value: Value, what: &str) {
    let schema = schema();
    assert!(
        !validator_for(&schema, "Session").is_valid(&value),
        "schema accepted {what}"
    );
    assert!(
        serde_json::from_value::<Session>(value).is_err(),
        "serde accepted {what}"
    );
}

#[test]
fn unknown_fields_variants_ids_and_versions_are_rejected_by_both() {
    let base = serde_json::to_value(incomplete_pass()).unwrap();

    let mut v = base.clone();
    v["extra"] = json!(1);
    both_reject(v, "an unknown top-level field");

    let mut v = base.clone();
    v["coverage"][2]["state"]["Partial"]["extra"] = json!(1);
    both_reject(v, "an unknown field in a struct variant");

    let mut v = base.clone();
    v["outcome"]["verdict"] = json!("Maybe");
    both_reject(v, "an unknown verdict");

    let mut v = base.clone();
    v["outcome"]["completeness"] = json!({"NotApplicable": {}});
    both_reject(v, "an unknown completeness variant");

    let mut v = base.clone();
    v["artifacts"][0]["id"] = json!("sha256:40e1f907…");
    both_reject(v, "an elided artifact hash");

    let mut v = base.clone();
    v["instances"][0]["id"] = json!("lib/ollama/libggml.so.0.13.1");
    both_reject(v, "an instance ID without its prefix");

    let mut v = base.clone();
    v["schema"] = json!("sigil-session/2");
    both_reject(v, "another schema version");

    let mut v = base.clone();
    v["outcome"]["policy_time"] = json!("2026-10-07 07:00:00");
    both_reject(v, "a non-RFC 3339 timestamp");
}

#[test]
fn rust_is_stricter_than_the_schema_where_json_schema_cannot_express_it() {
    // A hex value that is valid UTF-8 has two spellings; Rust accepts only the string form.
    let hex_text = json!({"hex": "616263"});
    let schema = schema();
    assert!(validator_for(&schema, "UntrustedText").is_valid(&hex_text));
    assert!(serde_json::from_value::<UntrustedText>(hex_text).is_err());
}
