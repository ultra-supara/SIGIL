//! Session builders for the tests and the golden examples under `schemas/examples/session-v1/`.
//!
//! Every session here is a **specification example, not a SIGIL measurement**: `tool.version`
//! is `0.0.0-example`, hashes are synthetic (except the loader-slice example, which reuses the
//! plan's §5.8 values), and nothing was observed on a real system.

#![allow(dead_code)]

use std::collections::BTreeMap;

use sigil_model::*;

pub mod diff_cases;

pub const EXAMPLE_VERSION: &str = "0.0.0-example";
/// The libggml hash the plan's §5.8 example uses (official Ollama v0.30.6, from PR-0).
pub const R1_GGML_HEX: &str = "40e1f9070eee43ad95a8f3151b691368ac64db9f826fc5796d5ba84836a1305f";

pub const ROLE: &str = "llama-server (per model)";
pub const PROFILE: &str = "ggml.backend-loader@2";

pub fn errors(s: &Session) -> Vec<ValidationError> {
    s.validate().err().unwrap_or_default()
}

pub fn render(errors: &[ValidationError]) -> String {
    errors.iter().map(|e| format!("  - {e}\n")).collect()
}

pub fn assert_valid(s: &Session) {
    if let Err(errors) = s.validate() {
        panic!("expected a valid session, got:\n{}", render(&errors));
    }
}

pub fn assert_rejected(s: &Session, matches: impl Fn(&ValidationError) -> bool, what: &str) {
    let errors = errors(s);
    assert!(
        errors.iter().any(matches),
        "expected {what}, got:\n{}",
        render(&errors)
    );
}

/// The placement, artifact, and first slice of the instance `inst`.
pub fn placed(s: &Session, inst: &str) -> Placed {
    let instance = s.instances.iter().find(|i| i.id.as_str() == inst).unwrap();
    let InstanceContent::Read { artifact } = &instance.content else {
        panic!("{inst} was not read");
    };
    let slice = s
        .artifacts
        .iter()
        .find(|a| a.id == *artifact)
        .unwrap()
        .slices[0]
        .id
        .clone();
    Placed {
        artifact: artifact.clone(),
        slice,
        inst: instance.id.clone(),
    }
}

pub const GGML: &str = "inst:lib/ollama/libggml.so.0.13.1";

pub fn id<T: TryFrom<String, Error = IdError>>(value: &str) -> T {
    T::try_from(value.to_string()).unwrap_or_else(|e| panic!("{e}"))
}

pub fn t(text: &str) -> UntrustedText {
    UntrustedText::new(text)
}

/// Lowercase hexadecimal SHA-256 of `bytes` (sha2 0.11 digests have no `LowerHex`).
pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

pub fn ts(value: &str) -> Timestamp {
    id(value)
}

pub fn ids<T: TryFrom<String, Error = IdError>>(values: &[&str]) -> Vec<T> {
    values.iter().map(|v| id(v)).collect()
}

/// A minimal valid static-mode session: one scan root, the given required checks (no coverage
/// yet), PASS + COMPLETE.
pub fn base(required: &[&str]) -> Session {
    Session {
        schema: SchemaVersion::SessionV1,
        tool: ToolInfo {
            name: "sigil".to_string(),
            version: EXAMPLE_VERSION.to_string(),
            git_rev: None,
        },
        knowledge: vec![KnowledgeRef {
            kind: KnowledgeKind::Policy,
            id: "default".to_string(),
            version: "1".to_string(),
            sha256: id(&hex(0xa3)),
        }],
        request: RunRequest {
            code_analysis: None,
            mode: Mode::Static,
            roots: vec![ScanRoot {
                id: id("install"),
                path: t("/usr/local"),
            }],
            audit: ids(&["backend_loader"]),
            required_checks: ids(required),
            budgets: BTreeMap::from([("files".to_string(), 4096)]),
            observe_env: false,
            model_filter: None,
            active: vec![],
            code: false,
        },
        observation: ObservationMeta {
            started_at: ts("2026-10-07T07:00:00Z"),
            finished_at: ts("2026-10-07T07:00:02Z"),
            uid: 1000,
            gid: 1000,
            capabilities: vec![],
            boot_id: "00000000-0000-4000-8000-000000000000".to_string(),
            kernel: "6.8.0".to_string(),
            net_ns: None,
            mnt_ns: None,
            ipv6_absent: false,
        },
        artifacts: vec![],
        instances: vec![],
        models: vec![],
        processes: vec![],
        listeners: vec![],
        probes: vec![],
        values: vec![],
        components: vec![],
        releases: vec![],
        reference_matches: vec![],
        binaries: vec![],
        hints: vec![],
        code: vec![],
        relations: vec![],
        rule_support: vec![],
        bindings: vec![],
        loads: vec![],
        access: vec![],
        assumptions: vec![],
        coverage: vec![],
        findings: vec![],
        open_questions: vec![],
        policy_violations: vec![],
        outcome: Outcome {
            verdict: Verdict::Pass,
            completeness: Completeness::Complete,
            confirmed_failures: 0,
            confirmed_warnings: 0,
            policy_time: ts("2026-10-07T07:00:00Z"),
        },
    }
}

/// A binary placed under the install root.
pub struct Placed {
    pub artifact: ArtifactId,
    pub slice: SliceId,
    pub inst: InstanceId,
}

pub fn add_binary(s: &mut Session, sha_hex: &str, rel_path: &str, arch: Arch, ino: u64) -> Placed {
    let artifact: ArtifactId = id(&format!("sha256:{sha_hex}"));
    let slice = SliceId::from_parts(&artifact, arch, 0);
    let inst: InstanceId = id(&format!("inst:{rel_path}"));
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: artifact.clone(),
        size: 1_048_576,
        format: Format::Elf { kind: ElfType::Dyn },
        slices: vec![Slice {
            id: slice.clone(),
            arch,
            offset: 0,
            size: 1_048_576,
            sha256: id(sha_hex),
        }],
    });
    s.instances.push(instance(
        &inst,
        "install",
        &format!("/usr/local/{rel_path}"),
        &artifact,
        ino,
    ));
    Placed {
        artifact,
        slice,
        inst,
    }
}

pub fn instance(
    inst: &InstanceId,
    root: &str,
    path: &str,
    artifact: &ArtifactId,
    ino: u64,
) -> FileInstance {
    FileInstance {
        id: inst.clone(),
        root: id(root),
        path: t(path),
        path_proof: None,
        link_chain: vec![],
        resolved: None,
        content: InstanceContent::Read {
            artifact: artifact.clone(),
        },
        stat: StatInfo {
            dev: 2049,
            ino,
            mode: 0o100644,
            uid: 0,
            gid: 0,
            size: 1_048_576,
            mtime_ns: 1_791_331_200_000_000_000,
            nlink: 1,
        },
        stability: Stability::NoChangeDetected,
        discovered_by: vec![DiscoverySource::Walk],
    }
}

/// The SHA-256 of `crates/sigil-engine/signatures/capabilities.toml` (#51): the capability table
/// a session with binary facts records. The engine's `example_hints` checks it against the table
/// the engine embeds.
pub const CAPABILITY_TABLE_HEX: &str =
    "2620e766e87f4ecc97f2bc24d3cd0e10cb538ca8c0ece532d69afaaf0ac7215c";

/// Records the capability table the engine's binary analysis makes hints and call sites with
/// (#51), as `sigil binary inspect` does.
pub fn add_capability_table(s: &mut Session) {
    s.knowledge.push(KnowledgeRef {
        kind: KnowledgeKind::SignatureDb,
        id: CAPABILITY_TABLE_ID.to_string(),
        version: "0.1.0".to_string(),
        sha256: id(CAPABILITY_TABLE_HEX),
    });
}

pub fn add_knowledge(s: &mut Session, kind: KnowledgeKind, kid: &str, version: &str, byte: u8) {
    s.knowledge.push(KnowledgeRef {
        kind,
        id: kid.to_string(),
        version: version.to_string(),
        sha256: id(&hex(byte)),
    });
}

pub fn add_profile_knowledge(s: &mut Session) {
    add_knowledge(s, KnowledgeKind::Profile, "ggml.backend-loader", "2", 0xa2);
}

/// libggml at `lib/ollama/libggml.so.0.13.1`, through [`add_ollama_library`].
pub fn add_ggml(s: &mut Session, sha_hex: &str) -> Placed {
    add_ollama_library(s, sha_hex, "libggml.so.0.13.1", "ggml")
}

/// The library `file` (a `.so.0.13.1`) at `lib/ollama/<file>`, claimed as `component` and
/// reference-matched against the official manifest: the claim's `KnownHash` and the row it rests
/// on (PR-4c-1 I1).
pub fn add_ollama_library(s: &mut Session, sha_hex: &str, file: &str, component: &str) -> Placed {
    // The claim's file-name version is `0.13.1`.
    assert!(file.ends_with(".so.0.13.1"), "{file}");
    let member = format!("lib/ollama/{file}");
    let g = add_binary(s, sha_hex, &member, Arch::X86_64, 1001);
    add_knowledge(
        s,
        KnowledgeKind::ReferenceManifest,
        "ollama-official",
        "2026-10-07",
        0xa1,
    );
    s.components.push(ComponentClaim {
        subject: g.slice.clone(),
        component: id(component),
        assertions: vec![
            IdentityAssertion::SelfName {
                kind: NameKind::Filename,
                value: t(file),
                at: EvidenceRef::Instance {
                    instance: g.inst.clone(),
                },
            },
            IdentityAssertion::KnownHash {
                reference: id("ollama-official"),
                release: "v0.30.6".to_string(),
                member: member.clone(),
                matched: true,
            },
            IdentityAssertion::Signature {
                state: SigState::NotChecked,
            },
        ],
        status: IdentityStatus::ReferenceMatched,
        versions: vec![VersionAssertion {
            value: t("0.13.1"),
            source: VersionSource::SelfName {
                kind: NameKind::Filename,
            },
            at: EvidenceRef::Instance {
                instance: g.inst.clone(),
            },
        }],
    });
    s.reference_matches.push(ReferenceMatch {
        reference: id("ollama-official"),
        release: "v0.30.6".to_string(),
        member,
        instance: Some(g.inst.clone()),
        result: MemberResult::File {
            expected: id(sha_hex),
            observed: id(sha_hex),
        },
    });
    g
}

pub fn coverage(check: &str, scope: Ref, state: CoverageState) -> Coverage {
    Coverage {
        check: id(check),
        scope,
        state,
        budget: None,
    }
}

pub fn complete(check: &str) -> Coverage {
    coverage(check, Ref::Audit, CoverageState::Complete)
}

fn loc_fn(f: &str) -> Loc {
    Loc::Function(id(f))
}

fn loc_cs(c: &str) -> Loc {
    Loc::CallSite(id(c))
}

fn call(cid: &str, caller: &str, addr: u64, target: CallTarget, args: Vec<ArgValue>) -> CallSite {
    CallSite {
        args_layout: None,
        id: id(cid),
        caller: id(caller),
        addr,
        kind: CallKind::Call,
        target,
        args,
    }
}

fn import(symbol: &str) -> CallTarget {
    CallTarget::Import {
        macho_import: None,
        symbol: t(symbol),
        via: ImportVia::Plt,
    }
}

fn own_plt(symbol: &str, entry: u64) -> CallTarget {
    CallTarget::OwnExportViaPlt {
        symbol: t(symbol),
        entry,
    }
}

fn ret(reg: Reg, c: &str) -> ArgValue {
    ArgValue::ReturnOf { reg, call: id(c) }
}

pub const DL_LOAD_LIBRARY: &str = "_Z15dl_load_libraryRKNSt10filesystem7__cxx114pathE";

/// Code facts, the profile match, and the per-rule support of the loader in `g`, as the M1
/// analyzer would record them when every obligation passes (addresses from plan §0.5/§5.8).
pub fn add_loader_code(s: &mut Session, g: &Placed) {
    add_profile_knowledge(s);
    let backend_names = ["blas", "cuda", "cpu"];
    let mut call_sites = vec![];
    for (i, name) in backend_names.iter().enumerate() {
        let addr = 0xecbe + 0x10 * i as u64;
        call_sites.push(call(
            &format!("cs:{addr:#x}"),
            "fn:0xecb0",
            addr,
            CallTarget::Internal {
                entry: 0xc590,
                export_name: None,
            },
            vec![
                ArgValue::ConstStr {
                    reg: Reg::Rdi,
                    addr: 0x2a010 + 8 * i as u64,
                    value: t(name),
                },
                ArgValue::Param {
                    reg: Reg::Rsi,
                    index: 0,
                },
            ],
        ));
    }
    call_sites.extend([
        call(
            "cs:0xd303",
            "fn:0xc590",
            0xd303,
            import("_ZNKSt10filesystem7__cxx1118directory_iteratordeEv"),
            vec![],
        ),
        call(
            "cs:0xd5a0",
            "fn:0xc590",
            0xd5a0,
            import("_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEPKcmm"),
            vec![],
        ),
        call(
            "cs:0xd640",
            "fn:0xc590",
            0xd640,
            import("_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7compareEPKc"),
            vec![],
        ),
        call(
            "cs:0xe26d",
            "fn:0xc590",
            0xe26d,
            own_plt(DL_LOAD_LIBRARY, 0xb790),
            vec![ArgValue::Unknown {
                reg: Reg::Rdi,
                reason: ValueUnknown::FromMemory,
            }],
        ),
        call(
            "cs:0xe29a",
            "fn:0xc590",
            0xe29a,
            own_plt("_Z10dl_get_symPvPKc", 0xb7f0),
            vec![
                ret(Reg::Rdi, "cs:0xe26d"),
                ArgValue::ConstStr {
                    reg: Reg::Rsi,
                    addr: 0x2a200,
                    value: t("ggml_backend_score"),
                },
            ],
        ),
        call(
            "cs:0xe2b1",
            "fn:0xc590",
            0xe2b1,
            CallTarget::Indirect {
                value: ret(Reg::Rax, "cs:0xe29a"),
            },
            vec![],
        ),
        call(
            "cs:0xe2ce",
            "fn:0xc590",
            0xe2ce,
            import("dlclose"),
            vec![ArgValue::Unknown {
                reg: Reg::Rdi,
                reason: ValueUnknown::FromMemory,
            }],
        ),
    ]);
    let profile: ProfileRef = id(PROFILE);
    s.code.push(CodeFacts {
        slice: g.slice.clone(),
        functions: vec![
            Function {
                id: id("fn:0xc590"),
                entry: 0xc590,
                end: 0xe400,
                bounds: BoundsSource::EhFrameFde,
                names: vec![],
            },
            Function {
                id: id("fn:0xecb0"),
                entry: 0xecb0,
                end: 0xedc0,
                bounds: BoundsSource::EhFrameFde,
                names: vec![t("ggml_backend_load_all_from_path")],
            },
        ],
        call_sites,
        predicate_checks: vec![PredicateCheck {
            function: id("fn:0xc590"),
            iteration_calls: ids(&["cs:0xd303"]),
            target_calls: ids(&["cs:0xe26d"]),
            atoms: vec![
                Atom {
                    name: id("T"),
                    value: ArgValue::Load {
                        reg: Reg::Rax,
                        base: Box::new(ret(Reg::Rax, "cs:0xd303")),
                        offset: 0x28,
                        width: 8,
                        site: 0xd31a,
                    },
                },
                Atom {
                    name: id("F"),
                    value: ret(Reg::Rax, "cs:0xd5a0"),
                },
                Atom {
                    name: id("C"),
                    value: ret(Reg::Rax, "cs:0xd640"),
                },
            ],
            expect: ObligationRef {
                profile: profile.clone(),
                obligation: id("filter.reach_predicate"),
            },
            assignments: 162,
            result: CheckResult::Match,
        }],
        close_checks: vec![CloseCheck {
            function: id("fn:0xc590"),
            open_calls: ids(&["cs:0xe26d"]),
            close_calls: ids(&["cs:0xe2ce"]),
            iteration_calls: ids(&["cs:0xd303"]),
            result: CheckResult::Match,
        }],
        guard_regions: vec![],
        param_mappings: vec![ParamMapping {
            function: id("fn:0xecb0"),
            source: SourceParamRef {
                function: "ggml_backend_load_all_from_path".to_string(),
                index: 0,
                name: "dir_path".to_string(),
            },
            binary: BinaryParam::Reg(Reg::Rdi),
            evidence: vec![EvidenceRef::Code {
                slice: g.slice.clone(),
                loc: loc_cs("cs:0xecbe"),
            }],
        }],
    });
    let pass = |oid: &str, at: Vec<Loc>| ObligationResult {
        id: id(oid),
        result: ObligationState::Pass,
        at,
    };
    s.relations.push(Relation::ProfileMatch {
        profile: profile.clone(),
        slice: g.slice.clone(),
        obligations: vec![
            pass(
                "entry.name_sequence",
                vec![
                    loc_fn("fn:0xecb0"),
                    loc_cs("cs:0xecbe"),
                    loc_cs("cs:0xecce"),
                    loc_cs("cs:0xecde"),
                ],
            ),
            pass(
                "filter.reach_predicate",
                vec![
                    loc_fn("fn:0xc590"),
                    loc_cs("cs:0xd303"),
                    loc_cs("cs:0xe26d"),
                ],
            ),
            pass(
                "evaluate.score_call",
                vec![loc_cs("cs:0xe29a"), loc_cs("cs:0xe2b1")],
            ),
            pass(
                "evaluate.close_reached",
                vec![loc_cs("cs:0xe26d"), loc_cs("cs:0xe2ce")],
            ),
        ],
    });
    let support = |rule: &str, obligations: &[&str]| RuleSupport {
        profile: profile.clone(),
        rule: id(rule),
        slice: g.slice.clone(),
        support: Support::TargetVerified {
            obligations: ids(obligations),
        },
    };
    s.rule_support.extend([
        support("entry", &["entry.name_sequence"]),
        support("filter", &["filter.reach_predicate"]),
        support(
            "evaluate",
            &["evaluate.score_call", "evaluate.close_reached"],
        ),
    ]);
}

/// The unit file, the configured user, and the predicted user of the per-model `llama-server`.
pub fn add_runtime_user(s: &mut Session) -> ValueId {
    s.request.roots.push(ScanRoot {
        id: id("config"),
        path: t("/etc/systemd/system"),
    });
    let unit_artifact: ArtifactId = id(&format!("sha256:{}", hex(0x55)));
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: unit_artifact.clone(),
        size: 512,
        format: Format::Other,
        slices: vec![],
    });
    let unit: InstanceId = id("inst:ollama.service");
    let mut unit_instance = instance(
        &unit,
        "config",
        "/etc/systemd/system/ollama.service",
        &unit_artifact,
        2001,
    );
    unit_instance.stat.size = 512;
    s.instances.push(unit_instance);
    let configured: ValueId = id("val:ollama serve/user/configured");
    let predicted: ValueId = id("val:llama-server (per model)/user/predicted");
    s.values.extend([
        ProcessValue {
            id: configured.clone(),
            process_role: id("ollama serve"),
            key: ValueKey::User,
            value: TriValue::Known(t("ollama")),
            origin: ValueOrigin::Configured {
                file: ConfigRef {
                    file: unit,
                    key: t("User"),
                    line: 7,
                },
                directive: t("User="),
            },
            applies_to: vec![],
        },
        ProcessValue {
            id: predicted.clone(),
            process_role: id(ROLE),
            key: ValueKey::User,
            value: TriValue::Known(t("ollama")),
            origin: ValueOrigin::PredictedLaunch {
                rules: vec![
                    "systemd.User".to_string(),
                    "topology.user_inherited".to_string(),
                ],
                from: vec![configured],
            },
            applies_to: vec![],
        },
    ]);
    predicted
}

/// A world-writable library directory: anyone can replace `libggml.so.0.13.1`.
pub fn add_world_writable_libdir(s: &mut Session, runtime: &ValueId) -> AccessId {
    let access: AccessId = id("access:lib/ollama");
    let node = |path: &str, mode: u32| NodeAccess {
        path: t(path),
        uid: 0,
        gid: 0,
        mode,
        sticky: false,
        is_symlink: false,
        acl: AclState::Absent,
        read_only_mount: TriState::No,
    };
    s.access.push(WriteAccess {
        id: access.clone(),
        target: t("/usr/local/lib/ollama"),
        runtime: PrincipalClaim::Value {
            value: runtime.clone(),
        },
        chain: vec![
            node("/usr/local/lib/ollama", 0o40777),
            node("/usr/local/lib", 0o40755),
            node("/usr/local", 0o40755),
            node("/usr", 0o40755),
            node("/", 0o40755),
        ],
        capabilities: vec![CapabilityAccess {
            capability: replace_libggml(),
            conclusion: anyone_via_libdir(),
        }],
    });
    access
}

pub fn replace_libggml() -> WriteCapability {
    WriteCapability::ReplaceEntry {
        dir: t("/usr/local/lib/ollama"),
        entry: t("libggml.so.0.13.1"),
    }
}

pub fn anyone_via_libdir() -> AccessConclusion {
    AccessConclusion::UntrustedHolder {
        who: Principal::Anyone,
        via: t("/usr/local/lib/ollama"),
        how: Grant::ModeOther,
    }
}

/// The support of a loader-profile rule on the loader slice.
pub fn loader_rule(g: &Placed, rule: &str) -> RuleSupportRef {
    RuleSupportRef {
        profile: id(PROFILE),
        rule: id(rule),
        slice: g.slice.clone(),
    }
}

/// Whether the per-model `llama-server` binds the loader's `dlopen` call to the analyzed libggml.
pub fn binding_of_loader(g: &Placed) -> CondEvidence {
    CondEvidence::Binding {
        process_role: id(ROLE),
        site: CallRef {
            slice: g.slice.clone(),
            call: id("cs:0xe26d"),
        },
        definer: g.inst.clone(),
    }
}

pub fn runtime_user_known() -> CondEvidence {
    CondEvidence::Value {
        value: id("val:llama-server (per model)/user/predicted"),
        needs: ValueNeed::Known,
    }
}

pub fn met(cid: &str, evidence: CondEvidence) -> Condition {
    Condition {
        id: id(cid),
        state: CondState::Met { evidence },
        unresolved: vec![],
    }
}

pub fn decision(action: Action, source: &str) -> PolicyDecision {
    PolicyDecision {
        action,
        source: id(source),
        reason: None,
        expires: None,
    }
}

/// Confirmed finding: anyone can replace the loader library that the per-model `llama-server`
/// binds to. Every condition is `Met` with sufficient evidence.
pub fn replaceable_library_finding(g: &Placed, access: &AccessId, runtime: &ValueId) -> Finding {
    Finding {
        id: id("finding:loader.candidate_or_library_replaceable@lib/ollama/libggml.so.0.13.1"),
        rule: id("loader.candidate_or_library_replaceable"),
        kind: FindingKind::Loader,
        subject: Ref::Instance(g.inst.clone()),
        summary: "Anyone can replace libggml.so.0.13.1, which the per-model llama-server binds to (specification example)".to_string(),
        conditions: vec![
            met("rule_supported:evaluate", CondEvidence::Behavior(loader_rule(g, "evaluate"))),
            met(
                "untrusted_write:library",
                CondEvidence::Access { access: access.clone(), capability: replace_libggml() },
            ),
            met("runtime_principal_known", CondEvidence::Value { value: runtime.clone(), needs: ValueNeed::Known }),
            met(&format!("binding:{ROLE}"), binding_of_loader(g)),
        ],
        evidence: vec![
            EvidenceRef::Instance { instance: g.inst.clone() },
            EvidenceRef::Access { access: access.clone() },
            EvidenceRef::Value { value: runtime.clone() },
            EvidenceRef::Code { slice: g.slice.clone(), loc: loc_cs("cs:0xe26d") },
        ],
        limits: vec!["ACLs were evaluated only where readable".to_string()],
        default_severity: Severity::Fail,
        decision: decision(Action::Fail, "default:loader.candidate_or_library_replaceable"),
    }
}

pub fn add_binding(s: &mut Session, g: &Placed, state: BindingState) {
    s.bindings.push(BindingPremise {
        process_role: id(ROLE),
        site: CallRef {
            slice: g.slice.clone(),
            call: id("cs:0xe26d"),
        },
        symbol: t(DL_LOAD_LIBRARY),
        analyzed_definer: g.inst.clone(),
        state,
    });
}

fn pass_complete(s: &mut Session) {
    for check in s.request.required_checks.clone() {
        s.coverage.push(coverage(
            check.as_str(),
            Ref::Audit,
            CoverageState::Complete,
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// The examples (brief §25 items 1–12, plus the loader-slice specification example).
// ---------------------------------------------------------------------------------------------

/// Example 1: Nothing found and every required check closed.
pub fn complete_pass() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    add_ggml(&mut s, &hex(0x11));
    pass_complete(&mut s);
    s
}

/// Example 2: A confirmed FAIL with every required check closed.
pub fn complete_fail() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    let g = add_ggml(&mut s, &hex(0x11));
    add_loader_code(&mut s, &g);
    add_binding(
        &mut s,
        &g,
        BindingState::Verified {
            scope: vec![g.inst.clone()],
        },
    );
    let runtime = add_runtime_user(&mut s);
    let access = add_world_writable_libdir(&mut s, &runtime);
    s.findings
        .push(replaceable_library_finding(&g, &access, &runtime));
    pass_complete(&mut s);
    s.outcome.verdict = Verdict::Fail;
    s.outcome.confirmed_failures = 1;
    s
}

/// Example 3: No violation confirmed, but a required check is not closed.
pub fn incomplete_pass() -> Session {
    let mut s = base(&[
        "artifacts.discovery",
        "loader.identify",
        "loader.search_paths",
    ]);
    add_ggml(&mut s, &hex(0x11));
    s.coverage.extend([
        complete("artifacts.discovery"),
        complete("loader.identify"),
        coverage(
            "loader.search_paths",
            Ref::Role(id(ROLE)),
            CoverageState::Partial {
                missing: vec![format!("cwd of {ROLE}")],
            },
        ),
    ]);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&["loader.search_paths"]),
        gaps: vec![],
    };
    s
}

/// Example 4: A confirmed FAIL (resting on a TargetVerified behavior) and an unrelated required check that
/// could not run: FAIL and INCOMPLETE.
pub fn fail_incomplete() -> Session {
    let mut s = complete_fail();
    s.request.required_checks.push(id("exposure.binds"));
    s.coverage.push(coverage(
        "exposure.binds",
        Ref::Audit,
        CoverageState::Skipped {
            by: SkipReason::ModeDisabled,
        },
    ));
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&["exposure.binds"]),
        gaps: vec![],
    };
    s
}

/// Example 5: A requested check on an architecture SIGIL does not analyze: unsupported, so incomplete.
pub fn unsupported_check() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    let arm = add_binary(
        &mut s,
        &hex(0x44),
        "lib/ollama/libggml-base.so",
        Arch::Aarch64,
        1004,
    );
    s.coverage.extend([
        complete("artifacts.discovery"),
        coverage(
            "loader.identify",
            Ref::Slice(arm.slice),
            CoverageState::Unsupported {
                what: "aarch64 code analysis (M3)".to_string(),
            },
        ),
    ]);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&["loader.identify"]),
        gaps: vec![],
    };
    s
}

/// Example 6: A budget hit: the analysis is truncated, not "nothing found".
pub fn budget_exceeded() -> Session {
    let mut s = base(&["artifacts.discovery", "identity.strings"]);
    let g = add_ggml(&mut s, &hex(0x11));
    let limit = 64 * 1024 * 1024;
    s.coverage.extend([
        complete("artifacts.discovery"),
        Coverage {
            check: id("identity.strings"),
            scope: Ref::Artifact(g.artifact),
            state: CoverageState::BudgetExceeded {
                budget: "string_scan_bytes".to_string(),
                used: limit,
                limit,
            },
            budget: Some(BudgetUse {
                budget: "string_scan_bytes".to_string(),
                used: limit,
                limit,
            }),
        },
    ]);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&["identity.strings"]),
        gaps: vec![],
    };
    s
}

/// The open question of plan §5.5: loader behavior and the runtime principal are established,
/// the effective cwd is not, and the filter operands are a reference-only premise.
pub fn cwd_open_question(g: &Placed) -> OpenQuestion {
    OpenQuestion {
        id: id(&format!("oq:loader.search_path_untrusted_creator@cwd/{ROLE}")),
        rule: id("loader.search_path_untrusted_creator"),
        subject: Ref::SearchPath { role: id(ROLE), search_path: "cwd".to_string() },
        conditions: vec![
            met("rule_supported:evaluate", CondEvidence::Behavior(loader_rule(g, "evaluate"))),
            met("runtime_principal_known", runtime_user_known()),
            Condition {
                id: id("value:cwd"),
                state: CondState::Unknown {
                    reason: UnknownReason::NotModeled {
                        what: "the unit sets no WorkingDirectory=; the systemd default is assumption A-3, not accepted by the policy".to_string(),
                    },
                    evidence: None,
                },
                unresolved: vec![],
            },
            Condition {
                id: id("premise:candidate.operands"),
                state: CondState::Unknown { reason: UnknownReason::PremiseUnresolved, evidence: None },
                unresolved: ids(&["candidate.operands"]),
            },
        ],
        evidence: vec![EvidenceRef::Value { value: id("val:llama-server (per model)/user/predicted") }],
        decision: OpenQuestionDecision { treatment: OqTreatment::CountAsGap, source: id("policy:open_questions.default"), reason: None },
    }
}

/// Example 7: An open question: some conditions met, one unknown; no finding is fabricated.
pub fn open_question() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    let g = add_ggml(&mut s, &hex(0x11));
    add_loader_code(&mut s, &g);
    add_runtime_user(&mut s);
    s.assumptions.push(Assumption {
        id: id("A-3"),
        statement: "A unit without WorkingDirectory= runs with cwd \"/\" (systemd default)"
            .to_string(),
        acceptance: AssumptionAcceptance::NotAccepted,
    });
    let oq = cwd_open_question(&g);
    let oq_id = oq.id.clone();
    s.open_questions.push(oq);
    pass_complete(&mut s);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: vec![],
        gaps: vec![oq_id],
    };
    s
}

/// Example 8: A profile mismatch: something loader-like is there, but an obligation fails. A gap, not a pass.
pub fn profile_mismatch() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    add_profile_knowledge(&mut s);
    let m = add_binary(
        &mut s,
        &hex(0x66),
        "lib/ollama/libggml.so",
        Arch::X86_64,
        1006,
    );
    s.components.push(ComponentClaim {
        subject: m.slice.clone(),
        component: id("ggml"),
        assertions: vec![IdentityAssertion::SelfName {
            kind: NameKind::Filename,
            value: t("libggml.so"),
            at: EvidenceRef::Instance {
                instance: m.inst.clone(),
            },
        }],
        status: IdentityStatus::NameOnly,
        versions: vec![],
    });
    s.relations.push(Relation::ProfileMatch {
        profile: id(PROFILE),
        slice: m.slice.clone(),
        obligations: vec![
            ObligationResult {
                id: id("entry.name_sequence"),
                result: ObligationState::Pass,
                at: vec![Loc::VAddr(0xecb0)],
            },
            ObligationResult {
                id: id("filter.reach_predicate"),
                result: ObligationState::Fail,
                at: vec![Loc::VAddr(0xd4c0)],
            },
        ],
    });
    s.coverage.extend([
        complete("artifacts.discovery"),
        coverage(
            "loader.identify",
            Ref::Slice(m.slice),
            CoverageState::ProfileMismatch {
                profile: id(PROFILE),
                failed: ids(&["filter.reach_predicate"]),
            },
        ),
    ]);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&["loader.identify"]),
        gaps: vec![],
    };
    s
}

/// A backend candidate. The loader's filter and evaluate rules are verified in its code, but the
/// facts about this file and role rest on unresolved premises (the filter operands, the role's
/// binding), and the `select` rule only feature-matches.
pub fn add_feature_match_candidate(s: &mut Session, g: &Placed, zen4_hex: &str) -> Placed {
    let zen4 = add_binary(
        s,
        zen4_hex,
        "lib/ollama/libggml-cpu-zen4.so",
        Arch::X86_64,
        1002,
    );
    let profile: ProfileRef = id(PROFILE);
    let binding = format!("binding:{ROLE}");
    s.rule_support.push(RuleSupport {
        profile,
        rule: id("select"),
        slice: g.slice.clone(),
        support: Support::FeatureMatch {
            matched: vec![],
            unverified: ids(&["select"]),
        },
    });
    s.loads.push(LoadFacts {
        instance: zen4.inst.clone(),
        context: LoadContext {
            process_role: id(ROLE),
            rule: "ggml.backend-loader/load_best(cpu)".to_string(),
        },
        present: true,
        candidate: Tri::Yes {
            why: CandidateWhy {
                search_path: "exe_dir".to_string(),
                filter: "libggml-cpu-*.so".to_string(),
            },
            basis: Basis::Modeled(loader_rule(g, "filter")),
            unresolved: ids(&["candidate.operands"]),
        },
        would_evaluate: Tri::Yes {
            why: EffectWhy {
                phase: LoaderPhase::Evaluate,
            },
            basis: Basis::Modeled(loader_rule(g, "evaluate")),
            unresolved: ids(&["candidate.operands", &binding]),
        },
        selectable: Tri::Unknown {
            reason: UnknownReason::RunTimeDependent {
                what: "the score depends on run-time CPU features".to_string(),
            },
        },
        mapped: vec![],
        mapping_observability: Observability::NotObservable(NotObservable::ModeDisabled),
        used_for_inference: Tri::Unknown {
            reason: UnknownReason::RequiresActive {
                what: "tracing inference calls".to_string(),
            },
        },
    });
    zen4
}

/// Observe mode: the per-model `llama-server` has the zen4 backend mapped, and its load facts list
/// that observation. Mapped is not "used for inference".
pub fn add_observed_zen4_mapping(s: &mut Session) {
    s.request.mode = Mode::Observe;
    let process = ProcessRef {
        pid: 4242,
        start_ticks: 987_654,
        boot_id: "00000000-0000-4000-8000-000000000000".to_string(),
    };
    let zen4: InstanceId = id("inst:lib/ollama/libggml-cpu-zen4.so");
    let mapping = MappingObs {
        process: process.clone(),
        at: ts("2026-10-07T07:00:01Z"),
        dev: 2049,
        ino: 1002,
        path_text: t("/usr/local/lib/ollama/libggml-cpu-zen4.so"),
        deleted: false,
        instance: Some(zen4.clone()),
        same_mount_ns: Tri::Yes {
            why: (),
            basis: Basis::Observed {
                source: ObsSource::Proc,
            },
            unresolved: vec![],
        },
    };
    s.processes.push(ProcessObs {
        mnt_ns: None,
        process,
        at: ts("2026-10-07T07:00:01Z"),
        roles: ids(&[ROLE]),
        exe: ProcessExe::Path {
            path: t("/usr/local/lib/ollama/llama-server"),
            deleted: false,
        },
        mappings: vec![mapping.clone()],
        maps_read: MapsRead::Whole,
        name: Some(t("llama-server")),
        argv: None,
        net_ns: NsInode::Inode(4026531840),
        fd_table: Observability::NotObservable(NotObservable::PermissionDenied),
    });
    let load = s.loads.iter_mut().find(|l| l.instance == zen4).unwrap();
    load.mapped = vec![mapping];
    load.mapping_observability = Observability::Observed;
}

/// Example 9: A feature-match-only claim: it is recorded, and it cannot support a confirmed finding (the
/// rule yields an open question at most).
pub fn feature_match_only() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    let g = add_ggml(&mut s, &hex(0x11));
    add_loader_code(&mut s, &g);
    let zen4 = add_feature_match_candidate(&mut s, &g, &hex(0x22));
    add_binding(
        &mut s,
        &g,
        BindingState::Unknown {
            reason: UnknownReason::NotModeled {
                what: format!(
                    "LD_PRELOAD of {ROLE} is child-derived through an unsupported topology rule"
                ),
            },
        },
    );
    let oq = OpenQuestion {
        id: id(&format!(
            "oq:loader.search_path_untrusted_creator@exe_dir/{ROLE}"
        )),
        rule: id("loader.search_path_untrusted_creator"),
        subject: Ref::SearchPath {
            role: id(ROLE),
            search_path: "exe_dir".to_string(),
        },
        conditions: vec![
            Condition {
                id: id("candidate_evaluated"),
                state: CondState::Unknown {
                    reason: UnknownReason::InsufficientEvidence,
                    evidence: Some(CondEvidence::Load {
                        instance: zen4.inst.clone(),
                        context: LoadContext {
                            process_role: id(ROLE),
                            rule: "ggml.backend-loader/load_best(cpu)".to_string(),
                        },
                        fact: LoadFact::WouldEvaluate,
                    }),
                },
                unresolved: ids(&["candidate.operands", &format!("binding:{ROLE}")]),
            },
            Condition {
                id: id("rule_supported:select"),
                state: CondState::Unknown {
                    reason: UnknownReason::InsufficientEvidence,
                    evidence: Some(CondEvidence::Behavior(loader_rule(&g, "select"))),
                },
                unresolved: ids(&["select"]),
            },
        ],
        evidence: vec![EvidenceRef::Instance {
            instance: zen4.inst,
        }],
        decision: OpenQuestionDecision {
            treatment: OqTreatment::CountAsGap,
            source: id("policy:open_questions.default"),
            reason: None,
        },
    };
    let oq_id = oq.id.clone();
    s.open_questions.push(oq);
    pass_complete(&mut s);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: vec![],
        gaps: vec![oq_id],
    };
    s
}

/// Example 10: TargetVerified claims: every obligation decided `Pass` in the target's code, with code facts.
pub fn target_verified() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    let g = add_ggml(&mut s, &hex(0x11));
    add_loader_code(&mut s, &g);
    pass_complete(&mut s);
    s
}

/// Example 11: A ReferenceVerified claim: the hash equals a reference whose behavior ground truth verified.
pub fn reference_verified() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    add_profile_knowledge(&mut s);
    let g = add_ggml(&mut s, &hex(0x11));
    s.rule_support.push(RuleSupport {
        profile: id(PROFILE),
        rule: id("select"),
        slice: g.slice.clone(),
        support: Support::ReferenceVerified {
            reference: g.artifact.clone(),
            verification: id("groundtruth:ollama-0.30.6-loader#G-2"),
            rule: id("select"),
        },
    });
    pass_complete(&mut s);
    s
}

/// Example 12: Conflicting identity: libggml-base's file name says 0.13.1 and its `ggml_version()`
/// returns 0.12.0 (PR-4c-2b, F-I2): under the 0.x rule the majors 0.13 and 0.12 disagree. Both
/// stay, and the per-file hash still matches the official release. The engine derives this claim
/// from these facts (`crates/sigil-engine/tests/example_identity.rs`).
pub fn conflicting_identity() -> Session {
    let mut s = base(&["artifacts.discovery", "loader.identify"]);
    let g = add_ollama_library(&mut s, &hex(0x11), "libggml-base.so.0.13.1", "ggml-base");
    let claim = &mut s.components[0];
    let at = EvidenceRef::Code {
        slice: g.slice.clone(),
        loc: Loc::VAddr(0x9d160),
    };
    claim.assertions.push(IdentityAssertion::Embedded {
        field: "ggml_version".to_string(),
        value: t("0.12.0"),
        at: at.clone(),
        method: ExtractMethod::FunctionReturn {
            function: t("ggml_version"),
        },
    });
    claim.versions.push(VersionAssertion {
        value: t("0.12.0"),
        source: VersionSource::Embedded {
            field: "ggml_version".to_string(),
        },
        at,
    });
    claim.status = IdentityStatus::Conflicting;
    s.releases.push(ReleaseClaim {
        product: id("ollama"),
        candidates: vec!["v0.30.6".to_string()],
        basis: ReleaseBasis::ReferenceMatches {
            reference: id("ollama-official"),
            files: vec![g.inst.clone()],
        },
    });
    // The per-placement comparison that the claim and the release rest on is `add_ollama_library`'s.
    pass_complete(&mut s);
    s
}

/// The official releases whose files report `LLAMA_COMMIT` `6f3a9f3de` (PR-4c-2c).
pub const OPEN_RELEASES: [&str; 3] = ["v0.30.5", "v0.30.6", "v0.30.7"];

/// Example 17: An open release set (PR-4c-2c). `lib/ollama/libllama-common.so.0.0.1` matches no
/// reference (a rebuilt library, say) and reports `LLAMA_COMMIT` `6f3a9f3de`, which the official
/// v0.30.5, v0.30.6, and v0.30.7 files report: the release set is open, "consistent with" those
/// three, and `artifacts.release` stays `Partial`: PASS + INCOMPLETE. The engine derives this
/// release claim from this component claim (`crates/sigil-engine/tests/example_identity.rs`).
pub fn open_release() -> Session {
    let mut s = base(&["artifacts.discovery", "artifacts.release"]);
    s.request.audit = ids(&["runtime_artifacts"]);
    let file = "libllama-common.so.0.0.1";
    let member = format!("lib/ollama/{file}");
    let g = add_binary(&mut s, &hex(0x17), &member, Arch::X86_64, 1017);
    add_knowledge(
        &mut s,
        KnowledgeKind::ReferenceManifest,
        "ollama-official",
        "2026-10-24",
        0xa1,
    );
    let named = EvidenceRef::Instance {
        instance: g.inst.clone(),
    };
    let content = EvidenceRef::Artifact {
        artifact: g.artifact.clone(),
    };
    let at = EvidenceRef::Code {
        slice: g.slice.clone(),
        loc: Loc::VAddr(0x2d0c8),
    };
    let mut assertions = vec![
        IdentityAssertion::SelfName {
            kind: NameKind::Filename,
            value: t(file),
            at: named.clone(),
        },
        IdentityAssertion::SelfName {
            kind: NameKind::Soname,
            value: t("libllama-common.so.0"),
            at: content.clone(),
        },
        IdentityAssertion::Embedded {
            field: "LLAMA_COMMIT".to_string(),
            value: t("6f3a9f3de"),
            at: at.clone(),
            method: ExtractMethod::DataSymbolPointer {
                symbol: t("LLAMA_COMMIT"),
            },
        },
    ];
    for release in OPEN_RELEASES {
        assertions.push(IdentityAssertion::KnownHash {
            reference: id("ollama-official"),
            release: release.to_string(),
            member: member.clone(),
            matched: false,
        });
        s.reference_matches.push(ReferenceMatch {
            reference: id("ollama-official"),
            release: release.to_string(),
            member: member.clone(),
            instance: Some(g.inst.clone()),
            result: MemberResult::File {
                expected: id(&hex(0x18)),
                observed: id(&hex(0x17)),
            },
        });
    }
    assertions.push(IdentityAssertion::Signature {
        state: SigState::NotChecked,
    });
    s.components.push(ComponentClaim {
        subject: g.slice.clone(),
        component: id("llama.cpp/common"),
        assertions,
        status: IdentityStatus::NameOnly,
        versions: vec![
            VersionAssertion {
                value: t("0.0.1"),
                source: VersionSource::SelfName {
                    kind: NameKind::Filename,
                },
                at: named,
            },
            VersionAssertion {
                value: t("0"),
                source: VersionSource::SelfName {
                    kind: NameKind::Soname,
                },
                at: content,
            },
        ],
    });
    s.releases.push(ReleaseClaim {
        product: id("ollama"),
        candidates: OPEN_RELEASES.iter().map(|r| r.to_string()).collect(),
        basis: ReleaseBasis::SelfReportedCommit {
            commits: vec![ReportedCommit {
                field: "LLAMA_COMMIT".to_string(),
                value: t("6f3a9f3de"),
                at,
            }],
        },
    });
    s.coverage.extend([
        complete("artifacts.discovery"),
        coverage(
            "artifacts.release",
            Ref::Audit,
            CoverageState::Partial {
                missing: vec![format!("{member}: matches no reference")],
            },
        ),
    ]);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&["artifacts.release"]),
        gaps: vec![],
    };
    s
}

/// Example 13: The loader vertical slice of plan §5.8, corrected to the PR-2 types. Specification example
/// (the plan's values), not a SIGIL measurement.
pub fn loader_slice_spec_example() -> Session {
    let mut s = base(&[
        "artifacts.discovery",
        "loader.identify",
        "loader.search_paths",
    ]);
    let g = add_ggml(&mut s, R1_GGML_HEX);
    add_loader_code(&mut s, &g);
    add_runtime_user(&mut s);
    add_feature_match_candidate(&mut s, &g, &hex(0x22));
    add_binding(
        &mut s,
        &g,
        BindingState::Unknown {
            reason: UnknownReason::NotModeled {
                what: format!(
                    "LD_PRELOAD of {ROLE} is child-derived through an unsupported topology rule"
                ),
            },
        },
    );
    s.assumptions.push(Assumption {
        id: id("A-3"),
        statement: "A unit without WorkingDirectory= runs with cwd \"/\" (systemd default)"
            .to_string(),
        acceptance: AssumptionAcceptance::NotAccepted,
    });
    let oq = cwd_open_question(&g);
    let oq_id = oq.id.clone();
    s.open_questions.push(oq);
    pass_complete(&mut s);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: vec![],
        gaps: vec![oq_id],
    };
    s
}

/// Every golden example, by file stem.
pub fn examples() -> Vec<(&'static str, Session)> {
    vec![
        ("01-complete-pass", complete_pass()),
        ("02-complete-fail", complete_fail()),
        ("03-incomplete-pass", incomplete_pass()),
        ("04-fail-incomplete", fail_incomplete()),
        ("05-unsupported-check", unsupported_check()),
        ("06-budget-exceeded", budget_exceeded()),
        ("07-open-question", open_question()),
        ("08-profile-mismatch", profile_mismatch()),
        ("09-feature-match-only", feature_match_only()),
        ("10-target-verified", target_verified()),
        ("11-reference-verified", reference_verified()),
        ("12-conflicting-identity", conflicting_identity()),
        ("13-loader-slice-spec-example", loader_slice_spec_example()),
        ("14-store-and-runtime", store_and_runtime()),
        ("15-binary-inspect", binary_inspect()),
        ("16-binary-code", binary_code()),
        ("17-open-release", open_release()),
        ("18-capability-policy", capability_policy()),
        ("19-service-unit", service_unit()),
        ("20-observed-processes", observed_processes()),
        ("21-deps-values", dependencies_and_values()),
        ("22-aarch64-code", aarch64_code()),
        (
            "23-macho-same-name",
            serde_json::from_str(include_str!(
                "../../../../schemas/examples/session-v1/23-macho-same-name.json"
            ))
            .unwrap(),
        ),
        (
            "24-macho-fat",
            serde_json::from_str(include_str!(
                "../../../../schemas/examples/session-v1/24-macho-fat.json"
            ))
            .unwrap(),
        ),
        (
            "25-macho-mixed",
            serde_json::from_str(include_str!(
                "../../../../schemas/examples/session-v1/25-macho-mixed.json"
            ))
            .unwrap(),
        ),
        (
            "26-macho-install",
            serde_json::from_str(include_str!(
                "../../../../schemas/examples/session-v1/26-macho-install.json"
            ))
            .unwrap(),
        ),
        (
            "27-macho-unsupported-chain",
            serde_json::from_str(include_str!(
                "../../../../schemas/examples/session-v1/27-macho-unsupported-chain.json"
            ))
            .unwrap(),
        ),
        (
            "28-macho-archived-library",
            serde_json::from_str(include_str!(
                "../../../../schemas/examples/session-v1/28-macho-archived-library.json"
            ))
            .unwrap(),
        ),
    ]
}

// --- Model store and runtime (moved from tests/semantics.rs for the AI-BOM examples) -----------

pub const LICENSE_MEDIA: &str = "application/vnd.ollama.image.license";
pub const MODELS_DIR: &str = "/usr/share/ollama/.ollama/models";

/// Adds a blob read from `blobs/sha256-<hex>` under the models root; returns its digest, instance,
/// and artifact.
pub fn add_blob(s: &mut Session, byte: u8, ino: u64) -> (String, InstanceId, ArtifactId) {
    let h = hex(byte);
    let artifact: ArtifactId = id(&format!("sha256:{h}"));
    let inst: InstanceId = id(&format!("inst:models/blobs/sha256-{h}"));
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: artifact.clone(),
        size: 5,
        format: Format::Other,
        slices: vec![],
    });
    let path = format!("{MODELS_DIR}/blobs/sha256-{h}");
    s.instances
        .push(instance(&inst, "models", &path, &artifact, ino));
    (format!("sha256:{h}"), inst, artifact)
}

pub fn layer(role: LayerRole, media: Option<&str>, digest: &str, blob: BlobLookup) -> ModelLayer {
    ModelLayer {
        role,
        media_type: media.map(t),
        digest: t(digest),
        blob,
    }
}

pub fn found(instance: &InstanceId) -> BlobLookup {
    BlobLookup::Found {
        instance: instance.clone(),
    }
}

/// One model under a `models` root: a config, the weights, and an MIT license layer, all read.
pub fn with_model() -> Session {
    let mut s = base(&[]);
    s.request.roots.push(ScanRoot {
        id: id("models"),
        path: t(MODELS_DIR),
    });
    let manifest_art: ArtifactId = id(&format!("sha256:{}", hex(0x10)));
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: manifest_art.clone(),
        size: 400,
        format: Format::Other,
        slices: vec![],
    });
    let manifest: InstanceId = id("inst:models/manifests/registry.ollama.ai/library/m/latest");
    s.instances.push(instance(
        &manifest,
        "models",
        &format!("{MODELS_DIR}/manifests/registry.ollama.ai/library/m/latest"),
        &manifest_art,
        10,
    ));
    let (config, config_blob, _) = add_blob(&mut s, 0x11, 11);
    let (weights, weights_blob, _) = add_blob(&mut s, 0x12, 12);
    let (license, license_blob, license_art) = add_blob(&mut s, 0x13, 13);
    s.models.push(Model {
        id: id("model:models/registry.ollama.ai/library/m/latest"),
        name: t("m:latest"),
        manifest,
        provenance: ModelProvenance {
            registry: t("registry.ollama.ai"),
            namespace: Some(t("library")),
            model: t("m"),
            tag: t("latest"),
        },
        layers: vec![
            layer(LayerRole::Config, None, &config, found(&config_blob)),
            layer(
                LayerRole::Layer,
                Some("application/vnd.ollama.image.model"),
                &weights,
                found(&weights_blob),
            ),
            layer(
                LayerRole::Layer,
                Some(LICENSE_MEDIA),
                &license,
                found(&license_blob),
            ),
        ],
        license: Some(LicenseText {
            artifact: license_art,
            spdx: Some("MIT".to_string()),
            excerpt: t("MIT"),
        }),
        more_licenses: vec![],
    });
    s
}

/// The `ollama serve` process of the runtime examples.
pub fn runtime_process() -> ProcessRef {
    ProcessRef {
        pid: 4242,
        start_ticks: 1000,
        boot_id: "00000000-0000-4000-8000-000000000000".to_string(),
    }
}

/// Example 14: a model store and a running runtime (observe mode with the API probe). One model
/// (config, weights, MIT license), `ollama serve` listening on loopback, and a probe of it that
/// answered with a version.
pub fn store_and_runtime() -> Session {
    let mut s = with_model();
    s.request.mode = Mode::Observe;
    s.processes.push(ProcessObs {
        mnt_ns: None,
        process: runtime_process(),
        at: ts("2026-10-07T07:00:01Z"),
        roles: ids(&["ollama serve"]),
        exe: ProcessExe::NotObservable(NotObservable::PermissionDenied),
        mappings: vec![],
        maps_read: MapsRead::NotRead,
        name: Some(t("ollama")),
        argv: Some(vec![t("/usr/local/bin/ollama"), t("serve")]),
        net_ns: NsInode::Inode(4026531840),
        fd_table: Observability::Observed,
    });
    s.listeners.push(Listener {
        id: id("listener:tcp/127.0.0.1:11434#7001"),
        protocol: Protocol::Tcp,
        address: "127.0.0.1".to_string(),
        port: 11434,
        socket_inode: 7001,
        owner: ListenerOwner::Process {
            process: runtime_process(),
        },
    });
    s.request.active.push(ActiveFeature::ApiProbe {
        address: "127.0.0.1".to_string(),
        port: 11434,
        allow_remote: false,
    });
    let probe = ProbeId::api("127.0.0.1:11434".parse().unwrap());
    s.probes.push(ApiProbe {
        id: probe.clone(),
        address: "127.0.0.1".to_string(),
        port: 11434,
        at: ts("2026-10-07T07:00:01Z"),
        result: ProbeResult::Answered {
            status: 200,
            version: Some(t("0.30.6")),
        },
    });
    s.coverage.push(coverage(
        "runtime_api.version",
        Ref::Probe(probe),
        CoverageState::Complete,
    ));
    s
}

// --- Binary inspection (PR-4b-2a) ---------------------------------------------------------------

pub const ELF_INPUT: &str = "inst:binary-1/libggml-base.so";
pub const TEXT_INPUT: &str = "inst:binary-2/NOTES.txt";

/// Example 15: `sigil binary inspect` of two files (PR-4b-2a). The first is a shared object with
/// complete container facts, the hints of its capability imports (`dlopen`, `getenv`) and the
/// capability table they were made with (#51), the claim its file name and SONAME give
/// (`ggml-base`, `NameOnly`; PR-4c-1), and a complete signature scan (PR-4c-2a); the second is a
/// text file SIGIL does not parse. PASS + INCOMPLETE.
pub fn binary_inspect() -> Session {
    let mut s = base(&[BINARY_CONTAINER, BINARY_IDENTITY]);
    s.request.audit = ids(&["binary"]);
    add_capability_table(&mut s);
    s.request.budgets = BTreeMap::from([
        (BINARY_BYTES.to_string(), 64 << 30),
        ("binary_imports".to_string(), 4096),
        ("binary_parse_bytes".to_string(), 64 << 20),
        (BINARY_SCAN_BYTES.to_string(), 64 << 20),
    ]);
    let paths = [
        "/home/user/Downloads/libggml-base.so",
        "/home/user/Downloads/NOTES.txt",
    ];
    s.request.roots = vec![
        ScanRoot {
            id: binary_root(1).unwrap(),
            path: t(paths[0]),
        },
        ScanRoot {
            id: binary_root(2).unwrap(),
            path: t(paths[1]),
        },
    ];
    // The shared object.
    let elf: ArtifactId = id(&format!("sha256:{}", hex(0xb1)));
    let slice = SliceId::from_parts(&elf, Arch::X86_64, 0);
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: elf.clone(),
        size: 1_048_576,
        format: Format::Elf { kind: ElfType::Dyn },
        slices: vec![Slice {
            id: slice.clone(),
            arch: Arch::X86_64,
            offset: 0,
            size: 1_048_576,
            sha256: id(&hex(0xb1)),
        }],
    });
    let mut input = instance(&id(ELF_INPUT), "binary-1", paths[0], &elf, 11);
    input.discovered_by = vec![DiscoverySource::Argument];
    s.instances.push(input);
    // What the engine derives (PR-4c-1): both names are ggml-base's; the SONAME has a version.
    let content = EvidenceRef::Artifact {
        artifact: elf.clone(),
    };
    s.components.push(ComponentClaim {
        subject: slice.clone(),
        component: id("ggml-base"),
        assertions: vec![
            IdentityAssertion::SelfName {
                kind: NameKind::Filename,
                value: t("libggml-base.so"),
                at: EvidenceRef::Instance {
                    instance: id(ELF_INPUT),
                },
            },
            IdentityAssertion::SelfName {
                kind: NameKind::Soname,
                value: t("libggml-base.so.0"),
                at: content.clone(),
            },
            IdentityAssertion::Signature {
                state: SigState::NotChecked,
            },
        ],
        status: IdentityStatus::NameOnly,
        versions: vec![VersionAssertion {
            value: t("0"),
            source: VersionSource::SelfName {
                kind: NameKind::Soname,
            },
            at: content,
        }],
    });
    let facts = ElfFacts {
        abi: None,
        interp: None,
        soname: Some(t("libggml-base.so.0")),
        needed: vec![t("libm.so.6"), t("libc.so.6")],
        rpath: vec![],
        runpath: vec![t("$ORIGIN")],
        build_id: Some("1f2e3d4c5b6a79880011223344556677deadbeef".to_string()),
        comment: vec![t("GCC: (GNU) 11.2.1 20220127")],
        stripped: Some(true),
        exports: 412,
        imports: vec![
            ElfImport {
                name: t("dlopen"),
                version: Some(t("GLIBC_2.34")),
                weak: false,
            },
            ElfImport {
                name: t("getenv"),
                version: Some(t("GLIBC_2.2.5")),
                weak: false,
            },
        ],
        data: vec![],
        returns: vec![],
    };
    for needed in &facts.needed {
        s.relations.push(Relation::Declares {
            from: slice.clone(),
            needed: needed.clone(),
            kind: DeclKind::ElfNeeded,
        });
    }
    s.binaries.push(BinaryFacts {
        slice: slice.clone(),
        container: ContainerFacts::Elf(facts),
        go: None,
        gaps: vec![],
    });
    for (feature, name) in [
        ("posix.dynamic_loading", "dlopen"),
        ("posix.environment_access", "getenv"),
    ] {
        s.hints.push(FeatureHint {
            subject: slice.clone(),
            feature: id(feature),
            signal: Signal::Import,
            value: t(name),
            at: Loc::Symbol(t(name)),
        });
    }
    // The text file.
    let text: ArtifactId = id(&format!("sha256:{}", hex(0xb2)));
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: text.clone(),
        size: 2048,
        format: Format::Other,
        slices: vec![],
    });
    let mut notes = instance(&id(TEXT_INPUT), "binary-2", paths[1], &text, 12);
    notes.stat.size = 2048;
    notes.discovered_by = vec![DiscoverySource::Argument];
    s.instances.push(notes);
    s.coverage.extend([
        coverage(
            BINARY_CONTAINER,
            Ref::Instance(id(ELF_INPUT)),
            CoverageState::Complete,
        ),
        coverage(
            BINARY_CONTAINER,
            Ref::Instance(id(TEXT_INPUT)),
            CoverageState::Unsupported {
                what: BINARY_UNSUPPORTED.to_string(),
            },
        ),
        coverage(
            BINARY_IDENTITY,
            Ref::Instance(id(ELF_INPUT)),
            CoverageState::Complete,
        ),
        coverage(
            BINARY_IDENTITY,
            Ref::Instance(id(TEXT_INPUT)),
            CoverageState::Unsupported {
                what: BINARY_UNSUPPORTED.to_string(),
            },
        ),
    ]);
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&[BINARY_CONTAINER, BINARY_IDENTITY]),
        gaps: vec![],
    };
    s
}

/// Example 15 with only the input of `root`: its root, instance, artifact, facts, `Declares`
/// relations, and `binary.container` entry. It has no hints: the tests built on it change the
/// facts, and add the hints they check (C6).
fn binary_inspect_only(root: &str) -> Session {
    let mut s = binary_inspect();
    s.request.roots.retain(|r| r.id.as_str() == root);
    s.instances.retain(|i| i.root.as_str() == root);
    let artifacts: Vec<ArtifactId> = s
        .instances
        .iter()
        .filter_map(|i| match &i.content {
            InstanceContent::Read { artifact } => Some(artifact.clone()),
            InstanceContent::NotRead { .. } => None,
        })
        .collect();
    s.artifacts.retain(|a| artifacts.contains(&a.id));
    let slices: Vec<SliceId> = s
        .artifacts
        .iter()
        .flat_map(|a| a.slices.iter().map(|x| x.id.clone()))
        .collect();
    s.binaries.retain(|b| slices.contains(&b.slice));
    s.components.retain(|c| slices.contains(&c.subject));
    s.hints.clear();
    s.relations
        .retain(|r| !matches!(r, Relation::Declares { from, .. } if !slices.contains(from)));
    let instances: Vec<InstanceId> = s.instances.iter().map(|i| i.id.clone()).collect();
    s.coverage
        .retain(|c| !matches!(&c.scope, Ref::Instance(i) if !instances.contains(i)));
    s
}

/// `s` as a binary inspection written before PR-4c-2a: without `binary.identity`, required or
/// recorded, and without a `binary_scan_bytes` budget. S1 admits that (with the budget, each
/// input needs its entry); the tests of the other rules change an input's container alone.
pub fn without_identity(mut s: Session) -> Session {
    let identity = |c: &CheckId| c.as_str() == BINARY_IDENTITY;
    s.request.budgets.remove(BINARY_SCAN_BYTES);
    s.request.required_checks.retain(|c| !identity(c));
    s.coverage.retain(|c| !identity(&c.check));
    if let Completeness::Incomplete {
        missing_required,
        gaps,
    } = &mut s.outcome.completeness
    {
        missing_required.retain(|c| !identity(c));
        if missing_required.is_empty() && gaps.is_empty() {
            s.outcome.completeness = Completeness::Complete;
        }
    }
    s
}

/// A binary inspection of one x86-64 ELF input with `binary.container` `Complete`: example 15's
/// shared object alone, which also imports `connect`. PASS + COMPLETE, without code.
pub fn binary_session_one_elf() -> Session {
    let mut s = binary_inspect_only("binary-1");
    let ContainerFacts::Elf(elf) = &mut s.binaries[0].container else {
        panic!("example 15's first input is an ELF");
    };
    elf.imports.insert(
        0,
        ElfImport {
            name: t("connect"),
            version: Some(t("GLIBC_2.2.5")),
            weak: false,
        },
    );
    s.outcome.completeness = Completeness::Complete;
    s
}

/// A binary inspection of one input with `binary.container` `Unsupported`: example 15's text
/// file alone. PASS + INCOMPLETE, without code.
pub fn binary_session_one_unsupported() -> Session {
    binary_inspect_only("binary-2")
}

// --- Binary inspection with code (PR-5a) -------------------------------------------------------

pub const KERNEL_INPUT: &str = "inst:binary-1/suspicious_kernel-gcc-O2.o";
/// The SHA-256 of the engine's fixture `suspicious_kernel-gcc-O2.o`
/// (`crates/sigil-engine/tests/fixtures/code/`).
pub const KERNEL_HEX: &str = "aa3b172e12f6a1e4a0661c2a286bb1eb86901d830bb6d26fa7b1630aef2e0f4a";

/// Example 16: `sigil binary inspect` of one relocatable object, with code analysis (PR-5a spec
/// §5.3). The hash, container facts, hint, code facts, capability table (#51), and
/// `binary_code_bytes` use are what the engine records for the fixture
/// `suspicious_kernel-gcc-O2.o`; the path and the stat are synthetic. Its one function, `kernel`,
/// calls `connect(0, 0, 0)`. In a relocatable object an address is a file offset: `.text` starts
/// at 0x40. Its signature scan is complete: no needle applies to it (PR-4c-2a). PASS + COMPLETE.
pub fn binary_code() -> Session {
    let mut s = base(&[BINARY_CODE, BINARY_CONTAINER, BINARY_IDENTITY]);
    s.request.audit = ids(&["binary", "binary_code"]);
    add_capability_table(&mut s);
    s.request.code = true;
    s.request.budgets = BTreeMap::from([
        (BINARY_BYTES.to_string(), 64 << 30),
        (BINARY_CODE_BYTES.to_string(), 256 << 20),
        ("binary_imports".to_string(), 4096),
        ("binary_parse_bytes".to_string(), 64 << 20),
        (BINARY_SCAN_BYTES.to_string(), 64 << 20),
    ]);
    let path = "/home/user/src/suspicious_kernel-gcc-O2.o";
    s.request.roots = vec![ScanRoot {
        id: binary_root(1).unwrap(),
        path: t(path),
    }];
    let artifact: ArtifactId = id(&format!("sha256:{KERNEL_HEX}"));
    let slice = SliceId::from_parts(&artifact, Arch::X86_64, 0);
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: artifact.clone(),
        size: 1248,
        format: Format::Elf { kind: ElfType::Rel },
        slices: vec![Slice {
            id: slice.clone(),
            arch: Arch::X86_64,
            offset: 0,
            size: 1248,
            sha256: id(KERNEL_HEX),
        }],
    });
    let mut input = instance(&id(KERNEL_INPUT), "binary-1", path, &artifact, 21);
    input.stat.size = 1248;
    input.discovered_by = vec![DiscoverySource::Argument];
    s.instances.push(input);
    s.binaries.push(BinaryFacts {
        slice: slice.clone(),
        container: ContainerFacts::Elf(ElfFacts {
            abi: None,
            interp: None,
            soname: None,
            needed: vec![],
            rpath: vec![],
            runpath: vec![],
            build_id: None,
            comment: vec![t("GCC: (Debian 15.3.0-1) 15.3.0")],
            stripped: Some(false),
            exports: 1,
            imports: vec![ElfImport {
                name: t("connect"),
                version: None,
                weak: false,
            }],
            data: vec![],
            returns: vec![],
        }),
        go: None,
        gaps: vec![],
    });
    s.hints.push(FeatureHint {
        subject: slice.clone(),
        feature: id("posix.network"),
        signal: Signal::Import,
        value: t("connect"),
        at: Loc::Symbol(t("connect")),
    });
    s.code.push(CodeFacts {
        slice,
        functions: vec![Function {
            id: id("fn:0x40"),
            entry: 0x40,
            end: 0x56,
            bounds: BoundsSource::EhFrameFde,
            names: vec![t("kernel")],
        }],
        call_sites: vec![call(
            "cs:0x4d",
            "fn:0x40",
            0x4d,
            CallTarget::Import {
                macho_import: None,
                symbol: t("connect"),
                via: ImportVia::Reloc,
            },
            [Reg::Rdi, Reg::Rsi, Reg::Rdx]
                .into_iter()
                .map(|reg| ArgValue::ConstInt { reg, value: 0 })
                .collect(),
        )],
        predicate_checks: vec![],
        close_checks: vec![],
        guard_regions: vec![],
        param_mappings: vec![],
    });
    s.coverage.extend([
        coverage(
            BINARY_CONTAINER,
            Ref::Instance(id(KERNEL_INPUT)),
            CoverageState::Complete,
        ),
        Coverage {
            check: id(BINARY_CODE),
            scope: Ref::Instance(id(KERNEL_INPUT)),
            state: CoverageState::Complete,
            budget: Some(BudgetUse {
                budget: BINARY_CODE_BYTES.to_string(),
                used: 78,
                limit: 256 << 20,
            }),
        },
        coverage(
            BINARY_IDENTITY,
            Ref::Instance(id(KERNEL_INPUT)),
            CoverageState::Complete,
        ),
    ]);
    s
}

/// The reason example 18's policy gives for denying `posix.network` (#51).
pub const NO_CONNECTIONS: &str = "The runtime must not open connections";

/// Example 18 (#51): example 16's object with a second import, `execve` (a
/// `posix.process_spawn` hint), that its code does not call directly, evaluated under a policy
/// that denies `posix.network` and `posix.process_spawn` (`fail`). The call of `connect` is a
/// policy violation citing its call site; `execve` is an open question counted as a gap, since
/// code analysis does not follow a call that is not direct. Synthetic: the fixture imports only
/// `connect`. Its policy is its own (`deny-capabilities`), not the built-in one, which denies
/// nothing. FAIL + INCOMPLETE.
pub fn capability_policy() -> Session {
    let mut s = binary_code();
    for k in &mut s.knowledge {
        if k.kind == KnowledgeKind::Policy {
            k.id = "deny-capabilities".to_string();
            k.sha256 = id(&hex(0xa4));
        }
    }
    let slice = s.binaries[0].slice.clone();
    if let ContainerFacts::Elf(elf) = &mut s.binaries[0].container {
        elf.imports.push(ElfImport {
            name: t("execve"),
            version: None,
            weak: false,
        });
    }
    s.hints.push(FeatureHint {
        subject: slice.clone(),
        feature: id("posix.process_spawn"),
        signal: Signal::Import,
        value: t("execve"),
        at: Loc::Symbol(t("execve")),
    });
    let network: PolicyRuleRef = id("policy:capabilities.deny.posix.network");
    s.policy_violations.push(PolicyViolation {
        policy_rule: network.clone(),
        subject: Ref::Slice(slice.clone()),
        evidence: vec![EvidenceRef::Code {
            slice: slice.clone(),
            loc: loc_cs("cs:0x4d"),
        }],
        decision: PolicyDecision {
            action: Action::Fail,
            source: network,
            reason: Some(NO_CONNECTIONS.into()),
            expires: None,
        },
    });
    let question: OpenQuestionId = id(&format!("capability:posix.process_spawn@{slice}"));
    s.open_questions.push(OpenQuestion {
        id: question.clone(),
        rule: id(CAPABILITY_RULE),
        subject: Ref::Slice(slice.clone()),
        conditions: vec![Condition {
            id: id("calls:posix.process_spawn"),
            state: CondState::Unknown {
                reason: UnknownReason::NotModeled {
                    what: "calls that are not direct (through a function pointer, or from data)"
                        .into(),
                },
                evidence: None,
            },
            unresolved: vec![],
        }],
        evidence: vec![EvidenceRef::Code {
            slice,
            loc: Loc::Symbol(t("execve")),
        }],
        decision: OpenQuestionDecision {
            treatment: OqTreatment::CountAsGap,
            source: id("policy:open_questions.default"),
            reason: None,
        },
    });
    s.outcome.verdict = Verdict::Fail;
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: vec![],
        gaps: vec![question],
    };
    s
}

/// The unit of example 19 (PR-4d-1).
pub const UNIT_PATH: &str = "/etc/systemd/system/ollama.service";

/// Example 19: The installation a service unit names (PR-4d-1). `--service-unit
/// /etc/systemd/system/ollama.service`: its `ExecStart=` at line 6 names `/usr/local/bin/ollama`,
/// so `/usr/local` is inspected as with `--install-dir /usr/local`, and `bin/ollama` records that
/// the unit named it. Discovery is complete: PASS + COMPLETE.
pub fn service_unit() -> Session {
    let mut s = base(&["artifacts.discovery"]);
    s.request.audit = ids(&["runtime_artifacts"]);
    s.request.roots.push(ScanRoot {
        id: id(SERVICE_UNIT_ROOT),
        path: t(UNIT_PATH),
    });
    s.request
        .budgets
        .insert("service_unit_bytes".to_string(), 1 << 20);
    let unit_artifact: ArtifactId = id(&format!("sha256:{}", hex(0x19)));
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: unit_artifact.clone(),
        size: 312,
        format: Format::Other,
        slices: vec![],
    });
    let unit: InstanceId = id("inst:service-unit/ollama.service");
    let mut placed = instance(&unit, SERVICE_UNIT_ROOT, UNIT_PATH, &unit_artifact, 1019);
    placed.discovered_by = vec![DiscoverySource::Argument];
    placed.stat.size = 312;
    s.instances.push(placed);
    let exe_artifact: ArtifactId = id(&format!("sha256:{}", hex(0x1a)));
    s.artifacts.push(Artifact {
        code_slice_inventory: None,
        id: exe_artifact.clone(),
        size: 1_048_576,
        format: Format::Elf {
            kind: ElfType::Exec,
        },
        slices: vec![Slice {
            id: SliceId::from_parts(&exe_artifact, Arch::X86_64, 0),
            arch: Arch::X86_64,
            offset: 0,
            size: 1_048_576,
            sha256: id(&hex(0x1a)),
        }],
    });
    let mut exe = instance(
        &id("inst:install/bin/ollama"),
        INSTALL_ROOT,
        "/usr/local/bin/ollama",
        &exe_artifact,
        1020,
    );
    exe.stat.mode = 0o100755;
    exe.discovered_by.push(DiscoverySource::ServiceUnit {
        config: ConfigRef {
            file: unit,
            key: t("ExecStart"),
            line: 6,
        },
    });
    s.instances.push(exe);
    s.coverage.push(Coverage {
        check: id("artifacts.discovery"),
        scope: Ref::Root(id(INSTALL_ROOT)),
        state: CoverageState::Complete,
        budget: None,
    });
    s
}

/// Example 20 (PR-4d-2): observe mode with an installation. `ollama serve` and its runner (a
/// descendant, with no role) run files the walk read. Each executable is linked by dev:ino, and
/// its instance records `ProcessExe`. The runner's mappings name a backend and the model blob
/// (linked), and libc (outside the walks, unlinked).
pub fn observed_processes() -> Session {
    let mut s = base(&["artifacts.discovery", "processes.observed"]);
    s.request.mode = Mode::Observe;
    s.request.audit = ids(&["runtime_artifacts", "runtime_processes"]);
    // The model blob a runner maps is in the store.
    s.request.roots.push(ScanRoot {
        id: id("models"),
        path: t(MODELS_DIR),
    });
    s.request.budgets.extend([
        ("processes_listed".to_string(), 32_768),
        ("fds_per_process".to_string(), 65_536),
        ("tcp_table_bytes".to_string(), 16 << 20),
        ("proc_maps_bytes".to_string(), 16 << 20),
        ("proc_maps_total_bytes".to_string(), 256 << 20),
        ("proc_maps_entries".to_string(), 65_536),
    ]);
    let boot = "00000000-0000-4000-8000-000000000000".to_string();
    let serve = ProcessRef {
        pid: 4242,
        start_ticks: 1000,
        boot_id: boot.clone(),
    };
    let runner = ProcessRef {
        pid: 4300,
        start_ticks: 1200,
        boot_id: boot,
    };
    let elf = |s: &mut Session, byte: u8, kind: ElfType| -> ArtifactId {
        let artifact: ArtifactId = id(&format!("sha256:{}", hex(byte)));
        s.artifacts.push(Artifact {
            code_slice_inventory: None,
            id: artifact.clone(),
            size: 1_048_576,
            format: Format::Elf { kind },
            slices: vec![Slice {
                id: SliceId::from_parts(&artifact, Arch::X86_64, 0),
                arch: Arch::X86_64,
                offset: 0,
                size: 1_048_576,
                sha256: id(&hex(byte)),
            }],
        });
        artifact
    };
    let placed = |s: &mut Session,
                  inst: &str,
                  path: &str,
                  byte: u8,
                  kind: ElfType,
                  ino: u64,
                  by: &[&ProcessRef]| {
        let artifact = elf(s, byte, kind);
        let mut i = instance(&id(inst), INSTALL_ROOT, path, &artifact, ino);
        i.stat.mode = 0o100755;
        for p in by {
            i.discovered_by.push(DiscoverySource::ProcessExe {
                process: (*p).clone(),
            });
        }
        s.instances.push(i);
        id::<InstanceId>(inst)
    };
    let exe = placed(
        &mut s,
        "inst:install/bin/ollama",
        "/usr/local/bin/ollama",
        0x20,
        ElfType::Exec,
        1020,
        &[&serve],
    );
    let server = placed(
        &mut s,
        "inst:install/lib/ollama/llama-server",
        "/usr/local/lib/ollama/llama-server",
        0x21,
        ElfType::Exec,
        1021,
        &[&runner],
    );
    let backend = placed(
        &mut s,
        "inst:install/lib/ollama/libggml-cpu-haswell.so",
        "/usr/local/lib/ollama/libggml-cpu-haswell.so",
        0x22,
        ElfType::Dyn,
        1022,
        &[],
    );
    let (_, blob, _) = add_blob(&mut s, 0x2a, 1030);
    let observed = || Tri::Yes {
        why: (),
        basis: Basis::Observed {
            source: ObsSource::Proc,
        },
        unresolved: vec![],
    };
    let mapping =
        |p: &ProcessRef, ino: u64, path: &str, instance: Option<&InstanceId>| MappingObs {
            process: p.clone(),
            at: ts("2026-10-07T07:00:01Z"),
            dev: 2049,
            ino,
            path_text: t(path),
            deleted: false,
            instance: instance.cloned(),
            same_mount_ns: observed(),
        };
    let libc = "/usr/lib/x86_64-linux-gnu/libc.so.6";
    let blob_path = format!("{MODELS_DIR}/blobs/sha256-{}", hex(0x2a));
    s.processes.push(ProcessObs {
        mnt_ns: None,
        process: serve.clone(),
        at: ts("2026-10-07T07:00:01Z"),
        roles: ids(&["ollama serve"]),
        exe: ProcessExe::Instance {
            instance: exe.clone(),
        },
        mappings: vec![
            mapping(&serve, 1020, "/usr/local/bin/ollama", Some(&exe)),
            mapping(&serve, 5001, libc, None),
        ],
        maps_read: MapsRead::Whole,
        name: Some(t("ollama")),
        argv: Some(vec![t("/usr/local/bin/ollama"), t("serve")]),
        net_ns: NsInode::Inode(4026531840),
        fd_table: Observability::Observed,
    });
    s.processes.push(ProcessObs {
        mnt_ns: None,
        process: runner.clone(),
        at: ts("2026-10-07T07:00:01Z"),
        roles: vec![],
        exe: ProcessExe::Instance {
            instance: server.clone(),
        },
        mappings: vec![
            mapping(
                &runner,
                1021,
                "/usr/local/lib/ollama/llama-server",
                Some(&server),
            ),
            mapping(
                &runner,
                1022,
                "/usr/local/lib/ollama/libggml-cpu-haswell.so",
                Some(&backend),
            ),
            mapping(&runner, 1030, &blob_path, Some(&blob)),
            mapping(&runner, 5001, libc, None),
        ],
        maps_read: MapsRead::Whole,
        name: Some(t("llama-server")),
        argv: None,
        net_ns: NsInode::Inode(4026531840),
        fd_table: Observability::Observed,
    });
    s.coverage.push(coverage(
        "artifacts.discovery",
        Ref::Root(id(INSTALL_ROOT)),
        CoverageState::Complete,
    ));
    for scope in [Ref::Audit, Ref::Process(serve), Ref::Process(runner)] {
        s.coverage.push(coverage(
            "processes.observed",
            scope,
            CoverageState::Complete,
        ));
    }
    s
}

/// Synthetic observed normal-directory evidence for the new dependency fixtures only.
/// Keep old example builders byte-for-byte compatible by enriching the returned session.
pub fn with_install_path_proofs(mut s: Session) -> Session {
    let root = s
        .request
        .roots
        .iter()
        .find(|root| root.id.as_str() == INSTALL_ROOT)
        .unwrap();
    assert_eq!(root.path.as_bytes(), b"/usr/local");
    for file in s
        .instances
        .iter_mut()
        .filter(|file| file.root.as_str() == INSTALL_ROOT)
    {
        assert!(file.link_chain.is_empty());
        assert_eq!(file.resolved, None);
        assert_eq!(file.stability, Stability::NoChangeDetected);
        let parents: &[(&str, u64)] = match file.path.as_bytes() {
            b"/usr/local/bin/ollama" => &[("bin", 52)],
            b"/usr/local/lib/ollama/llama-server"
            | b"/usr/local/lib/ollama/libggml-cpu-haswell.so" => &[("lib", 50), ("ollama", 51)],
            path => panic!("add explicit synthetic directory evidence for {path:?}"),
        };
        let proof = RecordedPathProof {
            root_dev: 2049,
            root_ino: 49,
            parents: parents
                .iter()
                .map(|(name, ino)| RecordedDirectory {
                    name: t(name),
                    dev: 2049,
                    ino: *ino,
                })
                .collect(),
        };
        assert!(dependency_path::valid_proof(root, file, &proof));
        file.path_proof = Some(proof);
    }
    s
}

pub const EXAMPLE_VALUE_ENV: [&str; 9] = [
    "GGML_BACKEND_PATH",
    "GGML_BACKEND_DIR",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "OLLAMA_HOST",
    "OLLAMA_MODELS",
    "OLLAMA_LIBRARY_PATH",
    "CUDA_VISIBLE_DEVICES",
    "HIP_VISIBLE_DEVICES",
];

pub fn example_observed_role(process: &ProcessRef, roles: &[ProcessRole]) -> ProcessRole {
    if let [role] = roles {
        return role.clone();
    }
    let bytes = serde_json::to_vec(process).unwrap();
    id(&format!("observed:{}", sha256_hex(bytes)))
}
fn example_value_id(role: &ProcessRole, key: &ValueKey, origin: &ValueOrigin) -> ValueId {
    // Exact tuple order shared with the engine helper: origin, key, role.
    let bytes = serde_json::to_vec(&(origin, key, role)).unwrap();
    id(&format!("value:{}", sha256_hex(bytes)))
}
fn example_value(
    role: &ProcessRole,
    key: ValueKey,
    value: TriValue,
    origin: ValueOrigin,
) -> ProcessValue {
    ProcessValue {
        id: example_value_id(role, &key, &origin),
        process_role: role.clone(),
        key,
        value,
        origin,
        applies_to: vec![],
    }
}

/// Example 21 (PR-4d-3): supplied-unit settings, qualified process reads, and contextual
/// dependency possibilities. Synthetic specification facts, never a live-system measurement.
pub fn dependencies_and_values() -> Session {
    let mut s = with_install_path_proofs(observed_processes());
    s.request.observe_env = true;
    s.observation.mnt_ns = Some(42);
    for process in &mut s.processes {
        process.mnt_ns = Some(NsInode::Inode(42));
    }
    s.request.required_checks.extend(ids::<CheckId>(&[
        ARTIFACTS_DEPENDENCIES,
        VALUES_CONFIGURED,
        VALUES_OBSERVED,
    ]));
    s.request.budgets.extend([
        ("service_unit_bytes".into(), 1 << 20),
        ("service_unit_values".into(), 16_384),
        ("proc_status_bytes".into(), 65_536),
        ("proc_environ_bytes".into(), 1_048_576),
        ("proc_environ_total_bytes".into(), 33_554_432),
        ("process_values".into(), 65_536),
        ("dependency_contexts".into(), 8_192),
        ("dependency_candidates".into(), 65_536),
        ("dependency_search_paths".into(), 65_536),
    ]);
    // Copy only the unit endpoint and root. observed_processes already owns the installation
    // executable and mappings. Copying service_unit's install artifact would duplicate IDs.
    let unit = service_unit();
    let unit_instance = unit
        .instances
        .iter()
        .find(|i| i.root.as_str() == SERVICE_UNIT_ROOT)
        .unwrap()
        .clone();
    let InstanceContent::Read {
        artifact: unit_artifact,
    } = &unit_instance.content
    else {
        panic!()
    };
    s.artifacts.push(
        unit.artifacts
            .iter()
            .find(|a| a.id == *unit_artifact)
            .unwrap()
            .clone(),
    );
    s.request.roots.push(
        unit.request
            .roots
            .iter()
            .find(|r| r.id.as_str() == SERVICE_UNIT_ROOT)
            .unwrap()
            .clone(),
    );
    s.instances.push(unit_instance.clone());
    let source = unit
        .instances
        .iter()
        .find(|i| i.id.as_str() == "inst:install/bin/ollama")
        .unwrap()
        .discovered_by
        .iter()
        .find(|d| matches!(d, DiscoverySource::ServiceUnit { .. }))
        .unwrap()
        .clone();
    s.instances
        .iter_mut()
        .find(|i| i.id.as_str() == "inst:install/bin/ollama")
        .unwrap()
        .discovered_by
        .push(source);
    // with_install_path_proofs records the shared /usr/local root and each normal parent.
    // $ORIGIN and cwd-relative lookup consume that explicit evidence. Directory names are
    // not inferred merely from leaf paths, and no /usr ancestor facts are invented.
    let configured_role: ProcessRole = id(RUNTIME_ROLE);
    let configured = example_value(
        &configured_role,
        ValueKey::User,
        TriValue::Known(t("ollama")),
        ValueOrigin::Configured {
            file: ConfigRef {
                file: unit_instance.id.clone(),
                key: t("User"),
                line: 7,
            },
            directive: t("User"),
        },
    );
    let configured_id = configured.id.clone();
    s.values.push(configured);
    let mut prediction_keys = vec![ValueKey::User, ValueKey::Group, ValueKey::Cwd];
    prediction_keys.extend(EXAMPLE_VALUE_ENV.iter().map(|name| ValueKey::Env(t(name))));
    for key in prediction_keys {
        let name = match &key {
            ValueKey::User => "systemd.User",
            ValueKey::Group => "systemd.Group",
            ValueKey::Cwd => "systemd.WorkingDirectory",
            ValueKey::Env(_) => "systemd.Environment",
        };
        let from = if key == ValueKey::User {
            vec![configured_id.clone()]
        } else {
            vec![]
        };
        s.values.push(example_value(
            &configured_role,
            key,
            TriValue::Unknown {
                reason: UnknownReason::NotModeled {
                    what: "effective unit selection and drop-ins unexamined; supplied unit only"
                        .into(),
                },
            },
            ValueOrigin::PredictedLaunch {
                rules: vec![name.into()],
                from,
            },
        ));
    }
    let processes = s.processes.clone();
    for process in &processes {
        let role = example_observed_role(&process.process, &process.roles);
        let origin = |read| ValueOrigin::ObservedProcess {
            process: process.process.clone(),
            source: ObsSource::Proc,
            read: Some(read),
        };
        let cwd = if process.process.pid == 4300 {
            "/usr/local/lib/ollama"
        } else {
            "/usr/local"
        };
        for (key, text, read) in [
            (ValueKey::Cwd, cwd, ProcessValueRead::Cwd),
            (ValueKey::User, "1000", ProcessValueRead::EffectiveUid),
            (ValueKey::Group, "1000", ProcessValueRead::EffectiveGid),
        ] {
            s.values.push(example_value(
                &role,
                key,
                TriValue::Known(t(text)),
                origin(read),
            ));
        }
        for name in EXAMPLE_VALUE_ENV {
            let state = match (process.process.pid, name) {
                (4300, "LD_LIBRARY_PATH" | "GGML_BACKEND_PATH") => {
                    TriValue::Known(t("/usr/local/lib/ollama"))
                }
                (4300, "CUDA_VISIBLE_DEVICES") => TriValue::Known(t("")),
                (4242, "OLLAMA_HOST") => TriValue::Known(t("http://127.0.0.1:11434")),
                (4242, "OLLAMA_MODELS") => TriValue::Known(t(MODELS_DIR)),
                _ => TriValue::Absent,
            };
            s.values.push(example_value(
                &role,
                ValueKey::Env(t(name)),
                state,
                origin(ProcessValueRead::InitialEnvironment),
            ));
        }
    }
    let runner = processes.iter().find(|p| p.process.pid == 4300).unwrap();
    let requester = placed(&s, "inst:install/lib/ollama/llama-server");
    let backend = placed(&s, "inst:install/lib/ollama/libggml-cpu-haswell.so");
    let needed = t("libggml-cpu-haswell.so");
    for artifact in &s.artifacts {
        if !matches!(artifact.format, Format::Elf { .. }) {
            continue;
        }
        let slice = &artifact.slices[0];
        let is_requester = slice.id == requester.slice;
        s.binaries.push(BinaryFacts {
            slice: slice.id.clone(),
            go: None,
            gaps: vec![],
            container: ContainerFacts::Elf(ElfFacts {
                abi: Some(ElfAbi {
                    is_64: true,
                    little_endian: true,
                    machine: 62,
                }),
                interp: None,
                soname: None,
                needed: if is_requester {
                    vec![needed.clone()]
                } else {
                    vec![]
                },
                rpath: vec![],
                runpath: if is_requester {
                    vec![t("$ORIGIN")]
                } else {
                    vec![]
                },
                build_id: None,
                comment: vec![],
                stripped: Some(true),
                exports: 0,
                imports: vec![],
                data: vec![],
                returns: vec![],
            }),
        });
    }
    add_capability_table(&mut s);
    s.relations.push(Relation::Declares {
        from: requester.slice.clone(),
        needed: needed.clone(),
        kind: DeclKind::ElfNeeded,
    });
    let ld = s.values.iter().find(|v| matches!(&v.key, ValueKey::Env(n) if n.as_bytes() == b"LD_LIBRARY_PATH")
        && matches!(&v.origin, ValueOrigin::ObservedProcess { process, .. } if *process == runner.process)).unwrap().id.clone();
    for (via, process, inputs) in [
        (SearchRule::Runpath, None, vec![]),
        (SearchRule::Runpath, Some(runner.process.clone()), vec![]),
        (
            SearchRule::LdLibraryPath,
            Some(runner.process.clone()),
            vec![ld],
        ),
    ] {
        let search = match via {
            SearchRule::Runpath => DependencySearch::Runpath {
                entry: 0,
                component: 0,
            },
            SearchRule::LdLibraryPath => DependencySearch::LdLibraryPath {
                value: inputs[0].clone(),
                component: 0,
            },
            _ => unreachable!("example uses RUNPATH or initial environment"),
        };
        s.relations.push(Relation::Candidate {
            from: requester.slice.clone(),
            needed: needed.clone(),
            candidate: backend.inst.clone(),
            via,
            context: Some(DependencyContext {
                search,
                requester: requester.inst.clone(),
                search_dir: t("/usr/local/lib/ollama"),
                process,
                values: inputs,
                loader_chain: vec![requester.inst.clone()],
            }),
        });
    }
    s.coverage.push(coverage(
        VALUES_CONFIGURED,
        Ref::Root(id(SERVICE_UNIT_ROOT)),
        CoverageState::Partial {
            missing: vec![
                "effective unit selection and drop-ins unexamined; supplied unit only".into(),
            ],
        },
    ));
    s.coverage.push(coverage(
        ARTIFACTS_DEPENDENCIES,
        Ref::Root(id(INSTALL_ROOT)),
        CoverageState::Partial {
            missing: vec![
                "ld.so.cache not read".into(),
                "hardware-capability directories not modeled".into(),
                "secure execution not modeled; candidates conditional".into(),
                "common default directories are possibilities, not complete loader configuration"
                    .into(),
                "static placement context has no same-process initial environment".into(),
            ],
        },
    ));
    s.coverage.push(coverage(
        VALUES_OBSERVED,
        Ref::Audit,
        CoverageState::Complete,
    ));
    for process in &processes {
        s.coverage.push(coverage(
            VALUES_OBSERVED,
            Ref::Process(process.process.clone()),
            CoverageState::Complete,
        ));
    }
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: ids(&[ARTIFACTS_DEPENDENCIES, VALUES_CONFIGURED]),
        gaps: vec![],
    };
    s
}

/// M3 ELF presentation example: a proved AArch64 call and an independent partial
/// input. All content identities and placements are synthetic, not measurements.
pub fn aarch64_code() -> Session {
    let mut s = binary_code();
    for k in &mut s.knowledge {
        if k.kind == KnowledgeKind::Policy {
            k.id = "deny-capabilities".into();
            k.sha256 = id(&hex(0xa4));
        }
    }
    let input = id("inst:binary-1/aarch64-call.o");
    s.instances[0].id = input;
    for c in &mut s.coverage {
        c.scope = Ref::Instance(s.instances[0].id.clone());
    }
    s.request.code_analysis = Some(CodeAnalysis::MultiarchV1);
    s.knowledge.push(code_abi::V1.knowledge().unwrap());
    let artifact: ArtifactId = id(&format!("sha256:{}", hex(0x22)));
    let slice = SliceId::from_parts(&artifact, Arch::Aarch64, 0);
    s.artifacts[0].id = artifact.clone();
    s.artifacts[0].slices[0].id = slice.clone();
    s.artifacts[0].slices[0].arch = Arch::Aarch64;
    s.artifacts[0].slices[0].sha256 = id(&hex(0x22));
    s.artifacts[0].code_slice_inventory = Some(CodeSliceInventory::Complete);
    s.instances[0].content = InstanceContent::Read { artifact };
    s.instances[0].path = t("/examples/aarch64-call.o");
    s.request.roots[0].path = s.instances[0].path.clone();
    s.binaries[0].slice = slice.clone();
    if let ContainerFacts::Elf(elf) = &mut s.binaries[0].container {
        elf.abi = Some(ElfAbi {
            is_64: true,
            little_endian: true,
            machine: 183,
        });
        elf.comment.clear();
    }
    s.hints[0].subject = slice.clone();
    s.code[0].slice = slice.clone();
    s.code[0].functions[0].end = 0x58;
    s.code[0].functions[0].names = vec![t("connect_zero<script>\u{1b}")];
    let call = &mut s.code[0].call_sites[0];
    call.id = id("cs:0x4c");
    call.addr = 0x4c;
    call.args = [Reg::X0, Reg::X1, Reg::X2]
        .into_iter()
        .map(|reg| ArgValue::ConstInt { reg, value: 0 })
        .collect();
    call.args_layout = Some(ArgumentLayout::Complete);
    let mut complete = s
        .coverage
        .iter()
        .find(|c| c.check.as_str() == BINARY_CODE)
        .unwrap()
        .clone();
    complete.scope = Ref::Slice(slice.clone());
    s.coverage.push(complete);

    let mut partial_artifact = s.artifacts[0].clone();
    partial_artifact.id = id(&format!("sha256:{}", hex(0x23)));
    let partial_slice = SliceId::from_parts(&partial_artifact.id, Arch::Aarch64, 0);
    partial_artifact.slices[0].id = partial_slice.clone();
    partial_artifact.slices[0].sha256 = id(&hex(0x23));
    let mut partial_instance = s.instances[0].clone();
    partial_instance.id = id("inst:binary-2/aarch64-partial.o");
    partial_instance.stat.ino = 22;
    partial_instance.root = binary_root(2).unwrap();
    partial_instance.path = t("/examples/aarch64-partial.o");
    partial_instance.content = InstanceContent::Read {
        artifact: partial_artifact.id.clone(),
    };
    s.request.roots.push(ScanRoot {
        id: partial_instance.root.clone(),
        path: partial_instance.path.clone(),
    });
    let mut partial_binary = s.binaries[0].clone();
    partial_binary.slice = partial_slice.clone();
    let mut hint = s.hints[0].clone();
    hint.subject = partial_slice.clone();
    s.hints.push(hint);
    for check in [BINARY_CONTAINER, BINARY_IDENTITY] {
        s.coverage.push(coverage(
            check,
            Ref::Instance(partial_instance.id.clone()),
            CoverageState::Complete,
        ));
    }
    let used = BudgetUse {
        budget: BINARY_CODE_BYTES.into(),
        used: 0,
        limit: 256 << 20,
    };
    s.coverage.push(Coverage {
        check: id(BINARY_CODE),
        scope: Ref::Slice(partial_slice.clone()),
        state: CoverageState::Partial {
            missing: vec!["code: no usable FDE bounds".into()],
        },
        budget: Some(used.clone()),
    });
    s.coverage.push(Coverage {
        check: id(BINARY_CODE),
        scope: Ref::Instance(partial_instance.id.clone()),
        state: CoverageState::Partial {
            missing: vec![format!("code: incomplete slice {partial_slice}")],
        },
        budget: Some(used),
    });
    s.artifacts.push(partial_artifact);
    s.instances.push(partial_instance);
    s.binaries.push(partial_binary);
    let rule: PolicyRuleRef = id("policy:capabilities.deny.posix.network");
    s.policy_violations.push(PolicyViolation {
        policy_rule: rule.clone(),
        subject: Ref::Slice(slice.clone()),
        evidence: vec![EvidenceRef::Code {
            slice,
            loc: loc_cs("cs:0x4c"),
        }],
        decision: PolicyDecision {
            action: Action::Fail,
            source: rule,
            reason: Some(NO_CONNECTIONS.into()),
            expires: None,
        },
    });
    let question: OpenQuestionId = id(&format!("capability:posix.network@{partial_slice}"));
    s.open_questions.push(OpenQuestion {
        id: question.clone(),
        rule: id(CAPABILITY_RULE),
        subject: Ref::Slice(partial_slice.clone()),
        conditions: vec![Condition {
            id: id("calls:posix.network"),
            state: CondState::Unknown {
                reason: UnknownReason::CheckIncomplete {
                    check: id(BINARY_CODE),
                },
                evidence: None,
            },
            unresolved: vec![],
        }],
        evidence: vec![EvidenceRef::Code {
            slice: partial_slice,
            loc: Loc::Symbol(t("connect")),
        }],
        decision: OpenQuestionDecision {
            treatment: OqTreatment::CountAsGap,
            source: id("policy:open_questions.default"),
            reason: None,
        },
    });
    s.outcome.verdict = Verdict::Fail;
    s.outcome.completeness = Completeness::Incomplete {
        missing_required: vec![id(BINARY_CODE)],
        gaps: vec![question],
    };
    s
}
