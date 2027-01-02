//! A session as a Markdown report (plan §4.8, §4.10).
//!
//! Every value is shown through [`crate::UntrustedText::markdown_inline`]: input-derived text, IDs, and
//! SIGIL's own labels alike. Nothing in a session can therefore form a heading, link, table cell,
//! code span, or HTML in the report. Tables are GFM, and a cell never contains a line break.

use crate::artifact::{
    DiscoverySource, FileInstance, InstanceContent, MapsRead, NotReadReason, NsInode, ProcessObs,
};
use crate::coverage::{Coverage, CoverageState};
use crate::evidence::{EvidenceRef, Loc, Observability, Ref};
use crate::finding::{CondState, OpenQuestion};
use crate::hint::{FeatureHint, Signal};
use crate::model::{BlobLookup, Model};
use crate::reference::{MemberResult, ARTIFACTS_RELEASE, INSTALL_ROOT};
use crate::session::Session;
use crate::text::UntrustedText;
use crate::{ReleaseBasis, PROCESSES_OBSERVED};

use super::code::{
    capability_cell_for_feature, coverage_line, no_capability_imports_kept, IMPORTS_CUT_SHORT,
    IMPORTS_CUT_SHORT_NOTE, NO_CAPABILITY_IMPORTS,
};
use super::md::{self, esc, joined, licenses, section, table};
use super::{
    action, active_feature, coverage_state, kind, mode, not_observable, open_claim, subject,
    treatment, unavailability, unknown_reason,
};

/// The report: the run, the outcome, findings, open questions, policy violations, the coverage
/// that does not close, the models, the installation's files (with an install root), listeners,
/// and processes observed, and the runtime API when it was probed. The other lists are counted.
/// The same session gives the same bytes.
pub fn render_session(s: &Session) -> String {
    let mut out = String::from("# SIGIL session\n\n");
    run(&mut out, s);
    md::outcome(&mut out, &s.outcome, s.policy_violations.len());
    findings(&mut out, s);
    open_questions(&mut out, s);
    policy_violations(&mut out, s);
    coverage(&mut out, s);
    binary_inspection(&mut out, s);
    models(&mut out, s);
    runtime_artifacts(&mut out, s);
    super::deps_values::dependencies(&mut out, s);
    super::deps_values::values(&mut out, s);
    md::listeners(&mut out, &s.listeners);
    processes(&mut out, s);
    md::probes(&mut out, &s.probes);
    others(&mut out, s);
    out
}

fn run(out: &mut String, s: &Session) {
    let r = &s.request;
    let mut rows = vec![
        vec![
            esc("Tool"),
            esc(&match &s.tool.git_rev {
                Some(rev) => format!("{} {} ({rev})", s.tool.name, s.tool.version),
                None => format!("{} {}", s.tool.name, s.tool.version),
            }),
        ],
        vec![esc("Mode"), esc(mode(r.mode))],
        vec![esc("Audit scope"), esc(&joined(&r.audit))],
        vec![esc("Required checks"), esc(&joined(&r.required_checks))],
    ];
    // Binary roots in argument order (`binary-<n>` by number); others as recorded.
    let mut roots: Vec<&crate::session::ScanRoot> = r.roots.iter().collect();
    roots.sort_by_key(|root| crate::binary_input::binary_root_index(&root.id));
    for root in roots {
        rows.push(vec![
            esc("Root"),
            format!("{} {}", esc(root.id.as_str()), root.path.markdown_inline()),
        ]);
    }
    if let Some(model) = &r.model_filter {
        rows.push(vec![esc("Model filter"), esc(model)]);
    }
    if !r.active.is_empty() {
        let features: Vec<String> = r.active.iter().map(active_feature).collect();
        rows.push(vec![esc("Active"), esc(&features.join(", "))]);
    }
    rows.push(vec![
        esc("Observed"),
        esc(&format!(
            "{} to {}",
            s.observation.started_at.as_str(),
            s.observation.finished_at.as_str()
        )),
    ]);
    if s.observation.ipv6_absent {
        rows.push(vec![
            esc("IPv6"),
            esc("absent from this kernel: net/tcp6 and sys/net/ipv6 do not exist, so exposure.binds rests on net/tcp alone"),
        ]);
    }
    rows.push(vec![
        esc("Policy time"),
        esc(s.outcome.policy_time.as_str()),
    ]);
    table(out, &["Run", ""], rows);
}

fn findings(out: &mut String, s: &Session) {
    section(out, "Findings");
    let rows = s
        .findings
        .iter()
        .map(|f| {
            vec![
                esc(f.id.as_str()),
                esc(f.rule.as_str()),
                esc(kind(f.kind)),
                esc(action(f.decision.action)),
                esc(&subject(&f.subject)),
                esc(&f.summary),
            ]
        })
        .collect();
    table(
        out,
        &["Finding", "Rule", "Kind", "Action", "Subject", "Summary"],
        rows,
    );
}

fn open_questions(out: &mut String, s: &Session) {
    section(out, "Open questions");
    let rows = s
        .open_questions
        .iter()
        .map(|q| {
            vec![
                esc(q.id.as_str()),
                esc(q.rule.as_str()),
                esc(treatment(&q.decision.treatment)),
                esc(&subject(&q.subject)),
                why(q),
            ]
        })
        .collect();
    table(
        out,
        &["Open question", "Rule", "Treatment", "Subject", "Why"],
        rows,
    );
}

/// An open question's first unknown condition and why it is unknown (#51), escaped.
fn why(q: &OpenQuestion) -> String {
    q.conditions
        .iter()
        .find_map(|c| match &c.state {
            CondState::Unknown { reason, .. } => {
                Some(esc(&format!("{}: {}", c.id, unknown_reason(reason))))
            }
            _ => None,
        })
        .unwrap_or_default()
}

fn policy_violations(out: &mut String, s: &Session) {
    section(out, "Policy violations");
    let rows = s
        .policy_violations
        .iter()
        .map(|v| {
            vec![
                esc(v.policy_rule.as_str()),
                esc(action(v.decision.action)),
                esc(&subject(&v.subject)),
                evidence_cell(&v.evidence),
            ]
        })
        .collect();
    table(out, &["Policy rule", "Action", "Subject", "Evidence"], rows);
}

/// How many evidence references a cell shows before `… and N more` (#51).
const EVIDENCE_SHOWN: usize = 3;

/// The first [`EVIDENCE_SHOWN`] evidence references in short form, then how many more (#51),
/// escaped: a call site or function by its ID, an import by its name, a record by its ID.
fn evidence_cell(evidence: &[EvidenceRef]) -> String {
    let mut shown: Vec<String> = evidence
        .iter()
        .take(EVIDENCE_SHOWN)
        .map(|e| match e {
            EvidenceRef::Code { loc, slice } => match loc {
                Loc::CallSite(id) => esc(id.as_str()),
                Loc::Function(id) => esc(id.as_str()),
                Loc::Symbol(name) => name.markdown_inline(),
                Loc::VAddr(addr) => esc(&format!("{addr:#x} in {slice}")),
                Loc::FileOffset(offset) => esc(&format!("offset {offset:#x} in {slice}")),
                Loc::Section { name, offset } => format!(
                    "{} {}",
                    name.markdown_inline(),
                    esc(&format!("+{offset:#x} in {slice}"))
                ),
            },
            EvidenceRef::Artifact { artifact } => esc(artifact.as_str()),
            EvidenceRef::Instance { instance } => esc(instance.as_str()),
            EvidenceRef::Config(c) => esc(&format!("{}:{}", c.file, c.line)),
            EvidenceRef::Process { process } => esc(&format!(
                "process {} (start {})",
                process.pid, process.start_ticks
            )),
            EvidenceRef::Value { value } => esc(value.as_str()),
            EvidenceRef::Access { access } => esc(access.as_str()),
            EvidenceRef::ProfileRule(r) => esc(&format!("{} of {}", r.rule, r.profile)),
            EvidenceRef::Model { model } => esc(model.as_str()),
            EvidenceRef::Listener { listener } => esc(listener.as_str()),
            EvidenceRef::Probe { probe } => esc(probe.as_str()),
        })
        .collect();
    let more = evidence.len().saturating_sub(EVIDENCE_SHOWN);
    if more > 0 {
        shown.push(esc(&format!("… and {more} more")));
    }
    shown.join(", ")
}

fn coverage(out: &mut String, s: &Session) {
    section(out, "Coverage");
    let open: Vec<_> = s.coverage.iter().filter(|c| !c.state.can_close()).collect();
    out.push_str(&esc(&format!(
        "Entries: {}. Not closing their check: {}.",
        s.coverage.len(),
        open.len()
    )));
    out.push_str("\n\n");
    if open.is_empty() {
        return;
    }
    let rows = open
        .iter()
        .map(|c| {
            vec![
                esc(c.check.as_str()),
                esc(&subject(&c.scope)),
                coverage_state(&c.state).markdown(),
            ]
        })
        .collect();
    table(out, &["Check", "Scope", "State"], rows);
}

/// What a binary inspection's report says it is not, without code analysis (spec §6.1).
pub const BINARY_CAVEAT: &str = "Container facts only. For an executable or a shared object, imports are the names it asks its loader for; for a relocatable object (.o), they are the symbols left for the linker. Neither shows that the code calls them, and no code was analyzed.";

/// [`BINARY_CAVEAT`] of an inspection with code analysis (PR-5a-2 spec §3.1, plan P-f): it names
/// the direct call sites, which the report shows before its caveats, and says that an import
/// alone does not show a call.
pub const BINARY_CAVEAT_CODE: &str = "Container facts and direct call sites. For an executable or a shared object, imports are the names it asks its loader for; for a relocatable object (.o), they are the symbols left for the linker. An import alone does not show that the code calls it; the call sites above are the direct calls found in the code.";

/// What an ELF content without a signature hint gets instead of its Signatures table (PR-4c-2a).
pub const NO_SIGNATURES: &str = "No signature found.";

/// What an ELF content gets instead when its first input's `binary.identity` is `OutOfScope`: an
/// NVIDIA library, never scanned (ADR-010; PR-4c-2a).
pub const NOT_SCANNED: &str = "Not scanned: identified by name and hash only (ADR-010).";

/// What an ELF content gets instead when its first input has no `binary.identity` entry: a
/// session written before PR-4c-2a, whose files were never scanned.
pub const NO_IDENTITY_ENTRY: &str = "Not scanned: this session has no binary.identity entry.";

/// The scope of code analysis (PR-5a spec §6.1), after [`BINARY_CAVEAT_CODE`].
pub const CODE_CAVEAT: &str = "Direct call sites only. A call through a function pointer, a function linked statically into the file, and a raw system call are not found, and references from data are not followed. Only executable sections and the ranges of FDEs in .eh_frame are searched, and only code with an FDE is analyzed. In a relocatable object (.o), addresses are file offsets.";

/// The inputs of a binary inspection (PR-4b-2a spec §6.1): an overview in argument order, then
/// each content's container facts, signatures (PR-4c-2a), and capabilities once, in the order of
/// its first input. The overview's Signature scan column is each input's `binary.identity`
/// (PR-4c-2a); the Identity row of a content's facts is its component claims' status (PR-4c-1).
/// With code analysis (PR-5a-2), the overview has a Code column, and the caveats name the call
/// sites.
fn binary_inspection(out: &mut String, s: &Session) {
    use super::{artifact_type, binary_inputs};
    let inputs = binary_inputs(s);
    if inputs.is_empty() {
        return;
    }
    let code = s.request.code;
    section(out, "Binaries");
    let path_of = |b: &super::BinaryInput<'_>| {
        b.instance
            .map_or_else(|| b.root.path.clone(), |i| i.path.clone())
    };
    let rows = inputs
        .iter()
        .map(|b| {
            let sha = match (b.artifact, b.instance) {
                (Some(a), _) => esc(a.id.as_str().trim_start_matches("sha256:")),
                (None, Some(i)) => match &i.content {
                    InstanceContent::NotRead { why } => esc(&format!("not read: {why:?}")),
                    InstanceContent::Read { .. } => esc("-"),
                },
                (None, None) => esc("-"),
            };
            let size = b
                .artifact
                .map(|a| a.size)
                .or(b.instance.map(|i| i.stat.size))
                .map_or_else(|| "-".to_string(), |n| n.to_string());
            let mut row = vec![
                path_of(b).markdown_inline(),
                sha,
                esc(&size),
                esc(&artifact_type(b.artifact)),
                b.coverage.map_or_else(
                    || esc("no coverage entry"),
                    |c| coverage_state(&c.state).markdown(),
                ),
                b.identity.map_or_else(
                    || esc("no coverage entry"),
                    |c| coverage_state(&c.state).markdown(),
                ),
            ];
            if code {
                row.push(b.code.map_or_else(
                    || esc("no coverage entry"),
                    |c| coverage_state(&c.state).markdown(),
                ));
            }
            row
        })
        .collect();
    let mut header = vec![
        "Path",
        "SHA-256",
        "Size",
        "Type",
        "Container facts",
        "Signature scan",
    ];
    if code {
        header.push("Code");
    }
    table(out, &header, rows);
    let mut shown: Vec<&crate::id::ArtifactId> = vec![];
    for b in &inputs {
        let Some(a) = b.artifact else { continue };
        if shown.contains(&&a.id) {
            continue;
        }
        shown.push(&a.id);
        let path = path_of(b);
        for slice in &a.slices {
            if let Some(facts) = s.binaries.iter().find(|f| f.slice == slice.id) {
                binary_facts(out, s, &path, a, facts);
                signatures(out, s, &path, facts, b.identity);
                capabilities(out, s, &path, facts, b.code);
            }
        }
    }
    let caveats: &[&str] = if code {
        &[BINARY_CAVEAT_CODE, CODE_CAVEAT]
    } else {
        &[BINARY_CAVEAT]
    };
    for caveat in caveats {
        out.push_str(&esc(caveat));
        out.push_str("\n\n");
    }
}

/// One record's facts: a table that ends with the slice's identity rows, then its imports.
fn binary_facts(
    out: &mut String,
    s: &Session,
    path: &UntrustedText,
    a: &crate::artifact::Artifact,
    b: &crate::binary::BinaryFacts,
) {
    use crate::binary::{DataValue, MachOLibrary};
    if let crate::binary::ContainerFacts::MachO(macho) = &b.container {
        let opt = |value: &Option<UntrustedText>| {
            value
                .as_ref()
                .map_or_else(|| esc("-"), UntrustedText::markdown_inline)
        };
        let list = |values: &[UntrustedText]| {
            if values.is_empty() {
                esc("-")
            } else {
                values
                    .iter()
                    .map(UntrustedText::markdown_inline)
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        out.push_str(&format!(
            "{} {}{}\n\n",
            esc("Facts of"),
            path.markdown_inline(),
            esc(":")
        ));
        let mut rows = vec![
            vec![
                esc("Container"),
                esc(if macho.is_64 {
                    "Mach-O 64-bit"
                } else {
                    "Mach-O 32-bit"
                }),
            ],
            vec![esc("CPU type"), esc(&macho.cpu_type.to_string())],
            vec![esc("CPU subtype"), esc(&macho.cpu_subtype.to_string())],
            vec![esc("File type"), esc(&macho.file_type.to_string())],
            vec![esc("Flags"), esc(&format!("0x{:08x}", macho.flags))],
            vec![esc("UUID"), esc(macho.uuid.as_deref().unwrap_or("-"))],
            vec![esc("Dylib ID"), opt(&macho.id_dylib)],
            vec![esc("Loaded dylibs"), list(&macho.load_dylibs)],
            vec![esc("RPATH"), list(&macho.rpaths)],
            vec![esc("Dynamic linker"), opt(&macho.dylinker)],
        ];
        if let Some(slice) = a.slices.iter().find(|slice| slice.id == b.slice) {
            rows.extend([
                vec![esc("Architecture"), esc(slice.arch.name())],
                vec![esc("Slice offset"), esc(&slice.offset.to_string())],
                vec![esc("Slice size"), esc(&slice.size.to_string())],
                vec![esc("Slice SHA-256"), esc(slice.sha256.as_str())],
            ]);
        }
        if let Some(cpu_type) = macho.fat_cpu_type {
            rows.push(vec![esc("Fat CPU type"), esc(&cpu_type.to_string())]);
        }
        if let Some(cpu_subtype) = macho.fat_cpu_subtype {
            rows.push(vec![esc("Fat CPU subtype"), esc(&cpu_subtype.to_string())]);
        }
        if let Some(alignment) = macho.fat_alignment {
            rows.push(vec![esc("Fat alignment"), esc(&alignment.to_string())]);
        }
        // PR-4c-3b: facts without imports (a session written before, or nothing bound) and with
        // no cut show neither the row nor the list.
        let object = macho.file_type == crate::binary::MH_OBJECT;
        let label = if object {
            "Undefined symbols (link time)"
        } else {
            "Imports (dyld)"
        };
        if macho_imports_shown(macho, b) {
            rows.push(vec![esc(label), esc(&macho.imports.len().to_string())]);
        }
        rows.extend(identity_rows(s, &b.slice));
        table(out, &["Fact", "Value"], rows);
        if !macho.imports.is_empty() {
            out.push_str(&format!(
                "{} {}{}\n\n",
                esc(&format!("{label} of")),
                path.markdown_inline(),
                esc(&format!(" ({}):", macho.imports.len()))
            ));
            let names: Vec<String> = macho
                .imports
                .iter()
                .map(|i| {
                    let mut n = i.name.markdown_inline();
                    let library = match &i.library {
                        MachOLibrary::Dylib {
                            name: Some(name), ..
                        } => Some(name.markdown_inline()),
                        MachOLibrary::Dylib {
                            ordinal,
                            name: None,
                        } => Some(esc(&format!("ordinal {ordinal}"))),
                        MachOLibrary::SelfImage => Some(esc("self")),
                        MachOLibrary::MainExecutable => Some(esc("main executable")),
                        MachOLibrary::FlatLookup => Some(esc("flat lookup")),
                        MachOLibrary::WeakLookup => Some(esc("weak lookup")),
                        MachOLibrary::Unbound => None,
                    };
                    if let Some(library) = library {
                        n.push_str(&esc(" ("));
                        n.push_str(&library);
                        n.push_str(&esc(")"));
                    }
                    if i.weak {
                        n.push_str(&esc(" (weak)"));
                    }
                    n
                })
                .collect();
            out.push_str(&names.join(", "));
            out.push_str("\n\n");
        }
        return;
    }
    let crate::binary::ContainerFacts::Elf(elf) = &b.container else {
        return;
    };
    let opt = |t: &Option<UntrustedText>| {
        t.as_ref()
            .map_or_else(|| esc("-"), UntrustedText::markdown_inline)
    };
    let list = |v: &[UntrustedText]| {
        if v.is_empty() {
            esc("-")
        } else {
            v.iter()
                .map(UntrustedText::markdown_inline)
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let relocatable = matches!(
        a.format,
        crate::artifact::Format::Elf {
            kind: crate::artifact::ElfType::Rel
        }
    );
    let label = if relocatable {
        "Undefined symbols (link time)"
    } else {
        "Imports (dynamic)"
    };
    out.push_str(&format!(
        "{} {}{}\n\n",
        esc("Facts of"),
        path.markdown_inline(),
        esc(":")
    ));
    let data = if elf.data.is_empty() {
        esc("-")
    } else {
        elf.data
            .iter()
            .map(|d| {
                let value = match &d.value {
                    DataValue::Text(t) => t.markdown_inline(),
                    DataValue::Int(n) => esc(&n.to_string()),
                    DataValue::Unknown { .. } => esc("?"),
                };
                format!("{}{}{value}", esc(&d.symbol), esc("="))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut rows = vec![
        vec![esc("Interpreter"), opt(&elf.interp)],
        vec![esc("SONAME"), opt(&elf.soname)],
        vec![esc("NEEDED"), list(&elf.needed)],
        vec![esc("RPATH"), list(&elf.rpath)],
        vec![esc("RUNPATH"), list(&elf.runpath)],
        vec![esc("Build-id"), esc(elf.build_id.as_deref().unwrap_or("-"))],
        vec![esc("Comment"), list(&elf.comment)],
        vec![
            esc("Stripped"),
            esc(match elf.stripped {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            }),
        ],
        vec![esc("Exports"), esc(&elf.exports.to_string())],
        vec![esc(label), esc(&elf.imports.len().to_string())],
        vec![esc("Data symbols"), data],
    ];
    if let Some(go) = &b.go {
        rows.push(vec![esc("Go version"), go.version.markdown_inline()]);
        rows.push(vec![esc("Go path"), opt(&go.path)]);
        rows.push(vec![
            esc("Go main"),
            go.main.as_ref().map_or_else(
                || esc("-"),
                |m| {
                    format!(
                        "{} {}",
                        m.path.markdown_inline(),
                        m.version.markdown_inline()
                    )
                },
            ),
        ]);
        rows.push(vec![esc("Go deps"), esc(&go.deps.len().to_string())]);
        rows.push(vec![
            esc("Go settings"),
            if go.settings.is_empty() {
                esc("-")
            } else {
                go.settings
                    .iter()
                    .map(|kv| {
                        format!(
                            "{}{}{}",
                            kv.key.markdown_inline(),
                            esc("="),
                            kv.value.markdown_inline()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ]);
    }
    rows.extend(identity_rows(s, &b.slice));
    table(out, &["Fact", "Value"], rows);
    if !elf.imports.is_empty() {
        out.push_str(&format!(
            "{} {}{}\n\n",
            esc(&format!("{label} of")),
            path.markdown_inline(),
            esc(&format!(" ({}):", elf.imports.len()))
        ));
        let names: Vec<String> = elf
            .imports
            .iter()
            .map(|i| {
                let mut n = i.name.markdown_inline();
                if let Some(v) = &i.version {
                    n.push_str(&esc("@"));
                    n.push_str(&v.markdown_inline());
                }
                if i.weak {
                    n.push_str(&esc(" (weak)"));
                }
                n
            })
            .collect();
        out.push_str(&names.join(", "));
        out.push_str("\n\n");
    }
}

/// The rows Component, Identity, and Versions of a content's facts table (PR-4c-1 spec §6): the
/// slice's claims, or `-` without one. Each version is `<value> (<source>)`, prefixed with
/// `<component>: ` when the slice has more than one claim.
fn identity_rows(s: &Session, slice: &crate::id::SliceId) -> Vec<Vec<String>> {
    let claims = super::claims_of(s, slice);
    let keys: Vec<String> = claims.iter().map(|c| esc(c.component.as_str())).collect();
    let statuses: Vec<String> = claims
        .iter()
        .map(|c| esc(super::identity_status(c.status)))
        .collect();
    let keyed = claims.len() > 1;
    let versions: Vec<String> = claims
        .iter()
        .flat_map(|c| c.versions.iter().map(move |v| (c, v)))
        .map(|(c, v)| {
            let key = if keyed {
                format!("{}: ", c.component)
            } else {
                String::new()
            };
            let source = format!(" ({})", super::version_source(&v.source));
            format!("{}{}{}", esc(&key), v.value.markdown_inline(), esc(&source))
        })
        .collect();
    let cell = |parts: Vec<String>| {
        if parts.is_empty() {
            esc("-")
        } else {
            parts.join(&esc(", "))
        }
    };
    vec![
        vec![esc("Component"), cell(keys)],
        vec![esc("Identity"), cell(statuses)],
        vec![esc("Versions"), cell(versions)],
    ]
}

/// The signatures of an ELF content (PR-4c-2a spec §6): one row per hint of its slice that is not
/// an import, in (feature, value, kind, where) order, or the line [`NO_SIGNATURES`]. The kind and
/// the where are compared as their cells' text, so the rows do not depend on the session's order,
/// canonical or not. Whether the scan was complete is the input's `binary.identity`, in the
/// overview's Signature scan column. A Mach-O gets nothing: it is not scanned.
///
/// `identity` is the `binary.identity` entry of the content's first input, under which it is
/// shown: when it is `OutOfScope` (an NVIDIA library, ADR-010), the content was not scanned, and
/// the line is [`NOT_SCANNED`] instead; without one (a session written before PR-4c-2a), nothing
/// was scanned, and the line is [`NO_IDENTITY_ENTRY`].
fn signatures(
    out: &mut String,
    s: &Session,
    path: &UntrustedText,
    b: &crate::binary::BinaryFacts,
    identity: Option<&Coverage>,
) {
    if !matches!(b.container, crate::binary::ContainerFacts::Elf(_)) {
        return;
    }
    let mut hints: Vec<(&FeatureHint, &str, String)> = signature_hints(s, &b.slice)
        .map(|h| {
            (
                h,
                super::hint_kind(h.signal),
                super::hint_where(&h.at).markdown(),
            )
        })
        .collect();
    hints.sort_by(|(x, x_kind, x_at), (y, y_kind, y_at)| {
        (hint_key(x), x_kind, x_at).cmp(&(hint_key(y), y_kind, y_at))
    });
    if hints.is_empty() {
        let line = match identity.map(|c| &c.state) {
            None => NO_IDENTITY_ENTRY,
            Some(crate::coverage::CoverageState::OutOfScope { .. }) => NOT_SCANNED,
            Some(_) => NO_SIGNATURES,
        };
        out.push_str(&esc(line));
        out.push_str("\n\n");
        return;
    }
    out.push_str(&format!(
        "{} {}{}\n\n",
        esc("Signatures of"),
        path.markdown_inline(),
        esc(":")
    ));
    let rows = hints
        .into_iter()
        .map(|(h, kind, at)| {
            vec![
                esc(h.feature.as_str()),
                esc(kind),
                h.value.markdown_inline(),
                at,
            ]
        })
        .collect();
    table(out, &["Feature", "Kind", "Value", "Where"], rows);
}

/// A slice's hints that are not imports (PR-4c-2a): the binary report's Signatures rows and the
/// keys of the install's Signatures column.
fn signature_hints<'a>(
    s: &'a Session,
    slice: &'a crate::id::SliceId,
) -> impl Iterator<Item = &'a FeatureHint> {
    s.hints
        .iter()
        .filter(move |h| h.subject == *slice && h.signal != Signal::Import)
}

/// The capability imports of an ELF or Mach-O content (PR-5a-2 spec §3.1): one row per import hint
/// of its slice, in (feature, import) order, or the line `No capability imports.` when it has none.
/// Hints come only from the imports kept within `binary_imports` (plan P-r): when the list was
/// cut short, the line counts the imports kept instead, and a table is followed by a line that
/// says so. Then, with code analysis, the line of its input's `binary.code` entry (`code`).
///
/// That entry also decides each row's call-site cell ([`capability_cell`]): its direct call
/// sites, or, without one, `none found (see binary.code)` when the input's code was searched in
/// full (complete) and `none found in the code searched; binary.code is partial (see Coverage)`
/// when partial (plans P-p, P-q); `not analyzed (see binary.code)` when it was not searched; and
/// `not analyzed (use --code)` without code analysis. A Mach-O gets them when its facts have
/// imports, or its list was cut (PR-4c-3b); one without (a session written before, or nothing
/// bound) gets nothing.
fn capabilities(
    out: &mut String,
    s: &Session,
    path: &UntrustedText,
    b: &crate::binary::BinaryFacts,
    code: Option<&Coverage>,
) {
    let code = super::code_coverage_for_slice(s, &b.slice, code);
    let imports = match &b.container {
        crate::binary::ContainerFacts::Elf(elf) => elf.imports.len(),
        crate::binary::ContainerFacts::MachO(macho) if macho_imports_shown(macho, b) => {
            macho.imports.len()
        }
        crate::binary::ContainerFacts::MachO(_) => return,
    };
    let mut hints: Vec<&FeatureHint> = import_hints(s, &b.slice).collect();
    hints.sort_by(|x, y| hint_key(x).cmp(&hint_key(y)));
    let cut_short = b.imports_cut_short();
    if hints.is_empty() {
        let line = if cut_short {
            no_capability_imports_kept(imports)
        } else {
            NO_CAPABILITY_IMPORTS.to_string()
        };
        out.push_str(&esc(&line));
        out.push_str("\n\n");
    } else {
        out.push_str(&format!(
            "{} {}{}\n\n",
            esc("Capabilities of"),
            path.markdown_inline(),
            esc(":")
        ));
        let facts = s.code.iter().find(|c| c.slice == b.slice);
        let rows = hints
            .iter()
            .map(|h| {
                vec![
                    esc(h.feature.as_str()),
                    h.value.markdown_inline(),
                    capability_cell_for_feature(
                        s.request.code,
                        code,
                        facts,
                        &h.value,
                        (s.request.code_analysis.is_some()
                            && matches!(b.container, crate::ContainerFacts::MachO(_)))
                        .then_some(h.feature.as_str()),
                        crate::capability_mapping::recorded(s),
                    )
                    .markdown(),
                ]
            })
            .collect();
        table(out, &["Capability", "Import", "Direct call sites"], rows);
        if cut_short {
            out.push_str(&esc(IMPORTS_CUT_SHORT));
            out.push_str("\n\n");
        }
    }
    if s.request.code {
        out.push_str(&coverage_line(code).markdown());
        out.push_str("\n\n");
    }
}

/// Whether a Mach-O's imports are shown (PR-4c-3b): it has some, or its list was cut at
/// `binary_imports`. Facts without (a session written before, or nothing bound) render as before.
fn macho_imports_shown(macho: &crate::binary::MachOFacts, b: &crate::binary::BinaryFacts) -> bool {
    !macho.imports.is_empty() || b.imports_cut_short()
}

/// A slice's import hints (plan P-a): the capability rows of the binary report and the keys of
/// the install's Capabilities (imports) column.
fn import_hints<'a>(
    s: &'a Session,
    slice: &'a crate::id::SliceId,
) -> impl Iterator<Item = &'a FeatureHint> {
    s.hints
        .iter()
        .filter(move |h| h.subject == *slice && h.signal == Signal::Import)
}

/// The order of a content's capability rows, and the start of its signature rows' order: the
/// feature key, then the hint's value (for a capability, the import's name).
fn hint_key(h: &FeatureHint) -> (&str, &[u8]) {
    (h.feature.as_str(), h.value.as_bytes())
}

fn models(out: &mut String, s: &Session) {
    // A binary inspection has no model store (B10).
    if crate::binary_input::is_binary_inspection(&s.request) {
        return;
    }
    section(out, "Models");
    let rows = s.models.iter().map(model_row).collect();
    table(out, &["Model", "Name", "Layers", "License"], rows);
}

fn model_row(m: &Model) -> Vec<String> {
    let found = m
        .layers
        .iter()
        .filter(|l| matches!(l.blob, BlobLookup::Found { .. }))
        .count();
    let license = licenses(
        m.license.as_ref().map(|l| l.spdx.as_deref()),
        m.more_licenses
            .iter()
            .map(|l| l.as_ref().map(|l| l.spdx.as_deref())),
        m.license_layers().count(),
        "none read",
    );
    vec![
        esc(m.id.as_str()),
        m.name.markdown_inline(),
        esc(&format!("{} ({found} blobs found)", m.layers.len())),
        license,
    ]
}

/// The install root's placements and their comparison with the reference set (PR-4a).
fn runtime_artifacts(out: &mut String, s: &Session) {
    let Some(root) = s
        .request
        .roots
        .iter()
        .find(|r| r.id.as_str() == INSTALL_ROOT)
    else {
        return;
    };
    section(out, "Runtime artifacts");
    let claim = s
        .releases
        .iter()
        .find(|c| matches!(c.basis, ReleaseBasis::ReferenceMatches { .. }));
    // PR-4c-2c: an open claim, by the install's self-reported commits.
    let open = open_claim(s);
    // A comparison always records `artifacts.release`, whatever its result.
    let compared = !s.reference_matches.is_empty()
        || s.coverage
            .iter()
            .any(|c| c.check.as_str() == ARTIFACTS_RELEASE);
    let release = match (claim, open) {
        (Some(c), _) => format!("content matches {}", c.candidates.join(", ")),
        (None, Some((c, _))) => format!(
            "not established (see Coverage); consistent with {} by a self-reported commit \
             (open: a custom build, a mixed install, or an unlisted release is not excluded)",
            c.candidates.join(", ")
        ),
        (None, None) if compared => "not established (see Coverage)".to_string(),
        (None, None) => "not compared with a reference set".to_string(),
    };
    out.push_str(&format!("{} {}\n\n", esc("Release:"), esc(&release)));
    // PR-4d-1: the unit whose `ExecStart=` named a placement of this root.
    let found_by: Vec<String> = s
        .instances
        .iter()
        .filter(|i| i.root == root.id)
        .flat_map(|i| i.discovered_by.iter())
        .filter_map(|d| match d {
            DiscoverySource::ServiceUnit { config } => Some(config),
            _ => None,
        })
        .map(|c| {
            let unit = s
                .instances
                .iter()
                .find(|u| u.id == c.file)
                .map_or_else(|| esc(c.file.as_str()), |u| u.path.markdown_inline());
            format!(
                "{unit} {}{} {}",
                c.key.markdown_inline(),
                esc("="),
                esc(&format!("(line {})", c.line))
            )
        })
        .collect();
    if !found_by.is_empty() {
        out.push_str(&format!("{} {}\n\n", esc("Found by:"), found_by.join(", ")));
    }
    let mut prefix = root.path.as_bytes().to_vec();
    prefix.push(b'/');
    let member = |i: &FileInstance| match i.path.as_bytes().strip_prefix(prefix.as_slice()) {
        Some(rest) => UntrustedText::from_bytes(rest.to_vec()),
        None => i.path.clone(),
    };
    if let Some((_, commits)) = open {
        let shown: Vec<String> = commits
            .iter()
            .map(|c| {
                let paths: Vec<String> = placements_of(s, &root.id, &c.at)
                    .into_iter()
                    .map(|i| member(i).markdown_inline())
                    .collect();
                let at = match paths.as_slice() {
                    [] => String::new(),
                    _ => format!(" ({})", paths.join(", ")),
                };
                format!("{} {}{at}", esc(&c.field), c.value.markdown_inline())
            })
            .collect();
        out.push_str(&format!(
            "{} {}\n\n",
            esc("Self-reported commits:"),
            shown.join(", ")
        ));
    }
    let rows = s
        .instances
        .iter()
        .filter(|i| i.root == root.id)
        .map(|i| {
            vec![
                member(i).markdown_inline(),
                esc(&format!("{:?}", i.entry_kind())),
                placement_value(i),
                esc(&reference_cell(s, i, compared)),
            ]
        })
        .collect();
    table(
        out,
        &["Path", "Kind", "SHA-256 or target", "Reference"],
        rows,
    );
    for tag in claim.map(|c| c.candidates.as_slice()).unwrap_or_default() {
        let absent: Vec<&str> = s
            .reference_matches
            .iter()
            .filter(|r| r.release == *tag && matches!(r.result, MemberResult::Absent { .. }))
            .map(|r| r.member.as_str())
            .collect();
        if !absent.is_empty() {
            out.push_str(&esc(&format!(
                "Absent from the install ({tag}): {}",
                absent.join(", ")
            )));
            out.push_str("\n\n");
        }
    }
    binaries(out, s, &root.id, &prefix);
}

/// The placements under `root` of the content that `at` is in, in path order (PR-4c-2c): none
/// for evidence that is not in a slice's code.
fn placements_of<'s>(
    s: &'s Session,
    root: &crate::id::RootId,
    at: &EvidenceRef,
) -> Vec<&'s FileInstance> {
    let EvidenceRef::Code { slice, .. } = at else {
        return vec![];
    };
    let content = slice.artifact();
    let mut placed: Vec<&FileInstance> = s
        .instances
        .iter()
        .filter(|i| i.root == *root)
        .filter(
            |i| matches!(&i.content, InstanceContent::Read { artifact } if *artifact == content),
        )
        .collect();
    placed.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    placed
}

/// The container facts of the install's binaries (PR-4b-1): one row per record, with its
/// component (PR-4c-1), capability keys (PR-5a-2), and signature keys (PR-4c-2a). Gaps are in the
/// Coverage section.
fn binaries(out: &mut String, s: &Session, root: &crate::id::RootId, prefix: &[u8]) {
    if s.binaries.is_empty() {
        return;
    }
    out.push_str(&esc("Binaries:"));
    out.push_str("\n\n");
    let rows = s
        .binaries
        .iter()
        .map(|b| {
            let artifact = s
                .artifacts
                .iter()
                .find(|a| a.slices.iter().any(|x| x.id == b.slice));
            let path = artifact
                .and_then(|a| {
                    s.instances
                        .iter()
                        .filter(|i| {
                            i.root == *root
                                && i.content
                                    == InstanceContent::Read {
                                        artifact: a.id.clone(),
                                    }
                        })
                        .filter_map(|i| i.path.as_bytes().strip_prefix(prefix))
                        .min()
                })
                .map(|rest| UntrustedText::from_bytes(rest.to_vec()))
                .unwrap_or_else(|| UntrustedText::new(b.slice.as_str()));
            let arch = artifact
                .and_then(|a| a.slices.iter().find(|x| x.id == b.slice))
                .map(|x| match x.arch {
                    crate::artifact::Arch::X86_64 => "x86_64",
                    crate::artifact::Arch::Aarch64 => "aarch64",
                    crate::artifact::Arch::Other => "other",
                })
                .unwrap_or("-");
            let kind = match artifact.map(|a| &a.format) {
                Some(crate::artifact::Format::Elf { kind }) => format!("{kind:?}"),
                Some(crate::artifact::Format::MachO) => "Mach-O".to_string(),
                Some(crate::artifact::Format::MachOFat) => "Mach-O fat".to_string(),
                _ => "-".to_string(),
            };
            let text =
                |t: &UntrustedText| t.as_str().map_or_else(|| t.terminal_line(), str::to_string);
            let (soname, needed, symbol_counts, notes) = match &b.container {
                crate::binary::ContainerFacts::Elf(elf) => {
                    let soname = elf.soname.as_ref().map_or_else(|| "-".to_string(), text);
                    let needed = if elf.needed.is_empty() {
                        "-".to_string()
                    } else {
                        elf.needed.iter().map(text).collect::<Vec<_>>().join(", ")
                    };
                    let mut notes = vec![];
                    if let Some(id) = &elf.build_id {
                        notes.push(format!(
                            "build-id {}",
                            id.chars().take(12).collect::<String>()
                        ));
                    }
                    for d in &elf.data {
                        let value = match &d.value {
                            crate::binary::DataValue::Text(t) => text(t),
                            crate::binary::DataValue::Int(n) => n.to_string(),
                            crate::binary::DataValue::Unknown { .. } => "?".to_string(),
                        };
                        notes.push(format!("{}={value}", d.symbol));
                    }
                    if let Some(go) = &b.go {
                        let path = go.path.as_ref().map(text).unwrap_or_default();
                        notes.push(
                            format!("go {} {path}", text(&go.version))
                                .trim_end()
                                .to_string(),
                        );
                    }
                    let counts = if kind == "Rel" {
                        format!(
                            "{} / {} (undefined, link time)",
                            elf.exports,
                            elf.imports.len()
                        )
                    } else {
                        format!("{} / {}", elf.exports, elf.imports.len())
                    };
                    (soname, needed, counts, notes)
                }
                crate::binary::ContainerFacts::MachO(macho) => {
                    let soname = macho
                        .id_dylib
                        .as_ref()
                        .map_or_else(|| "-".to_string(), text);
                    let needed = if macho.load_dylibs.is_empty() {
                        "-".to_string()
                    } else {
                        macho
                            .load_dylibs
                            .iter()
                            .map(text)
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    let mut notes = vec![format!("{}-bit", if macho.is_64 { 64 } else { 32 })];
                    if let Some(uuid) = &macho.uuid {
                        notes.push(format!("UUID {}", &uuid[..12.min(uuid.len())]));
                    }
                    if !macho.rpaths.is_empty() {
                        notes.push(format!(
                            "RPATH {}",
                            macho.rpaths.iter().map(text).collect::<Vec<_>>().join(", ")
                        ));
                    }
                    if let Some(dylinker) = &macho.dylinker {
                        notes.push(format!("dylinker {}", text(dylinker)));
                    }
                    if let Some(slice) =
                        artifact.and_then(|a| a.slices.iter().find(|x| x.id == b.slice))
                    {
                        notes.push(format!("slice {}+{}", slice.offset, slice.size));
                    }
                    if let Some(alignment) = macho.fat_alignment {
                        notes.push(format!("fat align {alignment}"));
                    }
                    (soname, needed, "-".to_string(), notes)
                }
            };
            // The capability keys of the slice's import hints (PR-5a-2 spec §3.2).
            let mut capabilities: Vec<&str> = import_hints(s, &b.slice)
                .map(|h| h.feature.as_str())
                .collect();
            capabilities.sort_unstable();
            capabilities.dedup();
            let mut capabilities = if capabilities.is_empty() {
                "-".to_string()
            } else if s.request.code {
                let coverage = artifact.and_then(|a| s.coverage.iter().find(|c| {
                    c.check.as_str() == crate::ARTIFACTS_CODE && c.scope == Ref::Artifact(a.id.clone())
                }));
                let coverage = super::code_coverage_for_slice(s, &b.slice, coverage);
                let facts = s.code.iter().find(|facts| facts.slice == b.slice);
                capabilities.iter().map(|feature| {
                    let imports: std::collections::BTreeSet<_> = import_hints(s, &b.slice)
                        .filter(|hint| hint.feature.as_str() == *feature)
                        .map(|hint| &hint.value).collect();
                    let count = facts.into_iter().flat_map(|f| &f.call_sites).filter(|call| {
                        matches!(&call.target, crate::CallTarget::Import { symbol, .. } if imports.contains(symbol))
                            && (s.request.code_analysis.is_none() || !matches!(b.container, crate::ContainerFacts::MachO(_)) || super::code::relevant_macho_call(call, feature, crate::capability_mapping::recorded(s)))
                    }).count();
                    let calls = if count == 1 { "call" } else { "calls" };
                    let status = if s.request.code_analysis.is_some() && matches!(b.container, crate::ContainerFacts::MachO(_)) && crate::capability_mapping::recorded(s).is_none() {
                        "call eligibility unavailable (unrecognized capability table)".to_string()
                    } else { match coverage.map(|c| &c.state) {
                        Some(CoverageState::Complete) => format!("{count} direct {calls}"),
                        Some(CoverageState::Partial { .. }) if count == 0 && s.request.code_analysis.is_some() => "none found in searched code; partial".to_string(),
                        Some(CoverageState::Partial { .. }) => format!("{count} direct {calls}; partial"),
                        _ => "not analyzed".to_string(),
                    }};
                    format!("{feature} ({status})")
                }).collect::<Vec<_>>().join(", ")
            } else {
                capabilities.join(", ")
            };
            // Keys come only from the imports kept within `binary_imports` (plan P-r).
            if b.imports_cut_short() {
                capabilities.push_str(IMPORTS_CUT_SHORT_NOTE);
            }
            // The feature keys of the slice's other hints (PR-4c-2a spec §6).
            let mut signatures: Vec<&str> = signature_hints(s, &b.slice)
                .map(|h| h.feature.as_str())
                .collect();
            signatures.sort_unstable();
            signatures.dedup();
            let signatures = if signatures.is_empty() {
                "-".to_string()
            } else {
                signatures.join(", ")
            };
            // The slice's component claims (PR-4c-1 spec §6).
            let component = super::component_labels(s, &b.slice).unwrap_or_else(|| "-".to_string());
            vec![
                path.markdown_inline(),
                esc(&format!("{kind} {arch}")),
                esc(&component),
                esc(&soname),
                esc(&needed),
                esc(&symbol_counts),
                esc(&capabilities),
                esc(&signatures),
                esc(&notes.join("; ")),
            ]
        })
        .collect();
    table(
        out,
        &[
            "Path",
            "Type",
            "Component",
            "Dylib ID / SONAME",
            "Loaded dylibs / NEEDED",
            "Exports / imports",
            "Capabilities (imports)",
            "Signatures",
            "Notes",
        ],
        rows,
    );
}

/// A placement's short SHA-256, its first link target, or why it was not read.
fn placement_value(i: &FileInstance) -> String {
    match (&i.content, i.link_chain.first()) {
        (_, Some(hop)) => format!("{} {}", esc("→"), hop.target.markdown_inline()),
        (InstanceContent::Read { artifact }, None) => {
            esc(&artifact.as_str().chars().take(19).collect::<String>())
        }
        (
            InstanceContent::NotRead {
                why: NotReadReason::Directory,
            },
            None,
        ) => esc("-"),
        (InstanceContent::NotRead { why }, None) => esc(&format!("not read: {why:?}")),
    }
}

/// The releases a placement matches, differs from, or was not compared with.
fn reference_cell(s: &Session, i: &FileInstance, compared: bool) -> String {
    if !compared {
        return "-".to_string();
    }
    let (mut matches, mut differs, mut not_compared) = (vec![], vec![], vec![]);
    for r in s
        .reference_matches
        .iter()
        .filter(|r| r.instance.as_ref() == Some(&i.id))
    {
        let to = match &r.result {
            _ if r.result.matches() => &mut matches,
            MemberResult::NotCompared => &mut not_compared,
            _ => &mut differs,
        };
        to.push(r.release.as_str());
    }
    let mut parts = vec![];
    for (label, tags) in [
        ("matches", matches),
        ("differs from", differs),
        ("not compared with", not_compared),
    ] {
        if !tags.is_empty() {
            parts.push(format!("{label} {}", tags.join(", ")));
        }
    }
    if parts.is_empty() {
        "in no reference".to_string()
    } else {
        parts.join("; ")
    }
}

fn processes(out: &mut String, s: &Session) {
    section(out, "Processes");
    let rows = s.processes.iter().map(|p| process_row(p, s)).collect();
    table(
        out,
        &[
            "Process",
            "Name",
            "Roles",
            "Executable",
            "Mappings",
            "fd table",
        ],
        rows,
    );
}

fn process_row(p: &ProcessObs, s: &Session) -> Vec<String> {
    let name = md::name_cell(p.name.as_ref());
    let exe = md::exe_cell(&p.exe);
    // PR-4d-2: the objects mapped, and how many are linked to a scanned file (by dev:ino).
    let linked = p.mappings.iter().filter(|m| m.instance.is_some()).count();
    // What was observed, not a zero: the count is how much of `maps` was read, and a process whose
    // `maps` was not read has none (F-T1), only the reason its entry gives. The entry's state
    // alone cannot tell `maps` not read from `maps` read in part.
    let mappings = match p.maps_read {
        MapsRead::Whole => format!("{} ({linked} linked)", p.mappings.len()),
        MapsRead::Part => format!("{} ({linked} linked; partial)", p.mappings.len()),
        MapsRead::NotRead => {
            let found = s.coverage.iter().find(|c| {
                c.check.as_str() == PROCESSES_OBSERVED && c.scope == Ref::Process(p.process.clone())
            });
            match found.map(|c| &c.state) {
                Some(CoverageState::Unavailable { why }) => {
                    format!("not observed ({})", unavailability(*why))
                }
                Some(CoverageState::Partial { .. }) => "not observed".to_string(),
                _ => "not read".to_string(),
            }
        }
    };
    let fd_table = match p.fd_table {
        Observability::Observed => "listed".to_string(),
        Observability::NotObservable(why) => format!("not listed ({})", not_observable(why)),
    };
    let net_ns = match &p.net_ns {
        NsInode::Inode(n) => format!("net:[{n}]"),
        NsInode::NotObservable(why) => format!("net ns {}", not_observable(*why)),
    };
    vec![
        esc(&format!(
            "{} (start {}), {net_ns}",
            p.process.pid, p.process.start_ticks
        )),
        name,
        esc(&joined(&p.roles)),
        exe,
        esc(&mappings),
        esc(&fd_table),
    ]
}

fn others(out: &mut String, s: &Session) {
    section(out, "Other facts");
    let counts = [
        ("artifacts", s.artifacts.len()),
        ("file instances", s.instances.len()),
        ("process values", s.values.len()),
        ("component claims", s.components.len()),
        ("release claims", s.releases.len()),
        ("feature hints", s.hints.len()),
        ("code facts", s.code.len()),
        ("relations", s.relations.len()),
        ("rule support", s.rule_support.len()),
        ("binding premises", s.bindings.len()),
        ("load facts", s.loads.len()),
        ("write access", s.access.len()),
        ("assumptions", s.assumptions.len()),
    ];
    let shown: Vec<String> = counts
        .iter()
        .map(|(what, n)| format!("{what}: {n}"))
        .collect();
    out.push_str(&esc(&shown.join("; ")));
    out.push_str("\n\n");
    out.push_str(&esc(
        "The session JSON holds every fact; this report shows the outcome and what it rests on.",
    ));
    out.push('\n');
}
