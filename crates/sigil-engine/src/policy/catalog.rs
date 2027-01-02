//! What a policy may name: the detection rules, the audit scopes with the checks they require, and
//! the assumptions (plan §4.7, §6.3, §8). Each later PR adds the rules and scopes its collectors
//! produce.

use sigil_model::{FeatureKey, FindingKind, Severity};

use crate::code::data::signatures;

/// A detection rule and its technical defaults. Policy can change what is done with a finding,
/// never these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: &'static str,
    pub kind: FindingKind,
    pub default: Severity,
    pub summary: &'static str,
    /// What removes the finding: fixed text that ships with SIGIL (#21), never generated.
    pub remediation: &'static str,
}

/// The rules of the model store and exposure (the migration table, plan §6.3), and of the
/// installation.
pub const RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "model.blob_missing",
        kind: FindingKind::Integrity,
        default: Severity::Warn,
        summary: "A manifest references a blob that is not in the store",
        remediation: "Pull the model again (`ollama pull <name>`) so that every blob its manifest names is present, or remove the manifest of a model that is no longer wanted.",
    },
    RuleInfo {
        id: "model.blob_digest_mismatch",
        kind: FindingKind::Integrity,
        default: Severity::Fail,
        summary: "A blob's SHA-256 differs from the digest its manifest names",
        remediation: "Treat the blob as corrupted or tampered with: remove the model, pull it again from a registry you trust, and check that the digests match.",
    },
    RuleInfo {
        id: "model.manifest_digest_malformed",
        kind: FindingKind::Integrity,
        default: Severity::Fail,
        summary: "A manifest names a digest that is not sha256 with 64 lowercase hex digits",
        remediation: "Treat the manifest as corrupted or tampered with: remove the model and pull it again. A digest is `sha256:` followed by 64 lowercase hex digits.",
    },
    RuleInfo {
        id: "model.manifest_unparseable",
        kind: FindingKind::Integrity,
        default: Severity::Warn,
        summary: "A manifest is not valid JSON of the expected shape",
        remediation: "Remove the damaged manifest and pull the model again. A manifest written by hand must follow Ollama's manifest format.",
    },
    RuleInfo {
        id: "model.license_missing",
        kind: FindingKind::Integrity,
        default: Severity::Warn,
        summary: "A manifest has no license layer",
        remediation: "Get the model's license from its publisher before use, and keep it with the model: a manifest without a license layer states no terms.",
    },
    RuleInfo {
        id: "model.provenance_unknown",
        kind: FindingKind::Integrity,
        default: Severity::Warn,
        summary: "A manifest path is too shallow to name registry, model, and tag",
        remediation: "Keep manifests where Ollama writes them, under `manifests/<registry>/<namespace>/<model>/<tag>`, so that each model's registry, name, and tag are known.",
    },
    RuleInfo {
        id: "model.not_found",
        kind: FindingKind::Integrity,
        default: Severity::Warn,
        summary: "The requested model is not in the store",
        remediation: "Check the model's exact display name (e.g. `llama3.2:latest`) and the models directory, and pull the model if it should be there.",
    },
    RuleInfo {
        id: "exposure.bind_public",
        kind: FindingKind::Exposure,
        default: Severity::Warn,
        summary: "The runtime listens on a wildcard or globally routable address",
        remediation: "Bind the runtime to loopback (e.g. `OLLAMA_HOST=127.0.0.1:11434`). If remote access is needed, put an authenticating reverse proxy in front of it. SIGIL does not see firewalls, which may already block access.",
    },
    RuleInfo {
        id: "exposure.bind_lan",
        kind: FindingKind::Exposure,
        default: Severity::Warn,
        summary: "The runtime listens on a private or link-local address",
        remediation: "Bind the runtime to loopback unless other hosts need it. If they do, limit access with a firewall or an authenticating reverse proxy.",
    },
    RuleInfo {
        id: "artifacts.file_replaced",
        kind: FindingKind::Integrity,
        default: Severity::Warn,
        summary: "A file of the installed Ollama release was replaced by another one",
        remediation: "Find out who replaced the file and why: a local build or a vendor patch is legitimate. If nobody did so on purpose, treat the installation as tampered with and install the release again from its official archive.",
    },
];

/// An audit scope and the checks it requires, whether or not anything was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeInfo {
    pub id: &'static str,
    pub checks: &'static [&'static str],
}

pub const SCOPES: &[ScopeInfo] = &[
    ScopeInfo {
        id: "model_store",
        checks: &[
            "model_store.inventory",
            "model_store.integrity",
            "model_store.license",
        ],
    },
    ScopeInfo {
        id: "exposure",
        checks: &["exposure.binds"],
    },
    ScopeInfo {
        id: "runtime_api",
        checks: &["runtime_api.version"],
    },
    // PR-4d-2: the executable and mappings of the runtime and its descendants (observe mode).
    ScopeInfo {
        id: "runtime_processes",
        checks: &["processes.observed", "values.observed"],
    },
    ScopeInfo {
        id: "runtime_artifacts",
        checks: &[
            "artifacts.discovery",
            "artifacts.release",
            "artifacts.container",
            // PR-4c-2a: every signature scan done within its budget.
            "artifacts.identity",
            "artifacts.dependencies",
            "values.configured",
        ],
    },
    ScopeInfo {
        id: "backend_loader",
        checks: &[
            "artifacts.discovery",
            "loader.identify",
            "loader.search_paths",
        ],
    },
    ScopeInfo {
        id: "binary",
        // PR-4c-2a: `binary.identity`, every signature scan done within its budget.
        checks: &["binary.container", "binary.identity", "binary.dependencies"],
    },
    // Code analysis (`binary inspect --code`, PR-5a): the direct call sites of the capability
    // imports.
    ScopeInfo {
        id: "binary_code",
        checks: &["binary.code"],
    },
    ScopeInfo {
        id: "installation_code",
        checks: &["artifacts.code"],
    },
];

/// An assumption a finding condition may rest on, if the policy accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssumptionInfo {
    pub id: &'static str,
    pub statement: &'static str,
}

pub const ASSUMPTIONS: &[AssumptionInfo] = &[
    AssumptionInfo {
        id: "A-1",
        statement: "/etc/passwd and /etc/group reflect the environment (not true with NSS/LDAP)",
    },
    AssumptionInfo {
        id: "A-2",
        statement: "The service unit found, with its drop-ins, is the one in effect",
    },
    AssumptionInfo {
        id: "A-3",
        statement: "The runtime was launched by this system-instance unit, so an unset WorkingDirectory= means cwd \"/\"",
    },
    AssumptionInfo {
        id: "A-4",
        statement: "No symbol interposition in the role: each loader PLT call binds to the analyzed definer",
    },
];

pub fn rule(id: &str) -> Option<&'static RuleInfo> {
    RULES.iter().find(|r| r.id == id)
}

pub fn scope(id: &str) -> Option<&'static ScopeInfo> {
    SCOPES.iter().find(|s| s.id == id)
}

/// Whether some scope requires `check`.
pub fn is_check(check: &str) -> bool {
    SCOPES.iter().any(|s| s.checks.contains(&check))
}

pub fn assumption(id: &str) -> Option<&'static AssumptionInfo> {
    ASSUMPTIONS.iter().find(|a| a.id == id)
}

/// The summary of the capability rule, `binary.capability_call` (#51). It is a policy rule, not a
/// detection rule, so it is not in [`RULES`]: it has no default severity, and only a
/// `[[capabilities.deny]]` entry makes its violations and open questions.
pub const CAPABILITY_SUMMARY: &str =
    "A slice imports a capability that the policy denies, with no direct call site of it";

/// What settles a capability open question (#51): fixed text, as each rule's remediation.
pub const CAPABILITY_REMEDIATION: &str = "Inspect the file with `sigil binary inspect --code` or \
the installation with `sigil inspect ollama --install-dir <prefix> --code` if its code was not \
analyzed (x86-64 ELF code only): a \
direct call of one of these imports makes this a policy violation. If the code calls none of them \
directly, the question stays, since a call through a function pointer or from data is not \
followed: remove the imports, or change the policy's treatment of open questions.";

/// The capabilities a policy can deny (#51): the keys of the capability-import table, sorted.
/// `Err` only if the embedded table is invalid.
pub fn capabilities() -> Result<Vec<&'static FeatureKey>, String> {
    Ok(signatures()?.features())
}
