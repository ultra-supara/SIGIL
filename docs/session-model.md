# Session model (`sigil-model`)

`crates/sigil-model` defines the **analysis session**: everything SIGIL v2 records about one
run, and the source of truth that exports (AI-BOM v2, Markdown) are derived from.

- **What it is:**
  - a pure data crate: no I/O, no parsing, no policy or profile evaluation, no analysis;
  - `wasm32`-safe;
  - its JSON contract is `schemas/session-v1.schema.json`.
- **Status:** `sigil inspect ollama` emits sessions. `sigil session render` renders a saved one as
  Markdown (`sigil_model::render::markdown`), and `sigil explain` explains it.

The model exists to make wrong security statements hard to write by accident. "I saw something
that looks like this feature" must not quietly become "this dangerous behavior is confirmed".

## Distinctions that must not be collapsed

| Not the same | Represented by | Why |
|---|---|---|
| `Artifact` ≠ `FileInstance` | `Artifact` is contents (`sha256:…`). `FileInstance` is a placement at a path under a scan root | One artifact can be at many paths. One path can hold different contents in another session |
| Present ≠ Candidate ≠ Mapped ≠ Selected ≠ Used | `LoadFacts.present`, `.candidate`, `.mapped`, `.selectable`, `.used_for_inference`: independent facts, not a state machine | There is no `loaded` flag. An empty `mapped` never means "not loaded", and a mapping never says why it happened |
| Declared ≠ Candidate ≠ Bound | `Relation::Declares`, `Relation::Candidate` / `SymbolCandidate`, `BindingPremise` | A name or a file that *could* satisfy it is not what a process *uses* |
| `FeatureHint` ≠ call | `FeatureHint` (B) vs `CallSite` (C) | An import existing is not the import being called |
| Call ≠ behavior | `CallSite` (C) vs `RuleSupport` / `Support` (D) | Behavior is a profile rule applied with a stated support |
| Behavior ≠ finding | `Support` vs `Finding` with its `Condition`s (E) | A finding also needs environment facts (access, values, binding) |
| Condition ≠ a copy of a conclusion | `CondEvidence` names the record that decides it: a `RuleSupportRef`, an access record and capability, a value and the state needed, … | A condition cannot claim more than its record, and a changed record changes what the condition may claim |
| A model's facts ≠ its state | `Model` records each layer's digest as written and the blob instance found for it. Missing, malformed, unread, and mismatched are derived from those facts and the instance's content | A stored status could disagree with the facts it summarizes |
| Finding ≠ policy | `Finding.default_severity` vs `Finding.decision` | Policy never edits the technical result. An ignored finding stays, with its reason |
| Verdict ≠ completeness | `Outcome.verdict` and `Outcome.completeness`, always together | `FAIL` with gaps is still `FAIL`. `PASS` + `INCOMPLETE` is not a clean pass |
| Unknown ≠ pass | `Tri::Unknown`, `CondState::Unknown`, `ObligationState::Unknown`, `TriValue::Unknown`, each with a reason | Unknown is a result. It is never `false`, an empty list, or a missing field |
| Unsupported ≠ not present | `CoverageState::Unsupported` vs `CoverageState::NotPresent { basis }` | Not analyzed is a gap. Absence must state its scope and basis |
| Configured ≠ predicted ≠ observed | `ValueOrigin::Configured` / `PredictedLaunch` / `ObservedProcess` / `ChildDerived` | A unit file's value is not the process's effective value |
| `ReferenceVerified` ≠ `TargetVerified` ≠ `FeatureMatch` | `Support` | Kinds of support, **not ranks**: there is no confidence score and no ordering |

## Flow

```text
facts / evidence
  artifacts · instances · processes · values · code facts · access · coverage
        │
        ▼
claims
  identity (A, ComponentClaim / ReleaseClaim) · hints (B) · code facts (C)
  rule support (D, the only place a Support is recorded)
  load facts (D, each with a Basis that may name a rule support, and unresolved premises)
        │
        ▼
conditions of a detection rule: Met / NotMet / Unknown, each naming the record that decides it
        │
        ├─▶ Finding       every condition Met, no unresolved premise ─▶ PolicyDecision ──────┐
        └─▶ OpenQuestion  some Unknown, none NotMet ─▶ OpenQuestionDecision ─┬─ Warn/Fail ───┤
                                                                             │               ▼
                                                                             │        Outcome.verdict
                                                                             └─ CountAsGap ──┐
request.required_checks ─▶ coverage of each check ──────────────────────────────────────────┤
                                                                                             ▼
                                                                                  Outcome.completeness
```

## When evidence is enough for a condition

A condition never copies a conclusion. Its evidence **names a record** of the session, and
`Session::settles` reads what that record settles under the rule of its kind (plan §4.4.9). A
`Met` condition needs evidence that settles `Met`, and a `NotMet` condition evidence that settles
`NotMet`. `Session::validate` rejects anything else: evidence that settles neither way is
insufficient, and evidence that settles the other way contradicts the condition.

| Kind | Names | Settles `Met` | Settles `NotMet` | Settles neither |
|---|---|---|---|---|
| `Behavior` | a `rule_support` entry, by profile, rule, and slice | `ReferenceVerified`, `TargetVerified`, `Assumed` accepted by policy | never (a refuted rule is a `ProfileMismatch`) | `FeatureMatch`, `Assumed` not accepted |
| `Load` | one fact of a `loads` entry, by file and context | `Yes` | `No` | `Unknown`, or a basis that is not sufficient, or unresolved premises |
| `Access` | one capability of an `access` entry | `UntrustedHolder` | `TrustedOnly` | `Undetermined` |
| `Value` | a `values` entry, and the state needed (`Known` or `Absent`) | the needed state | the other state | `Unknown`, a `Configured` origin, or an `InitialEnvironment` read for a current-environment condition |
| `Binding` | a `bindings` entry, by role, call site, and analyzed definer | `Verified`, `Assumed` accepted by policy | `Mismatch` | `Unknown`, `Assumed` not accepted |
| `Identity` | a `components` entry, by slice and component | `ReferenceMatched` | never | any other status |
| `Observed` | facts: artifacts, instances, configuration, processes | either way, with at least one fact | either way | no fact, or a code, value, or access reference (those have their own kinds) |

A basis is sufficient when it is observed, derived, a rule support that settles `Met`, or an
assumption accepted by policy.

Insufficient evidence makes the condition `Unknown { reason: InsufficientEvidence, evidence }`.
The rule then yields an open question at most. A Known or Absent `InitialEnvironment` value
never settles a current-environment condition: `/proc/<pid>/environ` is an initial exec
observation, not a current getenv result.

## What `Session::validate` checks

- **References resolve, and keys are unique:**
  - every ID or key a fact, claim, condition, evidence pointer, subject, or outcome names exists;
  - IDs are unique in their domain;
  - so are the keys records are found by: one result per obligation, profile, and slice; one
    support per rule and slice; one knowledge entry per kind, ID, and version; one claim per
    component and slice; one entry per binding premise, load-facts context, coverage scope, and
    write capability. A duplicate is rejected, never resolved by picking one entry;
  - slice IDs agree with their artifact.
- **A model's blobs are its digests' blobs:**
  - a layer's lookup is `NotLookedUp` exactly when its digest is malformed (a well-formed digest
    is `sha256:` + 64 lowercase hex digits);
  - a found blob is the instance at `blobs/sha256-<hex>` in the manifest's root;
  - a license is the text read from the license layer's blob.
- **A listener is an observed socket:**
  - its address is an IP address;
  - a listener owned by a process names a recorded process;
  - a listener counts as an `Observed` fact for a condition.
- **An active probe matches the request (ADR-002 active mode):**
  - each requested target is the canonical text of a specified IP address with a non-zero port, and is loopback unless `allow_remote` is set;
  - each requested target has exactly one probe, and each probe was requested;
  - a probe's ID is `probe:api/<address>:<port>`, with an IPv6 address in brackets;
  - `runtime_api.version` coverage is about one probe: it is scoped to a probe (never the audit, a root, or anything else), and every probe has it, so it cannot be moved or dropped to escape the next rule;
  - a probe's `runtime_api.version` coverage closes the check only as its outcome supports: `Complete` needs a 200 answer with a version, `NotPresent` a refused connection on the basis `ConnectionRefused` that cites the probe, and a requested probe is never `OutOfScope` (a timed-out probe therefore never closes it). A gap never contradicts an outcome;
  - the basis `ConnectionRefused` is used only for `runtime_api.version`, and cites probes, each refused;
  - a probe is not an `Observed` fact for a condition: no finding rests on it.
- **Reference rows are the placements' own facts (PR-4a,
  [`docs/runtime-artifacts.md`](runtime-artifacts.md)):**
  - V1: a row's reference set is a `ReferenceManifest` knowledge entry;
  - V2: a row names a placement exactly when it is not `Absent`, and that placement is under the
    `install` root at the row's member path;
  - V3–V5: a `File` row is a stable, read file whose artifact has the observed SHA-256; a `Symlink`
    row a stable link whose first target text is the observed one; a `Directory` row a directory;
  - V6: a `KindDiffers` row names the placement's own kind, and a member kind that differs from it;
  - V7: `NotCompared` exactly for a placement that is not stable, or a file that was not read;
  - V8: `Absent` only when `artifacts.discovery` is `Complete`, and never at a placement's path;
  - V9: one row per reference set, release, and member;
  - V10: a release claim by reference matches lists every placement, rests on a complete
    discovery, and its candidates are exactly the releases every placement matches, recomputed
    from the rows;
  - V11: `artifacts.release` is `Complete` exactly when there is such a claim, discovery is
    complete, and no candidate has an `Absent` row;
  - V12 (PR-4c-2c): one release claim per product, with unique candidates. An open claim (basis
    `SelfReportedCommit`) is made only for an install with a `ReferenceManifest` knowledge entry,
    never beside a claim by reference matches of its product, and lists at least one commit, each
    once. A commit is an `Embedded` assertion's field, value (7 to 40 lowercase hex digits), and
    evidence, of a claim in `components`. SIGIL never wrote the basis's earlier shape (`field`,
    `value`, `at`), so no session SIGIL wrote is affected.

  The rows' expected values, whether a release lists a member at all, and which commit a release
  reports come from the reference set, which a session does not hold. The engine's verifiers
  check them (`verify_reference_matches`, and `verify_release_claims` for the release claims).
- **Binary facts agree with the session (PR-4b-1 and PR-4b-2b,
  [`docs/runtime-artifacts.md`](runtime-artifacts.md#binaries)):**
  - B1: a record names a slice of the session, one record per slice;
  - B2: ELF and Mach-O facts are about an artifact of the matching format. A fat Mach-O slice's
    own header names its table entry's architecture, and no other slice of the table names it,
    unless the slice has the parser's gap for it;
  - B3: the slice's dependency `Declares` relations are unique, and exactly its distinct ELF
    NEEDED or Mach-O loaded-dylib names;
  - B4: imports are sorted, unique, and within `binary_imports`, an ELF's and a Mach-O's;
  - B5: a data value that is `Unknown` has its gap;
  - B6: a Go version is not empty;
  - B7: `artifacts.container` is `Complete` only with a complete discovery, facts for every ELF
    or Mach-O slice of the install, and no gap;
  - B8: `stripped` is unknown exactly when a `sections: ` gap says why;
  - B11 (PR-4c-2b): an ELF's `returns` are sorted and unique by function; each is a string with
    its symbol and the address it was read at, or an `Unknown` value with its symbol alone, never
    a number. A relocatable object has none. An `Unknown` one's gap is in the identity coverage
    (S1, S2), not in the record;
  - B12 (PR-4c-3b): a Mach-O object file's (`MH_OBJECT`) imports are `Unbound`, left for the
    linker, and no other slice's are. A `Dylib` import's ordinal is from 1, and its name is its
    ordinal's dylib: without a `load dylib: ` gap, every dylib-loading command's name was kept,
    in ordinal order, so ordinal n names the n-th loaded dylib, and a name is never unknown; with
    one, a name was kept at or before its ordinal's place;
  - S2 (PR-4c-2a): a session has at most one `artifacts.identity` entry. It is scoped to the
    install root, and is `Complete` only with a complete discovery and facts for every slice of
    the install's ELF and Mach-O files, none of them a Mach-O, and none a Go ELF without section
    headers, a linked ELF whose loader's dynamic symbols the parse did not read, or one with an
    `Unknown` return (PR-4c-2b), unless it is an NVIDIA library that was not scanned (it then has no
    returns; one with returns was scanned and is not exempt); or `Partial` with its gaps; or the
    discovery's state when discovery did not finish. A session without an install may have it
    `Skipped` for `--install-dir`, scoped to the audit;
  - S3 (PR-4c-2a): a signature hint is of a slice with ELF facts: an `Export` hint at
    `Symbol(value)`, a `GoFunction` hint in `.gopclntab` of a slice with Go build info, a
    `String` hint in `.rodata`, `.rodata.*`, or `.lrodata`. No slice of an input whose
    `binary.identity` is `OutOfScope` has one: it was not scanned.

  Whether the gaps are right is the parser's contract: `validate` checks the stored results
  against each other, not against the file's bytes.
- **A binary inspection's inputs agree with their coverage (PR-4b-2a,
  [`docs/binary-inspect.md`](binary-inspect.md)):**
  - B9: every `binary.container` entry is scoped to the instance of a binary root, and each input
    has exactly one. Its state is the one the input implies (`expected_binary_container`):
    `Complete`; `Partial` with the record's gaps (`not parsed` without a record); `Unsupported` for
    anything but ELF or Mach-O; `Error` for a read that saw a change or a removal; or `BudgetExceeded`
    over `binary_bytes`. The state must match exactly, except that a `BudgetExceeded` needs only
    its budget and limit exact, with `used` at most the limit. Any other state, `NotPresent` and
    `OutOfScope` among them, is invalid. A missing entry is invalid too: `outcome()` closes a
    check when every entry present closes, so a dropped entry would otherwise close it;
  - S1 (PR-4c-2a): a `binary.identity` entry is scoped to the instance of an input of a binary
    inspection. In a session with a `binary_scan_bytes` budget (every session since PR-4c-2a),
    each input has exactly one; otherwise at most one (a session written before has none). It
    names no budget: the scan's limit is in its gap. Its state is one the input implies
    (`expected_binary_identity`): the `binary.container` state when the container was not read;
    `Unsupported` (`string scan: ELF only`) for a Mach-O; `Partial` (`not parsed`) for an ELF
    without facts; otherwise `Complete`, or `Partial` with scan gaps only (`string scan: …`,
    sorted and unique, the budget's naming the request's `binary_scan_bytes`). A Go ELF without
    section headers must list `string scan: no section headers`, and a slice whose section header
    table was read never does. A linked (not relocatable) ELF whose facts carry
    `symbols: no section header table`, `symbols: no readable section header table`, or
    `symbols: no SHT_DYNSYM` must list `string scan: a name not read`: its loader has dynamic
    symbols the parse has no `.dynsym` for, so the export needle could not look at its exports.
    A Go ELF whose section header table was read may list `string scan: no .gopclntab section`,
    `string scan: .gopclntab header not understood`, or
    `string scan: .gopclntab is not the bytes mapped at its address` (the model sees no section
    names or bytes); no other ELF does. Each `Unknown` return of its facts must be listed as
    `returned value: <function>: <why>`, and no other such gap may be (PR-4c-2b); an input whose
    facts have a return was scanned, so it is never `OutOfScope`.
    When a claim on the input's slice names `cuda-runtime`,
    `cuda/cublas`, or `cuda/cublasLt`, `OutOfScope` (ADR-010) is admitted too: the model has no
    name database, so it cannot tell a file the engine excludes by its file name from one whose
    SONAME alone is NVIDIA's, which the engine scans;
  - B10: a session with a binary root is a binary inspection: only binary roots, static, no
    active feature, no model filter, no process environment read, no model, and one instance per
    root, at the root's path, discovered by `Argument`. `Argument` appears on no other instance
    (but the unit of a `service-unit` root, below), and the root ID prefix `binary-` is reserved
    for `binary-<n>`.
- **A service unit agrees with the installation it names (PR-4d-1):** a `service-unit` root comes
  with an `install` root and holds exactly one instance: at the root's path, discovered by
  `Argument` only (the one root besides the binary roots where `Argument` may appear), read. The
  session then has exactly one `ServiceUnit` source, naming that instance. A `ServiceUnit` source
  names an instance of that root, the key `ExecStart`, and a line from 1, and only the install
  root's `bin/ollama` (at the root's path plus `/bin/ollama`) carries one.
- **Observed processes agree with what they link (PR-4d-2):**
  - P1: a `ProcessExe` source names a recorded process whose `exe` is that instance, once; a process whose `exe` is an instance is named by that instance's `ProcessExe` source;
  - P2: a mapping's instance has the mapping's `dev:ino`;
  - P3: `processes.observed` entries are scoped to the audit or to a recorded process, once each;
  - P4: a process is recorded once;
  - P5: when `processes.observed` is required, there is an entry for the audit and one for every recorded process. A runtime's entry (role `ollama serve`) is never `OutOfScope`, whether the check is required or not. A session from before PR-4d-2 does not require the check and has no entry, so P5 holds of it;
  - P6: a process's `maps_read` agrees with its `mappings` and with its entry. `NotRead` has no mapping, and `Part` at least one. A `Complete` entry is about a process read `Whole`. An `Unavailable` or `OutOfScope` one is about a process `NotRead` whose executable is not linked: linking takes the identity, which was not read. An `OutOfScope` one is about a process that holds a recorded listener, the only process the engine records outside the runtime's tree.
- **Code facts agree with the request and the inputs (PR-5a, [below](#code-analysis-pr-5a)):**
  - C1: `request.code` is only for a binary or installation inspection, with a `binary_code_bytes` budget. A
    binary inspection has code facts only with `request.code`;
  - C2: with `request.code`, each input has exactly one `binary.code` entry, scoped to its
    instance. Without it, there is none;
  - C3: each entry is in the state its input implies (`expected_binary_code`, listed below);
  - C4: a binary inspection's code facts are about slices whose input's `binary.code` is
    `Complete` or `Partial`;
  - An installation code request has one `artifacts.code` root summary and one entry per
    distinct ELF or Mach-O content. Its summary reflects discovery and every content entry;
    analyzed code facts require a stable placement and parsed slice. Older installation
    sessions without the request remain readable.
  - C5: in every value, a `Load` reads 8, 16, 32, or 64 bits, a `Low` keeps 8, 16, or 32 bits of
    a value that is not a `Low`, and a `Set` has 2 to 4 members, none a `Set` or `Unknown`. The
    values are call arguments, `Indirect` call targets, predicate atoms, and guard comparisons,
    with the values nested in each;
  - C6: an `Import` hint is at `Symbol(value)`, and `value` is an import of its slice's ELF or
    Mach-O facts. On a Mach-O slice, the import's library must be looked up for the hint's feature
    (PR-4c-3b, #105): bound to `/usr/lib/libSystem.B.dylib`, found by flat lookup, or an object
    file's, for any feature; bound to `/usr/lib/libc++.1.dylib`, for a `cxx.*` feature only. C6
    does not check that the capability table maps the name to the feature (the table is the
    engine's): evaluation refuses, under a capability denial, a session whose hints are not the
    ones the table gives (#51).

  C1 and C4 are about a binary inspection. Outside one, code facts are the M1 analyzer's (plan
  §4.6.5), which the golden install examples carry.
- **Records that repeat a result agree with it:**
  - a predicate check or an identity code check agrees with the obligation result it decides;
  - a `ProfileMismatch` is scoped to a slice and names obligations that failed there;
  - a mapping listed in load facts is one recorded for its process, of that file, and mappings
    are not listed as unobservable;
  - `ReferenceVerified.rule`, and the rule a search path or spawn relation names, agree with the
    rule support they rest on.
- **Claims do not exceed their evidence:**
  - every condition is decided as its record settles (the table above);
  - a finding has every condition `Met` and evidence;
  - an open question has something open and nothing refuted;
  - P1 (#51): a capability violation (policy rule `policy:capabilities.deny.<feature>`) is about a
    slice and cites every call site of that slice whose target is an import the slice's `Import`
    hints give the feature, each once, and nothing else, at least one; at most one per slice and
    feature;
  - P2 (#51): a capability open question (rule `binary.capability_call`) is about a slice, has one
    unknown condition `calls:<feature>`, cites every import of the feature, each once, and nothing
    else, at least one, of a slice that calls none of them directly and has no violation of the
    feature; at most one per slice and feature;
  - a session with a P1 or P2 result records one capability table (`SignatureDb`, id
    `capabilities`): the one its binaries' hints and call sites were made with. These rules say
    that the results agree with the session, not that its policy gave them: `sigil session
    verify` checks that ([policy](policy.md#verifying-a-session-against-its-policy));
  - an identity status is the one its assertions support (PR-4c-1): `ReferenceMatched` needs a
    matched `KnownHash`; `Corroborated` a `CodeCheck` whose result is `Match`, and no matched
    `KnownHash`; `NameOnly` a `SelfName`, an `Embedded` value, or a `Required` assertion, and
    neither of those; `Unidentified` none of these; `Conflicting` two identity assertions or
    versions at least. `Signature` counts for none;
  - I1: every `KnownHash` is the reference row, with its reference, release, and member, of a
    placement of the claim's artifact, and `matched` is that row's result;
  - `TargetVerified`, and the `matched` obligations of a `FeatureMatch`, name obligations that
    passed in a `ProfileMatch` for that profile and slice, with locations;
  - `ReferenceVerified` is about the reference artifact itself.
- **Premises are carried:**
  - a fact or condition resting on a `FeatureMatch` carries its unverified premises as unresolved;
  - a condition resting on a load fact carries the fact's unresolved premises;
  - a `Met` or `NotMet` condition has no unresolved premise;
  - `would_evaluate` is never stronger than `candidate`.
- **The recorded outcome is consistent:**
  - the verdict is the maximum recorded action;
  - the counts match the findings' decisions;
  - `Incomplete` names exactly the required checks that are not closed and the open questions treated as gaps;
  - `Complete` requires every required check to have coverage, all of it closing.

- **Dependency candidates and values (PR-4d-3, DV1–DV19):** detailed observed sources,
  candidate contexts and new check commitments obey the following invariants. Legacy records
  without those additions keep their previous behavior. Structural validation checks internal
  consistency, including exact recorded path reachability and search-rule sources. Collector
  and analyzer tests establish producer guarantees; validation does not attest observation
  truth, reproduce every host-loader stage, or re-collect anything.

| ID | Invariant | Rejection example |
|---|---|---|
| DV1 | A detailed observed value is in observe mode, source Proc, with a recorded full ProcessRef | a static value uses InitialEnvironment |
| DV2 | Cwd reads require Cwd keys, EffectiveUid User keys, EffectiveGid Group keys, InitialEnvironment allowlisted Env keys | EffectiveUid on Group |
| DV3 | InitialEnvironment requires request.observe_env; only a complete read produces Absent | environment observation under opt-out |
| DV4 | Detailed observation role is the process's known runtime role or an `observed:<64 lowercase hex>` label; no child semantic role is inferred | parent runtime role assigned to unrelated descendant values |
| DV5 | A contextual Candidate's requester is a stable read placement of from's artifact/slice | from names another file's slice |
| DV6 | Its needed name is declared by that ELF; its terminal candidate is stable/read compatible ET_DYN | SONAME-only or wrong machine match |
| DV7 | ABI metadata is present on both sides and all three fields agree; x86_64/aarch64 slice labels agree with e_machine | Arch::Other accidentally equals another machine |
| DV8 | loader_chain is ordered, nonempty, unique, ends at requester and consists of compatible stable ELF placements connected by locally valid exact-prefix contextual Candidates of the same process/static context | unrelated ancestors or mutually self-certifying longer chains |
| DV9 | process=None implies no contextual values; process=Some references a recorded process | orphan process context |
| DV10 | Contextual values are the exact required source-witness input set, belong to the full process identity and are unique per recorded key; only qualified Cwd and LD_LIBRARY_PATH are allowed | unused/ambiguous values or another worker's initial environment |
| DV11 | LdLibraryPath needs Known initial LD_LIBRARY_PATH under opt-in; configured/Unknown/Absent values cannot supply a directory | Configured setting silently used as effective startup env |
| DV12 | Newly required values.observed has an audit entry and an entry for every recorded process; known outside holders are OutOfScope while maybe-runtime holders stay Partial | a no-listener descendant disappears from value coverage |
| DV13 | With known recorded process and observer mount namespaces, a decided mapping namespace comparison agrees with their equality | same namespace recorded but mapping says No |
| DV14 | Every attached path_proof has a published containing directory root, exact ordered normal parent names, stable own placement semantics and at most 40 parents; missing proof supplies no ancestors | a fabricated root, dot component or truncated parent list |
| DV15 | A contextual Candidate is reachable from its reconstructed lookup path through shared recorded directory/link evidence, with exact terminal InstanceId membership; DirectPath additionally requires raw slash and matching reconstructed search_dir | search_dir=/opt/other while candidate=/opt/ollama/libfoo.so |
| DV16 | Validation builds borrowed process/value/coverage/declaration/path/source-component indexes once; per-candidate checks use direct components and bounded paths; prefix grounding sorts once then walks a trie | a candidate loop rescans whole tables/settings or every adjacency scans all Candidates |
| DV17 | Context.search agrees with via and derives exact search_dir from the indicated ELF entry/owner, shared default or selected initial value | Runpath with no DT_RUNPATH, /usr/local labeled DefaultDir |
| DV18 | Each prefix edge is backed by a locally valid detailed Candidate with that exact ordered prefix and full process/static identity; process roots match recorded executable and observer namespace | declaration-only ancestor, invalid parent or a legacy Candidate supplies ancestry |
| DV19 | Complete consistent normal parent facts may be shared across stable in-root leaves without claiming per-leaf traversal binding | A's proof repairs missing parent observations, but cannot repair unstable B or conflicting parent IDs |

The exact observation-label digest is a producer guarantee (SHA-256 of the serialized full
ProcessRef); validation checks the `observed:<64 lowercase hex>` shape and known role
membership. ProcessRef remains the authoritative identity. Similarly, environment absence
needs a complete producer read; structural checks cannot prove the recorded stream truthful.

It does **not**:
- evaluate policy, derive required checks, or decide whether a `NotPresent` basis is acceptable
  for a particular check;
- recompute an analysis from its inputs: an access conclusion from the node metadata, a
  predicted value from the values it was predicted from, a binding from the search order, a
  release set from the identity claims of its files, or a reference row's expected value from the
  reference set.

Those belong to the engine and its collectors (PR-3a and later). The engine computes decisions and
the outcome from a policy: see [`docs/policy.md`](policy.md).

## Validation cost

Validation builds borrowed indexes once per call for roots, artifacts, slices, instances,
binary facts, import names, dependency declarations, input coverage checks, and fat
Mach-O architectures. Membership-only indexes use the standard library's randomized hash
maps/sets, with capacity reserved from the session. Checks share those indexes instead of
repeatedly building the same ID sets or walking the whole session. Sorted traversal remains
where diagnostics depend on it. For repeated binary inputs of fixed size, these paths take
expected O(N log N) work and O(N) auxiliary space; they no longer do O(N²) lookups.

For detailed dependency/value records, the same index also borrows full ProcessRefs, ValueIds,
observed process/key occurrence counts, roles, listeners and check/scope coverage summaries.
It indexes raw ELF/source component offsets once and builds the shared pure `PathIndex` once.
Generation and validation use that resolver for normal parents, symlinks and exact terminal
InstanceId membership. Per-candidate checks use direct source components and bounded path
walks instead of rescanning all values, settings or candidates. Grounding contextual chains
sorts R relations once by chain length and walks a prefix trie: O(R log R + L), for L total
chain references. Diagnostic order remains the original relation order. Fixed path limits
(40 normal parents, 40 link hops, 65,536 bytes and 256 lookup components) apply to saved JSON
as well as generated sessions.

The hot path also avoids diagnostic strings on success, cloned call lists, and temporary
per-input collections. Empty/singleton function, call, and capability tables stay inline;
larger capability tables keep sorted keys. Coverage uniqueness uses the borrowed check and
full typed scope, formatting a key only for a duplicate. Identity checks fold the slice facts
in one pass. Public single-input expected-coverage helpers keep their signatures and do not
allocate a session-wide index.

Invalid sessions still report the same errors in the same order. First-record lookups keep
the first match; B9 keeps its last-instance lookup, while C2/S1 keep the last binary instance
and report errors in ID order. Rules that inspect all matching records, including C4 and fat
Mach-O architecture checks, still consider duplicate records. Regression tests pin these
distinctions and the order of missing-call diagnostics.

`ValidatedSession::new` consumes and validates a session, exposing only an immutable
`as_session` reference. The CLI's `session verify` passes this value to
`policy::verify_validated`, so it validates once. `into_inner` returns editable data that must
be validated again. The existing `policy::verify(&Session, ...)` continues to validate its
input, and both entry points perform the same policy checks and comparisons. A compile-fail
doctest checks that the validated data cannot be edited through its accessor.

Reproduce the #109 scaling measurement with the existing ignored benchmark:

```sh
cargo test --locked -p sigil-engine --test capability_session \
  capability_evaluation_scales_with_the_slices -- --ignored --nocapture
```

It repeats example 16 under distinct artifact, input, and root IDs, and prints `evaluate`,
`validate`, and `policy::verify` times. Representative debug measurements with Rust 1.93.0 on
Linux x86-64, comparing `6d1dfe4`, the first indexed version (`ccb128c`), and the final version:

| Binary inputs | Before | First indexes | Final |
|---|---:|---:|---:|
| 500 | 60.93 ms | 22.45 ms | 14.50 ms |
| 1,000 | 220.53 ms | 44.64 ms | 29.20 ms |
| 2,000 | 845.40 ms | 93.30 ms | 62.24 ms |
| 4,000 | 3,430 ms | 215.92 ms | 134.62 ms |

Doubling from 2,000 to 4,000 inputs takes **2.16×**, compared with **4.06×** before;
4,000-input validation is about **25.5× faster**. These are local timings, not CI thresholds.
Adding `--release` to the command measures the optimized build.

A separate release profile using the same fixture builder and policy, timing 15 validations
after evaluation and taking the median, compared `ccb128c` with the final version. At 4,000
inputs it fell from **43.20 ms to 16.51 ms (2.62× faster)**; at 16,000, from 212.51 ms to
113.32 ms. Valgrind's allocation totals for that harness with zero versus one validation at
4,000 inputs give **313,584 → 78 allocations (99.98% fewer)** and **27,925,826 → 6,284,695
allocated bytes (77.50% fewer)**. These deltas include the fixed measurement/reporting overhead;
they measure total allocated bytes, not peak resident memory.

Compatibility was also checked against the prior implementation on 12,605 generated inputs:
3,709 valid sessions, 4,854 invalid sessions, and 4,042 deserialization errors. All validation
errors (including their order and text) and public expected-coverage results matched.

## Example: FAIL and INCOMPLETE

This excerpt of `schemas/examples/session-v1/04-fail-incomplete.json` is a specification example,
not a SIGIL measurement. It shows four things together:
- a `TargetVerified` rule, with the value, binding, and access records next to it;
- a confirmed finding whose four conditions each name one of those records, which settles `Met`;
- an unrelated required check skipped in static mode;
- the outcome: `Fail` and `Incomplete`.

The full session validates. `crates/sigil-model/tests/docs.rs` checks this excerpt against
`$defs/SessionExcerpt` and against that file.

```json
{
  "values": [
    {
      "id": "val:llama-server (per model)/user/predicted",
      "process_role": "llama-server (per model)",
      "key": "User",
      "value": {"Known": "ollama"},
      "origin": {
        "PredictedLaunch": {
          "rules": ["systemd.User", "topology.user_inherited"],
          "from": ["val:ollama serve/user/configured"]
        }
      },
      "applies_to": []
    }
  ],
  "rule_support": [
    {
      "profile": "ggml.backend-loader@2",
      "rule": "evaluate",
      "slice": "sha256:1111111111111111111111111111111111111111111111111111111111111111#x86_64@0",
      "support": {
        "TargetVerified": {"obligations": ["evaluate.score_call", "evaluate.close_reached"]}
      }
    }
  ],
  "bindings": [
    {
      "process_role": "llama-server (per model)",
      "site": {
        "slice": "sha256:1111111111111111111111111111111111111111111111111111111111111111#x86_64@0",
        "call": "cs:0xe26d"
      },
      "symbol": "_Z15dl_load_libraryRKNSt10filesystem7__cxx114pathE",
      "analyzed_definer": "inst:lib/ollama/libggml.so.0.13.1",
      "state": {"Verified": {"scope": ["inst:lib/ollama/libggml.so.0.13.1"]}}
    }
  ],
  "access": [
    {
      "id": "access:lib/ollama",
      "target": "/usr/local/lib/ollama",
      "runtime": {"Value": {"value": "val:llama-server (per model)/user/predicted"}},
      "chain": [
        {
          "path": "/usr/local/lib/ollama",
          "uid": 0,
          "gid": 0,
          "mode": 16895,
          "sticky": false,
          "is_symlink": false,
          "acl": "Absent",
          "read_only_mount": "No"
        },
        {
          "path": "/usr/local/lib",
          "uid": 0,
          "gid": 0,
          "mode": 16877,
          "sticky": false,
          "is_symlink": false,
          "acl": "Absent",
          "read_only_mount": "No"
        },
        {
          "path": "/usr/local",
          "uid": 0,
          "gid": 0,
          "mode": 16877,
          "sticky": false,
          "is_symlink": false,
          "acl": "Absent",
          "read_only_mount": "No"
        },
        {
          "path": "/usr",
          "uid": 0,
          "gid": 0,
          "mode": 16877,
          "sticky": false,
          "is_symlink": false,
          "acl": "Absent",
          "read_only_mount": "No"
        },
        {
          "path": "/",
          "uid": 0,
          "gid": 0,
          "mode": 16877,
          "sticky": false,
          "is_symlink": false,
          "acl": "Absent",
          "read_only_mount": "No"
        }
      ],
      "capabilities": [
        {
          "capability": {
            "ReplaceEntry": {"dir": "/usr/local/lib/ollama", "entry": "libggml.so.0.13.1"}
          },
          "conclusion": {
            "UntrustedHolder": {"who": "Anyone", "via": "/usr/local/lib/ollama", "how": "ModeOther"}
          }
        }
      ]
    }
  ],
  "findings": [
    {
      "id": "finding:loader.candidate_or_library_replaceable@lib/ollama/libggml.so.0.13.1",
      "rule": "loader.candidate_or_library_replaceable",
      "kind": "Loader",
      "subject": {"Instance": "inst:lib/ollama/libggml.so.0.13.1"},
      "summary": "Anyone can replace libggml.so.0.13.1, which the per-model llama-server binds to (specification example)",
      "conditions": [
        {
          "id": "rule_supported:evaluate",
          "state": {
            "Met": {
              "evidence": {
                "Behavior": {
                  "profile": "ggml.backend-loader@2",
                  "rule": "evaluate",
                  "slice": "sha256:1111111111111111111111111111111111111111111111111111111111111111#x86_64@0"
                }
              }
            }
          },
          "unresolved": []
        },
        {
          "id": "untrusted_write:library",
          "state": {
            "Met": {
              "evidence": {
                "Access": {
                  "access": "access:lib/ollama",
                  "capability": {
                    "ReplaceEntry": {"dir": "/usr/local/lib/ollama", "entry": "libggml.so.0.13.1"}
                  }
                }
              }
            }
          },
          "unresolved": []
        },
        {
          "id": "runtime_principal_known",
          "state": {
            "Met": {
              "evidence": {
                "Value": {"value": "val:llama-server (per model)/user/predicted", "needs": "Known"}
              }
            }
          },
          "unresolved": []
        },
        {
          "id": "binding:llama-server (per model)",
          "state": {
            "Met": {
              "evidence": {
                "Binding": {
                  "process_role": "llama-server (per model)",
                  "site": {
                    "slice": "sha256:1111111111111111111111111111111111111111111111111111111111111111#x86_64@0",
                    "call": "cs:0xe26d"
                  },
                  "definer": "inst:lib/ollama/libggml.so.0.13.1"
                }
              }
            }
          },
          "unresolved": []
        }
      ],
      "evidence": [
        {"Instance": {"instance": "inst:lib/ollama/libggml.so.0.13.1"}},
        {"Access": {"access": "access:lib/ollama"}},
        {"Value": {"value": "val:llama-server (per model)/user/predicted"}},
        {
          "Code": {
            "slice": "sha256:1111111111111111111111111111111111111111111111111111111111111111#x86_64@0",
            "loc": {"CallSite": "cs:0xe26d"}
          }
        }
      ],
      "limits": ["ACLs were evaluated only where readable"],
      "default_severity": "Fail",
      "decision": {
        "action": "Fail",
        "source": "default:loader.candidate_or_library_replaceable",
        "reason": null,
        "expires": null
      }
    }
  ],
  "coverage": [
    {
      "check": "exposure.binds",
      "scope": "Audit",
      "state": {"Skipped": {"by": "ModeDisabled"}},
      "budget": null
    }
  ],
  "outcome": {
    "verdict": "Fail",
    "completeness": {"Incomplete": {"missing_required": ["exposure.binds"], "gaps": []}},
    "confirmed_failures": 1,
    "confirmed_warnings": 0,
    "policy_time": "2026-10-07T07:00:00Z"
  }
}
```

## Type map

| Concept | Rust type | Purpose |
|---|---|---|
| Session root | `Session`, `SchemaVersion`, `ToolInfo`, `KnowledgeRef`, `RunRequest`, `ObservationMeta` | One run. Knowledge hashes, the request (deterministic), and observation metadata (not analysis) |
| Content and placement | `Artifact`, `Slice`, `FileInstance`, `InstanceContent`, `StatInfo`, `Stability` | What was read and where it was found, with change detection |
| Model store | `Model`, `ModelProvenance`, `ModelLayer`, `LayerRole`, `BlobLookup`, `LicenseText` | One manifest, what its path says, its layers as written with how each blob lookup ended, and the license text read |
| Process observation | `ProcessObs`, `ProcessRef`, `MappingObs`, `MapsRead`, `NsInode` | What was seen in a process during the observation (`at`): its name, arguments, executable, network namespace, whether its fds could be listed, and its mappings, with how much of its `maps` they stand for (`maps_read`: `Whole`, `Part`, or `NotRead`; PR-4d-2) |
| Listeners | `Listener`, `Protocol`, `ListenerOwner` | Listening sockets in SIGIL's network namespace, and who holds each one as far as the readable fd tables show. Never attributed by port |
| Active probes | `ActiveFeature`, `ApiProbe`, `ProbeResult`, `ProbePhase` | What `--active` asked for (`request.active`) and how each probe ended. A refused connection is an observation (`NotPresent` with basis `ConnectionRefused`); a timeout is not |
| Evidence | `EvidenceRef`, `Loc`, `ConfigRef`, `Basis`, `RuleSupportRef` | Typed pointers into the session. How each fact was obtained |
| A: identity | `ComponentClaim`, `IdentityAssertion`, `IdentityStatus`, `VersionAssertion`, `ReleaseClaim` | Every identity source kept. Releases are sets |
| Binary facts | `BinaryFacts`, `ContainerFacts`, `ElfFacts`, `ElfImport`, `DataSymbol`, `DataValue`, `GoBuildInfo`, `GoModule`, `GoSetting` | What a binary's own bytes say: interpreter, names, NEEDED in order, search paths, notes, symbol counts and imports, known embedded values, Go build info, and the gaps |
| Reference matches | `ReferenceMatch`, `MemberResult`, `MemberKind`, `EntryKind` | One placement of the install root, or one member absent from it, compared with one release of a reference set. A placement that was not read says why (`NotReadReason`, which gained `Directory` and `NotFollowed`, a symlink of the install, in PR-4a) |
| B: presence | `FeatureHint`, `Signal` | A feature signal exists. Today, one `Import` hint per capability import of a slice |
| C: code | `CodeFacts`, `Function`, `CallSite`, `ArgValue`, `PredicateCheck`, `CloseCheck`, `GuardRegion`, `ParamMapping` | Reconstructed calls, values, and checks of one slice. A binary inspection's code analysis records functions and call sites only |
| Relations | `Relation` (`Declares`, `Candidate`, `SymbolCandidate`, `ProfileMatch`, `SearchPath`, `Spawns`), `ObligationResult`, `BindingPremise` | Dependencies, profile obligations, search paths, topology, binding |
| D: behavior | `RuleSupport`, `Support`, `LoadFacts`, `LoadFact`, `Tri`, `ProcessValue`, `ValueOrigin` | Per-rule support (recorded once) and per-file facts, with premises and value provenance |
| Access | `WriteAccess`, `NodeAccess`, `CapabilityAccess`, `AccessConclusion` | Who can write where, from observed metadata |
| Coverage | `Coverage`, `CoverageState` | What was checked and how far |
| E: findings | `Condition`, `CondState`, `CondEvidence`, `ValueNeed`, `Settles`, `Finding`, `OpenQuestion`, `PolicyViolation` | Conditions that name their records; technical conclusions, open questions (the analysis's, and the capability ones evaluation makes, #51), and organizational violations, kept in separate lists |
| Policy and outcome | `PolicyDecision`, `OpenQuestionDecision`, `Outcome`, `Verdict`, `Completeness` | The policy's treatment, and the two independent results |
| Text and IDs | `UntrustedText`, `ArtifactId`, `InstanceId`, `CheckId`, `RuleId`, `ProfileRef`, … | Escape-only display of input text. One newtype per identity domain |

## Which build wrote a session

`tool.git_rev` names the source of the SIGIL that wrote the session. `crates/sigil-cli/build.rs` asks git for it when SIGIL is built, so nothing is spawned at run time. `sigil --version` and the Markdown reports show it after the version.

| Build | `tool.git_rev` |
|---|---|
| A checkout without changes | the full commit ID |
| A checkout with changed, staged, or untracked files | the commit ID with `-dirty` |
| A source archive, a repository without a commit, or a machine without git | `null` |
| An archive unpacked inside another repository | `null`, because that repository's commit is not SIGIL's |
| A checkout git refuses to read, such as one another user owns (`safe.directory`) | `null` |

- Files that git ignores do not count as changes.
- `-dirty` does not say what changed. Two builds with the same `-dirty` value may differ.
- The value depends only on the commit and the state of the tree. It holds no time, path, or host name. A checkout and an archive of one commit give different binaries, because one holds the commit ID.
- The browser viewer's wasm does not depend on `sigil-cli`, so its bytes do not change with the commit.
- The build script runs at every `cargo build`. A change in any crate, or a new commit, always updates the value.

## Determinism

- Serializing a session value is deterministic: there are no hash maps and no floats.
- `Session::canonicalize` sorts the lists whose order carries no meaning, so discovery order does not change the bytes.
- Lists whose order is evidence are never sorted:
  - call arguments;
  - obligation locations;
  - conditions;
  - predicate atoms;
  - guard branches;
  - link chains and ancestor chains;
  - unresolved premises;
  - a model's layers (manifest order).
- Timestamps are kept. `ObservationMeta` is recorded but is not part of analysis, and `Outcome.policy_time` is an input that re-analysis reuses.

## Binary inspections (PR-4b-2a and PR-4b-2b)

`sigil binary inspect` writes a session whose scan roots are its inputs:
- **Roots.** Each input is a root `binary-<n>`, numbered from 1 in the order of first appearance (a
  file named twice is one input). The root's path
  is the file, after the symlinks in the argument are resolved. The canonical order sorts roots
  as text (`binary-10` before `binary-2`), so reports sort binary roots by their number.
- **Instances.** Each root has one instance: ID `inst:binary-<n>/<file name>`, at the root's path,
  discovered by `Argument` (named on the command line).
- **Coverage.** Each input has one `binary.container` entry, scope `Instance`: its status
  (B9 above), and one `binary.identity` entry (S1 above). Under the default policy, the request's
  audit is `binary`. Without code analysis, its required checks are `binary.container`,
  `binary.identity`, and `binary.dependencies`. With code analysis, each input also has one
  `binary.code` entry (below).
  `request.budgets` holds `binary_scan_bytes` (default 64 MiB).
- **Facts.** An ELF or Mach-O input's facts are `BinaryFacts` records and their `Declares`
  relations, as for an installation. A fat Mach-O has one record per valid architecture slice.
- **Signature hints** (PR-4c-2a). An ELF input's scan adds one `FeatureHint` per needle found
  (S3), as an installation's does: `signal` `Export` (`value` the matched export's name, `at`
  `Symbol(<name>)`), `GoFunction`, or `String` (`value` the needle, `at`
  `Section { name, offset }`). A hint says that the name is in the file, never that its code runs
  ([binary inspection](binary-inspect.md#signatures)).

## Code analysis (PR-5a)

A binary inspection can also analyze code. For each input, it records where the capability
imports are called directly. Code analysis is requested with `sigil binary inspect --code` (the
engine's `BinaryRequest`, with code budgets).

**The request.**
- `request.code` is `true`. Only a binary inspection may set it (C1).
- `request.budgets` gains `binary_code_bytes` (default 256 MiB). It is the only code budget
  recorded. The other limits are constants (below).
- Under the default policy, the audit gains `binary_code`, and the required checks gain
  `binary.code` ([`docs/policy.md`](policy.md)).

The following input-summary rules describe marker-absent legacy sessions. The
[marked multiarchitecture contract](#multiarchitecture-evidence-reader-m3-a) adds
slice diagnostics and its own aggregation rules.

**`binary.code`.** Each input has exactly one entry, scope `Instance` (C2). Its state is the one
the input implies (C3, `expected_binary_code`):
- **the container's state, copied, with no budget**, when the input has no container to analyze:
  `BudgetExceeded` over `binary_bytes` (with the container's `used`), `Error` for a read that saw
  a change or a removal, or `Unsupported` with `not a supported ELF or Mach-O container`;
- **`Unsupported` with `code analysis: x86-64 ELF64 little-endian only` (`CODE_UNSUPPORTED`),
  with no budget**, for a container whose code is not analyzed: a Mach-O or fat file, an ELF of
  another machine, and an x32 or big-endian ELF. `ElfFacts.abi` records class, byte order and
  machine when available; legacy facts can omit it.
  An x32 or big-endian ELF can still have the arch `x86_64`, and this state is admitted for it too;
- **`Complete` or `Partial`, with the budget `binary_code_bytes`**: its `used` (the bytes read for
  code) and its `limit` (the request's). `Partial { missing }` lists the gaps. A container with
  gaps of its own is still analyzed. An input whose slice was not parsed is `Partial` with
  `not parsed` and `used` 0.

`Complete` means that every reference to a capability import in the scanned code was confirmed as
a direct call, or turned out to be part of another instruction. A reference that is not confirmed
is a gap, never dropped.

- An analyzed input without a call site has no `code` entry. Without a gap, it is `Complete`.
- Absence is "no direct call site in the scanned code", never "not called". A call through a
  function pointer, a function linked statically into the file, and a raw system call are not
  found.
- One content named at two paths is two inputs of one artifact. It has one `CodeFacts`, for its
  slice, and two identical `binary.code` entries, one per input.

**Hints (B).** Every session with binary facts records one `FeatureHint` per slice and capability
import. This holds with or without code analysis, and for `inspect ollama --install-dir` too.
- `feature`: the capability's key (table below);
- `signal`: `Import`;
- `value`: the import's name, as the file has it. The match is exact (a Mach-O name without one
  leading `_`; a C++ name mangled, never demangled), and the import's version is not part of it;
- `at`: `Symbol(<name>)`.

A hint says that the file imports the function. It never says that the function is called: that is a
call site (C). When `binary_imports` cut the import list short, the hints are as short as the list.
A Mach-O slice's hints come only from its imports bound to libSystem, found by flat lookup, or an
object file's (PR-4c-3b), and from its imports bound to libc++ for libc++'s `cxx.*` names (#105).

| Key | Imports |
|---|---|
| `posix.network` | `connect`, `getaddrinfo`, `send`, `sendto`, `recv`, `recvfrom`, `socket` |
| `posix.file_read` | `open`, `openat`, `fopen`, `read`, `pread` |
| `posix.file_write` | `write`, `pwrite`, `fwrite`, `creat`, `rename`, `unlink` |
| `posix.process_spawn` | `execve`, `fork`, `posix_spawn`, `system` |
| `posix.dynamic_loading` | `dlopen`, `dlsym` |
| `posix.environment_access` | `getenv`, `setenv`, `putenv` |
| `posix.anti_debug` | `ptrace` |
| `cxx.file_read` | libstdc++'s `std::basic_ifstream`'s constructors that take a file name and its `open`: 18 mangled names (PR-4c-3c); libc++'s `std::basic_ifstream<char>::open`: 2 (#105) |
| `cxx.file_write` | libstdc++'s `std::filesystem` operations that create, remove, rename, copy, or resize, and `std::basic_ofstream`'s constructors that take a file name and its `open`: 70 mangled names (PR-4c-3c); libc++'s `std::filesystem` helpers for the same operations and `std::basic_ofstream<char>::open`: 15 (#105) |

The names and their sources are in `crates/sigil-engine/signatures/capabilities.toml`, and
[binary inspection](binary-inspect.md#capabilities-and-code---code) says which C++ names stay
unmapped and why.

**Code facts (C).** An analyzed input with at least one call site has one `CodeFacts`, for its
slice. Code analysis records functions and call sites only. `predicate_checks`, `close_checks`,
`guard_regions`, and `param_mappings` stay empty.
- **Call sites.** A call site is either:
  - a direct call or tail jump of a capability import: `target` is `Import { symbol, via }`,
    where `via` is `Plt`, `PltSec`, `Got`, or `Reloc` (a relocation of a relocatable object);
  - a call whose return value a recorded value takes (`ReturnOf`), transitively.

  Its `id` is `cs:0x<addr>`, and `caller` is its function. A call of a capability import has as
  many arguments as the import reads (`connect` 3, `dlopen` 2, …), in SysV order. Any other
  recorded call has all six.
- **Functions.** One `Function` per function with a recorded call site. Its bounds are an FDE of
  `.eh_frame` (`bounds: EhFrameFde`), and its `id` is `fn:0x<entry>`. `names` are the defined
  function symbols at `entry`, sorted. Only code with an FDE is analyzed.
- **Addresses.** In a linked file, an address is a virtual address. In a relocatable object
  (`.o`), it is a file offset.

**Argument values.** Each argument is the register's value at the call, propagated forward over
the function's control flow:
- `ConstInt`, or `ConstStr` for an address that an instruction forms and that holds a
  NUL-terminated string of at most 4 KiB in read-only data. An unrelocated immediate is never a
  `ConstStr`. In a relocatable object, an immediate under an absolute relocation (`R_X86_64_32`,
  `32S`, or `64`) of a defined symbol is an address, and a `ConstStr` when it points at a string;
- `Param { index }`: the function's own argument;
- `ReturnOf { call }`: the return value of a recorded call;
- `Load { base, offset, width, site }`: the bits loaded from `[base+offset]`, zero-extended.
  `width` is in bits: 8, 16, 32, or 64. A sign-extending load (`movsx`, `movsxd`) is
  `Unknown(NotModeled)`;
- `Low { value, bits }`: only the low `bits` are the value's. `Low { bits: 32 }` is a 32-bit
  register copy: `mov edi, edi` on `Param(0)` gives `Low(Param(0), 32)`, never `Param(0)`. 8 and
  16 are partial writes. A `Low` of a `Low` keeps the smaller width;
- `Set { members }`: 2 to 4 values that disagree at a join;
- `Unknown { reason }`: `ClobberedByCall`, `MergedDisagreeing`, `FromMemory`, or `NotModeled`. A
  stack address (a `lea` from an unknown base) is `NotModeled`.

**Budgets and limits.**
- Every byte of code, `.eh_frame`, PLT sections, and string data is charged to
  `binary_code_bytes` before it is read. A read over it is refused, and the analysis stops with
  the gap `binary_code_bytes: <limit> exceeded`. So `binary.code` is `Partial`, not
  `BudgetExceeded`.
- Section headers, symbol and relocation tables, and names are read through the container's parse
  cache, under `binary_parse_bytes`. A refusal there during code analysis is the code gap
  `code: binary_parse_bytes exceeded`, except while the names are filled (`Function.names` and
  an internal callee's `export_name`): a name left out is not a gap. Either way,
  `binary.container` never changes.
- The other limits are constants, not recorded in the request. Legitimate files stay far below
  them.

Each aggregate limit below counts per artifact. Reaching one records its gap and stops the
analysis. What was confirmed is kept, and each reference not yet confirmed is a gap
(`not confirmed: a limit was reached`). The function being decoded when the decoded-instruction
limit is reached gets `not decoded: a limit was reached` instead, and the one being solved when
the value-step limit is reached gets `not solved: a limit was reached`. A limit reached while the
image is built stops the analysis before the search, so no reference has a gap then. That is the
GOT slots, the relocations, the FDEs, the references (by text relocations), or
`binary_code_bytes`.

| Limit | Default | Counts | Gap |
|---|---|---|---|
| references | 65,536 | candidates, relocation references, and text relocations in code, before confirmation | `code: references limit 65536 reached` |
| FDEs | 1,048,576 | FDEs read from `.eh_frame` | `code: FDE limit 1048576 reached` |
| GOT slots | 1,048,576 | `JUMP_SLOT` and `GLOB_DAT` slots collected | `code: GOT-slot limit 1048576 reached` |
| relocations | 1,048,576 | a relocatable object's relocations, on code and on `.eh_frame` | `code: relocation limit 1048576 reached` |
| decoded instructions | 4,000,000 | instructions of all functions together | `code: decoded-instruction limit 4000000 reached` |
| value steps | 134,217,728 (2^27) | register-value work of all functions together, in every pass of each function's fixpoint and in the pass that keeps its calls' values. An instruction's transfer is 1 step, plus the size of a set it copies through part of a register. At a join, each predecessor examined is 4, and each register joined costs both sizes, or 1 beside an unknown value. A compare that must walk two values (their parts separate allocations), at a join or in the check that a block's output settled, costs both sizes. A value's size is its members times one more than its levels of loads | `code: value-step limit 134217728 reached` |
| call sites | 65,536 | recorded call sites, the `ReturnOf` closure included | `code: call-site limit 65536 reached` |
| name bytes | 16 MiB | bytes of names copied into recorded call sites | `code: name-byte limit 16777216 reached` |

The other limits do not stop the analysis:
- **listed gaps**, 256 distinct ones: later gaps are counted, not listed. One entry
  `code: <n> more gaps not listed` is sorted in with the others, where `<n>` counts every gap
  past the cap, repeats included;
- **one read**, 64 MiB (`MAX_READ`): a larger read is refused before it is charged, with the gap
  `code: <what>: a read of <n> bytes over the 64 MiB read limit`;
- **one function**: a function whose FDE is over 16 MiB is not decoded (`code: <symbol>
  referenced at <p>: function at <entry>: <n> bytes`), and one that passes 200,000 decoded
  instructions fails (`… function at <entry>: more than 200000 instructions`). So does one whose
  register values have not settled after 256 passes over one of its blocks, plus one for each
  block that leads to it (`… function at <entry>: values did not settle`). Such a function records no call site, and its references are
  gaps.

**Order.** `Session::canonicalize` sorts `code`, and each entry's `functions` and `call_sites`, by
their JSON text. The order is deterministic, but it is not numeric address order: `fn:0x1000`
sorts before `fn:0x40`. Call arguments keep their register order.

**Example.** This excerpt of `schemas/examples/session-v1/16-binary-code.json` is a specification
example. Its facts are the engine's results for the test fixture `suspicious_kernel-gcc-O2.o`, a
relocatable object whose function `kernel` calls `connect(0, 0, 0)`. Its path and stat are
synthetic. It shows:
- a request with code analysis, and its three required checks;
- the hint: the file imports `connect`;
- the call site: `kernel` (`.text` at file offset 0x40) calls `connect` at 0x4d through a
  relocation, with three constant arguments;
- `binary.code` `Complete`, with the 78 bytes read for code.

`crates/sigil-model/tests/docs.rs` checks it as it checks the example above. The preserved
example predates PR-4d-3's expanded catalog; a new inspection also requires
`binary.dependencies`.

```json
{
  "request": {
    "mode": "Static",
    "roots": [{"id": "binary-1", "path": "/home/user/src/suspicious_kernel-gcc-O2.o"}],
    "audit": ["binary", "binary_code"],
    "required_checks": ["binary.code", "binary.container", "binary.identity"],
    "budgets": {
      "binary_bytes": 68719476736,
      "binary_code_bytes": 268435456,
      "binary_imports": 4096,
      "binary_parse_bytes": 67108864,
      "binary_scan_bytes": 67108864
    },
    "observe_env": false,
    "model_filter": null,
    "active": [],
    "code": true
  },
  "hints": [
    {
      "subject": "sha256:aa3b172e12f6a1e4a0661c2a286bb1eb86901d830bb6d26fa7b1630aef2e0f4a#x86_64@0",
      "feature": "posix.network",
      "signal": "Import",
      "value": "connect",
      "at": {"Symbol": "connect"}
    }
  ],
  "code": [
    {
      "slice": "sha256:aa3b172e12f6a1e4a0661c2a286bb1eb86901d830bb6d26fa7b1630aef2e0f4a#x86_64@0",
      "functions": [
        {"id": "fn:0x40", "entry": 64, "end": 86, "bounds": "EhFrameFde", "names": ["kernel"]}
      ],
      "call_sites": [
        {
          "id": "cs:0x4d",
          "caller": "fn:0x40",
          "addr": 77,
          "kind": "Call",
          "target": {"Import": {"symbol": "connect", "via": "Reloc"}},
          "args": [
            {"ConstInt": {"reg": "rdi", "value": 0}},
            {"ConstInt": {"reg": "rsi", "value": 0}},
            {"ConstInt": {"reg": "rdx", "value": 0}}
          ]
        }
      ],
      "predicate_checks": [],
      "close_checks": [],
      "guard_regions": [],
      "param_mappings": []
    }
  ],
  "coverage": [
    {
      "check": "binary.code",
      "scope": {"Instance": "inst:binary-1/suspicious_kernel-gcc-O2.o"},
      "state": "Complete",
      "budget": {"budget": "binary_code_bytes", "used": 78, "limit": 268435456}
    }
  ]
}
```

## Identification (PR-4c-1)

The engine fills `components` for each ELF slice of an installation or a binary inspection one of
whose names its database knows ([runtime artifacts](runtime-artifacts.md#components)). It reads
nothing for it: the claims come from the instances, the binary facts, and the reference rows. A
claim keeps every source as its own assertion: a `SelfName` per name (`Filename` for each
stable placement that holds the content and each link that leads to one, `Soname`), an
`Embedded` value per known `LLAMA_*` value and Go build info field (`go.version`, and `go.path`
or `go.main`), a `KnownHash` per reference row of a placement that holds the content, and
`Signature { NotChecked }`; since PR-4c-2b also an `Embedded` value per string `ggml_version` or
`ggml_commit` returns (`FunctionReturn`). Its versions are the dotted numbers after `.so.` of the
names that name its component, and the values of the database's version fields
(`LLAMA_BUILD_NUMBER`, `ggml_version`). `Conflicting` (two names of different components, two
versions of one kind whose major keys disagree, or two values of one commit field) needs the
database, so the engine decides it; `validate` checks the other four statuses, that a
`Conflicting` claim has two identity assertions or versions at least, and I1. `Required`
assertions come in a later PR, and code checks with M1 profiles.

## Dependency and value provenance (PR-4d-3)

[Dependency candidates and process values](dependencies-and-values.md) describes the search,
configured-value and observation boundaries. A detailed `Relation::Candidate.context` names
the requester placement, search directory, optional full ProcessRef, exact input ValueIds and
ordered loader chain. Its `DependencyContext.search` is mandatory: one of `DirectPath`,
`DefaultDir { index }`, `Runpath { entry, component }`,
`Rpath { owner, entry, component }`, or `LdLibraryPath { value, component }`. Indices are zero
based against recorded bytes. The witness must derive the exact search directory, agree with
`via`, and refer to the actual setting owner or value. A legacy Candidate can omit the entire
context; a new context cannot omit its search witness.

`FileInstance.path_proof` is an optional `RecordedPathProof`: the published directory root's
`root_dev`/`root_ino` followed by ordered `RecordedDirectory { name, dev, ino }` parents. These
are the normal root-relative directories actually checked by no-follow traversal, excluding
the root and final leaf. Names are exact nonempty components without dot, dotdot, slash or
NUL; at most 40 parents are recorded. The leaf's identity is its own stat. Named-file roots
keep `None` and authorize only their exact endpoint. A followed alias's terminal stat cannot
stand in for the link's own identity.

Complete consistent parent observations may be shared with another stable in-root leaf that
has no proof of its own. This is composed snapshot evidence, not a claim that the second leaf
was read through the first leaf's observed parent-fd chain. Missing parent observations,
conflicting identities, unstable leaves and foreign-root records remain gaps. Directory
FileInstances and own symlinks retain their own observation semantics; no inferred directory
instances or dependency-triggered reads are added. Proofs are observations, not attestations
or atomic snapshots.

`ValueOrigin::ObservedProcess.read` identifies `Cwd`, `EffectiveUid`, `EffectiveGid` or
`InitialEnvironment`; missing legacy detail is `None`. A detailed value belongs to its full
ProcessRef. Descendants retain no inferred role or inherited environment. Initial environment
Known/Absent values may qualify startup candidate inputs but never current-environment
conditions. `ProcessObs.mnt_ns` records the process's own mount-namespace observation, separate
from mapping records; unavailable evidence cannot authorize host-path interpretation.

[Example 21](../schemas/examples/session-v1/21-deps-values.json) contains 37 values and three
contextual candidates. It is a focused evidence example, not a full current-catalog inspection.
Markdown and HTML escape source witnesses and input text. AI-BOM retains its summary/session
digest boundary: raw values and dependency relations remain in session JSON.

## Fields added to `sigil-session/1`

A field added after sessions without it were written is optional on read, so those sessions
still load. Missing fields read as an empty list, `false`, `NotRead`, or `None` (the table).
Some are always written; empty lists and optional `None` additions may be omitted as described below.

| Field | Added in | Missing reads as |
|---|---|---|
| `request.active` | PR-3b-2 | `[]` (nothing active requested) |
| `probes` | PR-3b-2 | `[]` (no probe) |
| `reference_matches` | PR-4a | `[]` (no installation compared) |
| `binaries` | PR-4b-1 | `[]` (no binary parsed) |
| `request.code` | PR-5a | `false` (no code analyzed) |
| `binaries[].container.Elf.returns` | PR-4c-2b | `[]` (no returned value read) |
| `binaries[].container.MachO.imports` | PR-4c-3b | `[]` (no import read) |
| `processes[].maps_read` | PR-4d-2 | `NotRead` (`maps` not read) |
| `ElfFacts.abi` (`binaries[].container.Elf.abi`) | PR-4d-3 | `None` (ABI unavailable) |
| `ProcessObs.mnt_ns` (`processes[].mnt_ns`) | PR-4d-3 | `None` (no coherent namespace observation) |
| `ValueOrigin.ObservedProcess.read` (`values[].origin.ObservedProcess.read`) | PR-4d-3 | `None` (legacy source detail) |
| `Relation.Candidate.context` (`relations[].Candidate.context`) | PR-4d-3 | `None` (legacy candidate) |
| `FileInstance.path_proof` (`instances[].path_proof`) | PR-4d-3 | `None` (no recorded parent proof) |
| `request.code_analysis` | #48 M3-A | `None` (legacy code-evidence contract) |
| `artifacts[].code_slice_inventory` | #48 M3-A | `None` (no typed slice inventory) |
| `binaries[].container.MachO.little_endian` | #48 M3-A | `None` (byte order not recorded) |
| `code[].call_sites[].args_layout` | #48 M3-A | `None` (legacy argument layout) |
| `code[].call_sites[].target.Import.macho_import` | #48 M3-A | `None` (no Mach-O call witness) |

The schema leaves these backward-compatible additions out of `required`. New definitions
have their own required fields: `DependencyContext.search` is mandatory in both the schema
and serde when the new context object is present.
The five PR-4d-3 optional outer fields all default to `None` and are omitted when `None`.

`reference_matches`, `binaries`, an ELF's `returns`, and a Mach-O's `imports` are written only
when they have entries. The new optional outer fields are written only when present; legacy
missing fields do not become fabricated evidence on read.

The schema is **backward compatible, not forward compatible.**
- This SIGIL reads every `sigil-session/1` an earlier SIGIL wrote.
- An earlier SIGIL may refuse a session this one writes. Every type denies unknown fields and variants, so a build from before PR-3b-2 refuses a session with `request.active` or `probes`, one from before PR-4a a session with `reference_matches`, one from before PR-4b-1 a session with `binaries`, one from before PR-4b-2a a binary inspection (`discovered_by: Argument`), one from before PR-5a a session with `request.code`, one from before PR-4c-2b a session with an ELF's `returns`, and one from before PR-4c-3b a session with a Mach-O's `imports`. A build from before PR-4d-1 refuses a session from `--service-unit`: its unit is discovered by `Argument` outside a binary root. A build from before PR-4d-2 refuses a session that records a process, since each one has `maps_read`; it reads any other, since the other types existed, but checks less of it. A validation rule can refuse one too: by C6, a build from before #105 refuses a session with a `cxx.*` hint on a Mach-O import bound to `/usr/lib/libc++.1.dylib`.
- A pre-PR-4d-3 reader can reject the new ABI, namespace, read, context and proof fields and
  DirectPath variant. Current readers still load and render old sessions. Policy compatibility
  is separate: the expanded check catalog and changed built-in policy digest can make current
  verification refuse an old decision ([policy](policy.md#the-default-policy)).
- A change that a newer reader must not ignore needs `sigil-session/2`.

### Multiarchitecture evidence reader (M3-A)

M3-A adds the optional `request.code_analysis: "multiarch-v1"` marker to
`sigil-session/1`, together with strict schema and validation for slice inventories,
per-slice code coverage, AArch64 registers, argument layouts and Mach-O import
witnesses. The marker requires `request.code: true` and a binary or installation
root. New evidence fields and variants require the marker; omitting it retains the
legacy validation and serialization contract. Optional additions are omitted when
absent, preserving old canonical sessions and their hashes.

Marked sessions must pin exactly one archived `SignatureDb` knowledge entry with
ID `code-abi-signatures` and a matching version and SHA-256. The immutable v1 table
describes a conservative prefix of ABI argument locations. A complete layout proves
locations, not known values; variadic or unknown prototypes retain a partial layout
and a recorded per-call gap. Capability-table arity does not prove an ABI layout.

Typed inventory distinguishes a complete slice list from omitted descriptors.
Each retained relevant slice has its own applicable `binary.code` or
`artifacts.code` coverage entry, including an unparsed slice. Parent coverage
accounts for every child and incomplete inventory, with one summed code-byte budget
per artifact. A healthy slice cannot make an unsupported or missing sibling complete.
Marked Mach-O coverage also requires an explicit little-endian observation for a
supported parsed slice; an absent byte-order field does not establish little endian.

Code requests that recognize AArch64 ELF or Mach-O emit the marker, ABI knowledge,
typed inventory and per-slice diagnostics after a stable read. x86-only requests retain
the marker-absent contract. AArch64 ELF direct-call facts include proved argument
locations and conservative values. Marked ELF capability decisions use the slice's own
applicable code diagnostic; saved-session validation rejects inconsistent question
reasons and invalid evidence. Marked Mach-O call facts require exact same-slice raw-name,
library and weak-status import witnesses. Capability decisions select the archived table
by its recorded SHA and admit only that raw symbol × feature × named library mapping;
relevant unresolved call sites remain open questions beside any admitted violation.
The viewer uses the same archive, including when build-version metadata differs.

The committed viewer uses the same model validator as the native reader. Schema and
internal-consistency checks do not authenticate observation facts against target bytes.
Marked sessions record discovery hashing, probe and revalidation I/O as Audit-scoped
`binary.collection.*` coverage, with their limits in `request.budgets`; earlier marked
sessions may omit all three. [ADR-018](adr/ADR-018-two-phase-code-collection.md) describes
these budgets and the shared x86 reference allowance.

Older strict readers can reject the marker, new fields or enum variants. Supported
legacy sessions retain their serialization and validation contract.

## Not in the model yet

| Item | Arrives in |
|---|---|
| AI-BOM v2 renderer | PR-3b-3, with the viewer that consumes it |
| Patch assertions | M2 |
| Active-mode traces | M4 |
