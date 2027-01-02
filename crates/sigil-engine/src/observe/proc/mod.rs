//! The process table and the TCP listener tables under a proc root (plan §4.6.8).
//!
//! [`observe`] records facts only:
//! - the runtime processes and their listeners;
//! - the listeners of fronting processes, as hints;
//! - the listeners whose owner is unknown.
//!
//! What was not seen is never taken as absent:
//! - **The tables.** `net/tcp{,6}` are SIGIL's own network namespace (`self/ns/net`). A table or
//!   a row that cannot be read is a gap. The one exception is a kernel without IPv6, which has no
//!   `net/tcp6`: see [`ipv6_absence`].
//! - **Ownership.** A socket is attributed to a process only through that process's fd table
//!   (`fd/<n>` → `socket:[inode]`), never by its port (I-08). A listener no table holds is
//!   `Unheld` only when every process was listed, PID 1 among them, and every fd table was listed
//!   completely; otherwise its owner is `Unknown`.
//! - **The runtime.** `ollama serve`: `argv[0]`'s basename is `ollama` and `argv[1]` is `serve`.
//!   When `exe` can be read, its basename must also be `ollama`. `cmdline` is read only for
//!   processes whose `comm` is `ollama`, and the argv recorded for the runtime is the one read
//!   its role rests on; the second pass reads the runtime's again only to compare (PR-4d-2). A
//!   process whose name or arguments cannot be read may be the runtime: it is a gap, and the
//!   listeners it holds are kept. So is the runtime when it cannot be recorded (its `stat`); the
//!   listeners it holds are kept with an `Unknown` owner.
//!
//! Processes are read one at a time, and each one's directory is closed before the next, so the
//! number of open files does not grow with the process table.
//!
//! **The runtime's descendants (PR-4d-2).** Every listed process's `stat` gives its parent; the
//! runtimes and every process descended from one are read a second time, after checking that
//! the PID is still the process listed (its start time): the executable's `dev:ino` (`stat`
//! through `exe`, which follows the link to the file the process runs and never opens it),
//! `maps` up to `proc_maps_bytes` (and `proc_maps_total_bytes` over all of them), and `ns/mnt`.
//! A mapping is one per distinct (dev, ino, path, deleted): one inode reached by two paths gives
//! two. No more than `proc_maps_entries` mappings are read over all of them, a duplicate not
//! counting and one dropped later (an exec or an exit seen) still counting; once that many are,
//! a `maps` is not read. A mapping is an observation only: nothing is derived from one, or from
//! its absence (F-T1).
//! Linking executables and mappings to scanned files is `analyze::runtime_processes`. A
//! listener's holder outside the runtime's tree is not read again; one that may be the runtime
//! gets a [`Detail`] saying so.
//!
//! An exec keeps the PID and the start time. The listing pass reads `stat` and the executable's
//! path of every process it records, but keeps the identity and the stack addresses only of the
//! runtime. The second pass reads `stat`, then the path and the identity before `maps` and again
//! after it, then the runtime's arguments, then `stat` again: a process that exited meanwhile is
//! gone, and the identity and mappings read of one whose path, identity, stack address or
//! arguments changed are dropped (`second`).
//!
//! Every entry read is in the C-6 allowlist: `net/tcp{,6}`, `sys/net/ipv{4,6}` (`stat` only,
//! when `net/tcp6` is missing), the proc root's directory, `self/ns/{net,mnt}`, and, per
//! process, `comm`, `cmdline`, `stat`, `exe` (`readlinkat`, and `stat` through it), `maps`,
//! `ns/net`, `ns/mnt`, `fd`, and `fd/<n>`. No link but `exe` is followed, and nothing it leads
//! to is opened. Value collection adds only `cwd` readlink (never a target open or stat),
//! bounded `status` open/read, and bounded `environ` open/read only with [`observe_values`]'
//! explicit environment opt-in. The old [`observe`] wrapper never opens `environ`. Values
//! retain only effective numeric Uid/Gid fields and allowlisted, minimized initial environment
//! entries; this is not a current `getenv` observation.
//!
//! Value reads follow `maps` inside the same executable/stat validation window. A failed
//! image guard invalidates the batch as Unknown; even equally refused executable identities
//! cannot authorize Known/Absent values. Any incomplete, malformed, or duplicate environment
//! stream invalidates all of its Env rows, including completed entries and absence queries.
//! Source and budget diagnostics are recorded separately without raw environment text.
//!
//! These reads are not an atomic snapshot: cwd, credentials and namespaces may change without
//! exec, and a namespace sample does not freeze that namespace during other reads. The checks
//! cannot detect same-file/same-argv exec when compared stack addresses do not move or are
//! hidden, or an exec away and back between sampled checks.

pub mod parse;
mod values;
use values::ValueBatch;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
use sigil_model::{
    Basis, Listener, ListenerId, ListenerOwner, MappingObs, MapsRead, NotObservable, NsInode,
    ObsSource, Observability, ProcessExe, ProcessObs, ProcessRef, ProcessRole, ProcessValue,
    Protocol, Timestamp, Tri, UnknownReason, UntrustedText,
};

/// The role of the runtime's server process.
pub use sigil_model::RUNTIME_ROLE;
/// Process names (`comm`) of fronting processes: their listeners are kept as hints, and never
/// lower a bind class (§4.6.8).
pub const FRONTING: &[&str] = &[
    "nginx",
    "caddy",
    "traefik",
    "haproxy",
    "envoy",
    "docker-proxy",
];

/// Bounds on what is read (C-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcBudgets {
    /// Processes listed.
    pub max_processes: u64,
    /// File descriptors listed per process.
    pub max_fds: u64,
    /// Bytes of each TCP table.
    pub max_table_bytes: u64,
    /// Bytes of each process's `maps` (PR-4d-2).
    pub max_maps_bytes: u64,
    /// Bytes of `maps` over all processes of one observation (PR-4d-2).
    pub max_maps_total_bytes: u64,
    /// Mappings read over all processes of one observation, after the dedup: a duplicate does
    /// not count, and one dropped later (an exec or an exit seen) does (code review of PR-4d-2,
    /// R-D).
    pub max_maps_entries: u64,
    /// Bytes read from each process status.
    pub max_status_bytes: u64,
    /// Initial environment bytes per opted-in process.
    pub max_environ_bytes: u64,
    /// Initial environment bytes shared across this opted-in observation.
    pub max_environ_total_bytes: u64,
    /// Value record attempts shared across all selected processes.
    pub max_process_values: u64,
}

impl Default for ProcBudgets {
    fn default() -> Self {
        ProcBudgets {
            max_processes: 32_768,
            max_fds: 65_536,
            max_table_bytes: 16 << 20,
            max_maps_bytes: 16 << 20,
            max_maps_total_bytes: 256 << 20,
            max_maps_entries: 65_536,
            max_status_bytes: 65_536,
            max_environ_bytes: 1_048_576,
            max_environ_total_bytes: 33_554_432,
            max_process_values: 65_536,
        }
    }
}

/// What was observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcFacts {
    /// The runtime processes, the processes that hold a recorded listener, and the runtimes'
    /// descendants (PR-4d-2), by PID.
    pub processes: Vec<ProcessObs>,
    /// By ID.
    pub listeners: Vec<Listener>,
    /// SIGIL's own network namespace.
    pub own_net_ns: Option<u64>,
    /// The separately sampled `self/ns/mnt` used during this observation.
    pub own_mnt_ns: Option<u64>,
    /// Minimized values bound to recorded process identities.
    pub values: Vec<ProcessValue>,
    /// Per-process value read failures, independent of mapping coverage.
    pub value_details: Vec<ValueDetail>,
    /// Value discovery/retention gaps without a recorded process.
    pub value_gaps: Vec<String>,
    /// Recorded listener holders proven outside the selected runtime tree.
    pub value_outside: Vec<ProcessRef>,
    /// Whether the process list was read to its end within its budget, or why not:
    /// `PermissionDenied` when it could not be read for want of permission, `ReadIncomplete` for
    /// its budget or another read error. Each case is also a gap.
    pub process_list: Observability,
    /// PID 1 is listed. When it is not in a complete list, other users' processes are hidden
    /// (`hidepid`). A list cut short says nothing about it.
    pub pid1_visible: bool,
    /// What could not be read, and might hide the runtime or its sockets: a table, the process
    /// list, a process that could not be identified.
    pub gaps: Vec<String>,
    /// This kernel has no IPv6, so `net/tcp` holds every TCP listener and the missing `net/tcp6`
    /// is not a gap ([`ipv6_absence`]).
    pub ipv6_absent: bool,
    /// What the second pass read of each runtime and descendant, by PID, then what was not read
    /// of each listener's holder outside the runtime's tree that may be the runtime (PR-4d-2).
    pub details: Vec<Detail>,
    /// What may hide a runtime or a descendant from the second pass: a process that cannot be
    /// read or read again, whose parent cannot be read, or that may be the runtime (PR-4d-2).
    /// Kept apart from `gaps`, which say what may hide the runtime's sockets.
    pub process_gaps: Vec<String>,
    /// The recorded processes the second pass did not read, by PID: listeners' holders not found
    /// among the runtime and its descendants, and not the runtime as far as was read (PR-4d-2).
    /// Each one's `processes.observed` is `OutOfScope`. A holder that may be the runtime has a
    /// [`Detail`] instead.
    pub outside: Vec<ProcessRef>,
}

/// Value coverage for one selected or possibly-runtime process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueDetail {
    pub process: ProcessRef,
    pub denied: bool,
    pub missing: Vec<String>,
}

/// What the second pass read of one runtime or descendant, beyond its `ProcessObs`; or, for a
/// listener's holder outside the runtime's tree that may be the runtime, that nothing was
/// (PR-4d-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    pub process: ProcessRef,
    /// Its executable's `dev:ino` (`stat` through `exe`), when it could be read and nothing read
    /// was dropped (another executable seen, or one not ruled out).
    pub exe_id: Option<(u64, u64)>,
    /// Refused for want of permission: both the executable's identity and `maps`, with no gap
    /// from the checks for an exec; or the process could not be read again.
    pub denied: bool,
    /// What was not observed, one entry each.
    pub missing: Vec<String>,
}

/// Why a recorded process has no mappings: it exited (or its PID was reused) before the second
/// pass ended, so nothing that pass read of it is kept.
pub const EXITED: &str = "the process exited before the second pass ended; nothing the pass read \
                          of its executable and mappings is kept";

/// When the processes were read, and in which boot: part of each one's identity.
#[derive(Clone, Copy)]
struct When<'a> {
    at: &'a Timestamp,
    boot_id: &'a str,
}

/// What the second pass shares.
struct Ctx<'a> {
    root: BorrowedFd<'a>,
    when: When<'a>,
    budgets: ProcBudgets,
    own_mnt_ns: Option<u64>,
    observe_env: bool,
    environ_left: Cell<u64>,
    values_left: Cell<u64>,
    /// The bytes of `maps` still to be read in this observation (`max_maps_total_bytes`).
    maps_left: Cell<u64>,
    /// The mappings still to be read in this observation (`max_maps_entries`). One read and then
    /// dropped (`second`) still counts, as its bytes do.
    entries_left: Cell<u64>,
    /// Called with each process's PID at each `Stage` of its reads: the tests' way to change it
    /// during the second pass. A no-op outside them.
    during: &'a dyn Fn(Stage, u32),
}

/// Where the second pass calls its test hook (`Ctx::during`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Right after `maps` was read.
    AfterMaps,
    /// Right after cwd/status/environ, before executable identity is checked again.
    AfterValues,
    /// Right before the last read, `stat`: after the runtime's `cmdline` was read again.
    BeforeLastStat,
}

/// What the second pass read of one process.
struct Second {
    /// The process as recorded, for one the listing pass did not record.
    obs: Option<ProcessObs>,
    mappings: Vec<MappingObs>,
    /// How much of `maps` `mappings` stands for.
    maps_read: MapsRead,
    mnt_ns: Option<NsInode>,
    detail: Detail,
}

/// What the second pass found of one process.
enum Pass {
    /// It exited, is a zombie, or its PID is another process now (another start time).
    Gone,
    /// Its directory or `stat` could not be read again.
    Unreadable(NotObservable),
    Read(Box<Second>),
}

/// Whether a process is the runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RuntimeMatch {
    /// With the `argv` the role rests on, recorded as it was read.
    Confirmed(Vec<Vec<u8>>),
    Rejected,
    /// Its name or arguments could not be read, so it may be.
    Unknown(String),
}

/// One process, read and closed.
struct Scanned {
    pid: u32,
    comm: Option<Vec<u8>>,
    /// Its parent and start time (`stat`), or why they cannot be read.
    lineage: Result<(u32, u64), NotObservable>,
    runtime: RuntimeMatch,
    /// For a confirmed runtime only, its executable's `dev:ino` (`stat` through `exe`) or why it
    /// cannot be read: what the second pass compares its own reads with (PR-4d-2).
    exe_id: Option<Result<(u64, u64), NotObservable>>,
    /// For a confirmed runtime only, where its stack and its arguments start (`stat`'s
    /// `startstack` and `arg_start`, from the read that gave `lineage`), when they could be read:
    /// what the second pass compares its first `stat` read with (review of R2).
    stack: Option<(u64, u64)>,
    fronting: bool,
    /// The listening sockets its fds refer to.
    listening: Vec<u64>,
    /// How its fd table was read: completely, or why not.
    fd_table: Observability,
    /// The process as recorded, when it may be needed, or why it could not be recorded.
    obs: Option<Result<ProcessObs, NotObservable>>,
}

enum Scan {
    /// It exited between the listing and the read.
    Gone,
    /// Its directory could not be opened.
    Unreadable(NotObservable),
    Read(Box<Scanned>),
}

/// Reads the process and listener tables under `proc_root` (`/proc` outside tests).
pub fn observe(proc_root: &Path, at: &Timestamp, boot_id: &str, budgets: ProcBudgets) -> ProcFacts {
    observe_values(proc_root, at, boot_id, budgets, false)
}
/// Observe process values, reading allowlisted initial environment only when opted in.
pub fn observe_values(
    proc_root: &Path,
    at: &Timestamp,
    boot_id: &str,
    budgets: ProcBudgets,
    observe_env: bool,
) -> ProcFacts {
    observe_values_with(
        proc_root,
        at,
        boot_id,
        budgets,
        observe_env,
        &|| {},
        &|_, _| {},
    )
}
#[cfg(test)]
fn observe_with(
    proc_root: &Path,
    at: &Timestamp,
    boot_id: &str,
    budgets: ProcBudgets,
    between: &dyn Fn(),
    during: &dyn Fn(Stage, u32),
) -> ProcFacts {
    observe_values_with(proc_root, at, boot_id, budgets, false, between, during)
}

/// Observation with deterministic test hooks between and during the two passes.
fn observe_values_with(
    proc_root: &Path,
    at: &Timestamp,
    boot_id: &str,
    budgets: ProcBudgets,
    observe_env: bool,
    between: &dyn Fn(),
    during: &dyn Fn(Stage, u32),
) -> ProcFacts {
    let mut facts = ProcFacts {
        processes: vec![],
        listeners: vec![],
        own_net_ns: None,
        own_mnt_ns: None,
        values: vec![],
        value_details: vec![],
        value_gaps: vec![],
        value_outside: vec![],
        process_list: Observability::Observed,
        pid1_visible: false,
        gaps: vec![],
        ipv6_absent: false,
        details: vec![],
        process_gaps: vec![],
        outside: vec![],
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let root = match rustix::fs::openat(rustix::fs::CWD, proc_root, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(e) => {
            facts.process_list = Observability::NotObservable(not_observable(e));
            facts
                .gaps
                .push(format!("the proc root cannot be opened ({e})"));
            return facts;
        }
    };
    let root = root.as_fd();
    facts.own_net_ns = rustix::fs::readlinkat(root, "self/ns/net", Vec::new())
        .ok()
        .and_then(|link| parse::link_inode(link.as_bytes(), "net"));
    let own_mnt_ns = rustix::fs::readlinkat(root, "self/ns/mnt", Vec::new())
        .ok()
        .and_then(|link| parse::link_inode(link.as_bytes(), "mnt"));
    facts.own_mnt_ns = own_mnt_ns;
    let when = When { at, boot_id };
    let (rows, ipv6_absent) = read_tables(root, budgets, &mut facts.gaps);
    facts.ipv6_absent = ipv6_absent;
    let listening: BTreeSet<u64> = rows.iter().map(|(_, row)| row.inode).collect();

    let (pids, process_list) = list_pids(root, budgets, &mut facts.gaps);
    facts.process_list = process_list;
    facts.pid1_visible = pids.contains(&1);
    let mut scanned: Vec<Scanned> = vec![];
    // Why some fd table was not listed completely, if one was not. A process that was not listed
    // is one; under `hidepid` (PID 1 missing from a complete list), other users' processes are.
    let mut incomplete: Option<NotObservable> = match process_list {
        Observability::NotObservable(why) => Some(why),
        Observability::Observed if !facts.pid1_visible => Some(NotObservable::PermissionDenied),
        Observability::Observed => None,
    };
    for pid in pids {
        match scan(root, pid, &listening, when, budgets) {
            Scan::Gone => {}
            Scan::Unreadable(why) => {
                facts.gaps.push(format!(
                    "process {pid} cannot be read ({why:?}); it may be the runtime"
                ));
                facts.process_gaps.push(format!(
                    "process {pid} cannot be read ({why:?}); its parent is not known"
                ));
                incomplete = Some(worse(incomplete, why));
            }
            Scan::Read(s) => {
                if let RuntimeMatch::Unknown(why) = &s.runtime {
                    // Its executable and descendants were not observed, if it is the runtime.
                    let gap = format!("process {pid} may be the runtime: {why}");
                    facts.gaps.push(gap.clone());
                    facts.process_gaps.push(gap);
                }
                if let (RuntimeMatch::Confirmed(_), Some(Err(why))) = (&s.runtime, &s.obs) {
                    facts.gaps.push(format!(
                        "process {pid} is the runtime but cannot be recorded ({why:?})"
                    ));
                }
                if let Observability::NotObservable(why) = s.fd_table {
                    incomplete = Some(worse(incomplete, why));
                }
                if let Err(why) = s.lineage {
                    facts.process_gaps.push(format!(
                        "process {pid}: its parent cannot be read ({why:?})"
                    ));
                }
                scanned.push(*s);
            }
        }
    }

    let mut holders: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (i, s) in scanned.iter().enumerate() {
        for inode in &s.listening {
            holders.entry(*inode).or_default().push(i);
        }
    }
    let mut recorded: BTreeMap<usize, ProcessObs> = BTreeMap::new();
    for (i, s) in scanned.iter().enumerate() {
        if let (RuntimeMatch::Confirmed(_), Some(Ok(obs))) = (&s.runtime, &s.obs) {
            recorded.insert(i, obs.clone());
        }
    }
    for (protocol, row) in rows {
        let held = holders
            .get(&row.inode)
            .map(Vec::as_slice)
            .unwrap_or_default();
        // The runtime first, then a process that may be the runtime, then a fronting one.
        let rank = |i: &usize| match (&scanned[*i].runtime, scanned[*i].fronting) {
            (RuntimeMatch::Confirmed(_), _) => Some(0),
            (RuntimeMatch::Unknown(_), _) => Some(1),
            (RuntimeMatch::Rejected, true) => Some(2),
            (RuntimeMatch::Rejected, false) => None,
        };
        let holder = held
            .iter()
            .filter_map(|i| rank(i).map(|r| (r, *i)))
            .min()
            .map(|(_, i)| i);
        let owner = match (holder, held.is_empty()) {
            // A holder that may own a recorded listener is always kept (`scan`).
            (Some(i), _) => match scanned[i].obs.clone() {
                Some(Ok(obs)) => {
                    let process = obs.process.clone();
                    recorded.insert(i, obs);
                    ListenerOwner::Process { process }
                }
                // Held, but by a process that cannot be recorded.
                Some(Err(why)) => ListenerOwner::Unknown { why },
                None => ListenerOwner::Unknown {
                    why: NotObservable::ReadIncomplete,
                },
            },
            // A known owner that is neither the runtime nor fronting: not recorded.
            (None, false) => continue,
            // No table holds it: unheld only if every table was listed completely.
            (None, true) => match incomplete {
                Some(why) => ListenerOwner::Unknown { why },
                None => ListenerOwner::Unheld,
            },
        };
        if let Some(listener) = listener(protocol, row, owner) {
            facts.listeners.push(listener);
        }
    }
    facts.listeners.sort_by(|a, b| a.id.cmp(&b.id));

    // PR-4d-2: the runtimes and their descendants, read a second time.
    between();
    let ctx = Ctx {
        root,
        when,
        budgets,
        own_mnt_ns,
        maps_left: Cell::new(budgets.max_maps_total_bytes),
        entries_left: Cell::new(budgets.max_maps_entries),
        observe_env,
        environ_left: Cell::new(budgets.max_environ_total_bytes),
        values_left: Cell::new(budgets.max_process_values),
        during,
    };
    let observed = descendants(&scanned);
    for (i, s) in scanned.iter().enumerate() {
        let Ok((_, start_ticks)) = s.lineage else {
            continue;
        };
        if !observed.contains(&s.pid) {
            continue;
        }
        let recorded_exe = recorded.get(&i).map(|obs| &obs.exe);
        let (pass, batch) = second(&ctx, s, start_ticks, recorded_exe);
        match pass {
            Pass::Read(read) => {
                if let Some(obs) = read.obs {
                    recorded.insert(i, obs);
                }
                if let Some(obs) = recorded.get_mut(&i) {
                    obs.mappings = read.mappings;
                    obs.maps_read = read.maps_read;
                    obs.mnt_ns = read.mnt_ns;
                }
                facts.details.push(read.detail);
            }
            // A recorded process (a runtime, or a descendant recorded because it holds a
            // listener) stays recorded as the listing pass saw it, with `EXITED`. A descendant
            // not otherwise recorded is not recorded.
            Pass::Gone => {
                if let Some(obs) = recorded.get(&i) {
                    facts.details.push(Detail {
                        process: obs.process.clone(),
                        exe_id: None,
                        denied: false,
                        missing: vec![EXITED.to_string()],
                    });
                }
            }
            // Still there, but not readable: never taken as gone.
            Pass::Unreadable(why) => match recorded.get(&i) {
                Some(obs) => facts.details.push(Detail {
                    process: obs.process.clone(),
                    exe_id: None,
                    denied: why == NotObservable::PermissionDenied,
                    missing: vec![format!("the process cannot be read again ({why:?})")],
                }),
                None => facts.process_gaps.push(format!(
                    "process {} cannot be read again ({why:?}); a descendant is not recorded",
                    s.pid
                )),
            },
        }
        if recorded.contains_key(&i) {
            facts.value_details.push(batch.detail());
            facts.values.extend(batch.values);
        } else {
            facts.value_gaps.push(format!(
                "process {}: its values could not be retained because the descendant is not recorded: {}",
                s.pid, batch.missing.join("; ")
            ));
        }
    }
    // Code review of PR-4d-2, R-C: a recorded process outside the runtime's tree holds a
    // listener (`scan`), and the second pass did not read it. One that may be the runtime is a
    // gap if it is; any other is outside the check's scope.
    for (i, obs) in &recorded {
        // Read by the second pass, which gave it its `Detail`.
        if observed.contains(&scanned[*i].pid) {
            continue;
        }
        match &scanned[*i].runtime {
            RuntimeMatch::Unknown(why) => facts.details.push(Detail {
                process: obs.process.clone(),
                exe_id: None,
                denied: false,
                missing: vec![format!(
                    "the process may be the runtime ({why}); its executable and mappings were not read"
                )],
            }),
            RuntimeMatch::Rejected => facts.outside.push(obs.process.clone()),
            // A recorded runtime has a readable parent, so it is always in its own tree. Were it
            // not, it gets no entry, which validation refuses, never `OutOfScope`.
            RuntimeMatch::Confirmed(_) => {}
        }
        match &scanned[*i].runtime {
            RuntimeMatch::Unknown(why) => {
                let mut batch = ValueBatch::new(&ctx, obs.process.clone(), &obs.roles);
                batch.invalidate(
                    UnknownReason::NotObservable(NotObservable::ReadIncomplete),
                    &format!(
                        "the process may be the runtime ({why}); its process values were not read"
                    ),
                );
                facts.value_details.push(batch.detail());
                facts.values.extend(batch.values);
            }
            RuntimeMatch::Rejected => facts.value_outside.push(obs.process.clone()),
            RuntimeMatch::Confirmed(_) => {}
        }
    }
    facts.processes = recorded.into_values().collect();
    facts
}

/// `PermissionDenied` over any other reason, so that an unknown owner names the likelier cause.
fn worse(known: Option<NotObservable>, why: NotObservable) -> NotObservable {
    match known {
        Some(NotObservable::PermissionDenied) => NotObservable::PermissionDenied,
        _ => why,
    }
}

/// The LISTEN rows of both tables, and whether IPv6 is absent. A table not read, or a row not
/// understood, is a gap, except `net/tcp6` on a kernel without IPv6.
fn read_tables(
    root: BorrowedFd<'_>,
    budgets: ProcBudgets,
    gaps: &mut Vec<String>,
) -> (Vec<(Protocol, parse::TcpListen)>, bool) {
    let mut rows = vec![];
    let mut ipv6_absent = false;
    for (name, protocol, v6) in [
        ("net/tcp", Protocol::Tcp, false),
        ("net/tcp6", Protocol::Tcp6, true),
    ] {
        match read_limited(root, name, budgets.max_table_bytes) {
            Ok(Read::Whole(bytes)) => {
                let mut malformed = 0;
                for line in String::from_utf8_lossy(&bytes).lines() {
                    match parse::tcp_row(line, v6) {
                        parse::TcpRow::Listen(row) => rows.push((protocol, row)),
                        parse::TcpRow::NotListen => {}
                        parse::TcpRow::Malformed => malformed += 1,
                    }
                }
                if malformed > 0 {
                    gaps.push(format!("{name}: {malformed} rows could not be read"));
                }
            }
            Ok(Read::OverLimit) => gaps.push(format!("{name} is over its budget")),
            Err(Errno::NOENT) if v6 => match ipv6_absence(root) {
                Ok(()) => ipv6_absent = true,
                Err(why) => gaps.push(format!("{name} cannot be read ({}); {why}", Errno::NOENT)),
            },
            Err(e) => gaps.push(format!("{name} cannot be read ({e})")),
        }
    }
    (rows, ipv6_absent)
}

/// The second sign that this kernel has no IPv6, asked for once `net/tcp6` is missing: no
/// `sys/net/ipv6` next to an existing `sys/net/ipv4`. `Err` says why it was not seen.
///
/// The kernel's IPv6 code creates both `net/tcp6` and `sys/net/ipv6` when it starts, and neither
/// when it is not built in, not loaded, or off at boot (`ipv6.disable=1`); no IPv6 socket can be
/// opened then. IPv6 turned off per interface (`disable_ipv6`) keeps both. `sys/net/ipv4` shows
/// that the sysctl tree is there to be looked at: without it, a missing `ipv6` says nothing.
fn ipv6_absence(root: BorrowedFd<'_>) -> Result<(), String> {
    let stat = |name| rustix::fs::statat(root, name, AtFlags::SYMLINK_NOFOLLOW);
    match stat("sys/net/ipv6") {
        Ok(_) => return Err("sys/net/ipv6 exists, so IPv6 is not absent".into()),
        Err(Errno::NOENT) => {}
        Err(e) => return Err(format!("sys/net/ipv6 cannot be checked ({e})")),
    }
    stat("sys/net/ipv4").map(drop).map_err(|e| {
        format!("sys/net/ipv4 cannot be seen either ({e}), so IPv6 is not shown to be absent")
    })
}

fn listener(protocol: Protocol, row: parse::TcpListen, owner: ListenerOwner) -> Option<Listener> {
    let (kind, address) = match protocol {
        Protocol::Tcp => ("tcp", row.address.to_string()),
        Protocol::Tcp6 => ("tcp6", format!("[{}]", row.address)),
    };
    let id = ListenerId::new(format!(
        "listener:{kind}/{address}:{}#{}",
        row.port, row.inode
    ))
    .ok()?;
    Some(Listener {
        id,
        protocol,
        address: row.address.to_string(),
        port: row.port,
        socket_inode: row.inode,
        owner,
    })
}

/// The numeric entries of the proc root, ascending, within the budget, and whether the list was
/// read to its end.
fn list_pids(
    root: BorrowedFd<'_>,
    budgets: ProcBudgets,
    gaps: &mut Vec<String>,
) -> (Vec<u32>, Observability) {
    let dir = match rustix::fs::Dir::read_from(root) {
        Ok(dir) => dir,
        Err(e) => {
            gaps.push(format!("the process list cannot be read ({e})"));
            return (vec![], Observability::NotObservable(not_observable(e)));
        }
    };
    let mut pids = vec![];
    let mut state = Observability::Observed;
    for entry in dir {
        let Ok(entry) = entry else {
            gaps.push("the process list could not be read to the end".into());
            state = Observability::NotObservable(NotObservable::ReadIncomplete);
            break;
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .ok()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pids.len() as u64 >= budgets.max_processes {
            gaps.push(format!("more than {} processes", budgets.max_processes));
            state = Observability::NotObservable(NotObservable::ReadIncomplete);
            break;
        }
        pids.push(pid);
    }
    pids.sort_unstable();
    (pids, state)
}

/// Reads one process and closes its directory.
fn scan(
    root: BorrowedFd<'_>,
    pid: u32,
    listening: &BTreeSet<u64>,
    when: When<'_>,
    budgets: ProcBudgets,
) -> Scan {
    let dir = match open_dir(root, &pid.to_string()) {
        Ok(dir) => dir,
        Err(Errno::NOENT | Errno::SRCH) => return Scan::Gone,
        Err(e) => return Scan::Unreadable(not_observable(e)),
    };
    let dir = dir.as_fd();
    let comm = match read_limited(dir, "comm", 64) {
        Ok(Read::Whole(mut bytes)) => {
            while bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            Some(bytes)
        }
        Err(Errno::NOENT | Errno::SRCH) => return Scan::Gone,
        _ => None,
    };
    // PR-4d-2: every process's parent and start time, so the runtime's descendants are found;
    // and where its stack starts, kept below for the runtime only.
    let (lineage, stack) = match read_limited(dir, "stat", 4096) {
        Ok(Read::Whole(bytes)) => {
            let text = String::from_utf8_lossy(&bytes);
            let lineage = match (parse::stat_ppid(&text), parse::stat_start_ticks(&text)) {
                (Some(ppid), Some(start_ticks)) => Ok((ppid, start_ticks)),
                _ => Err(NotObservable::ReadIncomplete),
            };
            (lineage, parse::stat_stack_addresses(&text))
        }
        Ok(Read::OverLimit) => (Err(NotObservable::ReadIncomplete), None),
        Err(Errno::NOENT | Errno::SRCH) => return Scan::Gone,
        Err(e) => (Err(not_observable(e)), None),
    };
    let (listening_held, fd_table) = match sockets(dir, listening, budgets) {
        Some(found) => found,
        None => return Scan::Gone,
    };
    let runtime = match comm.as_deref() {
        None => RuntimeMatch::Unknown("its name cannot be read".into()),
        Some(b"ollama") => runtime_match(dir),
        Some(_) => RuntimeMatch::Rejected,
    };
    // Code review of PR-4d-2, R-B: an exec of another file at the same path keeps the path, so
    // the second pass also compares the runtime's executable identity with the one listed here.
    let confirmed = matches!(runtime, RuntimeMatch::Confirmed(_));
    let exe_id = confirmed.then(|| exe_identity(dir));
    // Review of R2, follow-up: so are its stack addresses, which an exec between the passes moves.
    let stack = stack.filter(|_| confirmed);
    let fronting = comm
        .as_deref()
        .is_some_and(|c| FRONTING.iter().any(|f| f.as_bytes() == c));
    // Kept for the runtime, and for a process that may own a recorded listener.
    let keep = matches!(runtime, RuntimeMatch::Confirmed(_))
        || (!listening_held.is_empty()
            && (fronting || matches!(runtime, RuntimeMatch::Unknown(_))));
    let obs = keep.then(|| {
        lineage.map(|(_, start_ticks)| {
            observation(
                dir,
                pid,
                start_ticks,
                comm.clone(),
                &runtime,
                fd_table,
                when,
            )
        })
    });
    Scan::Read(Box::new(Scanned {
        pid,
        comm,
        lineage,
        runtime,
        exe_id,
        stack,
        fronting,
        listening: listening_held,
        fd_table,
        obs,
    }))
}

/// The bytes of `cmdline` read of a process named `ollama`, and read again of the runtime
/// (review of R2): arguments over it make a process that may be the runtime, or, read again, a
/// gap.
const CMDLINE_LIMIT: u64 = 64 << 10;

/// `ollama serve` by its arguments, unless an `exe` that can be read is not `ollama`.
fn runtime_match(dir: BorrowedFd<'_>) -> RuntimeMatch {
    let argv = match read_limited(dir, "cmdline", CMDLINE_LIMIT) {
        Ok(Read::Whole(bytes)) => parse::cmdline(&bytes),
        Ok(Read::OverLimit) => {
            return RuntimeMatch::Unknown("its arguments are over 64 KiB".into())
        }
        Err(e) => return RuntimeMatch::Unknown(format!("its arguments cannot be read ({e})")),
    };
    let by_argv = argv.len() >= 2 && basename(&argv[0]) == b"ollama" && argv[1] == b"serve";
    if !by_argv {
        return RuntimeMatch::Rejected;
    }
    match exe(dir) {
        Ok((path, _)) if basename(&path) != b"ollama" => RuntimeMatch::Rejected,
        _ => RuntimeMatch::Confirmed(argv),
    }
}

/// The executable's path and whether it was deleted.
fn exe(dir: BorrowedFd<'_>) -> Result<(Vec<u8>, bool), NotObservable> {
    let link = rustix::fs::readlinkat(dir, "exe", Vec::new()).map_err(not_observable)?;
    let bytes = link.into_bytes();
    match bytes.strip_suffix(b" (deleted)") {
        Some(path) => Ok((path.to_vec(), true)),
        None => Ok((bytes, false)),
    }
}

/// The process as recorded. `argv` only for the runtime: the one its role rests on, which the
/// second pass reads again only to compare (`argv_gap`).
fn observation(
    dir: BorrowedFd<'_>,
    pid: u32,
    start_ticks: u64,
    comm: Option<Vec<u8>>,
    runtime: &RuntimeMatch,
    fd_table: Observability,
    when: When<'_>,
) -> ProcessObs {
    let net_ns = match rustix::fs::readlinkat(dir, "ns/net", Vec::new()) {
        Ok(link) => match parse::link_inode(link.as_bytes(), "net") {
            Some(inode) => NsInode::Inode(inode),
            None => NsInode::NotObservable(NotObservable::ReadIncomplete),
        },
        Err(e) => NsInode::NotObservable(not_observable(e)),
    };
    let exe = match exe(dir) {
        Ok((path, deleted)) => ProcessExe::Path {
            path: UntrustedText::from_bytes(path),
            deleted,
        },
        Err(why) => ProcessExe::NotObservable(why),
    };
    // One piece of evidence: the `cmdline` read that confirmed the role.
    let (roles, argv) = match runtime {
        RuntimeMatch::Confirmed(argv) => (
            ProcessRole::new(RUNTIME_ROLE).ok().into_iter().collect(),
            Some(
                argv.iter()
                    .cloned()
                    .map(UntrustedText::from_bytes)
                    .collect(),
            ),
        ),
        _ => (vec![], None),
    };
    ProcessObs {
        mnt_ns: None,
        process: ProcessRef {
            pid,
            start_ticks,
            boot_id: when.boot_id.to_string(),
        },
        at: when.at.clone(),
        roles,
        exe,
        mappings: vec![],
        // Until the second pass reads `maps`, if it does.
        maps_read: MapsRead::NotRead,
        name: comm.map(UntrustedText::from_bytes),
        argv,
        net_ns,
        fd_table,
    }
}

/// The PIDs of the confirmed runtimes, and of every process whose parent is one of them,
/// through any number of generations (PR-4d-2), breadth first. Only parents read from `stat`
/// count.
fn descendants(scanned: &[Scanned]) -> BTreeSet<u32> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for s in scanned {
        if let Ok((ppid, _)) = s.lineage {
            children.entry(ppid).or_default().push(s.pid);
        }
    }
    let mut set: BTreeSet<u32> = scanned
        .iter()
        .filter(|s| matches!(s.runtime, RuntimeMatch::Confirmed(_)) && s.lineage.is_ok())
        .map(|s| s.pid)
        .collect();
    let mut queue: VecDeque<u32> = set.iter().copied().collect();
    while let Some(pid) = queue.pop_front() {
        for &child in children.get(&pid).map(Vec::as_slice).unwrap_or_default() {
            if set.insert(child) {
                queue.push_back(child);
            }
        }
    }
    set
}

/// The second pass over one runtime or descendant (PR-4d-2): `Gone` when it exited, is a
/// zombie, or its PID is another process now (another start time); `Unreadable` when its
/// directory or `stat` cannot be read again. `recorded` is the executable the listing pass
/// recorded; for a process it did not record (`None`), its `ProcessObs` is read too, and the
/// path it records is the one last read.
///
/// An exec keeps the PID and the start time, and an exec of the same path keeps the path too.
/// The reads are, in order: `stat` (the start time, and where the stack starts); the
/// executable's path, then its identity (when that gives `ENOENT` or `ESRCH`, `stat` once
/// more: a zombie or a process gone is gone here); `ns/mnt`; `maps`; the identity again; the
/// path again; for the runtime, `cmdline` again; and `stat` again. That last read decides
/// whether the process exited during the others, which an exit ends early or empties: then it
/// is `Gone`. Otherwise what was read may be another program's, and its identity and mappings
/// are dropped (`maps` counts as not read), when:
/// - the path changed since the listing pass, or between its two reads (`exec_seen`);
/// - the identity changed between its two reads, or since the listing pass read the runtime's,
///   or those reads are not all the same because one failed (`identity_change`; the read at
///   listing counts also when it failed, as an exec resets dumpability);
/// - `startstack` or `arg_start` moved between the two `stat` reads, or since the listing pass
///   read the runtime's (`stack_moved`);
/// - the runtime's arguments are not the ones its role rests on (`argv_gap`).
///
/// Each gap says what was seen: another executable; a read of the identity that failed, and
/// why; or the runtime's arguments changed, over 64 KiB, or not read again, and why. The role and
/// the argv recorded at listing are kept: they held then, and the gap says that this pass may
/// have read another program.
///
/// Code review of PR-4d-2, R-B, and review of R2: several `/proc` reads are not one atomic
/// snapshot, so an exec or an exit between them is looked for. Within this pass, the
/// executable's path and identity read before `maps` are compared with those read after it, and
/// `startstack` and `arg_start` of the first `stat` with those of the last. Across the passes,
/// the path the listing pass recorded is compared with both reads of it here; and, for the
/// runtime only, the identity the listing pass read (or failed to read), and its `startstack`
/// and `arg_start`, are compared with the first reads here, and its arguments with the read
/// after `maps`. A stack address is compared only where both reads show it (not 0); an exec
/// places both anew under ASLR. An exit
/// is seen by the last `stat`. The kernel ends a `maps` read early at an exec or an exit, and a
/// read so cut short is never kept once the exec or the exit is seen.
///
/// What cannot be told apart is an exec that changes nothing compared: one of the same file (for
/// the runtime, with the same arguments) while the stack addresses do not move (ASLR off,
/// system-wide or by the process's own `ADDR_NO_RANDOMIZE` personality); one to another program
/// and back to that file within the reads, under the same conditions; or one by a descendant
/// between the passes, of which only a recorded path, if any, is compared. Stack addresses
/// hidden (0) are not compared, but `stat` hides them under the same permission check as `maps`,
/// which is then refused too. What the session states then: the process ran that file (with
/// those arguments) when its path and identity were read, before and after `maps`; every mapping
/// kept was mapped by it during the reads, by that file's image unless it ran another program in
/// between; and `Whole` means `maps` was read to an end that an exec may have brought early.
/// Identity reads refused alike throughout, at listing and since (another user's process, read
/// without root), are the same reading: the permission check that refuses them also refuses the
/// path and `maps`, so no mapping is kept, and of the runtime only its arguments are compared.
fn second(
    ctx: &Ctx<'_>,
    s: &Scanned,
    start_ticks: u64,
    recorded: Option<&ProcessExe>,
) -> (Pass, ValueBatch) {
    let process = ProcessRef {
        pid: s.pid,
        start_ticks,
        boot_id: ctx.when.boot_id.to_string(),
    };
    let roles: Vec<ProcessRole> = match &s.runtime {
        RuntimeMatch::Confirmed(_) => ProcessRole::new(RUNTIME_ROLE).ok().into_iter().collect(),
        _ => vec![],
    };
    let mut batch = ValueBatch::new(ctx, process, &roles);
    let pass = second_image(ctx, s, start_ticks, recorded, &mut batch);
    match &pass {
        Pass::Gone => batch.invalidate(
            UnknownReason::NotObservable(NotObservable::NoProcess),
            EXITED,
        ),
        Pass::Unreadable(why) => batch.invalidate(
            UnknownReason::NotObservable(*why),
            &format!("the process cannot be read again ({why:?}); its values are unknown"),
        ),
        Pass::Read(_) => {}
    }
    (pass, batch)
}

fn second_image(
    ctx: &Ctx<'_>,
    s: &Scanned,
    start_ticks: u64,
    recorded: Option<&ProcessExe>,
    batch: &mut ValueBatch,
) -> Pass {
    let dir = match open_dir(ctx.root, &s.pid.to_string()) {
        Ok(dir) => dir,
        Err(Errno::NOENT | Errno::SRCH) => return Pass::Gone,
        Err(e) => return Pass::Unreadable(not_observable(e)),
    };
    let dir = dir.as_fd();
    let first_stack = match restat(dir, start_ticks) {
        Ok(stat) => parse::stat_stack_addresses(&stat),
        Err(pass) => return pass,
    };
    let process = ProcessRef {
        pid: s.pid,
        start_ticks,
        boot_id: ctx.when.boot_id.to_string(),
    };
    let mut missing = vec![];
    // An exec keeps the start time, so the executable's path and identity are read before the
    // reads below and again after them.
    let first = exe(dir).ok().map(|(path, _)| path);
    let first_id = exe_identity(dir);
    if let Err(why) = first_id {
        // `exe` gives `ENOENT` for a zombie or a process gone meanwhile, but also for a live one
        // whose executable's file system no longer resolves it (FUSE `hard_remove`).
        if why == NotObservable::NoProcess && exited(dir) {
            return Pass::Gone;
        }
        missing.push(format!("exe: its identity cannot be read ({why:?})"));
    }
    let (same_mount_ns, observed_mnt_ns) = mount_ns(dir, ctx.own_mnt_ns, &mut missing);
    let (mut mappings, mut maps_read, maps_denied) =
        mappings(dir, &process, ctx, &same_mount_ns, &mut missing);
    (ctx.during)(Stage::AfterMaps, s.pid);
    batch.read(ctx, dir);
    (ctx.during)(Stage::AfterValues, s.pid);
    let denied = first_id == Err(NotObservable::PermissionDenied) && maps_denied;
    let again_id = exe_identity(dir);
    let obs = recorded.is_none().then(|| {
        observation(
            dir,
            s.pid,
            start_ticks,
            s.comm.clone(),
            &s.runtime,
            s.fd_table,
            ctx.when,
        )
    });
    // The path read last: for a process not recorded before, the one `observation` records.
    let last = match &obs {
        Some(obs) => match &obs.exe {
            ProcessExe::Path { path, .. } => Some(path.as_bytes().to_vec()),
            _ => None,
        },
        None => exe(dir).ok().map(|(path, _)| path),
    };
    // Code review of PR-4d-2, R-B: `ollama serve` re-exec'd as `ollama version` keeps the path,
    // and the file too, but not its arguments.
    let other_argv = match &s.runtime {
        RuntimeMatch::Confirmed(argv) => {
            argv_gap(argv, read_limited(dir, "cmdline", CMDLINE_LIMIT))
        }
        _ => None,
    };
    (ctx.during)(Stage::BeforeLastStat, s.pid);
    // Review of R2: read last, `stat` says whether the process exited during the reads above,
    // which an exit ends early (`maps`) or empties (`cmdline`): then none of them is a change.
    let last_stack = match restat(dir, start_ticks) {
        Ok(stat) if zombie(&stat) => return Pass::Gone,
        Ok(stat) => parse::stat_stack_addresses(&stat),
        Err(pass) => return pass,
    };
    let (other_id, id_failed) = identity_change(s.exe_id.as_ref(), &first_id, &again_id);
    let other_exe = exec_seen(recorded, first.as_deref(), last.as_deref())
        || other_id
        || stack_moved(s.stack, first_stack)
        || stack_moved(first_stack, last_stack);
    if other_exe {
        missing.push(
            "exe: the process ran another executable (its path, identity or stack address \
             changed) since it was listed or during the reads"
                .into(),
        );
    }
    // Review of R2: a read that failed is not an exec (`PR_SET_DUMPABLE`, `setuid()`, FUSE
    // `hard_remove` or a transient error give one too), but what was read is not tied to one
    // executable either.
    if let Some(why) = id_failed {
        missing.push(format!(
            "exe: a read of its identity failed ({why:?}); what was read is not tied to one \
             executable"
        ));
    }
    let dropped = other_exe || id_failed.is_some() || other_argv.is_some();
    let value_guard = if dropped {
        let mut reasons = vec![];
        if other_exe {
            reasons.push(
                "the process ran another executable (its path, identity or stack address changed)"
                    .to_string(),
            );
        }
        if let Some(why) = id_failed {
            reasons.push(format!("a read of executable identity failed ({why:?})"));
        }
        if let Some(why) = &other_argv {
            reasons.push(why.clone());
        }
        Some(format!(
            "process values invalidated: {}",
            reasons.join("; ")
        ))
    } else {
        let failed = s
            .exe_id
            .as_ref()
            .and_then(|r| r.as_ref().err().copied())
            .or_else(|| first_id.as_ref().err().copied())
            .or_else(|| again_id.as_ref().err().copied());
        failed.map(|why| {
            format!("process values invalidated: executable identity was not established ({why:?})")
        })
    };
    if let Some(why) = &value_guard {
        batch.invalidate(
            UnknownReason::NotObservable(NotObservable::ReadIncomplete),
            why,
        );
    }
    missing.extend(other_argv);

    let exe_id = if dropped {
        // What was read may be another program's: dropped, so not read.
        mappings.clear();
        maps_read = MapsRead::NotRead;
        None
    } else {
        first_id.ok()
    };
    Pass::Read(Box::new(Second {
        obs,
        mappings,
        maps_read,
        mnt_ns: value_guard.is_none().then_some(observed_mnt_ns),
        detail: Detail {
            process,
            exe_id,
            // Final review of PR-4d-2, M1: refused, but a check for an exec (the runtime's
            // world-readable `cmdline`) found a gap: `Partial` with it, not `Unavailable` without.
            denied: denied && !dropped,
            missing,
        },
    }))
}

/// Whether the process ran another executable at some read of its path (`first`, before the
/// second pass's reads, and `last`, after them) than the one expected: the path recorded by the
/// listing pass, or else the first one read. Then what was read in between may be another
/// image's (an exec keeps the start time). The path only: `deleted` may change meanwhile. An
/// exec of the same path is not seen here, but by `identity_change` when the file changed, by
/// `stack_moved`, and by `argv_gap` when the runtime's arguments changed.
fn exec_seen(recorded: Option<&ProcessExe>, first: Option<&[u8]>, last: Option<&[u8]>) -> bool {
    let expected = match recorded {
        Some(ProcessExe::Path { path, .. }) => Some(path.as_bytes()),
        _ => first,
    };
    expected.is_some_and(|want| [first, last].into_iter().flatten().any(|path| path != want))
}

/// `stat` read by the second pass (PR-4d-2) while its PID is still the process listed (the same
/// start time): its text. Otherwise `Gone` when the process is gone or its PID is another
/// process now, and `Unreadable` when `stat` cannot be read.
fn restat(dir: BorrowedFd<'_>, start_ticks: u64) -> Result<String, Pass> {
    let text = match read_limited(dir, "stat", 4096) {
        Ok(Read::Whole(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(Read::OverLimit) => return Err(Pass::Unreadable(NotObservable::ReadIncomplete)),
        Err(Errno::NOENT | Errno::SRCH) => return Err(Pass::Gone),
        Err(e) => return Err(Pass::Unreadable(not_observable(e))),
    };
    match parse::stat_start_ticks(&text) {
        Some(ticks) if ticks == start_ticks => Ok(text),
        Some(_) => Err(Pass::Gone),
        None => Err(Pass::Unreadable(NotObservable::ReadIncomplete)),
    }
}

/// Whether `startstack` or `arg_start` moved between two `stat` reads (review of R2): the second
/// pass's first and last, or the listing pass's of the runtime and the second pass's first. An
/// exec places both anew under ASLR, also one of the same file with the same arguments. A field
/// is compared only when both reads show it: the kernel shows 0 to a reader not permitted to see
/// it, and a line too short, or no read, shows neither.
fn stack_moved(first: Option<(u64, u64)>, last: Option<(u64, u64)>) -> bool {
    let (Some(first), Some(last)) = (first, last) else {
        return false;
    };
    let moved = |a: u64, b: u64| a != 0 && b != 0 && a != b;
    moved(first.0, last.0) || moved(first.1, last.1)
}

/// What the reads of the executable's identity show (code review of PR-4d-2, R-B, and review of
/// R2): the second pass's two (`first`, before `maps`, and `again`, after it), and the listing
/// pass's (`listed`, for the runtime only). Whether two of them give two identities: another
/// executable ran. And, when they are not all the same reading, the error of the last one that
/// failed: what was read is then not tied to one executable, though no other one was seen. A
/// setuid exec makes the process non-dumpable, and `exe` then gives `EACCES`; so do
/// `PR_SET_DUMPABLE` and `setuid()` without an exec. Final review of PR-4d-2, M2: a read at
/// listing that failed counts too, as an exec resets dumpability, so reads refused then may
/// succeed after one. Reads refused alike throughout (another user's process, read without
/// root) are the same reading: no gap.
fn identity_change(
    listed: Option<&Result<(u64, u64), NotObservable>>,
    first: &Result<(u64, u64), NotObservable>,
    again: &Result<(u64, u64), NotObservable>,
) -> (bool, Option<NotObservable>) {
    let reads: Vec<&Result<(u64, u64), NotObservable>> =
        listed.into_iter().chain([first, again]).collect();
    let ids: BTreeSet<&(u64, u64)> = reads.iter().filter_map(|r| r.as_ref().ok()).collect();
    let failed = if reads.windows(2).all(|w| w[0] == w[1]) {
        None
    } else {
        reads.iter().rev().find_map(|r| r.as_ref().err().copied())
    };
    (ids.len() > 1, failed)
}

/// The gap, if any, of the runtime's arguments read again after its `maps` (`again`, up to
/// `CMDLINE_LIMIT` as the listing pass reads them): they are not the ones its role rests on
/// (`listed`), they are over 64 KiB, or `cmdline` cannot be read, and why (code review of
/// PR-4d-2, R-B, and review of R2).
fn argv_gap(listed: &[Vec<u8>], again: Result<Read, Errno>) -> Option<String> {
    match again {
        Ok(Read::Whole(bytes)) if parse::cmdline(&bytes) == listed => None,
        Ok(Read::Whole(_)) => {
            Some("cmdline: the runtime's arguments changed since it was listed".into())
        }
        Ok(Read::OverLimit) => {
            Some("cmdline: the runtime's arguments are over 64 KiB when read again".into())
        }
        Err(e) => Some(format!(
            "cmdline: the runtime's arguments cannot be read again ({:?})",
            not_observable(e)
        )),
    }
}

/// Whether the process is a zombie or gone, by its `stat` read again (PR-4d-2): gone, or in
/// state `Z` or `X`.
fn exited(dir: BorrowedFd<'_>) -> bool {
    match read_limited(dir, "stat", 4096) {
        Ok(Read::Whole(bytes)) => zombie(&String::from_utf8_lossy(&bytes)),
        Ok(Read::OverLimit) => false,
        Err(e) => matches!(e, Errno::NOENT | Errno::SRCH),
    }
}

/// Whether a `stat` text says the process is a zombie or dead: state `Z` or `X` (PR-4d-2).
fn zombie(stat: &str) -> bool {
    matches!(parse::stat_state(stat), Some(b'Z' | b'X'))
}

/// The executable's `dev:ino`: `stat` through the `exe` link, which the kernel resolves to the
/// file the process runs, also when it was deleted or is in another mount namespace. The file is
/// not opened.
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn exe_identity(dir: BorrowedFd<'_>) -> Result<(u64, u64), NotObservable> {
    let st = rustix::fs::statat(dir, "exe", AtFlags::empty()).map_err(not_observable)?;
    Ok((st.st_dev as u64, st.st_ino as u64))
}

/// Whether the process's mount namespace is SIGIL's: what a mapping's path means (PR-4d-2).
fn mount_ns(
    dir: BorrowedFd<'_>,
    own: Option<u64>,
    missing: &mut Vec<String>,
) -> (Tri<()>, NsInode) {
    let unknown = |why| Tri::Unknown {
        reason: UnknownReason::NotObservable(why),
    };
    let theirs = match rustix::fs::readlinkat(dir, "ns/mnt", Vec::new()) {
        Ok(link) => match parse::link_inode(link.as_bytes(), "mnt") {
            Some(inode) => inode,
            None => {
                missing.push("ns/mnt: not understood".into());
                return (
                    unknown(NotObservable::ReadIncomplete),
                    NsInode::NotObservable(NotObservable::ReadIncomplete),
                );
            }
        },
        Err(e) => {
            let why = not_observable(e);
            missing.push(format!("ns/mnt: cannot be read ({why:?})"));
            return (unknown(why), NsInode::NotObservable(why));
        }
    };
    let Some(ours) = own else {
        missing.push("ns/mnt: SIGIL's own cannot be read".into());
        return (
            unknown(NotObservable::ReadIncomplete),
            NsInode::Inode(theirs),
        );
    };
    let basis = Basis::Observed {
        source: ObsSource::Proc,
    };
    let same = if theirs == ours {
        Tri::Yes {
            why: (),
            basis,
            unresolved: vec![],
        }
    } else {
        Tri::No {
            basis,
            unresolved: vec![],
        }
    };
    (same, NsInode::Inode(theirs))
}

/// The file-backed mappings of `maps`, one per distinct (dev, ino, path, deleted) in the order
/// first seen (one inode reached by two paths gives two), how much of `maps` they stand for, and
/// whether `maps` was refused for want of permission (PR-4d-2). It is read up to
/// `max_maps_bytes`, and no more than what is left of `max_maps_total_bytes`; and no more
/// mappings are kept than what is left of `max_maps_entries`, a duplicate not counting: no line
/// after the one that would exceed it is parsed (code review of PR-4d-2, R-D). `NotRead` when it
/// cannot be read, or nothing is left of `max_maps_total_bytes` or of `max_maps_entries` (then it
/// is not opened); `Part` when it is over a budget or has lines not understood, and `NotRead`
/// again when such a read kept no mapping. One read to its end is `Whole`, mappings or none.
/// Each reason is one gap, in this order: the bytes' budget, the entries' budget, then the lines
/// not understood.
fn mappings(
    dir: BorrowedFd<'_>,
    process: &ProcessRef,
    ctx: &Ctx<'_>,
    same_mount_ns: &Tri<()>,
    missing: &mut Vec<String>,
) -> (Vec<MappingObs>, MapsRead, bool) {
    let per_process = ctx.budgets.max_maps_bytes;
    let remaining = ctx.maps_left.get();
    let entries = ctx.entries_left.get();
    // Each total used up is a gap, the bytes' first; either one leaves `maps` unopened.
    if remaining == 0 {
        missing.push("maps: not read (proc_maps_total_bytes reached)".into());
    }
    if entries == 0 {
        missing.push("maps: not read (proc_maps_entries reached)".into());
    }
    if remaining == 0 || entries == 0 {
        return (vec![], MapsRead::NotRead, false);
    }
    let limit = per_process.min(remaining);
    let (bytes, over) = match read_up_to(dir, "maps", limit) {
        Ok(read) => read,
        Err(e) => {
            let why = not_observable(e);
            missing.push(format!("maps: cannot be read ({why:?})"));
            return (
                vec![],
                MapsRead::NotRead,
                why == NotObservable::PermissionDenied,
            );
        }
    };
    ctx.maps_left
        .set(remaining.saturating_sub(bytes.len() as u64));
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if over {
        // The last line may be cut: it is not read.
        lines.pop();
        if limit < per_process {
            missing.push(format!(
                "maps: over proc_maps_total_bytes ({remaining} bytes were left)"
            ));
        } else {
            missing.push(format!("maps: over proc_maps_bytes ({limit} bytes read)"));
        }
    }
    let mut out = vec![];
    let mut seen = BTreeSet::new();
    let mut malformed = 0usize;
    let mut over_entries = false;
    for line in lines.into_iter().filter(|l| !l.is_empty()) {
        match parse::maps_row(line) {
            parse::MapsRow::File(m) => {
                // One per distinct (dev, ino, path, deleted), not per VMA.
                if seen.insert((m.dev, m.ino, m.path.clone(), m.deleted)) {
                    // Code review of PR-4d-2, R-D: one more than the mappings left is not kept,
                    // and the lines after it are not parsed.
                    if out.len() as u64 >= entries {
                        over_entries = true;
                        break;
                    }
                    out.push(MappingObs {
                        process: process.clone(),
                        at: ctx.when.at.clone(),
                        dev: m.dev,
                        ino: m.ino,
                        path_text: UntrustedText::from_bytes(m.path),
                        deleted: m.deleted,
                        instance: None,
                        same_mount_ns: same_mount_ns.clone(),
                    });
                }
            }
            parse::MapsRow::NotFile => {}
            parse::MapsRow::Malformed => malformed += 1,
        }
    }
    ctx.entries_left
        .set(entries.saturating_sub(out.len() as u64));
    if over_entries {
        missing.push(format!(
            "maps: over proc_maps_entries (stopped after {} mappings)",
            out.len()
        ));
    }
    if malformed > 0 {
        missing.push(format!("maps: {malformed} lines not understood"));
    }
    // A read in part that kept no mapping is no count at all (review of R1): its gaps say why.
    let read = match (over || over_entries || malformed > 0, out.is_empty()) {
        (false, _) => MapsRead::Whole,
        (true, false) => MapsRead::Part,
        (true, true) => MapsRead::NotRead,
    };
    (out, read, false)
}

/// The listening sockets a process's fds refer to, and whether its fd table was listed
/// completely. `None` when it exited meanwhile.
fn sockets(
    dir: BorrowedFd<'_>,
    listening: &BTreeSet<u64>,
    budgets: ProcBudgets,
) -> Option<(Vec<u64>, Observability)> {
    let fds = match open_dir(dir, "fd") {
        Ok(fds) => fds,
        Err(Errno::NOENT | Errno::SRCH) => return None,
        Err(e) => return Some((vec![], Observability::NotObservable(not_observable(e)))),
    };
    let incomplete = Observability::NotObservable(NotObservable::ReadIncomplete);
    let Ok(entries) = rustix::fs::Dir::read_from(fds.as_fd()) else {
        return Some((vec![], incomplete));
    };
    let mut held = vec![];
    let mut count: u64 = 0;
    let mut state = Observability::Observed;
    for entry in entries {
        let Ok(entry) = entry else {
            state = incomplete;
            break;
        };
        let Ok(name) = entry.file_name().to_str() else {
            state = incomplete;
            continue;
        };
        if name == "." || name == ".." {
            continue;
        }
        count += 1;
        if count > budgets.max_fds {
            state = incomplete;
            break;
        }
        match rustix::fs::readlinkat(fds.as_fd(), name, Vec::new()) {
            Ok(link) => {
                if let Some(inode) = parse::link_inode(link.as_bytes(), "socket") {
                    if listening.contains(&inode) {
                        held.push(inode);
                    }
                }
            }
            // Closed meanwhile: not a socket it holds.
            Err(Errno::NOENT) => {}
            Err(_) => state = incomplete,
        }
    }
    Some((held, state))
}

fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or(path)
}

fn not_observable(e: Errno) -> NotObservable {
    match e {
        Errno::ACCESS | Errno::PERM => NotObservable::PermissionDenied,
        Errno::NOENT | Errno::SRCH => NotObservable::NoProcess,
        _ => NotObservable::ReadIncomplete,
    }
}

fn open_dir(dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

enum Read {
    Whole(Vec<u8>),
    OverLimit,
}

/// Reads `name` in `dir` (its last component not followed), up to `limit` bytes. procfs reports
/// no size, so the limit is checked while reading.
fn read_limited(dir: BorrowedFd<'_>, name: &str, limit: u64) -> Result<Read, Errno> {
    let (bytes, over) = read_up_to(dir, name, limit)?;
    Ok(if over {
        Read::OverLimit
    } else {
        Read::Whole(bytes)
    })
}

/// Reads `name` in `dir` (not followed) up to `limit` bytes, and whether it holds more: then the
/// first `limit` bytes are returned. No more than `limit + 1` bytes are ever read.
fn read_up_to(dir: BorrowedFd<'_>, name: &str, limit: u64) -> Result<(Vec<u8>, bool), Errno> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut out = vec![];
    let mut buffer = [0u8; 8192];
    loop {
        let want = request(out.len(), limit, buffer.len());
        let n = match rustix::io::read(&fd, &mut buffer[..want]) {
            Ok(0) => return Ok((out, false)),
            Ok(n) => n,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        };
        out.extend_from_slice(&buffer[..n]);
        if out.len() as u64 > limit {
            out.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
            return Ok((out, true));
        }
    }
}

/// How many bytes one `read(2)` asks for, when `read` bytes were read up to `limit`: no more
/// than the buffer holds, and no more than `limit + 1` in all (the one byte more shows that there
/// is more). Never 0 while under `limit + 1`.
fn request(read: usize, limit: u64, buffer: usize) -> usize {
    let left = limit.saturating_add(1).saturating_sub(read as u64);
    usize::try_from(left).unwrap_or(usize::MAX).min(buffer)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::Path;

    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    use sigil_model::{
        CoverageState, MapsRead, NotObservable, ProcessExe, ProcessRef, ProcessRole, Ref,
        Timestamp, TriValue, Unavailability, UnknownReason, UntrustedText, ValueKey, ValueOrigin,
    };

    use crate::analyze::runtime_processes::coverage;

    use super::{
        argv_gap, exec_seen, identity_change, observe_values_with, observe_with, read_up_to,
        request, stack_moved, Detail, ProcBudgets, ProcFacts, Read, Stage, EXITED, RUNTIME_ROLE,
    };

    /// A process directory. Its `exe` links to a file of the fixture, `<root>/fs/<comm>`.
    fn process(root: &Path, pid: u32, ppid: u32, comm: &str, argv: &[&str], start: u64) {
        let dir = root.join(pid.to_string());
        std::fs::create_dir_all(dir.join("fd")).unwrap();
        std::fs::create_dir_all(dir.join("ns")).unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        let mut cmdline = vec![];
        for a in argv {
            cmdline.extend_from_slice(a.as_bytes());
            cmdline.push(0);
        }
        std::fs::write(dir.join("cmdline"), cmdline).unwrap();
        stat(root, pid, ppid, comm, 'S', start);
        std::fs::write(dir.join("maps"), "").unwrap();
        symlink("/work", dir.join("cwd")).unwrap();
        std::fs::write(
            dir.join("status"),
            b"Name:\tfixture\nUid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\n",
        )
        .unwrap();
        std::fs::write(dir.join("environ"), b"").unwrap();
        symlink("net:[1]", dir.join("ns/net")).unwrap();
        symlink("mnt:[2]", dir.join("ns/mnt")).unwrap();
        let exe = root.join("fs").join(comm);
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, comm).unwrap();
        symlink(&exe, dir.join("exe")).unwrap();
    }

    /// Where a fixture process's stack and its arguments start (`stat` fields 28 and 48).
    const STACK: (u64, u64) = (140_000_000_100, 140_000_000_200);

    /// Writes a process's `stat`, in state `state`, its stack at `STACK`.
    fn stat(root: &Path, pid: u32, ppid: u32, comm: &str, state: char, start: u64) {
        stat_stack(root, pid, ppid, comm, state, start, STACK);
    }

    /// Writes a process's `stat`, all 52 fields, in state `state`, its stack and its arguments
    /// starting at `stack`. Each other field from the 5th holds its number.
    fn stat_stack(
        root: &Path,
        pid: u32,
        ppid: u32,
        comm: &str,
        state: char,
        start: u64,
        stack: (u64, u64),
    ) {
        let fields: Vec<String> = (5..=52)
            .map(|n| match n {
                22 => start.to_string(),
                28 => stack.0.to_string(),
                48 => stack.1.to_string(),
                _ => n.to_string(),
            })
            .collect();
        std::fs::write(
            root.join(pid.to_string()).join("stat"),
            format!("{pid} ({comm}) {state} {ppid} {}\n", fields.join(" ")),
        )
        .unwrap();
    }

    /// Points a process's `exe` at a file that does not exist: `stat` through it gives `ENOENT`.
    fn dangle(root: &Path, pid: u32) {
        let exe = root.join(pid.to_string()).join("exe");
        std::fs::remove_file(&exe).unwrap();
        symlink(root.join("fs/deleted"), &exe).unwrap();
    }

    /// A proc root with PID 1, `ollama serve` as PID 10 (start 100), and its child 11 (start 200).
    fn fixture(root: &Path) {
        std::fs::create_dir_all(root.join("self/ns")).unwrap();
        std::fs::create_dir_all(root.join("net")).unwrap();
        std::fs::write(root.join("net/tcp"), "").unwrap();
        std::fs::write(root.join("net/tcp6"), "").unwrap();
        symlink("net:[1]", root.join("self/ns/net")).unwrap();
        symlink("mnt:[2]", root.join("self/ns/mnt")).unwrap();
        process(root, 1, 0, "init", &["/sbin/init"], 1);
        process(root, 10, 1, "ollama", &["/x/ollama", "serve"], 100);
        process(root, 11, 10, "runner", &["/x/runner"], 200);
    }

    fn run(root: &Path, between: &dyn Fn()) -> ProcFacts {
        let at = Timestamp::new("2026-11-01T00:00:00Z").unwrap();
        observe_with(root, &at, "b", ProcBudgets::default(), between, &|_, _| {})
    }

    /// As `run`, calling `hook` with each process's PID at `stage` of the second pass's reads.
    fn run_at(root: &Path, stage: Stage, hook: &dyn Fn(u32)) -> ProcFacts {
        run_at_with(root, ProcBudgets::default(), stage, hook)
    }

    /// As `run_at`, within `budgets`.
    fn run_at_with(
        root: &Path,
        budgets: ProcBudgets,
        stage: Stage,
        hook: &dyn Fn(u32),
    ) -> ProcFacts {
        let at = Timestamp::new("2026-11-01T00:00:00Z").unwrap();
        let during = |at_stage: Stage, pid: u32| {
            if at_stage == stage {
                hook(pid);
            }
        };
        observe_with(root, &at, "b", budgets, &|| {}, &during)
    }

    /// As `run`, calling `hook` with each process's PID right after the second pass read its
    /// `maps`.
    fn run_after_maps(root: &Path, hook: &dyn Fn(u32)) -> ProcFacts {
        run_at(root, Stage::AfterMaps, hook)
    }

    /// As `run`, calling `hook` with each process's PID right before the second pass's last
    /// read, `stat`.
    fn run_before_last_stat(root: &Path, hook: &dyn Fn(u32)) -> ProcFacts {
        run_at(root, Stage::BeforeLastStat, hook)
    }

    fn pids(f: &ProcFacts) -> Vec<u32> {
        f.processes.iter().map(|p| p.process.pid).collect()
    }

    fn detail(f: &ProcFacts, pid: u32) -> &Detail {
        f.details
            .iter()
            .find(|d| d.process.pid == pid)
            .unwrap_or_else(|| panic!("no detail for {pid}: {:?}", f.details))
    }

    /// A descendant whose PID is another process by the second pass (another start time) is
    /// not recorded.
    #[test]
    fn a_pid_reused_between_the_passes_is_not_recorded() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        let f = run(root, &|| {
            std::fs::remove_dir_all(root.join("11")).unwrap();
            process(root, 11, 10, "runner", &["/x/runner"], 300);
        });
        assert_eq!(pids(&f), [10]);
        assert_eq!(f.details.len(), 1);
        // Gone, not unreadable: no gap.
        assert!(f.process_gaps.is_empty(), "{:?}", f.process_gaps);
    }

    /// Review of PR-4d-2: a descendant that cannot be read again is not dropped silently.
    #[test]
    fn a_descendant_that_cannot_be_read_again_is_a_process_gap() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        let stat = root.join("11/stat");
        let f = run(root, &|| {
            std::fs::set_permissions(&stat, std::fs::Permissions::from_mode(0o000)).unwrap();
        });
        if std::fs::read(&stat).is_ok() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        assert_eq!(pids(&f), [10]);
        assert_eq!(
            f.process_gaps,
            ["process 11 cannot be read again (PermissionDenied); a descendant is not recorded"]
        );
        assert_eq!(f.details.len(), 1);
    }

    /// A runtime gone by the second pass stays recorded as the listing pass saw it.
    #[test]
    fn a_runtime_gone_by_the_second_pass_stays_recorded_as_exited() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        let f = run(root, &|| std::fs::remove_dir_all(root.join("10")).unwrap());
        assert_eq!(pids(&f), [10, 11]);
        assert!(f.processes[0].mappings.is_empty());
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        assert_eq!(
            *detail(&f, 10),
            Detail {
                process: ProcessRef {
                    pid: 10,
                    start_ticks: 100,
                    boot_id: "b".to_string(),
                },
                exe_id: None,
                denied: false,
                missing: vec![EXITED.to_string()],
            }
        );
    }

    /// A zombie (or a dead process) keeps its `stat` and start time, but its `exe` no longer
    /// resolves: it is gone.
    #[test]
    fn a_zombie_descendant_is_gone() {
        for state in ['Z', 'X'] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            let f = run(root, &|| {
                dangle(root, 11);
                stat(root, 11, 10, "runner", state, 200);
            });
            assert_eq!(pids(&f), [10], "{state}");
            assert_eq!(f.details.len(), 1, "{state}");
            assert!(f.process_gaps.is_empty(), "{state}: {:?}", f.process_gaps);
        }
    }

    /// Review of PR-4d-2: `exe` also gives `ENOENT` for a live process whose executable's file
    /// system no longer resolves it (FUSE `hard_remove`). Live by its state, it is recorded, and
    /// its identity is a gap.
    #[test]
    fn a_live_descendant_whose_exe_no_longer_resolves_is_recorded_with_a_gap() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        let f = run(root, &|| dangle(root, 11));
        assert_eq!(pids(&f), [10, 11]);
        let d = detail(&f, 11);
        assert_eq!(d.exe_id, None);
        assert_eq!(d.missing, ["exe: its identity cannot be read (NoProcess)"]);
    }

    /// Re-review of PR-4d-2: a runtime still there but not readable again stays recorded, and
    /// says why; its child is still observed.
    #[test]
    fn a_runtime_that_cannot_be_read_again_stays_recorded_and_says_why() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        let stat = root.join("10/stat");
        let f = run(root, &|| {
            std::fs::set_permissions(&stat, std::fs::Permissions::from_mode(0o000)).unwrap();
        });
        if std::fs::read(&stat).is_ok() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        assert_eq!(pids(&f), [10, 11]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        let d = detail(&f, 10);
        assert!(d.denied, "{d:?}");
        assert_eq!(
            d.missing,
            ["the process cannot be read again (PermissionDenied)"]
        );
    }

    /// Re-review of PR-4d-2: the reads of the second pass are the image of one executable only
    /// when every read of its path names it: the recorded one, or else the first read.
    #[test]
    fn an_exec_is_seen_by_any_read_of_the_path() {
        let path = |p: &str| ProcessExe::Path {
            path: UntrustedText::new(p),
            deleted: false,
        };
        let unknown = ProcessExe::NotObservable(NotObservable::PermissionDenied);
        let (a, b): (&[u8], &[u8]) = (b"/a", b"/b");
        for (recorded, first, last, seen) in [
            // Not recorded by the listing pass: the first read is the expected path.
            (None, Some(a), Some(b), true),
            (None, Some(a), Some(a), false),
            (None, None, Some(b), false),
            (Some(&unknown), Some(a), Some(b), true),
            (Some(&unknown), Some(a), Some(a), false),
            // Recorded: its path is.
            (Some(&path("/a")), Some(a), Some(b), true),
            (Some(&path("/a")), Some(b), Some(b), true),
            (Some(&path("/a")), Some(b), Some(a), true),
            (Some(&path("/a")), Some(a), Some(a), false),
            (Some(&path("/a")), None, None, false),
        ] {
            assert_eq!(
                exec_seen(recorded, first, last),
                seen,
                "{recorded:?} {first:?} {last:?}"
            );
        }
    }

    /// Review of PR-4d-2: an exec keeps the start time. When the runtime runs another executable
    /// by the second pass, its identity and mappings are the new image's: not kept.
    #[test]
    fn an_exec_between_the_passes_keeps_no_identity_or_mappings() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(
            root.join("10/maps"),
            "7f0000000000-7f0000001000 r-xp 00000000 08:01 1234 /x/lib.so\n",
        )
        .unwrap();
        let other = root.join("fs/other/ollama");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        std::fs::write(&other, b"other").unwrap();
        let exe = root.join("10/exe");
        let f = run(root, &|| {
            std::fs::remove_file(&exe).unwrap();
            symlink(&other, &exe).unwrap();
        });
        assert_eq!(pids(&f), [10, 11]);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        // Code review of PR-4d-2, R-A: what was read is dropped, so `maps` counts as not read.
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        let d = detail(&f, 10);
        assert_eq!(d.exe_id, None);
        assert_eq!(d.missing, [RAN_ANOTHER]);
    }

    /// One file-backed mapping, so that a process with none had its mappings dropped.
    const MAPPED: &str = "7f0000000000-7f0000001000 r-xp 00000000 08:01 1234 /x/lib.so\n";

    /// The gap of a process seen to run another executable.
    const RAN_ANOTHER: &str = "exe: the process ran another executable (its path, identity or stack address changed) since it was listed or during the reads";

    /// The gap of a runtime whose arguments read again are not the listed ones.
    const ARGV_CHANGED: &str = "cmdline: the runtime's arguments changed since it was listed";

    /// The gap of a process whose identity was read at one read and not at another.
    const ID_FAILED: &str = "exe: a read of its identity failed (NoProcess); what was read is not tied to one executable";

    /// Replaces the fixture's file `<root>/fs/<comm>` with another at the same path: written
    /// beside it and renamed over it, so both exist at once and their inodes differ.
    fn replace(root: &Path, comm: &str) {
        let new = root.join("fs").join(format!("{comm}.new"));
        std::fs::write(&new, b"new").unwrap();
        std::fs::rename(&new, root.join("fs").join(comm)).unwrap();
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Points a process's `exe` at `<root>/locked/<comm>`, in a directory of mode 000: `stat`
    /// through it is refused (`EACCES`), as for another user's process, while the link's path
    /// still reads. False when the refusal does not hold (root). The caller sets the directory's
    /// mode back (`unlock`) before its `TempDir` is removed.
    fn lock_exe(root: &Path, pid: u32, comm: &str) -> bool {
        let locked = root.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join(comm), comm).unwrap();
        let exe = root.join(pid.to_string()).join("exe");
        std::fs::remove_file(&exe).unwrap();
        symlink(locked.join(comm), &exe).unwrap();
        set_mode(&locked, 0o000);
        std::fs::metadata(locked.join(comm)).is_err()
    }

    fn unlock(root: &Path) {
        set_mode(&root.join("locked"), 0o755);
    }

    /// The `processes.observed` state of a process.
    fn entry(f: &ProcFacts, pid: u32) -> CoverageState {
        let process = detail(f, pid).process.clone();
        coverage(f)
            .into_iter()
            .find(|c| c.scope == Ref::Process(process.clone()))
            .unwrap_or_else(|| panic!("no entry for {pid}"))
            .state
    }

    /// The `dev:ino` of the fixture's file `<root>/fs/<comm>`.
    fn id(root: &Path, comm: &str) -> (u64, u64) {
        let m = std::fs::metadata(root.join("fs").join(comm)).unwrap();
        (m.dev(), m.ino())
    }

    /// The runtime keeps the role and the argv the listing pass read: they held then.
    fn assert_listed_role(f: &ProcFacts) {
        let runtime = &f.processes[0];
        assert_eq!(runtime.roles, [ProcessRole::new(RUNTIME_ROLE).unwrap()]);
        assert_eq!(
            runtime.argv,
            Some(vec![
                UntrustedText::new("/x/ollama"),
                UntrustedText::new("serve")
            ])
        );
    }

    /// Code review of PR-4d-2, R-B: an exec of the same path keeps the PID, the start time and
    /// the path, but not the arguments (`ollama serve` re-execs as `ollama version`). What the
    /// second pass read may be another program's: the runtime keeps no identity or mappings.
    #[test]
    fn an_exec_of_the_same_path_with_other_arguments_keeps_no_identity_or_mappings() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let f = run(root, &|| {
            std::fs::write(root.join("10/cmdline"), b"/x/ollama\0version\0").unwrap();
        });
        assert_eq!(pids(&f), [10, 11]);
        let d = detail(&f, 10);
        assert_eq!(d.missing, [ARGV_CHANGED]);
        assert_eq!(d.exe_id, None);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        assert_listed_role(&f);
    }

    /// Code review of PR-4d-2, R-B: the file at the runtime's path replaced, and run again, keeps
    /// the path, but not the executable's identity the listing pass read.
    #[test]
    fn an_exec_of_another_file_at_the_same_path_keeps_no_identity_or_mappings() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let listed = id(root, "ollama");
        let f = run(root, &|| replace(root, "ollama"));
        assert_ne!(id(root, "ollama"), listed, "the file was not replaced");
        assert_eq!(
            std::fs::read_link(root.join("10/exe")).unwrap(),
            root.join("fs/ollama")
        );
        assert_eq!(pids(&f), [10, 11]);
        let d = detail(&f, 10);
        assert_eq!(d.missing, [RAN_ANOTHER]);
        assert_eq!(d.exe_id, None);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        assert_listed_role(&f);
    }

    /// Code review of PR-4d-2, R-B: the same file run with the same arguments raises no gap. The
    /// runtime keeps its identity and its mappings, read whole; so does its descendant, which has
    /// no identity read at listing and no arguments read again.
    #[test]
    fn the_same_file_with_the_same_arguments_keeps_its_identity_and_mappings() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let f = run(root, &|| {});
        assert_eq!(pids(&f), [10, 11]);
        let d = detail(&f, 10);
        assert!(d.missing.is_empty(), "{d:?}");
        assert_eq!(d.exe_id, Some(id(root, "ollama")));
        assert_eq!(f.processes[0].mappings.len(), 1, "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::Whole);
        assert_listed_role(&f);
        let d = detail(&f, 11);
        assert!(d.missing.is_empty(), "{d:?}");
        assert_eq!(d.exe_id, Some(id(root, "runner")));
        assert_eq!(f.processes[1].maps_read, MapsRead::Whole);
    }

    /// Review of R2: another file at the runtime's path, run after its `maps` was read, keeps
    /// the path the last read sees; only the identity read again after `maps` sees it.
    #[test]
    fn another_file_run_at_the_same_path_after_maps_is_seen_by_the_identity_read_again() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let listed = id(root, "ollama");
        let f = run_after_maps(root, &|pid| {
            if pid == 10 {
                replace(root, "ollama");
            }
        });
        assert_ne!(id(root, "ollama"), listed, "the file was not replaced");
        assert_eq!(pids(&f), [10, 11]);
        let d = detail(&f, 10);
        assert_eq!(d.missing, [RAN_ANOTHER]);
        assert_eq!(d.exe_id, None);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        assert_listed_role(&f);
    }

    /// Review of R3: `proc_maps_entries` counts the mappings read, also those dropped later. The
    /// runtime's one mapping is read, then dropped once another file is seen run at its path
    /// after its `maps`; its child still finds the budget of two reduced by it.
    #[test]
    fn mappings_dropped_after_their_read_still_count_against_the_entries_budget() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        std::fs::write(
            root.join("11/maps"),
            "7f0000000000-7f0000001000 r-xp 00000000 08:01 2001 /x/a.so\n\
             7f0000001000-7f0000002000 r-xp 00000000 08:01 2002 /x/b.so\n",
        )
        .unwrap();
        let budgets = ProcBudgets {
            max_maps_entries: 2,
            ..ProcBudgets::default()
        };
        let f = run_at_with(root, budgets, Stage::AfterMaps, &|pid| {
            if pid == 10 {
                replace(root, "ollama");
            }
        });
        assert_eq!(pids(&f), [10, 11]);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        assert_eq!(detail(&f, 10).missing, [RAN_ANOTHER]);
        let child = &f.processes[1];
        let paths: Vec<&UntrustedText> = child.mappings.iter().map(|m| &m.path_text).collect();
        assert_eq!(paths, [&UntrustedText::new("/x/a.so")]);
        assert_eq!(child.maps_read, MapsRead::Part);
        assert_eq!(
            detail(&f, 11).missing,
            ["maps: over proc_maps_entries (stopped after 1 mappings)"]
        );
    }

    /// Review of R2: the runtime's arguments are read again after its `maps`, so a change
    /// right after `maps` is seen.
    #[test]
    fn the_runtimes_arguments_changed_after_maps_are_seen() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let f = run_after_maps(root, &|pid| {
            if pid == 10 {
                std::fs::write(root.join("10/cmdline"), b"/x/ollama\0version\0").unwrap();
            }
        });
        assert_eq!(pids(&f), [10, 11]);
        let d = detail(&f, 10);
        assert_eq!(d.missing, [ARGV_CHANGED]);
        assert_eq!(d.exe_id, None);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        assert_listed_role(&f);
    }

    /// Review of R2: a runtime that exits after its `maps` was read (its `exe` no longer
    /// resolves, its `cmdline` is empty) ran no other executable: the last `stat` says it exited.
    /// It stays recorded as the listing pass saw it, with `EXITED`; what was read is dropped, as a
    /// `maps` read ends early at an exit.
    #[test]
    fn a_runtime_that_exits_after_maps_stays_recorded_as_exited() {
        for state in ['Z', 'X'] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("10/maps"), MAPPED).unwrap();
            let f = run_after_maps(root, &|pid| {
                if pid == 10 {
                    dangle(root, 10);
                    std::fs::write(root.join("10/cmdline"), b"").unwrap();
                    stat(root, 10, 1, "ollama", state, 100);
                }
            });
            assert_eq!(pids(&f), [10, 11], "{state}");
            assert!(f.processes[0].mappings.is_empty(), "{state}");
            assert_eq!(f.processes[0].maps_read, MapsRead::NotRead, "{state}");
            assert_listed_role(&f);
            assert_eq!(
                *detail(&f, 10),
                Detail {
                    process: ProcessRef {
                        pid: 10,
                        start_ticks: 100,
                        boot_id: "b".to_string(),
                    },
                    exe_id: None,
                    denied: false,
                    missing: vec![EXITED.to_string()],
                },
                "{state}"
            );
        }
    }

    /// Review of R2: a descendant that exits after its `maps` was read is gone, as one that
    /// exited before: not recorded, and no gap. So is one whose directory is gone.
    #[test]
    fn a_descendant_that_exits_after_maps_is_gone() {
        for state in ['Z', 'X', '-'] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("11/maps"), MAPPED).unwrap();
            let f = run_after_maps(root, &|pid| {
                if pid != 11 {
                    return;
                }
                if state == '-' {
                    std::fs::remove_dir_all(root.join("11")).unwrap();
                } else {
                    dangle(root, 11);
                    stat(root, 11, 10, "runner", state, 200);
                }
            });
            assert_eq!(pids(&f), [10], "{state}");
            assert_eq!(f.details.len(), 1, "{state}: {:?}", f.details);
            assert!(f.process_gaps.is_empty(), "{state}: {:?}", f.process_gaps);
        }
    }

    /// Review of R2: an exec of the same file with the same arguments keeps the start time,
    /// the executable's path and identity, and `cmdline`, but places the stack anew under ASLR.
    /// `stat`'s `startstack` or `arg_start` moved between its first read and its last is an exec;
    /// a field shown as 0 (to a reader not permitted to see it) says nothing.
    #[test]
    fn an_exec_seen_only_by_the_stack_addresses_drops_what_was_read() {
        let (stack, args) = STACK;
        for (moved, seen) in [
            ((stack + 4096, args), true),
            ((stack, args + 4096), true),
            ((0, 0), false),
            ((stack, args), false),
        ] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("10/maps"), MAPPED).unwrap();
            let f = run_after_maps(root, &|pid| {
                if pid == 10 {
                    stat_stack(root, 10, 1, "ollama", 'S', 100, moved);
                }
            });
            assert_eq!(pids(&f), [10, 11], "{moved:?}");
            let d = detail(&f, 10);
            assert_listed_role(&f);
            if seen {
                assert_eq!(d.missing, [RAN_ANOTHER], "{moved:?}");
                assert_eq!(d.exe_id, None, "{moved:?}");
                assert!(f.processes[0].mappings.is_empty(), "{moved:?}");
                assert_eq!(f.processes[0].maps_read, MapsRead::NotRead, "{moved:?}");
            } else {
                assert!(d.missing.is_empty(), "{moved:?}: {d:?}");
                assert_eq!(d.exe_id, Some(id(root, "ollama")), "{moved:?}");
                assert_eq!(f.processes[0].mappings.len(), 1, "{moved:?}");
                assert_eq!(f.processes[0].maps_read, MapsRead::Whole, "{moved:?}");
            }
        }
    }

    /// Review of R2: a read of the identity that fails, while another does not, is not an exec:
    /// the gap names the error. What was read is still dropped, as it is not tied to one
    /// executable. The runtime's file removed (live, as under FUSE `hard_remove`) between the
    /// passes fails since the listing; removed after `maps`, it fails at the read after it.
    #[test]
    fn an_identity_that_cannot_be_read_again_names_the_error_and_drops_what_was_read() {
        for after_maps in [false, true] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("10/maps"), MAPPED).unwrap();
            let remove = || std::fs::remove_file(root.join("fs/ollama")).unwrap();
            let f = if after_maps {
                run_after_maps(root, &|pid| {
                    if pid == 10 {
                        remove();
                    }
                })
            } else {
                run(root, &remove)
            };
            assert_eq!(pids(&f), [10, 11], "{after_maps}");
            let d = detail(&f, 10);
            let mut missing = vec![ID_FAILED];
            if !after_maps {
                missing.insert(0, "exe: its identity cannot be read (NoProcess)");
            }
            assert_eq!(d.missing, missing, "{after_maps}");
            assert_eq!(d.exe_id, None, "{after_maps}");
            assert!(f.processes[0].mappings.is_empty(), "{after_maps}");
            assert_eq!(f.processes[0].maps_read, MapsRead::NotRead, "{after_maps}");
            assert_listed_role(&f);
        }
    }

    /// Review of R2: the runtime's `cmdline` that cannot be read again names the error.
    #[test]
    fn the_runtimes_arguments_that_cannot_be_read_again_name_the_error() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let cmdline = root.join("10/cmdline");
        let f = run(root, &|| {
            std::fs::set_permissions(&cmdline, std::fs::Permissions::from_mode(0o000)).unwrap();
        });
        if std::fs::read(&cmdline).is_ok() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let d = detail(&f, 10);
        assert_eq!(
            d.missing,
            ["cmdline: the runtime's arguments cannot be read again (PermissionDenied)"]
        );
        assert_eq!(d.exe_id, None);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_listed_role(&f);
    }

    /// Review of R2: both reads of the runtime's `cmdline` take up to 64 KiB. Arguments of
    /// exactly 64 KiB are the runtime's and are the same when read again; one byte more when
    /// read again is over the limit, a gap that says so.
    #[test]
    fn the_runtimes_arguments_are_read_up_to_64_kib_both_times() {
        // `/x/ollama`, `serve`, and a third argument that makes `cmdline` 64 KiB.
        let mut argv = b"/x/ollama\0serve\0".to_vec();
        argv.resize((64 << 10) - 1, b'a');
        argv.push(0);
        assert_eq!(argv.len(), 64 << 10);
        for grow in [false, true] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("10/maps"), MAPPED).unwrap();
            std::fs::write(root.join("10/cmdline"), &argv).unwrap();
            let f = run(root, &|| {
                if grow {
                    let mut longer = argv.clone();
                    longer.insert(0, b'/');
                    std::fs::write(root.join("10/cmdline"), longer).unwrap();
                }
            });
            assert_eq!(pids(&f), [10, 11], "{grow}");
            let runtime = &f.processes[0];
            assert_eq!(runtime.roles, [ProcessRole::new(RUNTIME_ROLE).unwrap()]);
            assert_eq!(runtime.argv.as_ref().map(Vec::len), Some(3), "{grow}");
            let d = detail(&f, 10);
            if grow {
                assert_eq!(
                    d.missing,
                    ["cmdline: the runtime's arguments are over 64 KiB when read again"]
                );
                assert_eq!(runtime.maps_read, MapsRead::NotRead);
            } else {
                assert!(d.missing.is_empty(), "{d:?}");
                assert_eq!(runtime.maps_read, MapsRead::Whole);
            }
        }
    }

    /// Review of R2, follow-up: `stat` is the second pass's last read, after the runtime's
    /// `cmdline`. A runtime that exits right before it stays recorded with `EXITED`; a
    /// descendant is gone.
    #[test]
    fn a_process_that_exits_right_before_the_last_stat_is_gone() {
        for state in ['Z', 'X'] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("10/maps"), MAPPED).unwrap();
            std::fs::write(root.join("11/maps"), MAPPED).unwrap();
            let f = run_before_last_stat(root, &|pid| match pid {
                10 => {
                    dangle(root, 10);
                    std::fs::write(root.join("10/cmdline"), b"").unwrap();
                    stat(root, 10, 1, "ollama", state, 100);
                }
                11 => {
                    dangle(root, 11);
                    stat(root, 11, 10, "runner", state, 200);
                }
                _ => {}
            });
            assert_eq!(pids(&f), [10], "{state}");
            assert!(f.processes[0].mappings.is_empty(), "{state}");
            assert_eq!(f.processes[0].maps_read, MapsRead::NotRead, "{state}");
            assert_eq!(f.details.len(), 1, "{state}: {:?}", f.details);
            assert_eq!(detail(&f, 10).missing, [EXITED], "{state}");
            assert!(f.process_gaps.is_empty(), "{state}: {:?}", f.process_gaps);
        }
    }

    /// Review of R2, follow-up: the last `stat` is read after every other read, so a stack
    /// address moved right before it is seen.
    #[test]
    fn a_stack_address_moved_right_before_the_last_stat_is_seen() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let f = run_before_last_stat(root, &|pid| {
            if pid == 10 {
                stat_stack(root, 10, 1, "ollama", 'S', 100, (STACK.0, STACK.1 + 4096));
            }
        });
        let d = detail(&f, 10);
        assert_eq!(d.missing, [RAN_ANOTHER]);
        assert_eq!(d.exe_id, None);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
    }

    /// Review of R2, follow-up: the runtime's stack addresses read by the listing pass are
    /// compared with the second pass's first `stat`, so an exec between the passes that moved
    /// one is seen. One shown as 0 says nothing. A descendant's are not kept from the listing,
    /// as its identity is not.
    #[test]
    fn a_stack_address_moved_between_the_passes_is_seen_for_the_runtime() {
        let (stack, args) = STACK;
        for (pid, moved, seen) in [
            (10, (stack + 4096, args), true),
            (10, (stack, args + 4096), true),
            (10, (0, 0), false),
            (11, (stack + 4096, args + 4096), false),
        ] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("10/maps"), MAPPED).unwrap();
            let (ppid, comm, start) = if pid == 10 {
                (1, "ollama", 100)
            } else {
                (10, "runner", 200)
            };
            let f = run(root, &|| {
                stat_stack(root, pid, ppid, comm, 'S', start, moved)
            });
            assert_eq!(pids(&f), [10, 11], "{pid} {moved:?}");
            let d = detail(&f, pid);
            if seen {
                assert_eq!(d.missing, [RAN_ANOTHER], "{moved:?}");
                assert_eq!(d.exe_id, None, "{moved:?}");
                assert!(f.processes[0].mappings.is_empty(), "{moved:?}");
                assert_eq!(f.processes[0].maps_read, MapsRead::NotRead, "{moved:?}");
            } else {
                assert!(d.missing.is_empty(), "{pid} {moved:?}: {d:?}");
                assert!(d.exe_id.is_some(), "{pid} {moved:?}");
            }
        }
    }

    /// Final review of PR-4d-2, M1: another user's runtime, read without root. Its identity and
    /// `maps` are refused, at listing and since, which raises no gap of its own: the entry is
    /// `Unavailable`. Its world-readable `cmdline` is still compared: when its arguments changed,
    /// the entry is `Partial` and keeps that gap.
    #[test]
    fn a_refused_runtime_whose_arguments_changed_is_partial_with_the_gap() {
        for changed in [false, true] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture(root);
            std::fs::write(root.join("10/maps"), MAPPED).unwrap();
            if !lock_exe(root, 10, "ollama") {
                unlock(root);
                eprintln!("skipped: root stats through a mode-000 directory");
                return;
            }
            set_mode(&root.join("10/maps"), 0o000);
            let f = run_after_maps(root, &|pid| {
                if changed && pid == 10 {
                    std::fs::write(root.join("10/cmdline"), b"/x/ollama\0version\0").unwrap();
                }
            });
            unlock(root);
            assert_eq!(pids(&f), [10, 11], "{changed}");
            assert_listed_role(&f);
            let d = detail(&f, 10);
            let mut missing = vec![
                "exe: its identity cannot be read (PermissionDenied)",
                "maps: cannot be read (PermissionDenied)",
            ];
            if changed {
                missing.push(ARGV_CHANGED);
            }
            assert_eq!(d.missing, missing, "{changed}");
            assert_eq!(d.exe_id, None, "{changed}");
            assert_eq!(d.denied, !changed, "denied, arguments changed: {changed}");
            let state = if changed {
                CoverageState::Partial {
                    missing: missing.iter().map(|m| m.to_string()).collect(),
                }
            } else {
                CoverageState::Unavailable {
                    why: Unavailability::PermissionDenied,
                }
            };
            assert_eq!(entry(&f, 10), state, "{changed}");
        }
    }

    /// Final review of PR-4d-2, M2: an exec resets dumpability. A runtime whose identity was
    /// refused at listing, and its stack addresses hidden, that then runs another file at the same
    /// path with the same arguments reads its identity twice alike in the second pass. The
    /// listing's refused read is compared too, so what was read is not kept.
    #[test]
    fn an_exec_after_an_identity_refused_at_listing_is_not_taken_for_the_listed_one() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        stat_stack(root, 10, 1, "ollama", 'S', 100, (0, 0));
        if !lock_exe(root, 10, "ollama") {
            unlock(root);
            eprintln!("skipped: root stats through a mode-000 directory");
            return;
        }
        let f = run(root, &|| {
            unlock(root);
            // Another file at the same path; its stack addresses shown now.
            let locked = root.join("locked");
            std::fs::write(locked.join("ollama.new"), b"new").unwrap();
            std::fs::rename(locked.join("ollama.new"), locked.join("ollama")).unwrap();
            stat(root, 10, 1, "ollama", 'S', 100);
        });
        unlock(root);
        assert_eq!(pids(&f), [10, 11]);
        let d = detail(&f, 10);
        assert_eq!(
            d.missing,
            ["exe: a read of its identity failed (PermissionDenied); what was read is not tied to one executable"]
        );
        assert_eq!(d.exe_id, None);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        assert_listed_role(&f);
    }

    /// Review of R2, follow-up: a last `stat` that cannot be read is not taken as read: the
    /// runtime stays recorded and says why, refused; a descendant is a process gap.
    #[test]
    fn a_last_stat_that_cannot_be_read_is_not_taken_as_read() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture(root);
        std::fs::write(root.join("10/maps"), MAPPED).unwrap();
        let f = run_before_last_stat(root, &|pid| {
            if pid == 10 || pid == 11 {
                let stat = root.join(pid.to_string()).join("stat");
                std::fs::set_permissions(stat, std::fs::Permissions::from_mode(0o000)).unwrap();
            }
        });
        if std::fs::read(root.join("10/stat")).is_ok() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        assert_eq!(pids(&f), [10]);
        assert!(f.processes[0].mappings.is_empty(), "{:?}", f.processes[0]);
        assert_eq!(f.processes[0].maps_read, MapsRead::NotRead);
        let d = detail(&f, 10);
        assert_eq!(d.exe_id, None);
        assert!(d.denied, "{d:?}");
        assert_eq!(
            d.missing,
            ["the process cannot be read again (PermissionDenied)"]
        );
        assert_eq!(
            f.process_gaps,
            ["process 11 cannot be read again (PermissionDenied); a descendant is not recorded"]
        );
    }

    /// Review of R2: an exec places `startstack` and `arg_start` anew under ASLR. A field moved
    /// between the two reads is an exec; one either read shows as 0 (not permitted), or one
    /// missing, says nothing.
    #[test]
    fn an_exec_is_seen_by_a_stack_address_that_moved() {
        for (first, last, moved) in [
            (Some((1, 2)), Some((1, 2)), false),
            (Some((1, 2)), Some((3, 2)), true),
            (Some((1, 2)), Some((1, 3)), true),
            (Some((1, 2)), Some((3, 4)), true),
            // Not shown, or not read: nothing is concluded.
            (Some((1, 2)), Some((0, 0)), false),
            (Some((0, 0)), Some((1, 2)), false),
            (Some((0, 2)), Some((1, 2)), false),
            (Some((0, 2)), Some((1, 3)), true),
            (None, Some((1, 2)), false),
            (Some((1, 2)), None, false),
            (None, None, false),
        ] {
            assert_eq!(stack_moved(first, last), moved, "{first:?} {last:?}");
        }
    }

    /// Code review of PR-4d-2, R-B, and review of R2: the executable's identity changed when two
    /// reads of it give two identities: the second pass's two, or its first and the listing's.
    /// A read that fails while another does not, or fails otherwise, is named instead: what was
    /// read is not tied to one executable, but no other one was seen. Final review of PR-4d-2,
    /// M2: so is a read at listing that failed, as an exec resets dumpability; reads refused
    /// alike throughout are the same reading.
    #[test]
    fn an_exec_is_seen_by_the_executables_identity() {
        type Id = Result<(u64, u64), NotObservable>;
        let (a, b): (Id, Id) = (Ok((1, 2)), Ok((1, 3)));
        let denied: Id = Err(NotObservable::PermissionDenied);
        let gone: Id = Err(NotObservable::NoProcess);
        let failed = |why| (false, Some(why));
        for (listed, first, again, change) in [
            // Within the pass.
            (None, a, a, (false, None)),
            (None, a, b, (true, None)),
            (None, a, denied, failed(NotObservable::PermissionDenied)),
            (None, denied, a, failed(NotObservable::PermissionDenied)),
            (None, denied, denied, (false, None)),
            (None, denied, gone, failed(NotObservable::NoProcess)),
            // Across the passes.
            (Some(a), a, a, (false, None)),
            (Some(a), b, b, (true, None)),
            (
                Some(a),
                denied,
                denied,
                failed(NotObservable::PermissionDenied),
            ),
            (Some(a), a, b, (true, None)),
            (Some(a), b, gone, (true, Some(NotObservable::NoProcess))),
            (Some(denied), a, a, failed(NotObservable::PermissionDenied)),
            (
                Some(denied),
                a,
                b,
                (true, Some(NotObservable::PermissionDenied)),
            ),
            (Some(denied), denied, denied, (false, None)),
            (
                Some(gone),
                denied,
                denied,
                failed(NotObservable::PermissionDenied),
            ),
        ] {
            assert_eq!(
                identity_change(listed.as_ref(), &first, &again),
                change,
                "{listed:?} {first:?} {again:?}"
            );
        }
    }

    /// Code review of PR-4d-2, R-B, and review of R2: the runtime's arguments read again are the
    /// ones its role rests on only when `cmdline` is read whole and parses to exactly them;
    /// otherwise the gap says which: changed, over 64 KiB, or not read and why.
    #[test]
    fn the_runtimes_arguments_read_again_are_the_listed_ones_or_a_gap() {
        let listed = [b"/x/ollama".to_vec(), b"serve".to_vec()];
        let whole = |bytes: &[u8]| -> Result<Read, Errno> { Ok(Read::Whole(bytes.to_vec())) };
        let changed = Some(ARGV_CHANGED);
        for (case, again, gap) in [
            ("equal", whole(b"/x/ollama\0serve\0"), None),
            ("different", whole(b"/x/ollama\0version\0"), changed),
            ("a prefix", whole(b"/x/ollama\0"), changed),
            ("longer", whole(b"/x/ollama\0serve\0--x\0"), changed),
            ("empty", whole(b""), changed),
            (
                "over 64 KiB",
                Ok(Read::OverLimit),
                Some("cmdline: the runtime's arguments are over 64 KiB when read again"),
            ),
            (
                "refused",
                Err(Errno::ACCESS),
                Some("cmdline: the runtime's arguments cannot be read again (PermissionDenied)"),
            ),
            (
                "gone",
                Err(Errno::SRCH),
                Some("cmdline: the runtime's arguments cannot be read again (NoProcess)"),
            ),
        ] {
            assert_eq!(argv_gap(&listed, again).as_deref(), gap, "{case}");
        }
    }

    /// Review of PR-4d-2: one `read(2)` asks for no more than `limit + 1` bytes in all, and
    /// never for 0 while under it.
    #[test]
    fn a_read_requests_at_most_one_byte_over_the_limit() {
        for (read, limit, want) in [
            (0, 0, 1),
            (0, 1, 2),
            (1, 1, 1),
            (0, 8191, 8192),
            (8191, 8191, 1),
            (0, 8192, 8192),
            (8192, 8192, 1),
            (0, 8193, 8192),
            (8192, 8193, 2),
            (8193, 8193, 1),
            (0, u64::MAX, 8192),
            (8192, u64::MAX, 8192),
        ] {
            assert_eq!(
                request(read, limit, 8192),
                want,
                "read {read}, limit {limit}"
            );
        }
    }

    #[test]
    fn read_up_to_keeps_the_limit_and_says_when_there_is_more() {
        let d = tempfile::TempDir::new().unwrap();
        std::fs::write(d.path().join("f"), b"0123456789").unwrap();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let dir = rustix::fs::openat(rustix::fs::CWD, d.path(), flags, Mode::empty()).unwrap();
        let read = |limit| read_up_to(dir.as_fd(), "f", limit).unwrap();
        assert_eq!(read(0), (vec![], true));
        assert_eq!(read(1), (b"0".to_vec(), true));
        assert_eq!(read(9), (b"012345678".to_vec(), true));
        assert_eq!(read(10), (b"0123456789".to_vec(), false));
        assert_eq!(read(11), (b"0123456789".to_vec(), false));
    }
    fn value_run(
        root: &Path,
        budgets: ProcBudgets,
        between: &dyn Fn(),
        during: &dyn Fn(Stage, u32),
    ) -> ProcFacts {
        observe_values_with(
            root,
            &Timestamp::new("2026-11-02T00:00:00Z").unwrap(),
            "b",
            budgets,
            true,
            between,
            during,
        )
    }
    fn value_for_pid(f: &ProcFacts, pid: u32) -> Vec<&sigil_model::ProcessValue> {
        f.values
            .iter()
            .filter(|v| {
                matches!(&v.origin,
        ValueOrigin::ObservedProcess { process, .. } if process.pid == pid)
            })
            .collect()
    }
    fn assert_values_unknown(f: &ProcFacts, pid: u32, typed: NotObservable, diagnostic: &str) {
        let values = value_for_pid(f, pid);
        assert!(!values.is_empty());
        for v in values {
            assert_eq!(
                v.value,
                TriValue::Unknown {
                    reason: UnknownReason::NotObservable(typed)
                },
                "{v:?}"
            );
        }
        let d = f
            .value_details
            .iter()
            .find(|d| d.process.pid == pid)
            .unwrap();
        assert!(d.missing.join(";").contains(diagnostic), "{d:?}");
        let entries = crate::analyze::values::observed_coverage(f);
        assert!(
            entries.iter().any(|entry| matches!(&entry.scope,
        sigil_model::Ref::Process(process) if process.pid == pid)
                && matches!(&entry.state, sigil_model::CoverageState::Partial { missing }
            if missing.iter().any(|gap| gap.contains(diagnostic)))),
            "{entries:?}"
        );
        let p = f.processes.iter().find(|p| p.process.pid == pid).unwrap();
        assert_eq!(p.mnt_ns, None);
    }
    fn fixture_with_values(root: &Path) {
        fixture(root);
        for pid in [10, 11] {
            std::fs::write(
                root.join(format!("{pid}/environ")),
                b"LD_LIBRARY_PATH=/stable\0GGML_FRESH=/seen\0",
            )
            .unwrap();
        }
    }

    #[test]
    fn value_exec_and_pid_reuse_invalidate_cwd_ids_and_environment() {
        for mutation in [
            "path",
            "inode",
            "argv",
            "stack",
            "pid-reuse",
            "zombie",
            "exited",
        ] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture_with_values(root);
            let f = value_run(root, ProcBudgets::default(), &|| {}, &|stage, pid| {
                if stage != Stage::AfterValues || pid != 10 {
                    return;
                }
                match mutation {
                    "path" => {
                        let exe = root.join("10/exe");
                        std::fs::write(root.join("fs/new"), b"another").unwrap();
                        std::fs::remove_file(&exe).unwrap();
                        symlink(root.join("fs/new"), exe).unwrap();
                    }
                    "inode" => {
                        std::fs::write(root.join("fs/replacement"), b"replacement").unwrap();
                        std::fs::rename(root.join("fs/replacement"), root.join("fs/ollama"))
                            .unwrap();
                    }
                    "argv" => {
                        std::fs::write(root.join("10/cmdline"), b"/x/ollama\0version\0").unwrap()
                    }
                    "stack" => stat_stack(root, 10, 1, "ollama", 'S', 100, (STACK.0 + 1, STACK.1)),
                    "pid-reuse" => stat(root, 10, 1, "ollama", 'S', 999),
                    "zombie" => stat(root, 10, 1, "ollama", 'Z', 100),
                    "exited" => std::fs::remove_dir_all(root.join("10")).unwrap(),
                    _ => unreachable!(),
                }
            });
            let reason = match mutation {
                "argv" => "arguments changed",
                "pid-reuse" | "zombie" | "exited" => "exited",
                _ => "another executable",
            };
            assert_values_unknown(
                &f,
                10,
                if matches!(mutation, "pid-reuse" | "zombie" | "exited") {
                    NotObservable::NoProcess
                } else {
                    NotObservable::ReadIncomplete
                },
                reason,
            );
            // Includes a dynamically discovered name, not only the nine reserved env queries.
            assert!(value_for_pid(&f, 10)
                .iter()
                .any(|v| v.key == ValueKey::Env(UntrustedText::new("GGML_FRESH"))));
            assert_eq!(
                f.processes[0].roles,
                [ProcessRole::new(RUNTIME_ROLE).unwrap()]
            );
        }
    }

    #[test]
    fn value_final_stat_failure_invalidates_prior_reads_without_orphan_descendants() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture_with_values(root);
        let f = value_run(root, ProcBudgets::default(), &|| {}, &|stage, pid| {
            if stage == Stage::BeforeLastStat && [10, 11].contains(&pid) {
                std::fs::write(root.join(format!("{pid}/stat")), b"malformed").unwrap();
            }
        });
        assert_values_unknown(
            &f,
            10,
            NotObservable::ReadIncomplete,
            "cannot be read again",
        );
        assert!(value_for_pid(&f, 11).is_empty());
        assert!(f
            .value_gaps
            .iter()
            .any(|g| g.contains("process 11") && g.contains("ReadIncomplete")));
    }

    #[test]
    fn value_failed_identity_is_unknown_even_when_all_identity_reads_fail_equally() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture_with_values(root);
        // Preserve the exe link basename ollama, so runtime_match still confirms the argv.
        // Missing target but live S-state stat: identity fails alike throughout, not an exit.
        std::fs::remove_file(root.join("fs/ollama")).unwrap();
        let f = value_run(root, ProcBudgets::default(), &|| {}, &|_, _| {});
        assert_values_unknown(
            &f,
            10,
            NotObservable::ReadIncomplete,
            "identity was not established (NoProcess)",
        );
        // Do not change the legacy identity_change/refused-map semantics to make this test pass.
    }

    #[test]
    fn value_exec_between_passes_uses_listing_identity_and_stack_guards() {
        for changed_stack in [false, true] {
            let d = tempfile::TempDir::new().unwrap();
            let root = d.path();
            fixture_with_values(root);
            let f = value_run(
                root,
                ProcBudgets::default(),
                &|| {
                    if changed_stack {
                        stat_stack(root, 10, 1, "ollama", 'S', 100, (STACK.0, STACK.1 + 1));
                    } else {
                        std::fs::write(root.join("fs/replacement"), b"replacement").unwrap();
                        std::fs::rename(root.join("fs/replacement"), root.join("fs/ollama"))
                            .unwrap();
                    }
                },
                &|_, _| {},
            );
            assert_values_unknown(&f, 10, NotObservable::ReadIncomplete, "another executable");
        }
    }

    #[test]
    fn value_dropped_entries_still_consume_total_bytes_and_output_slots() {
        let d = tempfile::TempDir::new().unwrap();
        let root = d.path();
        fixture_with_values(root);
        let bytes = std::fs::read(root.join("10/environ")).unwrap().len() as u64;
        // First process reserves12 + discovers GGML_FRESH=13; second can reserve12, but cannot
        // read an environment once the total allowance was consumed by the invalidated first.
        let f = value_run(
            root,
            ProcBudgets {
                max_environ_total_bytes: bytes,
                max_process_values: 25,
                ..ProcBudgets::default()
            },
            &|| {},
            &|stage, pid| {
                if stage == Stage::AfterValues && pid == 10 {
                    std::fs::write(root.join("10/cmdline"), b"/x/ollama\0version\0").unwrap();
                }
            },
        );
        assert_values_unknown(&f, 10, NotObservable::ReadIncomplete, "arguments changed");
        assert_eq!(f.values.len(), 25);
        let child = f
            .value_details
            .iter()
            .find(|d| d.process.pid == 11)
            .unwrap();
        assert!(child
            .missing
            .iter()
            .any(|m| m.contains("proc_environ_total_bytes")));
        for v in value_for_pid(&f, 11)
            .iter()
            .filter(|v| matches!(v.key, ValueKey::Env(_)))
        {
            assert_eq!(
                v.value,
                TriValue::Unknown {
                    reason: UnknownReason::NotObservable(NotObservable::ReadIncomplete)
                }
            );
        }
    }
}
