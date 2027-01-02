# Inspecting binaries directly

`sigil binary inspect` reads one or more files and writes one session (or its Markdown) for all
of them. For each file the session holds its digest, size, format, container facts, and, for ELF,
the capability imports it asks for (`connect`, `dlopen`, …) and the signatures found in it. With
`--code`, it also records where an x86-64 or AArch64 ELF64 little-endian file calls those imports directly. It needs no
model store, installation, or running runtime, and it never executes or loads what it reads.

```bash
cargo run -q -p sigil-cli -- binary inspect ./libggml-base.so
cargo run -q -p sigil-cli -- binary inspect ./libggml-base.so ./net.o --format md --out out/binary.md
cargo run -q -p sigil-cli -- binary inspect ./libggml-base.so --fail-on-incomplete
cargo run -q -p sigil-cli -- binary inspect --code ./suspicious_kernel.o --format md
```

## What is recorded

Each input is its own scan root, `binary-<n>` in the order of first appearance. The root's path is the file,
after the symlinks in the argument are resolved. A file named twice, directly or through a
symlink, is one input. For each input, the session records:
- **The read:** its digest and size, and its format. Supported containers are ELF executable,
  shared object, relocatable object (`.o`), thin Mach-O, and universal (fat) Mach-O.
- **Its container facts,** for ELF and each Mach-O slice. ELF facts match those the installation scan records (see
  [runtime artifacts](runtime-artifacts.md#binaries)):
  - interpreter, SONAME, NEEDED, RPATH, RUNPATH;
  - build-id, `.comment`, stripped;
  - exports and imports;
  - the known data symbols (in a relocatable object, each is `Unknown` with a gap: its data is
    not linked yet), and Go build info;
  - what `ggml_version` and `ggml_commit` return, when the file exports them
    ([below](#returned-values)).
  Mach-O facts include the header CPU type, subtype, file type and flags; UUID, dylib ID, loaded
  dylibs, RPATHs, and dynamic linker; and its imports, each with its library
  ([below](#mach-o-imports)). A fat file records each architecture slice's offset, size, digest,
  table CPU type/subtype, and alignment.
- **One `binary.dependencies` coverage entry:** whether every declared dependency name is accounted
  for, per input. Mach-O is declared only (`Unsupported`); relocatable objects are `OutOfScope`.
- **One `binary.dependency_resolution` coverage entry,** for an ELF with dependencies: the loader
  stages and host libraries that SIGIL doesn't examine ([coverage](dependencies-and-values.md#coverage-and-limits)).
- **One `binary.container` coverage entry:** the input's status.
- **One `binary.identity` coverage entry:** whether every scan the signature database asks for
  was done within its budget ([below](#signatures)).
- **Its signature hints,** for an ELF slice: the database's needles found in it, export names and
  Go function names ([below](#signatures)).
- **Its capability hints,** for each ELF and Mach-O slice, with or without `--code`
  ([below](#capabilities-and-code---code)).
- **Its component claim,** for an ELF slice whose file name or SONAME the component database
  knows ([below](#components)).
- **With `--code`:** the direct call sites of the capability imports, and one `binary.code`
  coverage entry ([below](#capabilities-and-code---code)).

| The input | Status |
|---|---|
| An ELF or Mach-O, every fact read in full or confirmed absent | `Complete` |
| A recognized ELF or Mach-O with gaps, or without slice facts | `Partial`, listing them (`not parsed` without facts) |
| Anything else (a script, a PE, or another unsupported format) | `Unsupported` |
| Over the `binary_bytes` budget | `BudgetExceeded`: not read, later inputs still are |
| Changed or removed while it was read | `Error` |

Under the default policy, `binary.container`, `binary.identity`, and `binary.dependencies`
are required. Any entry that does not close makes the result `INCOMPLETE`: `Complete`,
`NotPresent`, and `OutOfScope` close a check. For example, `binary.identity` is `OutOfScope`
for a file named as an NVIDIA library ([below](#signatures)). Dependency coverage concerns
the collected inputs: a library that is neither an input nor a known host library is a gap.
Unsupported loader stages are in `binary.dependency_resolution`, which is not required.
The same holds for any policy that sets `binary_audit = ["binary"]` or omits the key. Only an explicit
`binary_audit = []` requires nothing, and the result is then `COMPLETE` whatever the statuses.
With `--code`, `binary_code_audit` adds `binary.code` the same way, so a run with `--code`
requires nothing only when both `binary_audit = []` and `binary_code_audit = []`.

The fat Mach-O magic also begins a Java class file. SIGIL treats a structurally valid fat
architecture table as Mach-O; when that table is invalid but the file has a valid Java class
header and constant pool, it is treated as an unsupported format. This resolves the shared-magic
ambiguity in favor of a valid fat table.

Without a `[[components.deny]]` or `[[capabilities.deny]]` entry (the default policy has none),
nothing judges binaries, so the verdict is `PASS`. Use `--fail-on-incomplete` (exit 4) to fail on
an unsupported or partial input.

The summary on stderr has one `binary:` line per input, in argument order: its path, type,
digest, and status, then its `binary.identity` status in the same form, after `signature scan:`:
for example `signature scan: complete`, `signature scan: partial (1 gap)`, or
`signature scan: unsupported: string scan: ELF only`. With `--code`, the line goes on with the
input's `binary.code` status, in the same form: for example `code: complete`,
`code: partial (3 gaps)`, or `code: unsupported: …`. An input with a component claim then ends
with `component: <component> (<status>)`, the status in words, for example
`component: llama.cpp/common (name only)`.

**Imports are not calls.**
- For an executable or a shared object, imports are the dynamic symbols its loader resolves.
- For a relocatable object, they are the undefined symbols left for the linker. They are not the
  final program's imports.
- For a Mach-O, imports are what dyld binds, each from its library, or, for an object file, the
  undefined symbols left for the linker ([below](#mach-o-imports)). Its loaded dylibs are
  declared dependencies.
- Neither shows that the code calls them. Without `--code`, no code is analyzed and no call site
  is recorded; with it, the call sites are the direct ones found in the code.

When inspected inputs supply compatible placements, SIGIL records conditional ELF dependency candidates. It reads no additional library paths: [dependency candidates](dependencies-and-values.md#dependency-candidates).

## Capabilities and code (`--code`)

**Capability hints.** A binary inspection records the capability imports of each ELF and Mach-O
slice: 28 libc/POSIX functions in 7 groups, 88 libstdc++ names in 2 groups, and 17 libc++ names in 2
groups (below). Each is a feature hint in the session (its `feature`, `signal: Import`, and the
import's name as `value`), with or without `--code`. `inspect ollama --install-dir` records them too
([runtime artifacts](runtime-artifacts.md#binaries)). A hint is import-level evidence: the file asks
its loader (or, for a `.o`, its linker) for the function. It is not proof that the code calls it. A
missing hint is not proof that the code cannot: a function linked statically into the file, one
looked up at run time, and a raw system call are not imports.

| Capability | Imports |
|---|---|
| `posix.network` | `connect`, `getaddrinfo`, `send`, `sendto`, `recv`, `recvfrom`, `socket` |
| `posix.file_read` | `open`, `openat`, `fopen`, `read`, `pread` |
| `posix.file_write` | `write`, `pwrite`, `fwrite`, `creat`, `rename`, `unlink` |
| `posix.process_spawn` | `execve`, `fork`, `posix_spawn`, `system` |
| `posix.dynamic_loading` | `dlopen`, `dlsym` |
| `posix.environment_access` | `getenv`, `setenv`, `putenv` |
| `posix.anti_debug` | `ptrace` |
| `cxx.file_read` | libstdc++'s `std::basic_ifstream`'s constructors that take a file name, and its `open`; libc++'s `std::basic_ifstream<char>::open` |
| `cxx.file_write` | libstdc++'s `std::filesystem` functions `remove`, `remove_all`, `rename`, `create_directory`, `create_directories`, `create_symlink`, `create_hard_link`, `create_directory_symlink`, `copy`, `copy_file`, `copy_symlink`, and `resize_file`; `std::basic_ofstream`'s constructors that take a file name, and its `open`; libc++'s helpers for the same twelve functions (`std::__1::__fs::filesystem::__remove`, …) and `std::basic_ofstream<char>::open` |

Each entry of `crates/sigil-engine/signatures/capabilities.toml` names its source: POSIX.1-2024 for
the libc names (Linux and macOS `ptrace(2)` for `ptrace`), and, for a libstdc++ name, the libstdc++
symbol version that exports it (`GLIBCXX_3.4.26`) and its demangled form, with `[C1]` or `[C2]`
after a constructor, and, for a libc++ name, `libc++ 22.1.8` and its demangled form. Each group also
names the dylib a Mach-O import of its names must be bound to (`macho_dylib`).

The match is on the exact name; a version (`connect@GLIBC_2.2.5`) is not part of it. Only the
imports kept within `binary_imports` give hints: when a file has more, the report says that the
capability imports past the cut are not known (below). A Mach-O import is matched by its name with
one leading `_` stripped (`_connect` is `connect`), and a name without a leading `_` is never looked
up. It is matched only when it is bound to the dylib its entry names, found by flat lookup, or an
object file's. The 28 `posix.*` names and libstdc++'s are `/usr/lib/libSystem.B.dylib`'s; libc++'s
are `/usr/lib/libc++.1.dylib`'s (#105). `_connect` from another dylib, libc++ included, is that
dylib's function, not POSIX `connect`. Its hint's value is the name as the file has it (`_connect`)
([below](#mach-o-imports)).

**C++ names.** The `cxx.*` names (PR-4c-3c) are libstdc++'s exact mangled names, as
`libstdc++.so.6.0.35` exports them, matched without demangling:
`_ZNSt10filesystem6removeERKNS_7__cxx114pathE` is
`std::filesystem::remove(std::filesystem::__cxx11::path const&)`. Each function is listed for both
of libstdc++'s ABIs (the default one, whose `path` and `std::string` are in `__cxx11`, and the old
one, `-D_GLIBCXX_USE_CXX11_ABI=0`), with and without `std::error_code&`, and `create_directory`
also with a second path whose attributes the new directory takes: 52 names. `copy` and
`copy_file` are listed with their `copy_options`; the overloads without them are inline and call
these. Each stream is listed for `char` and `wchar_t`, with a `const char*`, the `__cxx11`
string, or the old string, as `open` and as two constructors: the complete-object one (C1), and
the base-object one (C2), which a derived class's constructor calls with a VTT (a table of
vtables) as its second argument, so a C2 call site has one argument more. A name has one
feature: `copy` and `copy_file` read too, but writing is what they are for. An `ifstream`'s mode
always includes `in`, and an `ofstream`'s `out`, so they are `cxx.file_read` and
`cxx.file_write`, even when the mode allows the other too. `cxx.file_write` is broader than
`posix.file_write`: it includes creating and removing directories, creating links, and resizing a
file, which the 28 `posix.*` names do not (there is no `mkdir`, `rmdir`, `symlink`, `link`, or
`truncate` among them).

Some names stay unmapped:
- `std::basic_fstream`'s constructors and `open`, and `std::basic_filebuf::open`: the mode decides
  read or write;
- `permissions` and `last_write_time`: metadata, not a file's contents or name (`posix.*` has no
  `chmod` either);
- `status` and the directory iterators: they change nothing (`exists` is inline over `status`,
  so it is never an import);
- every other `std::filesystem` function: a query (`file_size`, `canonical`, …), or
  `current_path(p)`, which changes the working directory, not a file;
- the streams' default and move constructors: they open no file;
- libc++ built with another ABI namespace (Android's `std::__ndk1`, Chromium's `std::__Cr`), whose
  names differ, and other C++ libraries (Boost, Qt, Poco).

A missing `cxx.*` hint is not absence. A stream constructor that the compiler inlines leaves
`basic_filebuf::open`, which is unmapped, as the only import that opens the file (its destructor and
vtables are imported too): g++ 15.3 at `-O2` does this for a class derived from `std::ifstream`, and
for an `std::ofstream` on the old string. A statically linked libstdc++ (`-static-libstdc++`, GCC
8's `libstdc++fs.a`, `std::experimental::filesystem`) leaves none of these names. Such a file
imports libc's functions instead (unless libc is linked statically too), and `posix.*` maps only
some of them: built with g++ 15.3, `std::filesystem::remove` calls `remove` and `create_directory`
calls `mkdir`, and neither is in the table. On a Mach-O slice libstdc++'s names are looked up as
libSystem's, so in practice only by flat lookup or in an object file: a libstdc++ dylib is not
libSystem. The fixture is `tests/fixtures/cxx-capabilities/`, a g++ 15.3.0 program with both ABIs
and a C2 call.

**libc++.** libc++ (LLVM's C++ library: macOS's, and `clang -stdlib=libc++`'s) names its
declarations in the inline namespace `std::__1`, and declares `std::filesystem`'s functions inline
over exported helpers in `std::__1::__fs::filesystem` that take an `std::error_code*` (null for the
overload that throws). A program imports the helper whichever overload it calls:
`std::filesystem::remove(p)` imports
`_ZNSt3__14__fs10filesystem8__removeERKNS1_4pathEPNS_10error_codeE`. The table has the 13 helpers of
the twelve write functions (`__create_directory` twice: with and without the path whose attributes
the new directory takes) as `cxx.file_write`. Of the streams' functions, libc++ 22.1.8 exports only
`std::basic_ifstream<char>::open` (`cxx.file_read`) and `std::basic_ofstream<char>::open`
(`cxx.file_write`), each for a `const char*` and a `std::string`: 17 names (`libc++.so.1`; the
fixture's `libcxx-exports.tsv`). On a Mach-O slice they are looked up when bound to
`/usr/lib/libc++.1.dylib`, by flat lookup, or in an object file; an import bound to libc++ is looked
up for these names only, so `_connect` from libc++ gives no hint.

A libc++ stream's constructor is inline and opens the file through
`std::basic_filebuf<char>::open`, which stays unmapped (the mode decides read or write): so
`std::ifstream f(path)` gives no hint, while `f.open(path)` gives `cxx.file_read`. libc++ exports
nothing of `std::basic_fstream`. `__permissions` and `__last_write_time` (metadata), `__status`,
`__symlink_status`, and the directory iterators (they change nothing), and the other helpers (a
query, or the working directory) stay unmapped, as their libstdc++ counterparts do. A statically
linked libc++ leaves none of these names. The fixtures are `tests/fixtures/libcxx-capabilities/`:
a clang 22.1.8 `-stdlib=libc++` program, and an arm64 Mach-O linked against a
`/usr/lib/libc++.1.dylib` stub.

What is verified, and what is not. The 17 names are selected from LLVM libc++ 22.1.8 as Debian
builds it (`libc++.so.1`): its exports list and a program built against its headers. The Mach-O
fixture checks the lookup by dylib, with a stub that lists the names it imports; it does not show
that Apple's `libc++.1.dylib` exports the same names, or since which macOS. A libc++ built with
another ABI namespace (Android's `std::__ndk1`, Chromium's `std::__Cr`) has other names, which the
table does not map, and an older libc++ may lack a name.

**`--code`** also finds where each capability import is called directly, and records each call
site:
- **where:** its address, and whether it is a call or a tail jump;
- **the target:** the import, and how it is reached: `Plt`, `PltSec`, `Got`, or, in a `.o`,
  `Reloc` (a relocation);
- **the arguments** the import takes (`connect` 3, `dlopen` 2, …). Each is the register's value
  at the call: a constant, a string in read-only data, a parameter of the function, the return
  value of another recorded call, the operand of a load (not the value loaded), the low bits of a
  value, a set of 2 to 4 values, or unknown, with the reason;
- **the function** that holds it: its bounds, from its FDE in `.eh_frame`, and its symbol names.

```bash
cargo run -q -p sigil-cli -- binary inspect --code ./suspicious_kernel.o --budget binary_code_bytes=67108864 --fail-on-incomplete
```

In the Markdown, the overview table gains a **Code** column: each input's `binary.code` status.
Each ELF file's facts are followed by its Capabilities table, with one row per capability import:
the number of its direct call sites, the first five in address order, and how many more the
session JSON holds (`… and 3 more (session JSON)`). For the test fixture
`suspicious_kernel-gcc-O2.o`, whose function `kernel` calls `connect(0, 0, 0)`, the table reads,
once rendered:

```text
| Capability | Import | Direct call sites |
|---|---|---|
| posix.network | connect | 1: kernel @ 0x4d: connect(rdi=0, rsi=0, rdx=0) |
```

- `none found (see binary.code)`: the input's code was searched in full (`binary.code` is
  complete), and no direct call site of the import was found in it.
- `none found in the code searched; binary.code is partial (see Coverage)`: no direct call site
  was found, but `binary.code` is partial. Coverage lists what was not searched or not confirmed
  (with a small `binary_code_bytes`, most of the code), and a call site may be there.
- `not analyzed (use --code)`: the run had no `--code`.
- `not analyzed (see binary.code)`: the run had `--code`, but the input's code was not searched
  (its `binary.code` is neither complete nor partial, e.g. unsupported for an ELF32 input). It is
  never `none found`.
- `No capability imports.` replaces the table for an ELF file without capability imports.
- When the file's import list was cut short at `binary_imports`, the imports past the cut, and
  their capabilities, are not known (the `binary.container` gap
  `imports: over binary_imports <limit>` under Coverage):
  - without a capability import among those kept, the line is instead
    `No capability imports among the <n> imports kept (binary_imports; see Coverage).`;
  - with some, the table is followed by
    `The import list was cut short at binary_imports; capability imports past it are not shown.`
- With `--code`, a line under the table (or under the line that replaces it) gives the input's
  `binary.code` status and, when its code was searched, the code bytes read:
  `binary.code: complete; 78 of 268435456 code bytes read.`
- A Mach-O gets the table, or the line, when its facts have imports, or its import list was cut
  (PR-4c-3b); one without either (a session written before, or a file that binds nothing) gets
  neither. Its code is not analyzed:
  with `--code`, its cells say `not analyzed (see binary.code)`.

**Scope.** Only direct calls are found:
- A call through a function pointer, a function linked statically into the file, and a raw
  system call are not found, and references from data are not followed.
- Only executable sections and the ranges of FDEs in `.eh_frame` are searched, and only code with
  an FDE is analyzed. Only the functions that hold a reference to a capability import are
  decoded, each from its FDE start.
- x86-64 and AArch64 ELF64 little-endian, plus the [Mach-O subset](#mach-o-code).
  Other machines, ELF32 and big-endian code are `Unsupported`.
- In a relocatable object (`.o`), addresses are file offsets.

Absence therefore means "no direct call site in the scanned code", never "not called".

**`binary.code`.** With `--code`, each input also gets one `binary.code` coverage entry:

| The input | `binary.code` |
|---|---|
| Analyzed, and every reference to a capability import in the scanned code is a confirmed direct call (or part of another instruction) | `Complete`, with the code bytes read |
| Analyzed with gaps (a reference not confirmed, a function not decoded or solved, a refused read, a limit reached), or a recognized ELF whose facts were not parsed | `Partial`, listing them (`not parsed` for the last); the confirmed calls are recorded all the same |
| An unsupported Mach-O slice, an ELF of another machine, an ELF32 or big-endian ELF | `Unsupported`, naming the unsupported target |
| Not a supported container, over `binary_bytes`, or changed or removed while read | the `binary.container` status |

Under the default policy, `binary.code` is required, so any status other than `Complete` makes the
result `INCOMPLETE` (exit 4 with `--fail-on-incomplete`).

When a code request recognizes AArch64 ELF or Mach-O, it records
`request.code_analysis: "multiarch-v1"`. Each retained slice has its own code diagnostic,
while the named-input summary remains. Capability questions use that slice's diagnostic:
a complete search leaves indirect calls unmodeled; an incomplete search gives
`CheckIncomplete`. A confirmed direct call can support a denial even when other code
was not searched. AArch64 calls show `x0`, `x1`, `x2`, and further proved argument locations;
unknown values stay unknown. Mach-O calls retain their exact import/library witness.

In a marked request, x86 analysis uses one combined reference allowance, and aliases of the
same content are analyzed once ([ADR-018](adr/ADR-018-two-phase-code-collection.md)).

**Budgets and limits.**
- **`binary_code_bytes`** (default 256 MiB per artifact) bounds the bytes read for code: code,
  `.eh_frame`, PLT sections, and strings. A read over it is refused, and `binary.code` is
  `Partial` with `binary_code_bytes: <limit> exceeded`. Section headers, symbols, and relocations
  are read under `binary_parse_bytes` instead. `binary_code_bytes` is the only code budget
  `--budget` takes, and only with `--code` (exit 2 otherwise).
- **The other limits are fixed,** per artifact: 65,536 references; 1,048,576 FDEs, GOT slots, and
  relocations; 4,000,000 decoded instructions; 134,217,728 register-value steps; 65,536 call
  sites; and 16 MiB of call-target names. Reaching one records a gap and stops the analysis, so
  `binary.code` is `Partial`. Function names and an internal callee's export name count against
  the same 16 MiB, but they are filled last: one that does not fit is left out, with no gap. At
  most 256 distinct gaps are listed; the others are counted. These limits are not recorded in
  the session. The [session model](session-model.md#code-analysis-pr-5a) lists each one with its
  gap.

## Mach-O code

With `--code`, 64-bit little-endian arm64 and x86-64 `MH_EXECUTE`, `MH_DYLIB`,
`MH_BUNDLE` and `MH_OBJECT` use slice-local executable mappings and exact bounds.
Classic/lazy pointer binds and chained `DYLD_CHAINED_PTR_64` / `PTR_64_OFFSET`
slots support decoded stub/GOT witnesses. Objects use supported external branch
relocations and absolute artifact file offsets. Linked calls use unslid virtual addresses.
A validated DWARF FDE gives an exact function extent; a relocated compact-unwind
object entry can also supply an explicit extent. Linked native compact ranges and
`LC_FUNCTION_STARTS` alone do not prove function ends: folded or unbounded functions
remain partial. No target is executed, loaded, or dynamically bound by inspection.

Every call retains raw symbol, exact library ordinal/name and weak status from the
same slice. Policy admits only the archived raw-symbol × feature × named dylib
mapping. Another same-name import cannot supply its library eligibility. Relevant
Unbound, flat/self/main/weak lookup or unknown-library calls remain open questions;
an admitted call and an unresolved call can produce both a violation and a question.
Unknown or variadic ABI prototypes expose only the proved argument prefix and a gap.

32-bit/big-endian/unknown CPUs are unsupported. Authenticated arm64e control flow
and fixups, unsupported chained formats, nonzero bind addends and unproved indirect
calls do not yield guessed targets. Missing/malformed chains, ambiguous mappings,
unknown writes or incomplete bounds leave explicit gaps. All slices share one
artifact byte/work budget. Reports retain each slice and its coverage; a healthy
slice cannot close an unsupported, unparsed or lost sibling. Process mappings do not
prove dynamic binding or trigger a second target read. These bounded direct-call
facts do not implement the original #48 predicate/guard acceptance criteria.

## Mach-O imports

A Mach-O slice's imports (PR-4c-3b) are what dyld binds, never the symbol table of a linked image,
which can be edited without changing what dyld binds:
- with `LC_DYLD_CHAINED_FIXUPS`, every import of its imports table (dyld resolves each one,
  whether or not a fixup chain uses it);
- otherwise, with `LC_DYLD_INFO` or `LC_DYLD_INFO_ONLY`, the name of each bind of its bind and
  lazy-bind opcodes. The weak-bind opcodes coalesce weak definitions by name, with no library, and
  are not read;
- for an object file (`MH_OBJECT`), which no loader reads, the undefined external symbols of its
  `LC_SYMTAB`, left for the linker.

Each import records its name as the file has it (`_connect`), its library, and whether it is weak. A
library is a dylib, by its ordinal: the dylib-loading commands, in order. Or it is this image, the
main executable, flat lookup (every loaded image, in order), weak lookup, or, in an object file, the
linker. The [capability table](#capabilities-and-code---code) looks up the imports bound to
`/usr/lib/libSystem.B.dylib` for the `posix.*` and libstdc++ names, the imports bound to
`/usr/lib/libc++.1.dylib` for libc++'s `cxx.*` names (#105), and, for every name, the ones found by
flat lookup and an object file's, by their names with one leading `_` stripped. A libstdc++ dylib is
not looked up. In the Markdown, a Mach-O's facts table gains an `Imports (dyld)` row (`Undefined
symbols (link time)` for an object file), followed by the imports, each with its library: the
dylib's name, `self`, `main executable`, `flat lookup`, `weak lookup`, or `ordinal <n>` when the
dylib's name was not kept (not read, or over the limit of names).

**Presence, never use.** As for ELF, an import says that the file asks for the function, not that
it calls it. A Go executable for darwin binds the libSystem functions its runtime and standard
library use, whatever the program does (measured with Go 1.25.6, darwin/arm64, without cgo; Go's
linker writes bind opcodes):
- a program that only prints imports, among the capability functions, `_execve`, `_open`,
  `_read`, and `_write`: every Go darwin executable shows `posix.process_spawn`,
  `posix.file_read`, and `posix.file_write`;
- one that runs a command through `os/exec` also imports `_fork` and `_ptrace` (`syscall` can
  trace the child), so it shows `posix.anti_debug`;
- one that dials through `net` imports `_connect`, `_socket`, and `_getaddrinfo`.

A missing hint is never absence: a function linked statically into the file, one looked up at run
time, and a system call made without libSystem are not imports, and Darwin's variant names
(`_open$UNIX2003`, `_write$NOCANCEL`) are not the table's names, so they give no hint. The
fixtures are `tests/fixtures/macho-imports/` (a C program linked by `ld64.lld` for x86_64, with
bind opcodes, and for arm64, with chained fixups, and its object file) and
`tests/fixtures/go-darwin/` (the PR-4c-3a Go program of `tests/fixtures/go-capabilities/`, built
for darwin/arm64).

What is not read is a `binary.container` gap (`imports: …`): both dyld commands, or two of one;
neither while a dylib is loaded (the `LC_DYSYMTAB` binding of macOS 10.5 and earlier is not read;
claimed only when every load command was read, and each dyld command whole); a blob or stream out
of the file; a chained-fixups format SIGIL does not read, or a compressed symbol table; an unknown
opcode or a malformed one; an ordinal past the dylibs, which binds nowhere (dyld refuses the
image); an unknown special ordinal (likewise); more than 64 MiB of names in the file (every
slice together) scanned in chained imports or an object file's strings, or bound by bind opcodes
(a bind that repeats the last one costs nothing); and the import limits of ELF
(`binary_imports`, 65,536 bytes per name).
The list is in [runtime artifacts](runtime-artifacts.md#binaries).

## Signatures

A binary inspection scans each ELF input for the needles of the signature database
(`crates/sigil-engine/signatures/needles.toml`), on the fd that hashed the file, after its parse
(and, with `--code`, its code analysis). Each needle found is one feature hint, at its first
match:

| Needle kind | Looked for in | Hint |
|---|---|---|
| `export` (a prefix) | the names of the exported dynamic symbols (`.dynsym`), in symbol-table order; a relocatable object has none | `signal: Export`; `value` and `at: Symbol` the first matching export's name |
| `go-function` (an exact function name) | the function-name table of `.gopclntab`, in a file with Go build info: the section's bytes must be the bytes the loader maps at its address, the section's header (Go's `pcHeader`) locates the table, and the name's bytes are an entry of it, between NUL bytes (or at the table's start) | `signal: GoFunction`; `value` the needle; `at: Section { ".gopclntab", offset }`, the offset of the name from the section's start |
| `string` (exact bytes) | `.rodata`, `.rodata.*`, and `.lrodata` | `signal: String`; `value` the needle; `at: Section { name, offset }` |

The database's needles each name their source (`source`, required):
- `rpc.code_present`: an exported dynamic symbol whose name starts with `ggml_backend_rpc_`, so
  a name of ggml's RPC backend is among the file's exports;
- `ollama.llama_server_launch` and `ollama.device_discovery`: Ollama's Go functions
  `github.com/ollama/ollama/llm.SetupLlamaServerCommandEnv` and
  `github.com/ollama/ollama/discover.discoverNativeDevices`;
- the Go standard library's capabilities (PR-4c-3a): exported functions, one capability each,
  from the Go 1.25 sources:

  | Feature | Functions |
  |---|---|
  | `go.process_spawn` | `os/exec.(*Cmd).Start`, `os.StartProcess`, `syscall.StartProcess`, `syscall.ForkExec`, `syscall.Exec` |
  | `go.network` | `net.(*Dialer).DialContext`, `net.(*ListenConfig).Listen`, `net.(*ListenConfig).ListenPacket` |
  | `go.file_read` | `os.Open`, `os.ReadFile` |
  | `go.file_write` | `os.Create`, `os.WriteFile`, `os.Remove`, `os.RemoveAll`, `os.Rename` |
  | `go.dynamic_loading` | `plugin.Open` |

  The higher-level APIs reach these: `exec.Command(…).Run`, `Output`, and `CombinedOutput` call
  `(*Cmd).Start`; `net.Dial` and `http.Client` dial through `(*Dialer).DialContext`; `net.Listen`
  listens through `(*ListenConfig).Listen`. But `net.ListenTCP`, `ListenUDP`, `DialTCP`, and
  `DialUDP` go through neither `DialContext` nor `ListenConfig`, so a program can use the network
  with no `go.network` hint. A Go hint says the function is in the file's function-name table, never
  that the program calls it. Go's linker keeps only the functions a program can reach, and an
  inlined function keeps its name, but the standard library reaches some of them for its own use
  (measured with Go 1.25.6): anything that links `net` has `os.Open`, for its configuration files;
  anything that links `crypto/x509` (any TLS) has `os.ReadFile`, for the system roots; anything
  that links `net/http` has `net.(*Dialer).DialContext`, through `DefaultTransport`; and every
  `net/http` server has `os.Remove`, through `mime/multipart.(*Form).RemoveAll`. So a Go server
  can show `go.file_read`, `go.file_write`, and `go.network` without its own code doing any of
  it: presence, never use. `plugin.Open` is, without cgo, a stub that always fails, so
  `go.dynamic_loading` shows that the program asks for a plugin, not that it can load one.
  Ambiguous names are not mapped: `os.OpenFile` (its flags decide read or write),
  `os.(*File).Write` and `os.(*File).Read` (standard output is a file too), and `syscall.Syscall`
  and its kin. Nor is the environment (`os.Getenv`: reading it is not a capability in itself,
  and `net`, `net/http`, and others read it for their own use); nor is `ptrace`. A name matches
  only whole: `os.Open` is not found in `os.OpenFile` or `bios.Open`. And only in the function-name
  table: `.gopclntab`'s file table holds NUL-terminated names too, and a
  `//line os/exec.(*Cmd).Start:1` directive puts a function's code under that file name. The
  header is read for Go 1.16 and later (magics `0xfffffffa`, `0xfffffff0`, `0xfffffff1`, either
  byte order); another header is a gap, below.

No string needle ships yet. `libllama-common`'s `.rodata` holds the string
`ggml_backend_rpc_add_server`, but the library exports no RPC symbol, so a string needle would
misreport the backend. A hint says that a name is in the file, never that the code runs it. A
missing hint says only that the needle is not where the scan looked.

**What a Go hint cannot show.** The scan trusts the names the file gives. The Go runtime finds its
table through `runtime.firstmoduledata`, never through the section headers, and uses a function's
name only to print it. So a file edited after its build can hide a hint and still run the same:
- a function renamed in place in the function-name table (`os.StartProcess` to
  `os.XtartProcess`);
- a forged table in bytes the loader maps that the program does not use (the zero padding after
  the program headers, for example), with `.gopclntab`'s section header pointed at it, address and
  offset in agreement.

SIGIL would have to find `runtime.firstmoduledata` to tell a forged table from the runtime's, and
no check on the table can catch a renamed function. What it does catch (PR #102 re-review): a
`.gopclntab` whose bytes are not the bytes the loader maps at its address (`sh_addr`, through the
`PT_LOAD`s) is no table the runtime reads, and is a gap, below. And a program needs no edit to
spawn a process through `syscall.RawSyscall`. So `binary.identity: Complete` says that the scan
finished, never that the file lacks a capability.

**Reading.** Export and section names are read through the parse's cache, under
`binary_parse_bytes`. Section bytes are read with `pread` in 1 MiB chunks; each read takes the
chunk and, past it, the longest needle of its kind minus one byte, so a needle that starts in a
chunk is read whole. For `go-function`, the section's header (at most 72 bytes) is read first,
then the function-name table in chunks, each with one byte more, the NUL after the name; the byte
before a name at a chunk's start is kept from the previous read. Every byte is charged to
**`binary_scan_bytes`** (64 MiB per artifact) before it is read. A section is read only within the
file and within its own offset and size, and a `SHT_NOBITS` section never. A kind of needle stops
reading once all its needles are found, and a kind no needle uses is not read: with this
database, `.rodata` never is, and a file without Go build info reads no section bytes. A Go file
that lacks any one of the `go-function` names (in practice every one does; even `bin/ollama`
lacks three) has its whole function-name table read: `bin/ollama`'s is 2.0 MiB of its 10.9 MiB
`.gopclntab`.

**NVIDIA libraries.** A file whose own file name the component database gives to `cuda-runtime`,
`cuda/cublas`, or `cuda/cublasLt` (`libcudart.so…`, `libcublas.so…`, `libcublasLt.so…`: their
entries say `scan = false`) is identified by name and hash only (ADR-010), and never scanned. Its
SONAME does not count: a file whose SONAME alone is `libcudart.so` is scanned. A content given
under two names is scanned if one of them is not such a name. The exclusion goes by name, not by
content: a file renamed to such a name (for example, a Go executable named `libcudart.so.12`) is
not scanned either, and has no signature hint. In an installation, its hash is not the release's,
so its claim reads `name only`, not `reference matched`
([runtime artifacts](runtime-artifacts.md#components)).

**`binary.identity`**, one entry per input:

| The input | `binary.identity` |
|---|---|
| An ELF, every scan done within the budget and every returned value read | `Complete` |
| An ELF with a scan cut short or a returned value not read | `Partial`, listing the gaps below; the hints found are kept |
| An ELF named as an NVIDIA library | `OutOfScope` (`NVIDIA library: identified by name and hash only (ADR-010)`) |
| A Mach-O or fat Mach-O | `Unsupported` (`string scan: ELF only`) |
| An ELF without facts | `Partial` (`not parsed`) |
| Not a supported container, over `binary_bytes`, or changed or removed while read | the `binary.container` status |

The gaps of a scan cut short, and of a value not read:
- `string scan: binary_scan_bytes <limit> exceeded`: the next read would pass the budget, and
  reading stopped there;
- `string scan: no section headers`: a needle that looks in sections applies (with this database,
  the file has Go build info), and the file has no readable section header table; also for an ELF
  whose header cannot be read;
- `string scan: no .gopclntab section`: the file has Go build info, so the Go-function needles
  apply, and none of its sections, every name read, is named `.gopclntab`: they were looked for
  nowhere (a stripped or renamed table, such as `.data.rel.ro.gopclntab` in a `-buildmode=pie`
  build). Its other sections are not searched for them;
- `string scan: .gopclntab header not understood`: the file has Go build info and a `.gopclntab`,
  but its header is not one SIGIL reads, or locates no function-name table within the section, or
  the section has no bytes at all (PR-4c-3a): the Go-function needles were not looked for there;
- `string scan: .gopclntab is not the bytes mapped at its address`: the file has Go build info
  and a `.gopclntab`, but the section's bytes in the file (`sh_offset`) are not the bytes the
  loader maps at its address (`sh_addr`, through the `PT_LOAD`s), or no `PT_LOAD` maps the address
  (PR #102 re-review): the runtime reads its table through an address, so not that one. Nothing of
  it is read, and the Go-function needles were not looked for in the table the runtime reads;
- `string scan: a name not read`: a section's or an export's name could not be read; or the
  loader has dynamic symbols (`DT_SYMTAB`) and the parse has no `.dynsym` that agrees with them,
  or the loader's dynamic table could not be read. A needle or a known function may be there
  unseen;
- `string scan: a read failed`: a read of a section failed, and the rest of that section was not
  read; or a section passes the end of the file (for `.gopclntab`, its header or function-name
  table), and only its bytes in the file were read;
- `returned value: <function>: <why>`: what an exported function returns was not read
  ([below](#returned-values)).

These gaps are never `binary.container` gaps: a scan cut short leaves the container facts as they
are. A Mach-O input that was `COMPLETE` before PR-4c-2a is `INCOMPLETE` now under the default
policy: SIGIL reads no Mach-O section yet.

In the Markdown, the overview table has a **Signature scan** column after **Container facts**:
each input's `binary.identity` status. (The **Identity** row of a file's facts is its component
claims' status, [below](#components).) Each ELF file's facts are followed by its signatures: the
line `Signatures of <path>:` and a table with one row per hint that is not an import
(`Feature | Kind | Value | Where`, sorted by feature, value, kind, and where), or instead the line
`No signature found.` A file named as an NVIDIA library, whose first input's `binary.identity` is
`OutOfScope`, was not scanned: its line is `Not scanned: identified by name and hash only
(ADR-010).` instead. A session written before PR-4c-2a has no `binary.identity` entry and was never
scanned: its line is `Not scanned: this session has no binary.identity entry.` The kind is `export`,
`Go function`, or `string`; the where is `symbol <name>` or `<section> + 0x<offset>`. For a library
whose first RPC export is `ggml_backend_rpc_init`, the table reads, once rendered:

```text
| Feature | Kind | Value | Where |
|---|---|---|---|
| rpc.code_present | export | ggml_backend_rpc_init | symbol ggml_backend_rpc_init |
```

The Capabilities table that follows keeps the import hints. A Mach-O gets no signatures.

## Returned values

The scan's walk of the exports also finds the functions the component database reads
(`read = "function"`): `ggml_version` and `ggml_commit`, which upstream ggml defines in
`libggml-base` as `return "<constant>";`. What each returns is read first, before the needles,
without running it (PR-4c-2b). The function is decoded with the same x86-64 decoder and
register tracking that code analysis uses (PR-5a), and the value is a string only when all of
these hold:
- the file is x86-64 ELF64 little-endian;
- the name is defined once among the exports, as a function (`STT_FUNC`; an `STT_GNU_IFUNC` is
  not one) of 1 to 64 bytes, inside an executable segment's file bytes;
- it is defined in a section: a reserved `st_shndx` such as `SHN_ABS` is not one, since the
  loader does not add the load base to an absolute value, and the code at that address in the
  file is not what the name exports;
- no `DT_REL` table is present, and no RELA or RELR relocation writes the function's bytes;
- its bytes decode to one block that ends in `ret`, and `rax` there holds an address a `lea`
  formed (`lea rax,[rip+…]`), never an immediate or a loaded pointer;
- the address is in a segment that is neither writable nor executable, a NUL follows within 256
  bytes, and no relocation writes the string or its NUL.

The shapes compilers give are read: `lea; ret` (gcc and clang at `-O2`), with a frame
(`push rbp; mov rbp,rsp; …; pop rbp`) at `-O0`, and with `endbr64` first. gcc's usual non-PIE form,
`mov eax, imm32`, puts an immediate in the register, not a `lea` address, so it is `Unknown` by
design (`returns no constant string address`). Otherwise the value is `Unknown`, with one of
these reasons:
- not eligible: `not decoded: x86-64 only`, `defined more than once`, `not a function (<type>)`,
  `not defined in a section (<index>)` (`SHN_ABS`, `SHN_COMMON`, `SHN_XINDEX`, or another
  reserved index as `st_shndx 0xff00`), `size not recorded`, `longer than 64 bytes`,
  `not in an executable segment`;
- the code: `DT_REL relocations are not modeled`, the decoder's own failure,
  `not one straight block ending in ret`, `returns no constant string address`;
- the string: `its string is not in read-only data`, `its string has no NUL within 256 bytes`,
  `its string has no NUL before the end of read-only data`;
- relocations: `a relocation writes its code`, `a relocation writes its string`,
  `relocations not read: <why>` (for example `relocations not read: PT_DYNAMIC not read`, when
  `PT_DYNAMIC` cannot be read);
- reading: `a read failed`, `not read: binary_scan_bytes exceeded`.

The function's bytes and the string are read with `pread` and charged to `binary_scan_bytes`;
names go through the parse's cache. A return cut by the budget gives two gaps:
`returned value: <function>: not read: binary_scan_bytes exceeded` and the scan's
`string scan: binary_scan_bytes <limit> exceeded`. Each value is recorded in the file's facts
(`returns`), and an `Unknown` one is the `binary.identity` gap `returned value: <function>: <why>`,
never a `binary.container` gap. A file that exports neither function has no return, and no gap,
unless its `.dynsym` cannot be checked against the loader's table: then a function not found there
gives `string scan: a name not read`. On an arm64 build of `libggml-base`, both values are
`not decoded: x86-64 only`, so `binary.identity` is `Partial` and the result `INCOMPLETE`. A file
named as an NVIDIA library is not scanned, and a relocatable object has no dynamic symbols: neither
is read.

## Components

Each ELF input whose file name (after the symlinks in the argument are resolved) or SONAME the
component database knows gets a component claim, as an installation's files do. The database
lists 16 components, `ggml-backend/rpc` (`libggml-rpc.so`) among them
([runtime artifacts](runtime-artifacts.md#components)). Nothing more is read. A binary inspection
has no reference rows, so a claim is `NameOnly`, or `Conflicting` when two names, two versions of
one kind, or two commits disagree; it is never `ReferenceMatched`. For example:
- a file named `libggml-base.so.0.13.1` whose SONAME is `libllama.so` is a `ggml-base` claim (the
  file name comes first), `Conflicting`;
- two inputs with the same content, `libmtmd.so.0.0.1` and `libmtmd.so.1`, are one content with
  one claim, `Conflicting` (versions `0.0.1` and `1`);
- a stripped `libllama-common.so.0.0.1` keeps its `LLAMA_*` values, read from its dynamic
  symbols, and is `NameOnly`, as the unstripped file is;
- a `libggml-base.so.0.13.1` whose `ggml_version` returns `0.12.0` is `Conflicting`: `ggml_version`
  is `ggml-base`'s own version, and the major keys `0.13` and `0.12` disagree (a `0.x` version's
  major key is its first two numbers; [runtime artifacts](runtime-artifacts.md#components)). One
  that returns `0.13.1`, with SONAME `libggml-base.so.0`, is `NameOnly`.

In the Markdown, each content's facts table ends with three rows: **Component**, **Identity**
(the status in words, for example `name only`), and **Versions** (each value with its source, for
example `0.0.1 (file name), 1 (LLAMA_BUILD_NUMBER)`), each `-` without a claim. A Mach-O has no
claim yet, so its rows are `-`.

## Inputs and errors

A path that cannot be inspected stops the run with exit 1, and nothing is written. That covers
a path that is:
- missing;
- a directory, a FIFO, or a device;
- a file SIGIL may `lstat` but not open;
- a file with a non-UTF-8 name;
- a file replaced after it was resolved and before it is opened, also while the inputs before
  it are read: by a symlink, or by another file. The file opened, read or over budget, must be
  the one resolved, by `dev:ino`. A new file that reuses the inode number of the one it replaced
  is not told apart; on a file system whose inode numbers are not stable (some FUSE file
  systems), an unchanged file can be refused;
- a file whose directory was replaced after it was resolved. The directory is opened from `/`
  without following a symlink.

A file changed or replaced while it is read is not fatal: it is recorded, with `Error`.

Inputs are read one at a time, so the number of inputs does not raise the number of open file
descriptors. An input's directory is opened only to reach the input by name, never listed, so a
directory that may be entered but not listed (mode 0711) is fine. An input over `binary_bytes` is
not read: it has no digest or format, only its `BudgetExceeded` status.

Budgets are set with `--budget KEY=VALUE` (repeatable); the session records them:

| Budget | Default | |
|---|---|---|
| `binary_bytes` | 64 GiB | bytes hashed over all inputs |
| `binary_parse_bytes` | 64 MiB | per artifact's parse |
| `binary_imports` | 4096 | imports kept per artifact |
| `binary_scan_bytes` | 64 MiB | section bytes the signature scan reads, per artifact |
| `binary_code_bytes` | 256 MiB | bytes read for code, per artifact; with `--code` only |
| `dependency_contexts` | 8192 | seed/branch enqueue attempts, including duplicates and cycles |
| `dependency_candidates` | 65536 | file attempts, before compatibility and duplicate checks |
| `dependency_search_paths` | 65536 | path components, including expansion and recorded symlink-target additions |

## `--out`

- **Not an input.** `--out` may not be an input or the `--policy` file, or a hard link of one
  (exit 2). This is checked before anything is read, and again against the inputs as they were
  read. Next to one is fine.
- **Symlinks.** An existing symlink at `--out` is resolved when `--out` is checked. The file it
  leads to is what is replaced.
- **Replaced, never written through.** SIGIL writes a new file next to that path, readable by
  its owner only, and exchanges it with the existing file. An existing file there is replaced,
  never written through, and its mode and owner are not kept. An input or the policy file
  displaced by the exchange is put back, and the run fails. An existing directory at `--out` is
  refused (exit 2).
- **Killed after the exchange.** The exchange and the put-back are two system calls. A run
  killed between them leaves the input or the policy file in the output's directory, at
  `.<name>.sigil-<pid>-<k>.tmp` (`<name>`: the output's file name, at most its first 200 bytes),
  with its contents intact: rename it back over the document. Either is at `--out` then only if
  another process moved or linked it there after `--out` was checked.
- **File systems without the exchange.** On a file system that cannot exchange files
  (`RENAME_EXCHANGE`), `--out` must name a file that does not exist yet.

## Policy

The policy's `binary_audit` is what a binary inspection requires: `["binary"]`, whose checks are
`binary.container` and `binary.identity`, when the policy sets it that way or leaves it out. With
`--code`, `binary_code_audit` is added after it: `["binary_code"]`, whose check is `binary.code`,
when the policy sets it that way or leaves it out. See [policy](policy.md).

A policy can deny a capability (`[[capabilities.deny]]`, #51). A direct call site of one of its
imports is then a policy violation citing the call site, so `--code --fail-on fail` exits 3 for a
file that calls a capability denied with `fail` (`--fail-on warn` for one denied with `warn`). An
import of it without a direct call site is an open question, counted as a gap by default, so the
result is INCOMPLETE (`--fail-on-incomplete` exits 4): without `--code` the code was not analyzed,
with it a call through a function pointer or from data is not followed, and when `binary.code`
did not close (`Partial`, or `Unsupported`: a Mach-O file, an ELF of another machine, an x32 or
big-endian ELF) code analysis was incomplete. A denial sees only the names its key lists in
[the capability table](#capabilities-and-code---code). In the Markdown, a violation's row lists
its first three call sites, then how many more, and an open question's row why it is open.
`sigil explain --finding <id>` explains an open question, and `sigil explain --verdict` lists each
violation's call sites with the import each calls.

The session records the capability table its hints and call sites were made with (a `SignatureDb`
knowledge entry `capabilities`, with the table's SHA-256). A later build with another table
refuses to judge the session under a capability denial: inspect the files again with it.
`sigil session verify <SESSION> --policy FILE` checks that a saved session is what the policy
gives ([policy](policy.md#verifying-a-session-against-its-policy)).
