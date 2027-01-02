# ADR-020: Close the dependency check when every name is accounted for

- **Status:** Accepted.
- **Date:** 2027-01-02
- **Scope:** `artifacts.dependencies`, `binary.dependencies`, and the two checks that now sit next to them.

## Context

`artifacts.dependencies` could not close for any dynamically linked installation ([#178](https://github.com/ultra-supara/SIGIL/issues/178)). Every ordinary dependency name added gaps that no input could avoid, such as "`ld.so.cache` not read". An unmodified Ollama v0.30.7 was therefore `INCOMPLETE`, and `--fail-on-incomplete` always exited with 4.

Removing those gaps is not enough. The files of v0.30.7 need 11 libraries that the release does not contain, such as `libc.so.6` and `libcuda.so.1`. Three GPU backends also need `libggml-base.so.0` from the parent directory, which their RUNPATH does not reach.

## Decision

Two checks answer two questions.

| Check | Question | Required by default |
|---|---|---|
| `artifacts.dependencies`, `binary.dependencies` | Is every declared dependency name accounted for? | Yes |
| `artifacts.dependency_resolution`, `binary.dependency_resolution` | Which file would the loader select? | No |

One of these accounts for a name:

1. A modeled search rule reaches a compatible scanned file.
2. A compatible scanned file has the name as its SONAME, but no modeled rule reaches it. The loader accepts such a library if the process has loaded it already.
3. The name is in `HOST_LIBRARIES` in [`dependency_accounting.rs`](../../crates/sigil-model/src/dependency_accounting.rs): glibc, the GCC runtime, `libcuda.so.1`, and `libvulkan.so.1`. The match is exact.

Any other name is a gap of the run. So is a file that could not be read or analyzed, an exhausted budget, and an observed process whose `LD_LIBRARY_PATH` or working directory SIGIL could not use.

Cases 2 and 3, and the loader stages that SIGIL does not model, are limits. The resolution check lists them and stays `Partial`. `validate` refuses a session that closes the dependency check for a file with dependencies and does not list limits.

## What a closed check does not say

- It does not say that the host has the library, or that the host's copy is genuine.
- It does not say that the loader selects the scanned file. `ld.so.cache`, `LD_PRELOAD`, and, in a static scan, `LD_LIBRARY_PATH` can select another one.
- It does not say that a RUNPATH directory outside the scan is empty. The `libggml-cpu-*.so` files of v0.30.7 name `/build/llama-server-cpu/bin`.

To keep such an audit `INCOMPLETE`, add `artifacts.dependency_resolution` to `extra_required`.

## Alternatives

- **Treat every library outside the scan as a gap.** An official release could never close the check.
- **Stop requiring the check.** A missing bundled library would no longer make the result `INCOMPLETE` through this check.
- **Model the remaining loader stages ([#44](https://github.com/ultra-supara/SIGIL/issues/44)).** That work continues. The `ld.so.cache` of the audit host is not evidence for another host.

## Consequences

- An unmodified v0.30.7 reaches `COMPLETE` under the built-in policy in static mode without `--code`. Code analysis has its own gaps.
- In observe mode, an observed runtime process needs `--observe-env` to close the check.
- A release that needs a new host library leaves the check open until someone adds the name to the list.
