# ADR-019: Keep tools that run a runtime in a separate lab

- **Status:** Proposed.
- **Date:** 2027-01-02
- **Scope:** `lab/`, and its relation to the SIGIL CLI.

## Context

Some questions can be answered only while a runtime is running. One is which tokens a llama.cpp turn really received ([#169](https://github.com/ultra-supara/SIGIL/issues/169)).

Answering it means starting `llama-server` and loading a hook into it. [ADR-002](ADR-002-execution-modes.md) rules out both for the `sigil` CLI: it runs no child process (C-1), and never loads an inspected artifact as code (C-2).

## Decision

- Tools that run a runtime live in `lab/`, one directory each. They are not part of the Cargo workspace, and `sigil` neither calls them nor reads their output.
- ADR-002 does not change. Its contracts cover the `sigil` CLI and its engine crates, not `lab/`.
- A lab tool runs only what its user names, on the local machine, and says in its README what it executes, what it fetches, and what its output contains.
- A lab tool pins the runtime revision it supports.
- A lab tool reports missing observations as unknown, never as a pass.

The first tool is [`lab/conversation-check`](../../lab/conversation-check/README.md).

## Consequences

- The safety promises of `sigil` stay as they are, and their tests need no exception.
- Lab tools are experimental: their formats have their own versions, and can change without a change to `sigil-session/1`.
- Running a lab tool executes the runtime and parses the model in it. Use it only with a runtime and a model you are willing to run.
- Reading a lab recording from `sigil` would need its own decision.
