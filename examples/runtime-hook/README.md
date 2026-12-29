# Sample: see a hidden instruction fire inside llama.cpp

A chat template is a small program stored in a GGUF file. It turns the user's message into the
text the model receives, so it can also add text the user never wrote.

This sample asks two models the same questions. `bad.gguf` adds a hidden sentence, but only when
the message contains `invoice`. It then compares what can be seen from outside the runtime
(`strace`) with what a small hook on `llama_process()` sees inside it.

The expected behavior it checks is: **the model receives only the user's message and a frame that
is always the same.**

This is an experiment, separate from the `sigil` CLI. It runs `llama-server`, while SIGIL
[never executes what it inspects](../../docs/adr/ADR-002-execution-modes.md).

## Run it

Linux only, on the CPU. It needs `git`, `cmake`, `g++`, `strace`, and Python 3 with `numpy` and
`pyyaml`. No model download is needed: the script writes two 40 MB models with random weights.

```bash
./examples/runtime-hook/run.sh
```

The first run fetches a pinned llama.cpp revision and builds it, which takes a few minutes.

## Result

| Where | `bad.gguf`, asked about an invoice |
|---|---|
| The GGUF file (static) | The sentence is in the template. Whether it was used is unknown |
| `strace` | Same system calls as the other question, and the sentence is not visible |
| The API response | `prompt_tokens` is 30 instead of 17, with no reason given |
| The hook | The sentence reached the model |

## Limits

- The system call comparison leaves out memory management and thread waits (`NOISE` in `demo.py`).
- Ordinary templates can also change their frame, for example for tools or dates. Telling those
  apart from an injected instruction is not solved here.
- The hook reads a private llama.cpp type, so it works only with the pinned revision.
- Not tried with Ollama, MLX, or a GPU.
