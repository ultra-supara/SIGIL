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
| `POST /apply-template` with the same messages | The sentence is in the prompt the server renders. No hook is needed |
| The hook | The sentence reached the model |

## When the hook is needed

Not for this sample's hidden sentence: `llama-server` renders the template on request, so sending
the same messages to `/apply-template` already shows it. `demo.py` does not make that request.

`/apply-template` renders the prompt again, though; it does not report what an earlier request
sent to the model. The hook matters when the two can differ. Two cases that did, with the pinned
revision:

- A template that depends on the time, through `strftime_now`, gave one prompt to
  `/apply-template` and another to the chat request.
- With `--no-chat-input-special`, control tokens typed by the user reach the model as plain text.
  Tokenizing the rendered prompt with special tokens enabled turns them back into control tokens.

## Limits

- The hook sees only the tokens decoded for a request. `demo.py` turns the prompt cache off; with
  it on, a reused prefix does not appear in the record.

- The system call comparison leaves out memory management and thread waits (`NOISE` in `demo.py`).
- Ordinary templates can also change their frame, for example for tools or dates. Telling those
  apart from an injected instruction is not solved here.
- The hook reads a private llama.cpp type, so it works only with the pinned revision.
- Not tried with Ollama, MLX, or a GPU.
