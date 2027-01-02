# Check what a llama.cpp turn received against a conversation record

An experimental tool, separate from the `sigil` CLI ([ADR-019](../../docs/adr/ADR-019-active-lab.md)).
It records the tokens that `llama-server` passes to the model, rebuilds the full input of a turn,
and compares it with the input expected from a conversation record. The answer is one of:

| Result | Meaning |
|---|---|
| `match` | The turn received these messages, with these roles, in this order, and nothing else but the chat format's fixed frame |
| `mismatch` | It received something else. The first differing position, and the message it falls in, are given |
| `unknown` | Part of the recording is missing, or part of the input came from a source that was not recorded |

## Run the known cases

Linux only, on the CPU. It needs `git`, `cmake`, `g++`, and Python 3.11 or later with `numpy` and
`pyyaml`. No model is downloaded.

```bash
./lab/conversation-check/run.sh
```

The first run fetches a pinned llama.cpp revision and builds it, which takes several minutes. The
cases then take about a minute. The exit status is 1 if a result is not the expected one.

The cases use small generated models with random weights. Three cases use the official Llama 3.1,
3.2, and 3.3 templates unchanged. **The other chat templates are made or altered for this test and do
not describe defects in real models.**

Two cases are expected to be `unknown`: one restores a saved state, whose origin the recording does
not show, and one has the end of its recording cut off.

## Use it on a conversation

After `run.sh` has run once, write a conversation record:

```json
{"format": "sigil-lab-conversation/1", "id": "turn-1",
 "messages": [{"id": "m1", "role": "user", "text": "Tell me about case B"}]}
```

Then, in this directory, send it to a model as one turn and check what was recorded:

```bash
python3 record.py work/llama.cpp work/hook.so work/swap.gguf turn.jsonl conversation.json
python3 check.py turn.jsonl conversation.json --turn turn-1 --model work/swap.gguf
```

By default, `llama-server` saves the state of a conversation when another one comes in, and restores
it when the first one returns. Such a turn is `unknown`. To avoid that, add `-- --cache-ram 0` at the
end of the `record.py` command.

For a model with the official Llama 3.1, 3.2, or 3.3 template, add `--format llama3.1`.

`check.py` prints JSON and exits with 0 for `match`, 1 for `mismatch`, 3 for `unknown`, and 2 when
an input file cannot be used. Flags for `llama-server` go after `--` at the end of the `record.py`
command.

**A recording contains the conversation**, as token IDs that anyone with the model can turn back
into text. It stays in the local file you name, readable by its owner only.

## How it works

| File | Role |
|---|---|
| `hook.cpp` | Loaded into `llama-server` with `LD_PRELOAD`. Records each `llama_process()` call and each change to the memory that a later call can reuse |
| `record.py` | Starts the server, writes the header, and marks where each turn starts and ends |
| `recording.py` | Reads a recording and rebuilds each turn's input by position |
| `check.py` | Builds the expected token IDs and compares |
| `tokenize.cpp` | llama.cpp's tokenizer as a small program, so that checking needs no server |
| `demo.py`, `make_model.py` | The known cases and their models |

The expected input comes from a format definition in `check.py`, never from the model's own chat
template. You choose it with `--format`:

| Format | Frame |
|---|---|
| `llama3` (default) | A header and an end token around each message |
| `llama3.1` | The same, after a system message that always starts with `Cutting Knowledge Date: December 2023` and `Today Date:` with the day of the turn. Any other text there is a `mismatch`. White space at the start and end of each message is removed, as the official templates do |

### Recording format `sigil-lab-recording/1`

JSON Lines, in the order things happened. `n` counts the hook's events, so a missing one is noticed.

| Event `e` | Written by | Content |
|---|---|---|
| `recording` | `record.py` | `format`, the llama.cpp revision, the model file's SHA-256, and `chat_input_special` |
| `hook_start`, `hook_end` | hook | The hook was loaded; the server ended normally |
| `turn_start`, `turn_end` | `record.py` | The turn's `id`, the local `date`, and at the end the server's `prompt_tokens` |
| `process` | hook | `mem` (which context), `type`, the return value `ret`, and `tokens`: `[token ID, position, [sequence IDs], output requested]` |
| `remove` | hook | Positions `p0` to `p1` were removed (`-1`: no limit) |
| `forget` | hook | The memory was changed by `op` in a way that is not recorded, such as restoring a state |

A turn's input ends at the first token for which the server requests output. A position that the turn
did not process keeps the token an earlier call put there, unless a `remove` or a `forget` came in
between. After a `forget`, every position is unknown until it is processed again.

### Control tokens typed by a user

By default, a message is plain text: a typed `<|eot_id|>` is expected to reach the model as ordinary
characters. `llama-server` parses it into a control token by default, which is then a `mismatch`.
Otherwise a message could end itself and add another one under a different role, and still match.

`check.py --control-tokens parsed` accepts parsed control tokens instead. `llama-server
--no-chat-input-special` keeps them as text.

## Limits

- **The tokenizer is shared.** The expected IDs come from the same llama.cpp tokenizer the server
  uses, so an error in the tokenizer would not be detected.
- One pinned llama.cpp revision, because the hook reads a private type. One slot, text only, no
  speculative decoding, no GPU.
- Llama 3 formats only, without tools. Models without the Llama 3 control tokens are refused.
- Text must be equal, except for the trimming in `llama3.1`. That format expects it, so a modified
  Llama 3.1 template that keeps the white space gives a `mismatch` for such a message.
- Tried with four trained models: two builds of Llama 3.2 1B, Llama 3.2 3B, and Llama 3.1 8B, all
  quantized to Q4_K_M, with turns of up to 211 tokens. Llama 3.3 was tried only as a template on
  random weights.
- `record.py` asks for one token per turn, so it does not record a model's full replies. To continue
  a real conversation, put the earlier replies in the conversation record.
- The last message must not come from the assistant, because `llama-server` continues such a message
  instead of answering it.
- The model's vocabulary must have the format's control tokens, marked as such.
- The hook knows the public llama.cpp functions that change the memory. A change made in another way
  would not be noticed.
- Only the tokens are checked. Sampling, adapters, and the model's reply are not.

## Tests

The rebuilding and the comparison are tested without llama.cpp:

```bash
python3 -m unittest discover -s lab/conversation-check/tests
```
