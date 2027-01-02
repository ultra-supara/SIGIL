"""Read a recording and rebuild the full input of each turn.

A recording is JSON Lines. record.py writes the header and the turn marks, hook.cpp the rest.
README.md lists the events.
"""
import json
from dataclasses import dataclass, field

FORMAT = "sigil-lab-recording/1"
# The one supported llama.cpp revision. hook.cpp reads a private type of it.
LLAMA_CPP = "cf8334daa97a30a5ec5bae9c16469afbf5999e58"
# The one supported Ollama release, and the llama.cpp revision its LLAMA_CPP_VERSION names (b13665).
OLLAMA = "0.40.26"
OLLAMA_LLAMA_CPP = "868803eb50d0c014f8c68a6ab94a877e90920416"
# (Ollama release or None, llama.cpp revision)
SUPPORTED = {(None, LLAMA_CPP), (OLLAMA, OLLAMA_LLAMA_CPP)}
HOOK_EVENTS = {"hook_start", "process", "remove", "forget", "hook_end"}
# llama.h: after these results the memory is as it was before the call. After any other failure,
# part of the batch may remain.
NO_EFFECT = {1, -1}


class RecordingError(Exception):
    """The file is not a recording this version can read."""


@dataclass
class Turn:
    id: str
    dates: list  # the server's local date when the turn started and, if it changed, when it ended
    tokens: list = field(default_factory=list)  # one token ID per position, None when unknown
    processed: int = 0  # how many of them this turn processed; the rest was reused
    problem: str | None = None


@dataclass
class Recording:
    header: dict
    turns: dict
    problem: str | None = None


def load(path):
    with open(path, encoding="utf-8", errors="replace") as file:
        lines = file.read().split("\n")
    try:
        header = json.loads(lines[0])
        supported = header["format"] == FORMAT
        runtime, _ = (header.get("ollama"), header["llama_cpp"]), header["model_sha256"]
        known = runtime in SUPPORTED
        header["chat_input_special"]
    except (ValueError, KeyError, TypeError) as error:
        raise RecordingError(f"no recording header in {path}") from error
    if not supported:
        raise RecordingError(f"unsupported format {header['format']!r}, expected {FORMAT!r}")
    if not known:
        raise RecordingError("unsupported runtime: Ollama {!r}, llama.cpp {!r}".format(*runtime))
    events, problem = _events(lines[1:])
    return Recording(header, _turns(events), problem)


def _events(lines):
    """Return the events up to the first sign of a missing part, and what that sign was."""
    events, expected = [], 0
    for line in lines[:-1]:
        try:
            event = json.loads(line)
            kind = event["e"]
        except (ValueError, KeyError, TypeError):
            return events, "the recording has an unreadable line"
        if kind in HOOK_EVENTS:
            if event.get("n") != expected or (kind == "hook_start") != (expected == 0):
                return events, f"event {expected} of the hook is missing"
            expected += 1
        events.append(event)
    if lines[-1:] != [""] or not events or events[-1]["e"] != "hook_end":
        return events, "the recording has no end"
    return events, None


def _turns(events):
    turns, memories = {}, {}
    turn, calls, done, repeated = None, [], False, set()
    for event in events:
        kind = event["e"]
        if kind == "turn_start":
            turn, calls, done = Turn(event["id"], [event["date"]], problem="the turn has no end"), [], False
            if turn.id in turns:
                repeated.add(turn.id)
            turns[turn.id] = turn
        elif kind == "turn_end":
            if turn and turn.id == event["id"]:
                if event["date"] not in turn.dates:
                    turn.dates.append(event["date"])
                turn.problem = _problem(turn, calls, done, event["prompt_tokens"])
            turn = None
        elif "mem" in event:
            known = memories.setdefault(event["mem"], {})
            _apply(known, event)
            if turn and not done and kind == "process" and event["ret"] == 0:
                calls.append(event)
                # The server asks for output at the last token of the input. What follows is generated.
                ends = [pos for _, pos, _, output in event["tokens"] if output]
                if ends:
                    done = True
                    turn.tokens = [known.get(pos) for pos in range(ends[-1] + 1)]
                    turn.processed = sum(len(call["tokens"]) for call in calls)
    for name in repeated:
        turns[name].problem = "the turn's id was recorded more than once"
    return turns


def _apply(known, event):
    """Update what is known about a context's memory: a token ID for each position."""
    kind = event["e"]
    if kind == "forget" or (kind == "remove" and not event["ok"]):
        known.clear()
    elif kind == "remove":
        if event["seq"] <= 0:
            first, end = max(event["p0"], 0), event["p1"]
            for pos in [p for p in known if p >= first and (end < 0 or p < end)]:
                del known[pos]
    elif event["type"] != "decode" or any(seqs != [0] for _, _, seqs, _ in event["tokens"]):
        known.clear()
    elif event["ret"] not in NO_EFFECT:
        for token, pos, _, _ in event["tokens"]:
            if event["ret"] == 0 and token >= 0:
                known[pos] = token
            else:
                known.pop(pos, None)


def _problem(turn, calls, done, prompt_tokens):
    if not done:
        return "no successful call completed the turn's input"
    if len({call["mem"] for call in calls}) > 1:
        return "the turn used more than one context"
    if any(seqs != [0] for call in calls for _, _, seqs, _ in call["tokens"]):
        return "the turn used a sequence other than 0"
    if prompt_tokens is not None and prompt_tokens != len(turn.tokens):
        return f"the input has {len(turn.tokens)} positions, but the server's prompt_tokens is {prompt_tokens}"
    return None
