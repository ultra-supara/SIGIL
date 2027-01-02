"""Check one recorded turn against a conversation record.

Usage: check.py RECORDING CONVERSATION --turn ID --model MODEL [--tokenizer PATH] [--control-tokens text|parsed]

Prints a JSON object. Exit status: 0 match, 1 mismatch, 3 unknown, 2 unusable input.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

import recording

CONVERSATION_FORMAT = "sigil-lab-conversation/1"
EXIT = {"match": 0, "mismatch": 1, "unknown": 3}


class InputError(Exception):
    """A file that cannot be checked."""


@dataclass
class Result:
    result: str  # match, mismatch, or unknown
    reason: str
    position: int | None = None  # the first known position that differs
    message: str | None = None  # the message it falls in, None for the format's own frame
    expected: int | None = None  # token ID, None after the end of the expected input
    received: int | None = None


@dataclass
class Piece:
    """Part of the expected input. A control token is always parsed, text only when asked for."""
    text: str
    control: bool
    message: str | None


def llama3(messages):
    """The reviewed format definition: the Llama 3 chat frame around each message's text."""
    pieces = [Piece("<|begin_of_text|>", True, None)]
    for name, role, text in [*((m["id"], m["role"], m["text"]) for m in messages), (None, "assistant", "")]:
        pieces += [Piece("<|start_header_id|>", True, name), Piece(role, False, name),
                   Piece("<|end_header_id|>", True, name), Piece("\n\n", False, name)]
        if name is not None:
            pieces += [Piece(text, False, name), Piece("<|eot_id|>", True, name)]
    return pieces


def expected_tokens(messages, tokenize, control_tokens="text", chat_input_special=True):
    """Return a (token ID, message ID) pair for each position."""
    pieces = llama3(messages)
    if chat_input_special:
        # llama-server then tokenizes the rendered prompt as one string, so a token can span the
        # frame's newlines and the start of the message.
        merged = []
        for piece in pieces:
            if merged and not piece.control and not merged[-1].control:
                merged[-1] = Piece(merged[-1].text + piece.text, False, piece.message)
            else:
                merged.append(piece)
        pieces = merged
    ids = tokenize([(piece.text, piece.control or control_tokens == "parsed") for piece in pieces])
    _check_vocabulary(pieces, ids, control_tokens)
    return [(token, piece.message) for piece, tokens in zip(pieces, ids, strict=True) for token in tokens]


def _check_vocabulary(pieces, ids, control_tokens):
    """Refuse a vocabulary in which the frame's control tokens and plain text cannot be told apart."""
    frame = set()
    for piece, tokens in zip(pieces, ids, strict=True):
        if piece.control:
            if len(tokens) != 1:
                raise InputError(f"the vocabulary has no token {piece.text!r}, which the chat format needs")
            frame.update(tokens)
    if control_tokens == "text" and any(frame.intersection(tokens)
                                        for piece, tokens in zip(pieces, ids, strict=True) if not piece.control):
        raise InputError("the tokenizer reads control tokens inside plain text with this vocabulary")


def compare(recorded, turn_id, messages, tokenize, control_tokens="text"):
    if recorded.problem:
        return Result("unknown", f"incomplete recording: {recorded.problem}")
    turn = recorded.turns.get(turn_id)
    if turn is None:
        return Result("unknown", "the turn was not recorded")
    if turn.problem:
        return Result("unknown", f"incomplete recording: {turn.problem}")
    want = expected_tokens(messages, tokenize, control_tokens, recorded.header["chat_input_special"])
    got = turn.tokens
    for pos in range(max(len(want), len(got))):
        token, message = want[pos] if pos < len(want) else (None, None)
        received = got[pos] if pos < len(got) else None
        if pos < len(got) and received is None and pos < len(want):
            continue  # unknown position
        if token != received or pos >= len(want):
            reason = ("the input goes on after the expected end" if pos >= len(want) else
                      "the input ends too early" if pos >= len(got) else "another token was received")
            return Result("mismatch", reason, pos, message, token, received)
    unknown = got.count(None)
    if unknown:
        return Result("unknown", f"the origin of {unknown} of {len(got)} positions was not recorded")
    return Result("match", "roles, order, and text are as recorded in the conversation")


def load_conversation(path):
    try:
        with open(path, encoding="utf-8") as file:
            conversation = json.load(file)
        if conversation["format"] != CONVERSATION_FORMAT:
            raise InputError(f"{path}: expected format {CONVERSATION_FORMAT!r}")
        messages = conversation["messages"]
        values = [conversation["id"], *(m[key] for m in messages for key in ("id", "role", "text"))]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise InputError(f"{path}: not a conversation record ({error!r})") from error
    if not all(isinstance(value, str) for value in values):
        raise InputError(f"{path}: id, role, and text must be strings")
    if len({m["id"] for m in messages}) != len(messages):
        raise InputError(f"{path}: message ids must be unique")
    if not messages or messages[-1]["role"] == "assistant":
        # llama-server continues a last assistant message instead of starting a new one.
        raise InputError(f"{path}: the last message must come from someone other than the assistant")
    return conversation


class Tokenizer:
    """llama.cpp's own tokenizer, run without the server or the model's chat template."""

    def __init__(self, program, model):
        self._command = [program, model]

    def _run(self, request):
        done = subprocess.run(self._command, input=json.dumps(request).encode(), capture_output=True)
        if done.returncode:
            raise InputError(f"the tokenizer failed: {done.stderr.decode(errors='replace')[-500:]}")
        return json.loads(done.stdout)

    def __call__(self, texts):
        return self._run({"texts": texts})

    def pieces(self, ids):
        return self._run({"ids": ids})


def main():
    parser = argparse.ArgumentParser(description="Check one recorded turn against a conversation record.")
    parser.add_argument("recording")
    parser.add_argument("conversation")
    parser.add_argument("--turn", required=True)
    parser.add_argument("--model", required=True, help="the GGUF file that was recorded, for its vocabulary")
    parser.add_argument("--tokenizer", default=str(Path(__file__).parent / "work" / "tokenize"))
    parser.add_argument("--control-tokens", choices=("text", "parsed"), default="text",
                        help="how to read control tokens inside a message (default: as plain text)")
    args = parser.parse_args()
    try:
        recorded = recording.load(args.recording)
        conversation = load_conversation(args.conversation)
        with open(args.model, "rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != recorded.header["model_sha256"]:
                raise InputError(f"{args.model} is not the model that was recorded")
        result = compare(recorded, args.turn, conversation["messages"], Tokenizer(args.tokenizer, args.model),
                         args.control_tokens)
    except (InputError, recording.RecordingError, OSError) as error:
        print(f"check.py: {error}", file=sys.stderr)
        return 2
    print(json.dumps(asdict(result), indent=2))
    return EXIT[result.result]


if __name__ == "__main__":
    sys.exit(main())
