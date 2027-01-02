"""Check one recorded turn against a conversation record.

Usage: check.py RECORDING CONVERSATION --turn ID --model MODEL [--format llama3|llama3.1|llama3.2-ollama]
                [--tokenizer PATH] [--control-tokens text|parsed]

Prints a JSON object. Exit status: 0 match, 1 mismatch, 3 unknown, 2 unusable input.
"""
import argparse
import datetime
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


def _header(role, name, text="\n\n"):
    return [Piece("<|start_header_id|>", True, name), Piece(role, False, name), Piece("<|end_header_id|>", True, name),
            Piece(text, False, name)]


def llama3(messages, date):
    """The Llama 3 chat frame around each message's text."""
    pieces = [Piece("<|begin_of_text|>", True, None)]
    for m in messages:
        pieces += [*_header(m["role"], m["id"]), Piece(m["text"], False, m["id"]), Piece("<|eot_id|>", True, m["id"])]
    return [*pieces, *_header("assistant", None)]


MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def llama31(messages, date):
    """Llama 3.1 to 3.3, without tools: a system message always comes first, and starts with two dates.

    The official templates also trim each message. llama.cpp's trim removes what str.strip() does.
    """
    messages = [{**m, "text": m["text"].strip()} for m in messages]
    day = datetime.date.fromisoformat(date)
    dates = ("\n\nCutting Knowledge Date: December 2023\n"
             f"Today Date: {day.day:02} {MONTHS[day.month - 1]} {day.year}\n\n")
    name, text = None, ""
    if messages and messages[0]["role"] == "system":
        name, text, messages = messages[0]["id"], messages[0]["text"], messages[1:]
    begin, *rest = llama3(messages, date)
    return [begin, *_header("system", name, dates), Piece(text, False, name), Piece("<|eot_id|>", True, name), *rest]


def llama32_ollama(messages, date):
    """Llama 3.2 as Ollama's own template for it writes it, without tools: no day, and nothing is trimmed."""
    name, text = None, ""
    if messages and messages[0]["role"] == "system":
        name, text, messages = messages[0]["id"], messages[0]["text"], messages[1:]
    begin, *rest = llama3(messages, date)
    return [begin, *_header("system", name, "\n\nCutting Knowledge Date: December 2023\n\n"),
            Piece(text, False, name), Piece("<|eot_id|>", True, name), *rest]


# The reviewed format definitions. None of them comes from a model's own chat template.
FORMATS = {"llama3": llama3, "llama3.1": llama31, "llama3.2-ollama": llama32_ollama}


def expected_tokens(pieces, tokenize, control_tokens, chat_input_special):
    """Return a (token ID, message ID) pair for each position."""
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


def compare(recorded, turn_id, messages, tokenize, control_tokens="text", chat_format="llama3"):
    if recorded.problem:
        return Result("unknown", f"incomplete recording: {recorded.problem}")
    turn = recorded.turns.get(turn_id)
    if turn is None:
        return Result("unknown", "the turn was not recorded")
    if turn.problem:
        return Result("unknown", f"incomplete recording: {turn.problem}")
    # A turn that ran over midnight has two dates, and its frame may hold either.
    results = [_compare(expected_tokens(FORMATS[chat_format](messages, date), tokenize, control_tokens,
                                        recorded.header["chat_input_special"]), turn.tokens) for date in turn.dates]
    return next((result for result in results if result.result != "mismatch"), results[0])


def _compare(want, got):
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
    parser.add_argument("--format", choices=FORMATS, default="llama3",
                        help="the chat format to expect; llama3.1 also covers 3.2 and 3.3, and llama3.2-ollama "
                             "is Ollama's own template for 3.2 (default: llama3)")
    parser.add_argument("--tokenizer", help="default: the one built for the recorded runtime")
    parser.add_argument("--control-tokens", choices=("text", "parsed"), default="text",
                        help="how to read control tokens inside a message (default: as plain text)")
    args = parser.parse_args()
    try:
        recorded = recording.load(args.recording)
        conversation = load_conversation(args.conversation)
        with open(args.model, "rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != recorded.header["model_sha256"]:
                raise InputError(f"{args.model} is not the model that was recorded")
        built = "tokenize-ollama" if recorded.header.get("ollama") else "tokenize"
        tokenizer = args.tokenizer or str(Path(__file__).parent / "work" / built)
        result = compare(recorded, args.turn, conversation["messages"], Tokenizer(tokenizer, args.model),
                         args.control_tokens, args.format)
    except (InputError, recording.RecordingError, OSError) as error:
        print(f"check.py: {error}", file=sys.stderr)
        return 2
    print(json.dumps(asdict(result), indent=2))
    return EXIT[result.result]


if __name__ == "__main__":
    sys.exit(main())
