import json
import tempfile
import unittest
from pathlib import Path

from context import recording

HEADER = {"e": "recording", "format": "sigil-lab-recording/1", "llama_cpp": recording.LLAMA_CPP, "model_sha256": "m",
          "chat_input_special": True}


OLLAMA_HEADER = {"ollama": recording.OLLAMA, "llama_cpp": recording.OLLAMA_LLAMA_CPP}


def process(tokens, first=0, output=True, ret=0, mem=0, seq=0):
    """A batch of consecutive tokens; the last one asks for output, as the end of a prompt does."""
    last = len(tokens) - 1
    return {"e": "process", "mem": mem, "type": "decode", "ret": ret,
            "tokens": [[t, first + i, [seq], int(output and i == last)] for i, t in enumerate(tokens)]}


def remove(p0, p1=-1, ok=True, seq=0):
    return {"e": "remove", "mem": 0, "seq": seq, "p0": p0, "p1": p1, "ok": ok}


def turn(name, *events, prompt_tokens=None, dates=("2027-01-02", "2027-01-02")):
    return [{"e": "turn_start", "id": name, "date": dates[0]}, *events,
            {"e": "turn_end", "id": name, "date": dates[1], "prompt_tokens": prompt_tokens}]


def text(*events, end=True):
    """Number the hook's events and add what surrounds them in a complete recording."""
    n, lines = 0, []
    for event in [HEADER, {"e": "hook_start"}, *events, *([{"e": "hook_end"}] if end else [])]:
        if event["e"] in recording.HOOK_EVENTS:
            event = {**event, "n": n}
            n += 1
        lines.append(json.dumps(event) + "\n")
    return "".join(lines)


def load(content):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "r.jsonl")
        path.write_text(content)
        return recording.load(path)


class Rebuild(unittest.TestCase):
    def turn(self, *events, name="b"):
        loaded = load(text(*events))
        self.assertIsNone(loaded.problem)
        return loaded.turns[name]

    def test_whole_input_in_one_call(self):
        got = self.turn(*turn("b", remove(0), process([5, 6, 7]), prompt_tokens=3))
        self.assertEqual((got.tokens, got.processed, got.problem), ([5, 6, 7], 3, None))

    def test_input_split_over_calls(self):
        got = self.turn(*turn("b", process([5, 6], output=False), process([7], first=2), prompt_tokens=3))
        self.assertEqual((got.tokens, got.processed), ([5, 6, 7], 3))

    def test_generated_tokens_are_not_input(self):
        got = self.turn(*turn("b", process([5, 6]), process([9], first=2), prompt_tokens=2))
        self.assertEqual(got.tokens, [5, 6])

    def test_dates(self):
        self.assertEqual(self.turn(*turn("b", process([5]))).dates, ["2027-01-02"])
        midnight = self.turn(*turn("b", process([5]), dates=("2026-12-31", "2027-01-01")))
        self.assertEqual(midnight.dates, ["2026-12-31", "2027-01-01"])

    def test_reused_prefix(self):
        got = self.turn(*turn("a", process([5, 6, 7])), *turn("b", remove(2), process([8, 9], first=2)))
        self.assertEqual((got.tokens, got.processed), ([5, 6, 8, 9], 2))

    def test_restored_state_is_unknown(self):
        forget = {"e": "forget", "mem": 0, "op": "llama_state_seq_set_data_ext"}
        got = self.turn(*turn("a", process([5, 6, 7])), *turn("b", forget, remove(2), process([7], first=2)))
        self.assertEqual(got.tokens, [None, None, 7])

    def test_removed_position_is_not_taken_from_before(self):
        got = self.turn(*turn("a", process([5, 6, 7])), *turn("b", remove(0), process([7], first=2)))
        self.assertEqual(got.tokens, [None, None, 7])

    def test_refused_removal_forgets_everything(self):
        got = self.turn(*turn("a", process([5, 6, 7])), *turn("b", remove(2, ok=False), process([7], first=2)))
        self.assertEqual(got.tokens, [None, None, 7])

    def test_call_without_effect_then_retry(self):
        got = self.turn(*turn("b", process([1, 2], ret=1), process([5, 6])))
        self.assertEqual((got.tokens, got.processed), ([5, 6], 2))

    def test_aborted_call_makes_its_positions_unknown(self):
        got = self.turn(*turn("a", process([5, 6, 7])),
                        *turn("b", process([8], first=1, ret=2), process([7], first=2)))
        self.assertEqual(got.tokens, [5, None, 7])

    def test_embedding_has_no_token(self):
        got = self.turn(*turn("b", process([5, -1, 7])))
        self.assertEqual(got.tokens, [5, None, 7])

    def test_length_disagrees_with_the_server(self):
        self.assertIn("prompt_tokens", self.turn(*turn("b", process([5]), prompt_tokens=2)).problem)

    def test_turn_without_a_successful_call(self):
        self.assertIsNotNone(self.turn(*turn("b", process([5], ret=1))).problem)

    def test_two_contexts_in_one_turn(self):
        got = self.turn(*turn("b", process([5], output=False), process([6], first=1, mem=1)))
        self.assertIsNotNone(got.problem)

    def test_other_sequence(self):
        self.assertIsNotNone(self.turn(*turn("b", process([5], seq=1))).problem)


    def test_other_sequence_does_not_overwrite_the_input(self):
        got = self.turn(*turn("a", process([5, 6, 7])), *turn("other", process([8, 9], seq=1)),
                        *turn("b", remove(2), process([7], first=2)))
        self.assertEqual(got.tokens, [None, None, 7])

    def test_repeated_turn_id(self):
        self.assertIn("more than once", self.turn(*turn("b", process([5])), *turn("b", remove(0), process([6]))).problem)


class Incomplete(unittest.TestCase):
    complete = text(*turn("b", process([5, 6])))

    def test_complete(self):
        self.assertIsNone(load(self.complete).problem)

    def test_every_truncation_is_reported(self):
        header = self.complete.index("\n") + 1
        for size in range(header, len(self.complete) - 1):
            with self.subTest(size=size):
                self.assertIsNotNone(load(self.complete[:size]).problem)

    def test_missing_event(self):
        lines = self.complete.splitlines(keepends=True)
        for i, line in enumerate(lines):
            if json.loads(line)["e"] in recording.HOOK_EVENTS:
                with self.subTest(line=line):
                    self.assertIsNotNone(load("".join(lines[:i] + lines[i + 1:])).problem)

    def test_turn_without_end(self):
        loaded = load(text({"e": "turn_start", "id": "a", "date": "2027-01-02"}, process([5]), *turn("b", remove(0), process([6]))))
        self.assertIsNotNone(loaded.turns["a"].problem)
        self.assertIsNone(loaded.turns["b"].problem)

    def test_second_server_in_one_recording(self):
        # Ollama starts a new llama-server when it loads the model again.
        lines = text(*turn("b", process([5]))).splitlines(keepends=True)
        self.assertIsNotNone(load("".join([*lines, *lines[1:]])).problem)

    def test_ollama_header(self):
        content = json.dumps({**HEADER, **OLLAMA_HEADER}) + "\n" + text(*turn("b", process([5]))).split("\n", 1)[1]
        self.assertEqual(load(content).turns["b"].tokens, [5])

    def test_unsupported_file(self):
        for content in ("", "not json\n", json.dumps({**HEADER, "format": "other/9"}) + "\n",
                        json.dumps({**HEADER, "llama_cpp": "other"}) + "\n",
                        json.dumps({**HEADER, "ollama": recording.OLLAMA}) + "\n",
                        json.dumps({**HEADER, **OLLAMA_HEADER, "ollama": "0.40.27"}) + "\n"):
            with self.subTest(content=content), self.assertRaises(recording.RecordingError):
                load(content)


if __name__ == "__main__":
    unittest.main()
