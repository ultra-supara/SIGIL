"""Run Ollama with the hook in its llama-server and record the turns sent to Ollama's API.

Usage: record_ollama.py OLLAMA_DIR HOOK_SO MODEL_NAME RECORDING CONVERSATION...

OLLAMA_DIR is the unpacked Linux x86-64 release, with bin/ and lib/. MODEL_NAME is a model that Ollama
already has; $OLLAMA_MODELS names its store, as usual. Each conversation file is sent as one turn,
named by the conversation's id. Prints the path of the model's GGUF file, which check.py needs.
"""
import contextlib
import datetime
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import check
import recording
from record import append

# The files of the official release that decide what the model receives. The release tag alone does
# not say that the hook fits: it reads a private type of libllama.
FILES = {
    "bin/ollama": "e9bad463f7d2416b99f744ed01e32062593644e643b0387077eeef7c8729cb5c",
    "lib/ollama/llama-server": "233365c647e462fa783d479565ce0e08c81654503b8024cb607f51b696ea9a81",
    "lib/ollama/libllama-server-impl.so": "4d60bd951e2f0918395d643ebdfbe2a9817d8c43f4d1be174c45d4e6963b05fd",
    "lib/ollama/libllama-common.so.1": "8825515b91ef75a014039b92a014753af26c351573dadc0fb99ac61b922e8049",
    "lib/ollama/libllama.so.1": "34bf9cb20ffdfaf4a091450c971b1a895121d118f275cd1c79723247c96e15f8",
}


def sha256(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def verify(ollama):
    """Refuse every installation but the supported release."""
    for name, expected in FILES.items():
        path = Path(ollama, name)
        if not path.is_file() or sha256(path) != expected:
            raise SystemExit(f"{path} is not from Ollama {recording.OLLAMA} for Linux x86-64, the only supported release")


class Ollama:
    def __init__(self, process, port):
        self.process, self.port = process, port

    def call(self, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=300) as response:
            return json.load(response)

    def runners(self):
        """The llama-server processes that Ollama started: process ID and arguments."""
        found = {}
        for folder in Path("/proc").glob("[0-9]*"):
            with contextlib.suppress(OSError):
                parent = int(folder.joinpath("stat").read_text().rsplit(")", 1)[1].split()[1])
                args = folder.joinpath("cmdline").read_bytes().decode(errors="replace").split("\0")
                if parent == self.process.pid and "--model" in args:
                    found[int(folder.name)] = args
        return found


@contextlib.contextmanager
def serve(ollama, **env):
    """Start the given Ollama on a free port, with none of the caller's Ollama or llama.cpp settings but the store."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    dropped = ("LLAMA_ARG_", "OLLAMA_", "LD_")
    kept = {k: v for k, v in os.environ.items() if not k.startswith(dropped) or k == "OLLAMA_MODELS"}
    # Without NOPRUNE, Ollama deletes unused files from the store when it starts.
    kept |= {"OLLAMA_HOST": f"127.0.0.1:{port}", "OLLAMA_NOPRUNE": "1", "OLLAMA_NO_CLOUD": "1",
             "OLLAMA_NUM_PARALLEL": "1", "OLLAMA_KEEP_ALIVE": "-1", **env}
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([Path(ollama, "bin/ollama"), "serve"], env=kept, stdout=log, stderr=log)
        running = Ollama(process, port)
        try:
            _wait(running, log)
            yield running
        finally:
            # Ollama kills llama-server, which would leave the recording without an end.
            for pid in running.runners():
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGINT)
            for _ in range(200):
                if not running.runners():
                    break
                time.sleep(0.1)
            process.terminate()
            try:
                process.wait(20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def _wait(running, log):
    for _ in range(300):
        if running.process.poll() is not None:
            break
        with contextlib.suppress(OSError):
            running.call("/api/version")
            return
        time.sleep(0.1)
    log.seek(0)
    raise SystemExit(f"Ollama did not start:\n{log.read().decode(errors='replace')[-2000:]}")


class Recorder:
    def __init__(self, running, model, path):
        self._running, self._model, self._path = running, model, path
        modelfile = running.call("/api/show", {"model": model})["modelfile"]
        weights = re.findall(r"^FROM (/.*)$", modelfile, re.MULTILINE)
        if len(weights) != 1:
            raise SystemExit(f"{model} is not a model with one local GGUF file")
        self.weights = weights[0]
        append(path, {"e": "recording", "format": recording.FORMAT, "ollama": recording.OLLAMA,
                      "llama_cpp": recording.OLLAMA_LLAMA_CPP, "model_sha256": sha256(self.weights),
                      "chat_input_special": True})
        # Loading runs the model once on made-up tokens, so it must not fall into a turn.
        running.call("/api/generate", {"model": model})

    def verify(self, ollama):
        """Check that the recorded server is the one that was verified, with the model that was hashed."""
        runners = self._running.runners()
        args = next(iter(runners.values()), [])
        if len(runners) != 1 or args[args.index("--model") + 1] != self.weights:
            raise SystemExit("Ollama did not start one llama-server for this model")
        pid = next(iter(runners))
        mapped = Path(f"/proc/{pid}/maps").read_text()
        for name in FILES:
            path = str(Path(ollama, name).resolve())
            if name != "bin/ollama" and path not in mapped:
                raise SystemExit(f"Ollama's llama-server does not use {path}")

    def turn(self, name, messages):
        """Send one chat request between two marks, and return Ollama's response."""
        append(self._path, {"e": "turn_start", "id": name, "date": str(datetime.date.today())})
        # If the request fails, the turn has no end mark, and is reported as incomplete.
        reply = self._running.call("/api/chat", {"model": self._model, "messages": messages, "stream": False,
                                                 "options": {"num_predict": 1, "temperature": 0}})
        append(self._path, {"e": "turn_end", "id": name, "date": str(datetime.date.today()),
                            "prompt_tokens": reply["prompt_eval_count"]})
        return reply


@contextlib.contextmanager
def recorder(ollama, hook, model, path, **env):
    """Start Ollama with the hook, writing a new recording of the model to path."""
    verify(ollama)
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with serve(ollama, LD_PRELOAD=os.path.abspath(hook), SIGIL_LAB_RECORDING=os.path.abspath(path), **env) as running:
        started = Recorder(running, model, path)
        started.verify(ollama)
        yield started


def main(args):
    if len(args) < 5:
        raise SystemExit(__doc__)
    ollama, hook, model, path, *files = args
    conversations = [check.load_conversation(file) for file in files]
    if len({conversation["id"] for conversation in conversations}) != len(conversations):
        raise SystemExit("the conversations must have different ids")
    with recorder(ollama, hook, model, path) as running:
        for conversation in conversations:
            running.turn(conversation["id"], [{"role": m["role"], "content": m["text"]} for m in conversation["messages"]])
    print(running.weights)


if __name__ == "__main__":
    main(sys.argv[1:])
