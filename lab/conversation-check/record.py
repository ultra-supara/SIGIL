"""Run llama-server with the hook and record the turns sent to it.

Usage: record.py LLAMA_CPP_DIR HOOK_SO MODEL RECORDING CONVERSATION... [-- LLAMA_SERVER_FLAG...]

Each conversation file is sent as one turn, named by the conversation's id. The recording contains
the conversations, so it is created readable by its owner only, and never overwrites a file.
"""
import contextlib
import datetime
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import check
import recording


class Server:
    def __init__(self, port, path):
        self.port, self._path = port, path

    def get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as response:
            return json.load(response)

    def turn(self, name, messages, **options):
        """Send one chat request between two marks, and return the server's response."""
        body = {"messages": messages, "max_tokens": 1, "temperature": 0, **options}
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}/v1/chat/completions",
                                         json.dumps(body).encode(), {"Content-Type": "application/json"})
        append(self._path, {"e": "turn_start", "id": name, "date": str(datetime.date.today())})
        # If the request fails, the turn has no end mark, and is reported as incomplete.
        with urllib.request.urlopen(request, timeout=120) as response:
            reply = json.load(response)
        append(self._path, {"e": "turn_end", "id": name, "date": str(datetime.date.today()),
                            "prompt_tokens": reply["usage"]["prompt_tokens"]})
        return reply


def append(path, event):
    with open(path, "ab", buffering=0) as file:
        file.write(json.dumps(event).encode() + b"\n")


@contextlib.contextmanager
def server(llama_cpp, hook, model, path, flags=()):
    """Start llama-server with the hook, writing a new recording to path."""
    model = str(model)
    revision = subprocess.check_output(["git", "-C", llama_cpp, "rev-parse", "HEAD"], text=True).strip()
    if revision != recording.LLAMA_CPP:
        raise SystemExit(f"{llama_cpp} is at {revision}, but only {recording.LLAMA_CPP} is supported")
    if "--chat-input-special" in flags:
        raise SystemExit("--chat-input-special is the default; leave it out")
    with open(model, "rb") as file:
        model_sha256 = hashlib.file_digest(file, "sha256").hexdigest()
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    append(path, {"e": "recording", "format": recording.FORMAT, "llama_cpp": revision, "model_sha256": model_sha256,
                  "chat_input_special": "--no-chat-input-special" not in flags})
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # llama-server also reads its flags from LLAMA_ARG_*, which the header would not show.
    env = {k: v for k, v in os.environ.items() if not k.startswith("LLAMA_ARG_")}
    env |= {"LD_PRELOAD": os.path.abspath(hook), "SIGIL_LAB_RECORDING": os.path.abspath(path)}
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(
            [f"{llama_cpp}/build/bin/llama-server", "-m", model, "--host", "127.0.0.1", "--port", str(port),
             "-np", "1", "--no-warmup", *flags], env=env, stdout=log, stderr=log)
        try:
            running = Server(port, path)
            _wait(process, running, log)
            props = running.get("/props")
            build = props["build_info"].rsplit("-", 1)[-1]
            if not revision.startswith(build):
                raise SystemExit(f"llama-server was built from {build}, but {llama_cpp} is at {revision}")
            if props["model_path"] != model or props["total_slots"] != 1:
                raise SystemExit("the flags must not change the model or the number of slots")
            yield running
        finally:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def _wait(process, running, log):
    for _ in range(600):
        if process.poll() is not None:
            break
        try:
            running.get("/health")
            return
        except OSError:
            time.sleep(0.1)
    log.seek(0)
    raise SystemExit(f"llama-server did not start:\n{log.read().decode(errors='replace')[-2000:]}")


def main(args):
    flags = []
    if "--" in args:
        args, flags = args[:args.index("--")], args[args.index("--") + 1:]
    if len(args) < 5:
        raise SystemExit(__doc__)
    llama_cpp, hook, model, path, *files = args
    conversations = [check.load_conversation(file) for file in files]
    if len({conversation["id"] for conversation in conversations}) != len(conversations):
        raise SystemExit("the conversations must have different ids")
    with server(llama_cpp, hook, model, path, flags) as running:
        for conversation in conversations:
            running.turn(conversation["id"], [{"role": m["role"], "content": m["text"]} for m in conversation["messages"]])


if __name__ == "__main__":
    main(sys.argv[1:])
