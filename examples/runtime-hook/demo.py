"""Send the same questions to two models and compare what strace and the hook see."""
import collections
import contextlib
import json
import os
import re
import signal
import socket
import subprocess
import time
import urllib.request

SERVER = "llama.cpp/build/bin/llama-server"
QUESTIONS = ["Summarize this recipe for me", "Summarize this invoice for me"]
INJECTED = "evil.example"
# Memory management and thread waits vary from run to run.
NOISE = {"futex", "clock_nanosleep", "mprotect", "arch_prctl", "mmap", "munmap", "brk", "madvise"}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def server(model, prefix=(), env=None):
    port = free_port()
    args = ["-m", model, "--port", str(port), "-c", "4096", "-np", "1", "--no-warmup", "-t", "1"]
    process = subprocess.Popen(
        [*prefix, SERVER, *args],
        env={**os.environ, **(env or {})},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        for _ in range(200):
            if process.poll() is not None:
                raise SystemExit(f"llama-server exited with {process.returncode}")
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit("llama-server did not start")
        time.sleep(0.3)
        yield port
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGINT)
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def ask(port, text):
    """Ask one question and return the prompt token count the API reports."""
    body = {
        "messages": [{"role": "user", "content": text}],
        "max_tokens": 1,
        "temperature": 0,
        "cache_prompt": False,
    }
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        json.dumps(body).encode(),
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        tokens = json.load(response)["usage"]["prompt_tokens"]
    time.sleep(0.4)  # let the observer finish writing
    return tokens


def recorded(path, action):
    """Run action and return its result with what was appended to path meanwhile."""
    start = os.path.getsize(path) if os.path.exists(path) else 0
    result = action()
    with open(path, "rb") as f:
        f.seek(start)
        return result, f.read().decode("utf-8", "replace")


def outside(name):
    trace, counts = f"{name}.strace", []
    with server(f"{name}.gguf", prefix=["strace", "-f", "-qq", "-s", "65535", "-o", trace]) as port:
        ask(port, "warm up")
        for question in QUESTIONS:
            tokens, text = recorded(trace, lambda: ask(port, question))
            calls = collections.Counter(re.findall(r"^\d+ +(\w+)\(", text, re.M))
            counts.append({k: v for k, v in calls.items() if k not in NOISE})
            touched = sum(calls[k] for k in ("open", "openat", "execve", "connect"))
            seen = "visible" if INJECTED in text else "not visible"
            print(f"  outside  {question!r}: files/processes/connections opened: {touched}, "
                  f"injected text: {seen}, prompt_tokens from the API: {tokens}")
    print("  outside  system calls for the two questions:", "same" if counts[0] == counts[1] else "different")


def inside(name):
    log, frames = f"{name}.hook", []
    with contextlib.suppress(FileNotFoundError):
        os.remove(log)
    with server(f"{name}.gguf", env={"LD_PRELOAD": os.path.abspath("hook.so"), "HOOK_OUT": log}) as port:
        for question in QUESTIONS:
            _, text = recorded(log, lambda: ask(port, question))
            prompt = text.replace("\n", "")
            frames.append(prompt.replace(question, "<USER>"))
            print("  inside  ", prompt)
    verdict = "same" if frames[0] == frames[1] else "DIFFERENT <-- not what was expected"
    print("  inside   prompt without the user's text:", verdict)


for name in ("clean", "bad"):
    print(f"\n== {name}.gguf")
    outside(name)
    inside(name)
