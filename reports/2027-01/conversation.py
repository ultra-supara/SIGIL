"""Checks what an audited model receives for the conversations in conversations/.

Usage: conversation.py LAB_DIR MODEL_GGUF WORK_DIR RESULT

LAB_DIR is lab/conversation-check after its run.sh has built llama.cpp. Each conversation is one
turn on llama.cpp's own server, not on Ollama's. The last check is a control: it compares a
recorded turn with a record in which one word was changed afterwards.
"""
import json
import subprocess
import sys
from pathlib import Path

lab, model, work, result = map(Path, sys.argv[1:])
records = sorted((Path(__file__).resolve().parent / "conversations").glob("*.json"))
work.mkdir(parents=True, exist_ok=True)
turns = work / "turns.jsonl"
turns.unlink(missing_ok=True)
subprocess.run([sys.executable, lab / "record.py", lab / "work/llama.cpp", lab / "work/hook.so", model, turns, *records,
                "--", "--cache-ram", "0", "-c", "4096"], check=True)


def check(name, record, turn):
    done = subprocess.run([sys.executable, lab / "check.py", turns, record, "--turn", turn, "--model", model,
                           "--format", "llama3.1"], capture_output=True, text=True)
    if done.returncode not in (0, 1, 3):
        sys.exit(f"{name}: {done.stderr}")
    return {"conversation": name, **json.loads(done.stdout)}


results = [check(r.stem, r, r.stem) for r in records]
altered = json.loads((records[0].parent / "one-question.json").read_text())
altered["messages"][0]["text"] = altered["messages"][0]["text"].replace("digest", "number")
(work / "altered.json").write_text(json.dumps(altered))
results.append(check("one-question, record altered afterwards", work / "altered.json", "one-question"))

header = json.loads(turns.read_text().splitlines()[0])
Path(result).write_text(json.dumps({"llama_cpp": header["llama_cpp"], "model_sha256": header["model_sha256"],
                                    "results": results}, indent=2, ensure_ascii=False) + "\n")
