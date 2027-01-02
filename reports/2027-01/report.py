#!/usr/bin/env python3
"""Builds the 2027-01 report from the sessions audit.sh wrote.

  python3 -I reports/2027-01/report.py collect /opt/sigil-audit   # after audit.sh: stores the sessions, then builds
  python3 -I reports/2027-01/report.py build                      # sessions/ -> summary.json -> the page
  python3 -I reports/2027-01/report.py check                      # both files match sessions/

The results on the page come from summary.json. page.html holds the prose, with {{names}} that
page() fills in.
"""

import gzip
import html
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
JUNE = REPO / "crates/sigil-model/tests/fixtures/aibom-v1"  # the June 2026 AI-BOMs
SESSIONS = HERE / "sessions"
PAGE = REPO / "site/reports/2027-01/index.html"


def load(name):
    with gzip.open(SESSIONS / f"{name}.json.gz", "rt") as f:
        return json.load(f)


def state(coverage):
    s = coverage["state"]
    return s if isinstance(s, str) else next(iter(s))


def outcome(session):
    o = session["outcome"]
    c = o["completeness"]
    return {
        "verdict": o["verdict"].upper(),
        "completeness": "COMPLETE" if c == "Complete" else "INCOMPLETE",
        "open_checks": [] if c == "Complete" else c["Incomplete"]["missing_required"],
        "findings": sorted(f["rule"] for f in session["findings"]),
    }


def checks(session):
    """Each required check: how many scopes it covered, and how many of those stayed open."""
    out = {}
    for check in session["request"]["required_checks"]:
        # A file, model or process has its own entry. Root and Audit entries sum those up.
        entries = [c for c in session["coverage"] if c["check"] == check]
        parts = [c for c in entries if isinstance(c["scope"], dict) and "Root" not in c["scope"]]
        states = Counter(state(c) for c in parts or entries)
        out[check] = {
            "closed": check not in outcome(session)["open_checks"],
            "scopes": sum(states.values()),
            "states": dict(sorted(states.items())),
        }
    return out


def june():
    """Model name -> the digests the June AI-BOM recorded, with the kind of each."""
    out = {}
    for path in sorted(JUNE.glob("*.aibom.json")):
        model = json.loads(path.read_text())["models"][0]
        out[model["name"]] = {f["digest"]: f["kind"] for f in model["files"]}
    return out


def models(session):
    before = june()
    sizes = {a["id"]: a["size"] for a in session["artifacts"]}
    closed = defaultdict(dict)
    for c in session["coverage"]:
        if isinstance(c["scope"], dict) and "Model" in c["scope"]:
            closed[c["scope"]["Model"]][c["check"]] = state(c) == "Complete"
    found = defaultdict(list)
    for f in session["findings"]:
        if "Model" in f["subject"]:
            found[f["subject"]["Model"]].append(f["rule"])
    out = []
    for m in session["models"]:
        digests = {l["digest"] for l in m["layers"]}
        weights = [l["digest"] for l in m["layers"] if l["media_type"] == "application/vnd.ollama.image.model"]
        texts = [l for l in m["layers"] if l["media_type"] == "application/vnd.ollama.image.license"]
        then = before.get(m["name"])
        out.append({
            "name": m["name"],
            "layers": len(m["layers"]),
            "weight_bytes": sum(sizes[d] for d in weights),
            "weight_digests": weights,
            "license_layers": len(texts),
            "spdx": m["license"]["spdx"] if m["license"] else None,
            "license_digests": [l["digest"] for l in texts],
            "integrity_closed": closed[m["id"]].get("model_store.integrity", False),
            "findings": found[m["id"]],
            "june_layers_gone": None if then is None else sorted(k for d, k in then.items() if d not in digests),
        })
    return out


def capabilities(session):
    """Per capability: the distinct files importing it, and those with a direct call site."""
    where = defaultdict(set)
    for i in session["instances"]:
        if i["root"] == "install" and isinstance(i["content"], dict) and "Read" in i["content"]:
            where[i["content"]["Read"]["artifact"]].add(i["path"].split("/bin/")[-1] if "/bin/" in i["path"] else i["path"].split("/lib/ollama/")[-1])
    file = lambda subject: sorted(where[subject.split("#")[0]])[0]
    imports, names = defaultdict(set), {}
    for h in session["hints"]:
        if h["signal"] == "Import":
            imports[h["feature"]].add(h["subject"])
            names[h["value"]] = h["feature"]
    calls = defaultdict(Counter)
    for c in session["code"]:
        for site in c["call_sites"]:
            target = site["target"].get("Import") if isinstance(site["target"], dict) else None
            if target and target["symbol"] in names:
                calls[names[target["symbol"]]][c["slice"]] += 1
    return {
        cap: {
            "files_importing": len(subjects),
            "files_with_direct_calls": len(calls[cap]),
            "direct_calls": sum(calls[cap].values()),
            "calls_by_file": {file(s): n for s, n in sorted(calls[cap].items(), key=lambda x: (-x[1], file(x[0])))},
        }
        for cap, subjects in sorted(imports.items())
    }


def install(session):
    files = [m for m in session["reference_matches"] if isinstance(m["result"], dict) and "File" in m["result"]]
    same = {m["instance"] for m in files if m["result"]["File"]["expected"] == m["result"]["File"]["observed"]}
    walked = [i for i in session["instances"] if i["root"] == "install" and isinstance(i["content"], dict) and "Read" in i["content"]]
    return {
        "files": len(walked),
        "files_matching_a_reference": len(same),
        "release_claims": session["releases"],
        "binaries": len(session["binaries"]),
        "component_status": dict(sorted(Counter(c["status"] for c in session["components"]).items())),
        "capabilities": capabilities(session),
    }


def runtime(session):
    owner = lambda l: l["owner"] if isinstance(l["owner"], str) else next(iter(l["owner"]))
    pids = {p["process"]["pid"]: p for p in session["processes"]}
    name = lambda p: p["exe"]["Instance"]["instance"].split(":install/")[-1]
    listeners = []
    for l in session["listeners"]:
        who = l["owner"].get("Process", {}).get("process") if isinstance(l["owner"], dict) else None
        listeners.append({
            "address": l["address"], "port": l["port"], "owner": owner(l),
            "process": name(pids[who["pid"]]) if who and who["pid"] in pids else None,
        })
    return {
        "listeners": listeners,
        "processes": [{
            "exe": name(p),
            "serves": "ollama serve" in p["roles"],
            "mapped_install_files": sorted(m["instance"].split(":install/")[-1] for m in p["mappings"] if m["instance"]),
        } for p in session["processes"]],
        "api": [p["result"] for p in session["probes"]],
    }


def summary():
    deployment, referenced = load("deployment"), load("install-v0.30.7")
    blobs = {l["digest"] for m in deployment["models"] for l in m["layers"]}
    sizes = {a["id"]: a["size"] for a in deployment["artifacts"]}
    return {
        "audited_at": deployment["observation"]["started_at"],
        "sigil": {"version": deployment["tool"]["version"], "knowledge": [[k["id"], k["version"]] for k in deployment["knowledge"]]},
        "environment": json.loads((HERE / "environment.json").read_text()),
        "deployment": {
            "outcome": outcome(deployment),
            "checks": checks(deployment),
            "blobs": {"count": len(blobs), "bytes": sum(sizes[b] for b in blobs)},
            "models": models(deployment),
            "install": install(deployment),
            "runtime": runtime(deployment),
        },
        "install_v0_30_7": {"outcome": outcome(referenced), "checks": checks(referenced), "install": install(referenced)},
        "controls": {
            name: outcome(load(f"control-{name}")) for name in ("blob", "library", "bind")
        },
    }


CHECKS = {  # check -> (what it asks, why it stayed open in this audit)
    "model_store.inventory": ("Which models are in the store?", ""),
    "model_store.integrity": ("Does every blob hash to the digest its manifest names?", ""),
    "model_store.license": ("Does each model carry a license layer, and can its text be read?", ""),
    "artifacts.discovery": ("Which files does the Ollama installation hold?", ""),
    "artifacts.container": ("What does each binary import, export and link to?", ""),
    "artifacts.identity": ("Which component is each binary?", ""),
    "artifacts.release": ("Which official release do the files match?", "SIGIL holds no reference hashes for v0.40.26."),
    "artifacts.dependencies": ("Which scanned file could satisfy each library dependency?", "SIGIL does not read ld.so.cache or model the whole loader, so this check does not close for a dynamically linked installation."),
    "artifacts.code": ("Where does the code directly call network, process, file, environment and loader functions?", "SIGIL could not resolve every reference to these functions to a call. Most of the unresolved ones are in bin/ollama."),
    "processes.observed": ("Which executable and libraries does each Ollama process run?", ""),
    "exposure.binds": ("Which addresses does Ollama listen on?", "The audit machine has no IPv6 socket table, so SIGIL could read only the IPv4 one."),
    "runtime_api.version": ("Which version does the API report?", ""),
    "values.observed": ("Which user, group and working directory do the processes have?", ""),
    "values.configured": ("What does the systemd unit set?", ""),
}
FEATURES = {
    "posix.network": "Network", "posix.process_spawn": "Start a process", "posix.dynamic_loading": "Load a library",
    "posix.file_read": "Read files (C)", "posix.file_write": "Write files (C)", "cxx.file_read": "Read files (C++)",
    "cxx.file_write": "Write files (C++)", "posix.environment_access": "Read the environment",
}


def table(head, rows):
    cells = lambda tag, row: "".join(f"<{tag}>{c}</{tag}>" for c in row)
    return "\n".join(["<table>", f"<thead><tr>{cells('th', head)}</tr></thead>", "<tbody>",
                      *(f"<tr>{cells('td', r)}</tr>" for r in rows), "</tbody>", "</table>"])


def code(value):
    return f"<code>{html.escape(value)}</code>"


def gb(n):
    return f"{n / 1e9:.2f} GB"


def page(s):
    d, old, env = s["deployment"], s["install_v0_30_7"], s["environment"]
    assert set(d["checks"]) == set(CHECKS), "CHECKS must describe exactly the checks of the audit"
    for name, check in d["checks"].items():
        assert check["closed"] == (CHECKS[name][1] == ""), f"{name}: the page's reason is out of date"

    def result(name, c):
        done, total = c["states"].get("Complete", 0), c["scopes"]
        if "OutOfScope" in c["states"]:
            return "Not applicable: no unit was supplied"
        if c["closed"]:
            return "Closed"
        return f"Open ({done} of {total} files done)" if name == "artifacts.code" else "Open"

    def june(m):
        if m["june_layers_gone"] is None:
            return "not in the June report"
        return "the same files" if not m["june_layers_gone"] else "replaced: " + " and ".join(m["june_layers_gone"])

    def license_(m):
        if not m["license_layers"]:
            return "<strong>no license layer</strong>"
        return code(m["spdx"]) if m["spdx"] else "present, matches no license SIGIL knows"

    def calls(c):
        ours = {f: n for f, n in c["calls_by_file"].items() if "cuda" not in f or "ggml" in f}
        nvidia = c["files_with_direct_calls"] - len(ours)
        top = ", ".join(f"{code(f)} ({n})" for f, n in list(ours.items())[:3])
        rest = len(ours) - 3
        return "; ".join(x for x in [top + (f" and {rest} more" if rest > 0 else ""), f"{nvidia} NVIDIA libraries" if nvidia else ""] if x)

    caps = d["install"]["capabilities"]
    runner = next(p for p in d["runtime"]["processes"] if not p["serves"])
    served = [l for l in d["runtime"]["listeners"] if l["process"]]
    values = {
        "date": s["audited_at"][:10],
        "verdict": d["outcome"]["verdict"],
        "completeness": d["outcome"]["completeness"],
        "models_n": len(d["models"]),
        "blobs_n": d["blobs"]["count"],
        "blobs_gb": f"{d['blobs']['bytes'] / 1e9:.1f} GB",
        "checks_n": len(d["checks"]),
        "checks_open": len(d["outcome"]["open_checks"]),
        "intact_n": sum(m["integrity_closed"] and not {"model.blob_missing", "model.blob_digest_mismatch", "model.manifest_digest_malformed"} & set(m["findings"]) for m in d["models"]),
        "no_license": ", ".join(code(m["name"]) for m in d["models"] if "model.license_missing" in m["findings"]),
        "spdx_n": sum(m["spdx"] is not None for m in d["models"]),
        "unmatched": " and ".join(code(m["name"]) for m in d["models"] if m["license_layers"] and not m["spdx"]),
        "june_same_n": sum(m["june_layers_gone"] == [] for m in d["models"]),
        "june_n": sum(m["june_layers_gone"] is not None for m in d["models"]),
        "checks_table": table(["Check", "Question", "Result", "Why it stayed open"],
                              [[code(n), q, result(n, d["checks"][n]), why] for n, (q, why) in CHECKS.items()]),
        "models_table": table(["Model", "Weights", "Blobs match the manifest", "License", "Since June 2026"],
                              [[code(m["name"]), gb(m["weight_bytes"]), "yes" if m["integrity_closed"] and not [f for f in m["findings"] if "blob" in f or "digest" in f] else "<strong>no</strong>", license_(m), june(m)] for m in d["models"]]),
        "files": d["install"]["files"],
        "files_matching": d["install"]["files_matching_a_reference"],
        "binaries": d["install"]["binaries"],
        "name_only": d["install"]["component_status"]["NameOnly"],
        "old_files": old["install"]["files"],
        "old_matching": old["install"]["files_matching_a_reference"],
        "old_release": old["install"]["release_claims"][0]["candidates"][0],
        "caps_table": table(["Capability", "Files that import it", "Files that call it directly", "Direct calls found", "Where (direct calls)"],
                            [[f"{FEATURES[c]}<br>{code(c)}", caps[c]["files_importing"], caps[c]["files_with_direct_calls"], caps[c]["direct_calls"], calls(caps[c])] for c in FEATURES]),
        "listeners": ", ".join(code(f"{l['address']}:{l['port']}") for l in served),
        "runner": code(runner["exe"]),
        "runner_files": len(runner["mapped_install_files"]),
        "runner_cpu": code(next(f for f in runner["mapped_install_files"] if "ggml-cpu" in f)),
        "api_version": d["runtime"]["api"][0]["Answered"]["version"],
        "loaded": code(env["loaded_model"]),
        "controls_table": table(["Fault", "Expected", "Result"], [
            ["One byte appended to the license blob of the loaded model", "a failing integrity finding", control(s, "blob")],
            [f"One library of {env['ollama_referenced']} swapped for the one of {env['ollama_current']}", f"{code('artifacts.release')} open instead of closed", control(s, "library")],
            ["Ollama started on <code>0.0.0.0</code>", "a public bind warning", control(s, "bind")],
        ]),
        "sigil_commit": env["sigil_source_commit"],
        "sigil_short": env["sigil_source_commit"][:7],
        "kernel": env["kernel"],
        "sha_current": code(env["archives_sha256"][env["ollama_current"]]),
        "sha_referenced": code(env["archives_sha256"][env["ollama_referenced"]]),
    }
    template = (HERE / "page.html").read_text()
    used = set(re.findall(r"{{(\w+)}}", template))
    assert used == set(values), f"page.html and page() differ: {sorted(used ^ set(values))}"
    return re.sub(r"{{(\w+)}}", lambda m: str(values[m[1]]), template)


def control(s, name):
    o = s["controls"][name]
    found = ", ".join(map(code, o["findings"])) or "no finding"
    release = f"; {code('artifacts.release')} open" if "artifacts.release" in o["open_checks"] else ""
    return f"{o['verdict']} and {o['completeness']}: {found}{release}"


def text(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def outputs():
    s = summary()
    return {HERE / "summary.json": text(s), PAGE: page(s)}


def collect(work):
    SESSIONS.mkdir(exist_ok=True)
    for path in sorted((Path(work) / "sessions").glob("*.json")):
        with open(SESSIONS / f"{path.name}.gz", "wb") as raw, gzip.GzipFile("", "wb", 9, raw, 0) as f:
            f.write(path.read_bytes())


def build():
    for path, content in outputs().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


def check():
    stale = [str(p.relative_to(REPO)) for p, content in outputs().items() if p.read_text() != content]
    if stale:
        sys.exit(f"does not match sessions/: {', '.join(stale)}")
    print("summary.json and the page match sessions/")


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["collect", work]:
            collect(work)
            build()
        case ["build"]:
            build()
        case ["check"]:
            check()
        case _:
            sys.exit(__doc__)
