#!/usr/bin/env bash
# Produces the sessions of the 2027-01 report. report.py turns them into summary.json and the pages.
#
#   WORK=/opt/sigil-audit reports/2027-01/audit.sh [fetch|pull|inspect|controls|conversation]   (default: all)
#
# Needs: Linux x86-64, root (observe mode reads another process's /proc entries), cargo, curl, jq,
# tar with zstd, about 70 GB under WORK, and access to github.com
# and registry.ollama.ai. The conversation step also needs what lab/conversation-check/README.md names.
# The script starts its own `ollama serve` and stops only that one.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
WORK=${WORK:-/opt/sigil-audit}
CURRENT=v0.40.26    # the newest release tag on the audit date
REFERENCED=v0.30.7  # the newest release whose file hashes SIGIL embeds
sigil=$repo/target/release/sigil
out=$WORK/sessions
store=$WORK/models
mkdir -p "$out" "$store"

mapfile -t models < <(sed -E 's/#.*//; s/[[:space:]]+$//' "$here/models.txt" | grep .)
loaded=${models[0]}  # models.txt lists the model to load first

server=
serve() { # model store, [address]: without an address, the server uses its own default
  env -u OLLAMA_HOST ${2:+OLLAMA_HOST=$2} OLLAMA_MODELS="$1" "$WORK/$CURRENT/bin/ollama" serve >>"$WORK/serve.log" 2>&1 &
  server=$!
  local port=${2:-:11434}
  for _ in $(seq 50); do curl -sf "http://127.0.0.1:${port##*:}/api/version" >/dev/null && return; sleep 0.2; done
  echo "ollama serve did not answer; see $WORK/serve.log" >&2; exit 1
}
stop() { [[ -z $server ]] || { kill "$server"; wait "$server" || true; server=; }; }
trap stop EXIT

fetch() {
  cargo build --release --locked -q -p sigil-cli --manifest-path "$repo/Cargo.toml"
  : >"$WORK/archives.sha256"
  for v in $CURRENT $REFERENCED; do
    url=https://github.com/ollama/ollama/releases/download/$v
    [[ -f $WORK/$v.tar.zst ]] || curl -fsSL -o "$WORK/$v.tar.zst" "$url/ollama-linux-amd64.tar.zst"
    want=$(curl -fsSL "$url/sha256sum.txt" | awk '$2 == "./ollama-linux-amd64.tar.zst" {print $1}')
    echo "$want  $v.tar.zst" | (cd "$WORK" && sha256sum -c -)
    echo "$want  $v" >>"$WORK/archives.sha256"
    [[ -d $WORK/$v ]] || { mkdir "$WORK/$v"; tar --zstd -xf "$WORK/$v.tar.zst" -C "$WORK/$v"; }
  done
}

pull() {
  serve "$store"
  printf '%s\n' "${models[@]}" |
    xargs -P 3 -I{} sh -c '"$1" pull "$2" >/dev/null 2>&1 && echo "pulled $2" || { echo "pull failed: $2" >&2; exit 255; }' _ "$WORK/$CURRENT/bin/ollama" {}
  stop
}

environment() {
  jq -n --arg commit "$(git -C "$repo" log -1 --format=%H -- crates/sigil-{cli,engine,probe} crates/sigil-model/src Cargo.lock)" \
    --arg kernel "$(uname -srm)" --arg cpu "$(sed -n 's/^model name[^:]*: //p' /proc/cpuinfo | head -1)" \
    --arg current "$CURRENT" --arg referenced "$REFERENCED" --rawfile sums "$WORK/archives.sha256" --arg loaded "$loaded" \
    '{sigil_source_commit: $commit, ollama_current: $current, ollama_referenced: $referenced, loaded_model: $loaded,
      archives_sha256: ($sums | split("\n") | map(select(. != "") | split("  ") | {(.[1]): .[0]}) | add), kernel: $kernel, cpu: $cpu}' \
    >"$here/environment.json"
}

inspect() {
  environment
  # The deployment: default settings, one model loaded, everything SIGIL can look at.
  serve "$store"
  curl -sf http://127.0.0.1:11434/api/generate -d "{\"model\":\"$loaded\",\"prompt\":\"Hello\",\"stream\":false,\"options\":{\"num_predict\":4}}" >/dev/null
  "$sigil" inspect ollama --mode observe --active api-probe --code \
    --models-dir "$store" --install-dir "$WORK/$CURRENT" --out "$out/deployment.json"
  stop
  # The same checks on the files of a release SIGIL has references for.
  "$sigil" inspect ollama --code --policy "$here/install-only.toml" \
    --models-dir "$WORK/no-store" --install-dir "$WORK/$REFERENCED" --out "$out/install-$REFERENCED.json"
}

# Known faults. Each must give the finding named next to it, or the audit's PASS means little.
controls() {
  rm -rf "$WORK/tampered" "$WORK/swapped" "$WORK/empty"
  # model.blob_digest_mismatch: one byte appended to the license blob of the loaded model.
  cp -al "$store" "$WORK/tampered"
  blob=$(python3 -I - "$out/deployment.json" "$loaded" <<'P'
import json, sys
s = json.load(open(sys.argv[1]))
m = next(m for m in s["models"] if m["name"] == sys.argv[2])
print(next(l["digest"] for l in m["layers"] if l["media_type"].endswith(".license")).replace(":", "-"))
P
)
  cp --remove-destination "$store/blobs/$blob" "$WORK/tampered/blobs/$blob"
  printf x >>"$WORK/tampered/blobs/$blob"
  "$sigil" inspect ollama --model "$loaded" --models-dir "$WORK/tampered" --out "$out/control-blob.json"
  # artifacts.release stays open: one library of the referenced release replaced by the newer one's.
  cp -al "$WORK/$REFERENCED" "$WORK/swapped"
  cp --remove-destination "$WORK/$CURRENT/lib/ollama/libggml-cpu-x64.so" "$WORK/swapped/lib/ollama/"
  "$sigil" inspect ollama --policy "$here/install-only.toml" \
    --models-dir "$WORK/no-store" --install-dir "$WORK/swapped" --out "$out/control-library.json"
  # exposure.bind_public: the server on every interface, with no models.
  mkdir "$WORK/empty"
  serve "$WORK/empty" 0.0.0.0:11435
  "$sigil" inspect ollama --mode observe --models-dir "$WORK/empty" --out "$out/control-bind.json"
  stop
}

# What the loaded model receives for the conversations in conversations/, on llama.cpp's own server.
conversation() {
  lab=$repo/lab/conversation-check
  [[ -f $lab/work/hook.so ]] || "$lab/run.sh"
  weights=$(jq -r --arg m "$loaded" '.models[] | select(.name == $m) | .layers[]
    | select(.media_type == "application/vnd.ollama.image.model") | .digest' "$out/deployment.json")
  python3 "$here/conversation.py" "$lab" "$store/blobs/${weights/:/-}" "$WORK/conversation" "$here/conversation.json"
}

for step in ${1:-fetch pull inspect controls conversation}; do "$step"; done
