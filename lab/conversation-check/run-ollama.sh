#!/bin/bash
# Builds the hook for the supported Ollama release, then runs the known cases through it.
# Usage: run-ollama.sh OLLAMA_DIR   (the unpacked Linux x86-64 release, with bin/ and lib/)
set -euo pipefail
OLLAMA=$(realpath "${1:?usage: run-ollama.sh OLLAMA_DIR}")
cd "$(dirname "$0")"

SRC=work/llama.cpp-ollama

for tool in git g++ python3; do
    command -v "$tool" > /dev/null || { echo "missing: $tool" >&2; exit 1; }
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or later is needed" >&2; exit 1; }
python3 -c 'import numpy, yaml' || { echo "missing Python packages: numpy, pyyaml" >&2; exit 1; }
python3 -c 'import sys, record_ollama; record_ollama.verify(sys.argv[1])' "$OLLAMA"

# Only headers, the test vocabulary, and the official templates are used from it. Nothing is built.
REV=$(python3 -c 'import recording; print(recording.OLLAMA_LLAMA_CPP)')
mkdir -p work
if [ ! -d $SRC ] || [ "$(git -C $SRC rev-parse HEAD)" != "$REV" ]; then
    rm -rf $SRC
    git init -q $SRC
    git -C $SRC fetch -q --depth 1 https://github.com/ggml-org/llama.cpp "$REV"
    git -C $SRC checkout -q "$REV"
fi

INCLUDE="-I$SRC/include -I$SRC/src -I$SRC/ggml/include -I$SRC/vendor"
LIB=$OLLAMA/lib/ollama
g++ -std=c++17 -shared -fPIC $INCLUDE hook.cpp -o work/hook-ollama.so -ldl
g++ -std=c++17 $INCLUDE tokenize.cpp -o work/tokenize-ollama "$LIB/libllama.so" "$LIB/libggml.so" "$LIB/libggml-base.so" \
    -Wl,-rpath,"$LIB"
python3 demo_ollama.py "$OLLAMA" $SRC work
