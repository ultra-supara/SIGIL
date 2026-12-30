#!/bin/bash
# Fetches and builds the pinned llama.cpp on the first run, then runs the comparison.
set -euo pipefail
cd "$(dirname "$0")"

REV=cf8334daa97a30a5ec5bae9c16469afbf5999e58

for tool in git cmake g++ strace python3; do
    command -v "$tool" > /dev/null || { echo "missing: $tool" >&2; exit 1; }
done
python3 -c 'import numpy, yaml' || { echo "missing Python packages: numpy, pyyaml" >&2; exit 1; }

if [ ! -x llama.cpp/build/bin/llama-server ]; then
    echo "building llama.cpp (a few minutes, log in build.log)"
    git init -q llama.cpp
    git -C llama.cpp fetch -q --depth 1 https://github.com/ggml-org/llama.cpp "$REV"
    git -C llama.cpp checkout -q "$REV"
    cmake -S llama.cpp -B llama.cpp/build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
        -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_UI=OFF -DLLAMA_CURL=OFF > build.log 2>&1
    cmake --build llama.cpp/build --target llama-server -j"$(nproc)" >> build.log 2>&1
fi

g++ -std=c++17 -shared -fPIC -Illama.cpp/include -Illama.cpp/src -Illama.cpp/ggml/include hook.cpp -o hook.so -ldl
[ bad.gguf -nt make_models.py ] || python3 make_models.py
python3 demo.py
