#!/bin/bash
# Fetches and builds the pinned llama.cpp on the first run, then runs the known cases.
set -euo pipefail
cd "$(dirname "$0")"

SRC=work/llama.cpp

for tool in git cmake g++ python3; do
    command -v "$tool" > /dev/null || { echo "missing: $tool" >&2; exit 1; }
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or later is needed" >&2; exit 1; }
python3 -c 'import numpy, yaml' || { echo "missing Python packages: numpy, pyyaml" >&2; exit 1; }

REV=$(python3 -c 'import recording; print(recording.LLAMA_CPP)')
mkdir -p work
if [ ! -x $SRC/build/bin/llama-server ] || [ "$(git -C $SRC rev-parse HEAD)" != "$REV" ]; then
    echo "building llama.cpp (a few minutes, log in $PWD/work/build.log)"
    rm -rf $SRC
    git init -q $SRC
    git -C $SRC fetch -q --depth 1 https://github.com/ggml-org/llama.cpp "$REV"
    git -C $SRC checkout -q "$REV"
    cmake -S $SRC -B $SRC/build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
        -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_UI=OFF -DLLAMA_CURL=OFF > work/build.log 2>&1
    cmake --build $SRC/build --target llama-server -j"$(nproc)" >> work/build.log 2>&1
fi

INCLUDE="-I$SRC/include -I$SRC/src -I$SRC/ggml/include -I$SRC/vendor"
g++ -std=c++17 -shared -fPIC $INCLUDE hook.cpp -o work/hook.so -ldl
g++ -std=c++17 $INCLUDE tokenize.cpp -o work/tokenize -L$SRC/build/bin -lllama -lggml -lggml-base \
    -Wl,-rpath,"$PWD/$SRC/build/bin"
python3 demo.py $SRC work
