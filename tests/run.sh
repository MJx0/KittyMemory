#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
OUT="${OUT:-$(mktemp -d)}"
CXX="${CXX:-g++}"
$CXX -shared -nostdlib -Wl,--build-id=sha1 target.S -o "$OUT/libtarget.so"
cmake -S ../KittyMemory/Deps/Dobby -B "$OUT/dobby" -DCMAKE_BUILD_TYPE=Release ${CMAKE_ARGS:-} > "$OUT/dobby.log"
cmake --build "$OUT/dobby" -j >> "$OUT/dobby.log" 2>&1 || { tail -40 "$OUT/dobby.log"; exit 1; }
$CXX -std=c++17 -O2 -w -include stub/prelude.h -D__ANDROID__ -DkNO_KEYSTONE -Istub -I../KittyMemory \
  test.cpp ../KittyMemory/*.cpp "$OUT/dobby/libdobby.a" -o "$OUT/hooktest" -ldl -pthread
${RUNNER:-} "$OUT/hooktest" "$OUT/libtarget.so"
