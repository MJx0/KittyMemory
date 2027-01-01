#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
OUT="${OUT:-$(mktemp -d)}"
CXX="${CXX:-g++}"
$CXX -shared -nostdlib -Wl,--build-id=sha1 target.S -o "$OUT/libtarget.so"
$CXX -std=c++17 -O2 -w -include stub/prelude.h -D__ANDROID__ -DkNO_KEYSTONE -Istub -I../KittyMemory \
  test.cpp ../KittyMemory/*.cpp -o "$OUT/hooktest" -ldl -pthread
${RUNNER:-} "$OUT/hooktest" "$OUT/libtarget.so"
