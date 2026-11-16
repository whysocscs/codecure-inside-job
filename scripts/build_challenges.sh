#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

mkdir -p internal/game/artifacts
gcc -O0 -g -fno-stack-protector -fno-omit-frame-pointer -no-pie -Wl,-z,noexecstack \
  -o internal/game/artifacts/codecure_diag_linux challenges/pwnable/codecure_diag.c

if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  x86_64-w64-mingw32-gcc -O0 -g -fno-stack-protector -fno-omit-frame-pointer \
    -Wl,--disable-dynamicbase -Wl,--nxcompat \
    -o internal/game/artifacts/codecure_diag_windows.exe challenges/pwnable/codecure_diag.c -lws2_32
else
  echo "x86_64-w64-mingw32-gcc is required to rebuild the Windows BOF artifact" >&2
  exit 1
fi

if command -v afl-gcc >/dev/null 2>&1; then
  afl-gcc -O0 -g -static -fno-omit-frame-pointer \
    -o internal/game/artifacts/device_parser_afl challenges/fuzzing/device_parser.c
else
  echo "afl-gcc from AFL++ is required to rebuild the fuzzing artifact" >&2
  exit 1
fi

