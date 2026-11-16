#!/usr/bin/env sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"
if [ -x ./codecure ]; then
  exec ./codecure
fi
echo "codecure 실행 파일이 없어 개발 모드로 시작합니다 (Go 1.22+ 필요)."
exec go run ./cmd/codecure

