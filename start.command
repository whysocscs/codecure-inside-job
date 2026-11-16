#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"
if [ "$(uname -m)" = "arm64" ]; then
  exec ./codecure-darwin-arm64
fi
exec ./codecure-darwin-amd64

