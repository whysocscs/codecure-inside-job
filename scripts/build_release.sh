#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

go test ./...
mkdir -p build
go build -trimpath -ldflags='-s -w' -o build/codecure-linux-amd64 ./cmd/codecure
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o build/codecure.exe ./cmd/codecure
GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o build/codecure-darwin-amd64 ./cmd/codecure
GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o build/codecure-darwin-arm64 ./cmd/codecure
go run ./scripts/package

echo "Release packages are ready in $ROOT/dist"

