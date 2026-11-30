#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o internal/clientassets/bundle/profile.wasm ./cmd/client-profile
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" internal/clientassets/bundle/wasm_exec.js
