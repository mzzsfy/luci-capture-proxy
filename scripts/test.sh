#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEFAULT_GO_TAGS="plugin_tls_aia plugin_tls_emudhra plugin_protocol_ws plugin_protocol_sse"
# 测试会在本机回环地址绑定大量设备端口；串行执行包，避免并发包占用临时端口导致误失败。
GO_TEST_PACKAGE_PARALLELISM=1

if [ -z "${GO_TAGS+x}" ]; then
	GO_TAGS="$DEFAULT_GO_TAGS"
fi

cd "$ROOT_DIR"
if [ -n "$GO_TAGS" ]; then
	go test -p "$GO_TEST_PACKAGE_PARALLELISM" -count=1 -tags "$GO_TAGS" ./...
	go vet -tags "$GO_TAGS" ./...
else
	go test -p "$GO_TEST_PACKAGE_PARALLELISM" -count=1 ./...
	go vet ./...
fi
node scripts/test-ui.mjs
