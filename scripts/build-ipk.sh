#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

PACKAGE_NAME=luci-capture-proxy
VERSION=${VERSION:-0.1.0}
RELEASE=${RELEASE:-1}
ARCH=x86_64
GOOS_TARGET=linux
GOARCH_TARGET=amd64
DEFAULT_GO_TAGS="plugin_tls_aia plugin_tls_emudhra plugin_protocol_ws plugin_protocol_sse"

if [ -z "${GO_TAGS+x}" ]; then
	GO_TAGS="$DEFAULT_GO_TAGS"
fi
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git -C "$ROOT_DIR" log -1 --format=%ct 2>/dev/null || date +%s)
fi

BUILD_ROOT="$ROOT_DIR/dist/ipk"
STAGE="$BUILD_ROOT/stage"
CONTROL="$BUILD_ROOT/control"
INNER="$BUILD_ROOT/inner"
IPK_PATH="$ROOT_DIR/dist/${PACKAGE_NAME}_${VERSION}-r${RELEASE}_${ARCH}.ipk"

rm -rf "$BUILD_ROOT"
mkdir -p "$STAGE/usr/bin" "$CONTROL" "$INNER"

echo "构建 ${VERSION} Linux ${GOARCH_TARGET} 二进制"
if [ -n "$GO_TAGS" ]; then
	(cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS="$GOOS_TARGET" GOARCH="$GOARCH_TARGET" \
		go build -trimpath -buildvcs=false -tags "$GO_TAGS" \
		-ldflags "-s -w -X main.version=${VERSION}" \
		-o "$STAGE/usr/bin/capture-proxy" ./cmd/capture-proxy)
else
	(cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS="$GOOS_TARGET" GOARCH="$GOARCH_TARGET" \
		go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=${VERSION}" \
		-o "$STAGE/usr/bin/capture-proxy" ./cmd/capture-proxy)
fi

cp -a "$ROOT_DIR/root/." "$STAGE/"

if [ ! -s "$STAGE/usr/bin/capture-proxy" ]; then
	echo "缺少 capture-proxy 二进制" >&2
	exit 1
fi
if [ ! -f "$STAGE/usr/libexec/rpcd/luci-capture-proxy" ]; then
	echo "缺少 rpcd 包装脚本: root/usr/libexec/rpcd/luci-capture-proxy" >&2
	exit 1
fi
if [ ! -f "$STAGE/etc/init.d/capture-proxy" ]; then
	echo "缺少 init 脚本: root/etc/init.d/capture-proxy" >&2
	exit 1
fi

INSTALLED_SIZE=$(du -sb "$STAGE" | awk '{print $1}')
DEPENDENCIES="luci-base, rpcd, kmod-nft-core, kmod-nft-nat, nftables-json, ca-bundle"
DATA_TAR="$BUILD_ROOT/data.tar"
CONTROL_TAR="$BUILD_ROOT/control.tar"

cat > "$CONTROL/control" <<EOF
Package: ${PACKAGE_NAME}
Version: ${VERSION}-r${RELEASE}
Depends: ${DEPENDENCIES}
Source: ${PACKAGE_NAME}
SourceName: ${PACKAGE_NAME}
Section: luci
SourceDateEpoch: ${SOURCE_DATE_EPOCH}
Maintainer: mzzsfy
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
License: Proprietary
URL: https://github.com/mzzsfy/luci-capture-proxy
Description: Transparent HTTP/TLS capture proxy with fake-IP DNS, per-device MITM, upstream routing and Go build-tag TLS repair plugins.
EOF
cp "$ROOT_DIR/packaging/postinst" "$CONTROL/postinst"
cp "$ROOT_DIR/packaging/prerm" "$CONTROL/prerm"

if find "$STAGE" ! -type d ! -type f | grep -q .; then
	echo "安装树包含不支持的符号链接或特殊文件" >&2
	exit 1
fi

# tar 显式写入权限，避免宿主文件系统忽略 chmod。
(cd "$STAGE" && find . -type d -print0 | sort -z) | tar -C "$STAGE" \
	--null --no-recursion --owner=0 --group=0 --numeric-owner \
	--mtime="@${SOURCE_DATE_EPOCH}" --mode='u=rwx,go=rx' -T - -cf "$DATA_TAR"
(cd "$STAGE" && find . -type f \
	! -path './usr/bin/capture-proxy' \
	! -path './usr/libexec/rpcd/luci-capture-proxy' \
	! -path './etc/init.d/capture-proxy' -print0 | sort -z) | \
	tar -C "$STAGE" --null --no-recursion --owner=0 --group=0 --numeric-owner \
		--mtime="@${SOURCE_DATE_EPOCH}" --mode='u=rw,go=r' -T - -rf "$DATA_TAR"
(cd "$STAGE" && printf '%s\0' ./usr/bin/capture-proxy \
	./usr/libexec/rpcd/luci-capture-proxy ./etc/init.d/capture-proxy) | \
	tar -C "$STAGE" --null --no-recursion --owner=0 --group=0 --numeric-owner \
		--mtime="@${SOURCE_DATE_EPOCH}" --mode='u=rwx,go=rx' -T - -rf "$DATA_TAR"
gzip -n -c "$DATA_TAR" > "$INNER/data.tar.gz"

tar -C "$CONTROL" --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" \
	--mode='u=rw,go=r' -cf "$CONTROL_TAR" ./control
tar -C "$CONTROL" --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" \
	--mode='u=rwx,go=rx' -rf "$CONTROL_TAR" ./postinst ./prerm
gzip -n -c "$CONTROL_TAR" > "$INNER/control.tar.gz"
printf '2.0\n' > "$INNER/debian-binary"

mkdir -p "$(dirname "$IPK_PATH")"
(cd "$INNER" && tar --sort=name --owner=0 --group=0 --numeric-owner \
	--mtime="@${SOURCE_DATE_EPOCH}" --mode='u=rw,go=r' \
	-cf - ./debian-binary ./data.tar.gz ./control.tar.gz) \
	| gzip -n > "$IPK_PATH"

# 防止宿主 chmod 失效时把安装权限错误带入交付包。
DATA_LIST=$(tar -xOzf "$IPK_PATH" ./data.tar.gz | tar -tzvf -)
CONTROL_LIST=$(tar -xOzf "$IPK_PATH" ./control.tar.gz | tar -tzvf -)
assert_mode() {
	local list=$1
	local path=$2
	local expected=$3
	local actual
	actual=$(printf '%s\n' "$list" | awk -v p="$path" '$NF == p {print $1; exit}')
	if [ "$actual" != "$expected" ]; then
		echo "IPK 权限错误: $path 期望 $expected，实际 ${actual:-缺失}" >&2
		exit 1
	fi
}
assert_mode "$DATA_LIST" ./usr/bin/capture-proxy -rwxr-xr-x
assert_mode "$DATA_LIST" ./usr/libexec/rpcd/luci-capture-proxy -rwxr-xr-x
assert_mode "$DATA_LIST" ./etc/init.d/capture-proxy -rwxr-xr-x
assert_mode "$DATA_LIST" ./www/luci-static/resources/view/capture-proxy/basic.js -rw-r--r--
assert_mode "$CONTROL_LIST" ./control -rw-r--r--
assert_mode "$CONTROL_LIST" ./postinst -rwxr-xr-x
assert_mode "$CONTROL_LIST" ./prerm -rwxr-xr-x

IPK_NAME=${IPK_PATH##*/}
if command -v sha256sum >/dev/null 2>&1; then
	(cd "$ROOT_DIR/dist" && sha256sum "$IPK_NAME" > "$IPK_NAME.sha256")
else
	(cd "$ROOT_DIR/dist" && shasum -a 256 "$IPK_NAME" > "$IPK_NAME.sha256")
fi

echo "生成：$IPK_PATH"
echo "SHA256：$(cut -d' ' -f1 "$IPK_PATH.sha256")"
