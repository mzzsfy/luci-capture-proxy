#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"

PACKAGE_NAME=luci-capture-proxy
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

fail() {
	echo "IPK 验证失败: $*" >&2
	exit 1
}

set -- dist/${PACKAGE_NAME}_*_x86_64.ipk
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
	fail "需要且只能有一个 dist/${PACKAGE_NAME}_*_x86_64.ipk 产物"
fi
IPK_PATH=$1
IPK_DIR=${IPK_PATH%/*}
IPK_NAME=${IPK_PATH##*/}

[ -f "$IPK_PATH.sha256" ] || fail "缺少校验文件 $IPK_PATH.sha256"
(cd "$IPK_DIR" && sha256sum -c "$IPK_NAME.sha256") >/dev/null

outer_files=$(tar -tzf "$IPK_PATH" | sort)
expected_outer=$(printf '%s\n' ./debian-binary ./data.tar.gz ./control.tar.gz | sort)
[ "$outer_files" = "$expected_outer" ] || fail "IPK 外层文件列表异常: $outer_files"
[ "$(tar -xOzf "$IPK_PATH" ./debian-binary)" = "2.0" ] || fail "debian-binary 版本不是 2.0"

mkdir -p "$WORK/control" "$WORK/root"
tar -xOzf "$IPK_PATH" ./control.tar.gz > "$WORK/control.tar.gz"
tar -xOzf "$IPK_PATH" ./data.tar.gz > "$WORK/data.tar.gz"
tar -xzf "$WORK/control.tar.gz" -C "$WORK/control"
tar -xzf "$WORK/data.tar.gz" -C "$WORK/root"

CONTROL=$(cat "$WORK/control/control")
DATA_LIST=$(tar -tzvf "$WORK/data.tar.gz")
CONTROL_LIST=$(tar -tzvf "$WORK/control.tar.gz")

assert_mode() {
	list=$1
	path=$2
	expected=$3
	actual=$(printf '%s\n' "$list" | awk -v p="$path" '$NF == p {print $1; exit}')
	[ "$actual" = "$expected" ] || fail "$path 权限为 ${actual:-缺失}，期望 $expected"
}

for list in "$DATA_LIST" "$CONTROL_LIST"; do
	printf '%s\n' "$list" | awk '$1 !~ /^[-d]/ { exit 1 }' ||
		fail "归档包含符号链接或特殊文件"
done

assert_mode "$DATA_LIST" ./usr/bin/capture-proxy -rwxr-xr-x
assert_mode "$DATA_LIST" ./usr/libexec/rpcd/luci-capture-proxy -rwxr-xr-x
assert_mode "$DATA_LIST" ./etc/init.d/capture-proxy -rwxr-xr-x
assert_mode "$DATA_LIST" ./www/luci-static/resources/view/capture-proxy/basic.js -rw-r--r--
assert_mode "$CONTROL_LIST" ./control -rw-r--r--
assert_mode "$CONTROL_LIST" ./postinst -rwxr-xr-x
assert_mode "$CONTROL_LIST" ./prerm -rwxr-xr-x

for field in "Package: ${PACKAGE_NAME}" "Architecture: x86_64" "Section: luci"; do
	printf '%s\n' "$CONTROL" | grep -qxF "$field" || fail "control 缺少字段: $field"
done

VERSION_FIELD=$(printf '%s\n' "$CONTROL" | sed -n 's/^Version: //p')
case "$VERSION_FIELD" in
	*-r[0-9]*) ;;
	*) fail "control Version 格式异常: ${VERSION_FIELD:-缺失}" ;;
esac

DEPENDS=$(printf '%s\n' "$CONTROL" | sed -n 's/^Depends: //p')
for dep in luci-base rpcd kmod-nft-core kmod-nft-nat nftables-json ca-bundle; do
	printf '%s\n' "$DEPENDS" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -qxF "$dep" ||
		fail "control Depends 缺少 $dep"
done

BIN="$WORK/root/usr/bin/capture-proxy"
chmod +x "$BIN"
FILE_INFO=$(file -b "$BIN")
case "$FILE_INFO" in
	*ELF*64-bit*x86-64*statically\ linked*) ;;
	*) fail "二进制不是静态 x86-64 ELF: $FILE_INFO" ;;
esac

PACKAGE_VERSION=$(printf '%s\n' "$VERSION_FIELD" | sed 's/-r[0-9][0-9]*$//')
BUILT_VERSION=$("$BIN" version)
[ "$BUILT_VERSION" = "$PACKAGE_VERSION" ] ||
	fail "二进制版本 $BUILT_VERSION 与包版本 $PACKAGE_VERSION 不一致"

for marker in preview_request_rules cp-rewrite-preview-summary 请求修改规则 请求修改差异; do
	grep -aqF "$marker" "$BIN" || fail "二进制缺少嵌入资源标记: $marker"
done

[ -s "$WORK/root/www/luci-static/resources/view/capture-proxy/basic.js" ] ||
	fail "缺少 LuCI basic.js"
sh -n "$WORK/root/usr/libexec/rpcd/luci-capture-proxy"
sh -n "$WORK/root/etc/init.d/capture-proxy"
sh -n "$WORK/control/postinst"
sh -n "$WORK/control/prerm"

echo "IPK 验证通过：$IPK_PATH"
