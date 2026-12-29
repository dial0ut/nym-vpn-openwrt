#!/bin/bash
# Build IPK package for OpenWrt.
#
# Usage: build-ipk.sh <version> <openwrt_arch> <binary_dir> [luci_dir] [output_dir]

set -euo pipefail

if [ $# -lt 3 ]; then
    echo "Usage: $0 <version> <openwrt_arch> <binary_dir> [luci_dir] [output_dir]"
    echo ""
    echo "Arguments:"
    echo "  version      - Package version (e.g., '1.30.0')"
    echo "  openwrt_arch - OpenWrt architecture (e.g., 'aarch64_generic')"
    echo "  binary_dir   - Directory containing nym-vpnd and nym-vpnc binaries"
    echo "  luci_dir     - Path to the LuCI app source (default: luci-app-nym-vpn/ in this repo)"
    echo "  output_dir   - Output directory for IPK (default: current directory)"
    exit 1
fi

VERSION="$1"
OPENWRT_ARCH="$2"
BINARY_DIR="$3"
LUCI_DIR="${4:-}"
OUTPUT_DIR="${5:-.}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LUCI_DIR="${LUCI_DIR:-$REPO_ROOT/luci-app-nym-vpn}"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
# shellcheck source=../pkg-depends.sh
source "$REPO_ROOT/scripts/pkg-depends.sh"
# shellcheck source=../pkg-version.sh
source "$REPO_ROOT/scripts/pkg-version.sh"

echo "=== Validating inputs ==="

PKG_DEPENDS=$(nym_pkg_depends "$OPENWRT_ARCH" opkg)
PKG_VERSION=$(nym_pkg_version "$VERSION" opkg)

if [ ! -f "$BINARY_DIR/nym-vpnd" ]; then
    echo "Error: nym-vpnd not found in $BINARY_DIR"
    exit 1
fi

if [ ! -f "$BINARY_DIR/nym-vpnc" ]; then
    echo "Error: nym-vpnc not found in $BINARY_DIR"
    exit 1
fi

nym_pkg_check_elf_class "$OPENWRT_ARCH" "$BINARY_DIR/nym-vpnd"
nym_pkg_check_elf_class "$OPENWRT_ARCH" "$BINARY_DIR/nym-vpnc"

if [ ! -d "$LUCI_DIR/htdocs" ]; then
    echo "Error: LuCI directory invalid (missing htdocs/): $LUCI_DIR"
    exit 1
fi

if [ ! -f "$LUCI_DIR/root/etc/init.d/nym-vpnd" ]; then
    echo "Error: Init script not found in LuCI repo: $LUCI_DIR/root/etc/init.d/nym-vpnd"
    exit 1
fi

if [ ! -f "$SCRIPT_DIR/control.template" ]; then
    echo "Error: control.template not found in $SCRIPT_DIR"
    exit 1
fi

echo "Version:      $VERSION"
echo "Architecture: $OPENWRT_ARCH"
echo "Binaries:     $BINARY_DIR"
echo "LuCI:         $LUCI_DIR"
echo "Output:       $OUTPUT_DIR"

BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

mkdir -p "$BUILD_DIR"/{control,data}

echo "=== Adding binaries ==="
mkdir -p "$BUILD_DIR/data/usr/sbin" "$BUILD_DIR/data/usr/bin"
cp "$BINARY_DIR/nym-vpnd" "$BUILD_DIR/data/usr/sbin/"
cp "$BINARY_DIR/nym-vpnc" "$BUILD_DIR/data/usr/bin/"
chmod 755 "$BUILD_DIR/data/usr/sbin/nym-vpnd" "$BUILD_DIR/data/usr/bin/nym-vpnc"

echo "=== Adding LuCI frontend ==="

mkdir -p "$BUILD_DIR/data/www/luci-static/resources/view/nym-vpn"
cp "$LUCI_DIR/htdocs/luci-static/resources/view/nym-vpn/"*.js \
   "$BUILD_DIR/data/www/luci-static/resources/view/nym-vpn/"

# Module tree (api, store, components/, flows/, cards/, theme, ...) — the
# view requires these by dotted name, so the directory layout must survive.
mkdir -p "$BUILD_DIR/data/www/luci-static/resources/nym-vpn"
cp -R "$LUCI_DIR/htdocs/luci-static/resources/nym-vpn/." \
   "$BUILD_DIR/data/www/luci-static/resources/nym-vpn/"

echo "=== Adding RPC backend ==="
mkdir -p "$BUILD_DIR/data/usr/libexec/rpcd"
cp "$LUCI_DIR/root/usr/libexec/rpcd/nym-vpn" "$BUILD_DIR/data/usr/libexec/rpcd/"
chmod 755 "$BUILD_DIR/data/usr/libexec/rpcd/nym-vpn"

echo "=== Adding menu and ACL config ==="
mkdir -p "$BUILD_DIR/data/usr/share/luci/menu.d"
mkdir -p "$BUILD_DIR/data/usr/share/rpcd/acl.d"
cp "$LUCI_DIR/root/usr/share/luci/menu.d/luci-app-nym-vpn.json" \
   "$BUILD_DIR/data/usr/share/luci/menu.d/"
cp "$LUCI_DIR/root/usr/share/rpcd/acl.d/luci-app-nym-vpn.json" \
   "$BUILD_DIR/data/usr/share/rpcd/acl.d/"

echo "=== Adding init scripts ==="
mkdir -p "$BUILD_DIR/data/etc/init.d"
cp "$LUCI_DIR/root/etc/init.d/nym-vpnd" "$BUILD_DIR/data/etc/init.d/"
chmod 755 "$BUILD_DIR/data/etc/init.d/nym-vpnd"

echo "=== Adding config and UCI defaults ==="
mkdir -p "$BUILD_DIR/data/etc/config"
mkdir -p "$BUILD_DIR/data/etc/uci-defaults"
mkdir -p "$BUILD_DIR/data/etc/nym/data"

cp "$SCRIPT_DIR/nym-vpn.conf" "$BUILD_DIR/data/etc/config/nym-vpn"

if [ -f "$LUCI_DIR/root/etc/uci-defaults/luci-app-nym-vpn" ]; then
    cp "$LUCI_DIR/root/etc/uci-defaults/luci-app-nym-vpn" "$BUILD_DIR/data/etc/uci-defaults/"
    chmod 755 "$BUILD_DIR/data/etc/uci-defaults/luci-app-nym-vpn"
fi

echo "=== Adding sysupgrade keep list ==="
mkdir -p "$BUILD_DIR/data/lib/upgrade/keep.d"
cp "$SCRIPT_DIR/sysupgrade-keep" "$BUILD_DIR/data/lib/upgrade/keep.d/nym-vpn"

echo "=== Adding firewall scripts ==="
mkdir -p "$BUILD_DIR/data/usr/share/nym-vpn"

FW_SCRIPTS_DIR="$REPO_ROOT/nym-vpn-core/crates/nym-firewall/scripts"
# Every helper is mandatory: the includes, init script and prerm source the
# guard and the generated rule sets (fw-rules.sh comes from nym-firewall
# build.rs) and refuse to run without them. The includes are executed by
# fw3/fw4; the other two are only sourced.
for f in fw3-include.sh fw4-include.sh fw-boot-guard.sh fw-rules.sh; do
    if [ ! -f "$FW_SCRIPTS_DIR/$f" ]; then
        echo "Error: $FW_SCRIPTS_DIR/$f missing (run: cargo build -p nym-firewall)" >&2
        exit 1
    fi
    cp "$FW_SCRIPTS_DIR/$f" "$BUILD_DIR/data/usr/share/nym-vpn/"
    case "$f" in
        fw?-include.sh) chmod 755 "$BUILD_DIR/data/usr/share/nym-vpn/$f" ;;
        *) chmod 644 "$BUILD_DIR/data/usr/share/nym-vpn/$f" ;;
    esac
done

echo "=== Adding feed signing key ==="
FEED_KEY="$REPO_ROOT/scripts/feed/dial0ut.pub"
if [ -f "$FEED_KEY" ]; then
    # opkg looks the key up by fingerprint: usign pubkey line 2, base64
    # decoded, bytes 2-9 as hex.
    FINGERPRINT=$(awk 'NR==2' "$FEED_KEY" | base64 -d | od -A n -t x1 -N 10 | tr -d ' ' | cut -c5-20)
    mkdir -p "$BUILD_DIR/data/etc/opkg/keys"
    cp "$FEED_KEY" "$BUILD_DIR/data/etc/opkg/keys/$FINGERPRINT"
    mkdir -p "$BUILD_DIR/data/etc/apk/keys"
    cp "$FEED_KEY" "$BUILD_DIR/data/etc/apk/keys/dial0ut.pub"
fi

echo "=== Generating control file ==="
INSTALLED_SIZE=$(du -sk "$BUILD_DIR/data" | cut -f1)

sed -e "s/{{VERSION}}/$PKG_VERSION/" \
    -e "s/{{ARCH}}/$OPENWRT_ARCH/" \
    -e "s/{{SIZE}}/$INSTALLED_SIZE/" \
    -e "s/{{DEPENDS}}/$PKG_DEPENDS/" \
    "$SCRIPT_DIR/control.template" > "$BUILD_DIR/control/control"

if ! grep -q "^Package:" "$BUILD_DIR/control/control"; then
    echo "Error: Generated control file is invalid (missing Package field)"
    cat "$BUILD_DIR/control/control"
    exit 1
fi
if ! grep -q "^Depends: ." "$BUILD_DIR/control/control" \
    || grep -q "{{" "$BUILD_DIR/control/control"; then
    echo "Error: Generated control file is invalid (empty Depends or an unfilled {{placeholder}})"
    cat "$BUILD_DIR/control/control"
    exit 1
fi

echo "Control file:"
cat "$BUILD_DIR/control/control"

if [ -f "$SCRIPT_DIR/conffiles" ]; then
    cp "$SCRIPT_DIR/conffiles" "$BUILD_DIR/control/"
fi

echo "=== Adding install scripts ==="
cp "$SCRIPT_DIR/postinst" "$BUILD_DIR/control/"
cp "$SCRIPT_DIR/preinst" "$BUILD_DIR/control/"
cp "$SCRIPT_DIR/prerm" "$BUILD_DIR/control/"
chmod 755 "$BUILD_DIR/control/postinst" "$BUILD_DIR/control/prerm" "$BUILD_DIR/control/preinst"

echo "=== Normalising ownership and modes ==="
# Everything the package installs belongs to root and must not be
# group-writable. Files copied with cp -R keep the build user's umask, and tar
# records the build user's uid/gid unless told otherwise, so a package built by
# an ordinary user installs files that user can rewrite - including the daemon
# binary, the init script and the rpcd ACL.
normalise_tree() {
    find "$@" -type d -exec chmod 755 {} +
    find "$@" -type f -perm -u+x -exec chmod 755 {} +
    find "$@" -type f ! -perm -u+x -exec chmod 644 {} +
}
normalise_tree "$BUILD_DIR/data" "$BUILD_DIR/control"
chmod 755 "$BUILD_DIR/control/postinst" "$BUILD_DIR/control/prerm" "$BUILD_DIR/control/preinst"
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    TAR_AS_ROOT=(--owner=0 --group=0 --numeric-owner)
else
    TAR_AS_ROOT=(--uid 0 --gid 0 --uname root --gname root --numeric-owner)
fi

# NYM_PKG_STAGE_DIR: hand the staged tree over and build nothing
# (scripts/ci/check-pkg-payload.sh compares it with the apk's).
if [ -n "${NYM_PKG_STAGE_DIR:-}" ]; then
    mkdir -p "$NYM_PKG_STAGE_DIR"
    if [ -n "$(ls -A "$NYM_PKG_STAGE_DIR")" ]; then
        echo "Error: NYM_PKG_STAGE_DIR=$NYM_PKG_STAGE_DIR is not empty" >&2
        exit 1
    fi
    cp -a "$BUILD_DIR/data" "$BUILD_DIR/control" "$NYM_PKG_STAGE_DIR/"
    echo "=== Staged into $NYM_PKG_STAGE_DIR (no package built) ==="
    exit 0
fi

echo "=== Building IPK ==="
(cd "$BUILD_DIR/control" && tar "${TAR_AS_ROOT[@]}" -czf ../control.tar.gz .)
(cd "$BUILD_DIR/data" && tar "${TAR_AS_ROOT[@]}" -czf ../data.tar.gz .)
echo "2.0" > "$BUILD_DIR/debian-binary"

OUTPUT_FILE="$OUTPUT_DIR/nym-vpn_${VERSION}_${OPENWRT_ARCH}.ipk"
(cd "$BUILD_DIR" && tar "${TAR_AS_ROOT[@]}" -czf "$OUTPUT_FILE" ./debian-binary ./control.tar.gz ./data.tar.gz)

echo ""
echo "=== Build complete ==="
ls -lh "$OUTPUT_FILE"
echo ""
echo "To inspect contents:"
echo "  tar -tzf $OUTPUT_FILE"
echo "  tar -xzf $OUTPUT_FILE && tar -tzf data.tar.gz"
