#!/bin/bash
# The version a package carries. Sourced by scripts/ipk/build-ipk.sh,
# scripts/apk/build-apk.sh and scripts/feed/generate-feed.sh.
#
#   nym_pkg_version 1.37.0     opkg   -> 1.37.0
#   nym_pkg_version 1.37.0     apk    -> 1.37.0-r0
#   nym_pkg_version 1.37.0-rc1 opkg   -> 1.37.0~rc1
#   nym_pkg_version 1.37.0-rc1 apk    -> 1.37.0_rc1-r0
#
# A release candidate is tagged and built as 1.37.0-rc1, the form Cargo takes.
# apk rejects that, and opkg ranks it above 1.37.0, so its testers would never
# be offered the final release. File names keep the tag's form.
nym_pkg_version() {
    local version="$1" format="$2"
    case "$format" in
        opkg) echo "${version/-rc/$'~'rc}" ;;
        apk)  echo "${version/-rc/_rc}-r0" ;;
        *)    echo "Error: unknown package format '$format'" >&2; return 1 ;;
    esac
}
