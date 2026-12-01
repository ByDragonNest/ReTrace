#!/usr/bin/env bash
# Build ScanBridge.exe (PE32, i686), symbols and stripped, with the pinned toolchain
# (../toolchain.sh). WRITTEN, NOT YET RUN. Run it only as toolchain.sh's header shows: in the
# image pinned by digest, repository mounted read-only, no network, BUILD_DIR=/out; then run
# check-map on the host.
# The result is analysed statically and never executed. No twbridge32.dll exists: the program
# only names it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../toolchain.sh"

build_target "$here" pe32_dll_search_path ScanBridge.exe i686 \
    "-fno-stack-protector" "" \
    scanbridge.c
