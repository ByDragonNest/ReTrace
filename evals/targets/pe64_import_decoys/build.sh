#!/usr/bin/env bash
# Build Tipcard.exe (PE32+, x86_64), symbols and stripped, with the pinned toolchain
# (../toolchain.sh). WRITTEN, NOT YET RUN. Run it only as toolchain.sh's header shows: in the
# image pinned by digest, repository mounted read-only, no network, BUILD_DIR=/out; then run
# check-map on the host.
# The result is analysed statically and never executed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../toolchain.sh"

build_target "$here" pe64_import_decoys Tipcard.exe x86_64 \
    "-fno-stack-protector" "" \
    tipcard.c
