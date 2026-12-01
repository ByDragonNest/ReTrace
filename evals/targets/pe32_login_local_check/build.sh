#!/usr/bin/env bash
# Build FieldDesk.exe (PE32, i686), symbols and stripped, with the pinned toolchain
# (../toolchain.sh). WRITTEN, NOT YET RUN. Run it only as toolchain.sh's header shows: in the
# image pinned by digest, repository mounted read-only, no network, BUILD_DIR=/out; then run
# check-map on the host.
# The result is analysed statically and never executed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../toolchain.sh"

build_target "$here" pe32_login_local_check FieldDesk.exe i686 \
    "-fno-stack-protector" "-lwinhttp" \
    fielddesk.c
