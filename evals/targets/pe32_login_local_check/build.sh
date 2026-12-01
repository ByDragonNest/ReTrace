#!/usr/bin/env bash
# Build FieldDesk.exe (PE32, i686), symbols and stripped, with the pinned toolchain
# (../toolchain.sh). WRITTEN, NOT YET RUN: see toolchain.sh. Usage, inside the pinned image:
#   BUILD_DIR=/out evals/targets/pe32_login_local_check/build.sh
# The result is analysed statically and never executed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../toolchain.sh"

build_target "$here" pe32_login_local_check FieldDesk.exe i686 \
    "-fno-stack-protector" "-lwinhttp" \
    fielddesk.c
