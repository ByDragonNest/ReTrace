#!/usr/bin/env bash
# Build Logship.exe (PE32+, x86_64), symbols and stripped, with the pinned toolchain
# (../toolchain.sh). WRITTEN, NOT YET RUN: see toolchain.sh. Usage, inside the pinned image:
#   BUILD_DIR=/out evals/targets/pe64_benign_sinks/build.sh
# The result is analysed statically and never executed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../toolchain.sh"

build_target "$here" pe64_benign_sinks Logship.exe x86_64 \
    "-fno-stack-protector" "" \
    logship.c
