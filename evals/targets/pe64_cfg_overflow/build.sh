#!/usr/bin/env bash
# Build QuillAgent.exe (PE32+, x86_64), symbols and stripped, with the pinned toolchain
# (../toolchain.sh). WRITTEN, NOT YET RUN: see toolchain.sh. Usage, inside the pinned image:
#   BUILD_DIR=/out evals/targets/pe64_cfg_overflow/build.sh
# -fno-stack-protector is part of the ground truth: no stack cookie guards the 64-byte buffer
# (truth.yaml, K1). The result is analysed statically and never executed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../toolchain.sh"

build_target "$here" pe64_cfg_overflow QuillAgent.exe x86_64 \
    "-fno-stack-protector" "-ladvapi32" \
    quillagent.c
