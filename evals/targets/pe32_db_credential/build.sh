#!/usr/bin/env bash
# Build StockLedger.exe (PE32, i686), symbols and stripped, with the pinned toolchain
# (../toolchain.sh). WRITTEN, NOT YET RUN. Run it only as toolchain.sh's header shows: in the
# image pinned by digest, repository mounted read-only, no network, BUILD_DIR=/out; then run
# check-map on the host.
# oci.dll is not redistributable and not needed: llvm-dlltool makes an import library from
# src/oci.def, so the binary imports the OCI entry points without any Oracle file. The result is
# analysed statically and never executed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../toolchain.sh"

require_toolchain i686
require_build_dir
lib="${BUILD_DIR}/.lib/pe32_db_credential"
mkdir -p "$lib"
llvm-dlltool -m i386 -d "$here/src/oci.def" -l "$lib/liboci.a"

build_target "$here" pe32_db_credential StockLedger.exe i686 \
    "-fno-stack-protector" "-L$lib -loci" \
    stockledger.c
