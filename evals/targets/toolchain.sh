# Pinned toolchain for the vulnerable-program corpus (evals/targets). Sourced by each build.sh.
#
# WRITTEN, NOT YET RUN: the reference machine has Apple clang only (no mingw-w64 sysroot, no lld
# for COFF, no Ghidra, no container runtime). Nothing in CI or in the test suite runs this file;
# the tapes are replayed without any toolchain.
#
# What it pins and why:
#   * llvm-mingw (clang + lld + mingw-w64 headers, UCRT): one toolchain for PE32 (i686) and PE32+
#     (x86_64), run inside its container image, pinned by digest. The digest is filled the first
#     time the image is pulled on a build machine; build_target refuses to run while it is empty,
#     so a build is never made with an unpinned toolchain.
#   * Deterministic output: SOURCE_DATE_EPOCH fixed, -ffile-prefix-map/-fdebug-prefix-map, no
#     timestamp in the COFF header (--no-insert-timestamp, lld-link /Brepro), no compiler ident,
#     C locale and UTC. build_target builds every variant twice and refuses when the two differ.
#   * Two variants per target: "symbols" (CodeView + PDB, what Ghidra names from) and "stripped"
#     (-s, no PDB: Ghidra names functions FUN_<address>). Code addresses are the same in both.
#   * Addresses come from the linker map (lld-link /map), never typed by hand:
#     `python3 -m evals.corpus check-map <target> <map>` compares it with target.yaml.
#
# The binaries are analysed statically and never executed, and never committed: BUILD_DIR must
# lie outside any git work tree.

LLVM_MINGW_RELEASE="20241119"                       # LLVM 19.1.4, UCRT
LLVM_MINGW_IMAGE="docker.io/mstorsjo/llvm-mingw:${LLVM_MINGW_RELEASE}"
LLVM_MINGW_IMAGE_DIGEST=""                          # sha256:..., pinned on the first pull
EXPECTED_CLANG_VERSION="19.1.4"

export SOURCE_DATE_EPOCH=1767225600                 # 2026-01-01T00:00:00Z
export TZ=UTC LC_ALL=C

die() { echo "build: $*" >&2; exit 2; }

require_toolchain() {
    local arch="$1"
    [ -n "$LLVM_MINGW_IMAGE_DIGEST" ] || die "LLVM_MINGW_IMAGE_DIGEST is empty: pin the image ($LLVM_MINGW_IMAGE) by digest in toolchain.sh before building"
    [ "${RETRACE_CORPUS_IMAGE_DIGEST:-}" = "$LLVM_MINGW_IMAGE_DIGEST" ] || die "run inside $LLVM_MINGW_IMAGE@$LLVM_MINGW_IMAGE_DIGEST (set RETRACE_CORPUS_IMAGE_DIGEST in the container)"
    command -v "${arch}-w64-mingw32-clang" >/dev/null || die "${arch}-w64-mingw32-clang not found"
    command -v llvm-dlltool >/dev/null || die "llvm-dlltool not found"
    "${arch}-w64-mingw32-clang" --version | grep -q "clang version ${EXPECTED_CLANG_VERSION}" \
        || die "expected clang ${EXPECTED_CLANG_VERSION}"
}

require_build_dir() {
    [ -n "${BUILD_DIR:-}" ] || die "set BUILD_DIR to a directory outside any git work tree"
    mkdir -p "$BUILD_DIR"
    if git -C "$BUILD_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        die "BUILD_DIR ($BUILD_DIR) is inside a git work tree: binaries are never committed"
    fi
}

# compile_link <srcdir> <outdir> <arch> <variant> <binary> <extra cflags> <libs> <sources...>
compile_link() {
    local srcdir="$1" out="$2" arch="$3" variant="$4" binary="$5" extra="$6" libs="$7"
    shift 7
    local cc="${arch}-w64-mingw32-clang"
    local cflags="-std=c11 -O1 -fno-builtin -fno-inline-functions -fno-ident -Wall -Wextra
        -ffile-prefix-map=${srcdir}=/corpus -fdebug-prefix-map=${srcdir}=/corpus
        -D_WIN32_WINNT=0x0601 ${extra}"
    local ldflags="-Wl,--no-insert-timestamp -Wl,-Xlink=-Brepro
        -Wl,-Xlink=-map:${out}/${binary%.exe}.map"
    mkdir -p "$out"
    if [ "$variant" = symbols ]; then
        cflags="$cflags -g -gcodeview"
        ldflags="$ldflags -Wl,--pdb=${out}/${binary%.exe}.pdb"
    else
        ldflags="$ldflags -s"
    fi
    (cd "$srcdir" && $cc $cflags "$@" $ldflags $libs -o "${out}/${binary}")
}

# build_target <target dir> <target> <binary> <arch> <extra cflags> <libs> <sources...>
build_target() {
    local here="$1" target="$2" binary="$3" arch="$4" extra="$5" libs="$6"
    shift 6
    require_toolchain "$arch"
    require_build_dir
    local root="${BUILD_DIR}/${target}" again="${BUILD_DIR}/.again/${target}"
    rm -rf "$root" "$again"
    for variant in symbols stripped; do
        compile_link "$here/src" "$root/$variant" "$arch" "$variant" "$binary" "$extra" "$libs" "$@"
        compile_link "$here/src" "$again/$variant" "$arch" "$variant" "$binary" "$extra" "$libs" "$@"
        cmp -s "$root/$variant/$binary" "$again/$variant/$binary" \
            || die "$target/$variant is not reproducible: two builds differ"
    done
    rm -rf "$again"
    (cd "$root" && sha256sum symbols/"$binary" stripped/"$binary" > SHA256SUMS)
    cat "$root/SHA256SUMS"
    (cd "$here/../../.." && python3 -m evals.corpus check-map "$target" \
        "$root/symbols/${binary%.exe}.map") \
        || die "target.yaml disagrees with the linker map: update target.yaml and truth.yaml, then re-record"
}
