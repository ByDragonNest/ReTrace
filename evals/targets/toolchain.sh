# Pinned toolchain for the vulnerable-program corpus (evals/targets). Sourced by each build.sh.
#
# WRITTEN, NOT YET RUN: the reference machine has Apple clang only (no mingw-w64 sysroot, no lld
# for COFF, no Ghidra, no container runtime). Nothing in CI or in the test suite runs this file;
# the tapes are replayed without any toolchain.
#
# How to run a build (the only supported way): the repository read-only, no network, the output
# in a directory of its own, the image named by digest:
#
#   docker run --rm --network none \
#       -v <repo>:/src:ro -v <out>:/out \
#       -e RETRACE_CORPUS_IMAGE_DIGEST=<digest> -e BUILD_DIR=/out \
#       docker.io/mstorsjo/llvm-mingw@<digest> /src/evals/targets/<target>/build.sh
#
# then, ON THE HOST (nothing of the repository's Python runs in the container):
#
#   python3 -m evals.corpus check-map <target> <out>/<target>/symbols/<Binary>.map \
#       <out>/<target>/stripped/<Binary>.map
#
# The digest check below only compares an environment variable: what pins the toolchain is the
# `@<digest>` in the command above. Before writing a digest into LLVM_MINGW_IMAGE_DIGEST, verify
# it: either the image's toolchain archive against the checksums published with the llvm-mingw
# release (github.com/mstorsjo/llvm-mingw, release ${LLVM_MINGW_RELEASE}), or build the image from
# a pinned Dockerfile that downloads that archive and checks its sha256.
#
# What it pins and why:
#   * llvm-mingw (clang + lld + mingw-w64 headers, UCRT): one toolchain for PE32 (i686) and PE32+
#     (x86_64). build_target refuses to run while the digest is empty.
#   * Deterministic output: SOURCE_DATE_EPOCH fixed, -ffile-prefix-map/-fdebug-prefix-map, no
#     timestamp in the COFF header (--no-insert-timestamp, lld-link /Brepro), no compiler ident,
#     C locale and UTC. build_target builds every variant twice and refuses when the two differ.
#   * Two variants per target: "symbols" (CodeView + PDB, what Ghidra names from) and "stripped"
#     (-s, no PDB: Ghidra names functions FUN_<address>). target.yaml ASSUMES the code addresses
#     are the same in both; lld may still move .rdata/.data (the debug directory), which is why
#     check-map reads both variants' maps.
#   * Addresses come from the linker map (lld-link /map), never typed by hand.
#
# The binaries are analysed statically and never executed, and never committed: BUILD_DIR must
# lie outside any git work tree.

LLVM_MINGW_RELEASE="20241119"                       # LLVM 19.1.4, UCRT
LLVM_MINGW_IMAGE="docker.io/mstorsjo/llvm-mingw:${LLVM_MINGW_RELEASE}"
LLVM_MINGW_IMAGE_DIGEST=""                          # sha256:<64 hex>, verified, then pinned
EXPECTED_CLANG_VERSION="19.1.4"

export SOURCE_DATE_EPOCH=1767225600                 # 2026-01-01T00:00:00Z
export TZ=UTC LC_ALL=C

die() { echo "build: $*" >&2; exit 2; }

require_toolchain() {
    local arch="$1"
    [ -n "$LLVM_MINGW_IMAGE_DIGEST" ] || die "LLVM_MINGW_IMAGE_DIGEST is empty: pin the image ($LLVM_MINGW_IMAGE) by a verified digest in toolchain.sh before building"
    [ "${RETRACE_CORPUS_IMAGE_DIGEST:-}" = "$LLVM_MINGW_IMAGE_DIGEST" ] || die "run inside ${LLVM_MINGW_IMAGE%%:*}@$LLVM_MINGW_IMAGE_DIGEST as the header of toolchain.sh shows"
    command -v "${arch}-w64-mingw32-clang" >/dev/null || die "${arch}-w64-mingw32-clang not found"
    command -v llvm-dlltool >/dev/null || die "llvm-dlltool not found"
    "${arch}-w64-mingw32-clang" --version | grep -q "clang version ${EXPECTED_CLANG_VERSION}" \
        || die "expected clang ${EXPECTED_CLANG_VERSION}"
}

# Refuse a BUILD_DIR inside any git work tree, decided BEFORE anything is created: walk from the
# directory (or its nearest existing ancestor) up to /, looking for .git (a directory, or the file
# a worktree has). Anything that cannot be decided is refused.
_inside_work_tree() {           # $1: a physical (pwd -P) directory; true when any ancestor has .git
    local d="$1"
    while :; do
        [ -e "$d/.git" ] && return 0
        [ "$d" = "/" ] && return 1
        d="$(dirname "$d")"
    done
}

require_build_dir() {
    [ -n "${BUILD_DIR:-}" ] || die "set BUILD_DIR to a directory outside any git work tree"
    case "$BUILD_DIR" in
        /*) ;;
        *) die "BUILD_DIR must be an absolute path" ;;
    esac
    # No `.` or `..` component: mkdir resolves them after a textual check would have passed.
    case "/$BUILD_DIR/" in
        */../*|*/./*) die "BUILD_DIR must not contain . or .. components" ;;
    esac
    # 1) Before anything is created: the nearest existing ancestor, physically resolved.
    local probe="$BUILD_DIR" first_new=""
    while [ ! -d "$probe" ]; do
        [ -e "$probe" ] && die "BUILD_DIR ($BUILD_DIR) leads through a non-directory"
        first_new="$probe"
        probe="$(dirname "$probe")"
    done
    local d
    d="$(cd "$probe" 2>/dev/null && pwd -P)" || die "cannot resolve $probe: refusing BUILD_DIR"
    [ -n "$d" ] || die "cannot resolve $probe: refusing BUILD_DIR"
    _inside_work_tree "$d" && die "BUILD_DIR ($BUILD_DIR) is inside a git work tree ($d): binaries are never committed"
    # 2) After creation: the directory itself, physically resolved (symlinks followed). Refused:
    # what this call created is removed again.
    mkdir -p "$BUILD_DIR" || die "cannot create $BUILD_DIR"
    d="$(cd "$BUILD_DIR" 2>/dev/null && pwd -P)" || d=""
    if [ -z "$d" ] || _inside_work_tree "$d"; then
        [ -n "$first_new" ] && rm -rf -- "$first_new"
        die "BUILD_DIR ($BUILD_DIR) resolves inside a git work tree or cannot be resolved: binaries are never committed"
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
    local srcs=()
    for f in "$@"; do srcs+=("${srcdir}/${f}"); done
    $cc $cflags "${srcs[@]}" -I"$srcdir" $ldflags $libs -o "${out}/${binary}"
}

# build_target <target dir> <target> <binary> <arch> <extra cflags> <libs> <sources...>
# Writes <BUILD_DIR>/<target>/{symbols,stripped}/ and SHA256SUMS. The linker-map check runs on
# the host afterwards (see the header).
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
    echo "next, on the host: python3 -m evals.corpus check-map $target" \
         "$root/symbols/${binary%.exe}.map $root/stripped/${binary%.exe}.map"
}
