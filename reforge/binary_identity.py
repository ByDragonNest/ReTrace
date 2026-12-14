"""Which file an approval would run: its SHA-256 and the code-signing identity it carries.

Shown on the approval card (W25-4, owed by W25-2) so the operator approves a specific file, not
a file name. Everything here is read by the host from the file itself, after the path was
confined (`workspace.safe_resolve`); nothing comes from model text. One open file descriptor
serves the stat, the hash and the signature, so a file swapped at the path between two of them
cannot pass half the checks; a file whose size or change time moved while it was read gives no
identity.

The signing identity is READ, not verified: anyone can sign with any identifier, team id or
certificate subject (ad hoc, self-signed, or with a stolen name). It says which build this
claims to be, not who made it, and the card labels it so. Two formats:

* Mach-O: the CodeDirectory's identifier and team id (as `servers/fuzz_mcp.macho_check` and
  Frida's `instrumented:` header read them), from the slice this machine runs (arm64 on Apple
  silicon, x86_64 on Intel), else the first signed slice, named in `slice`;
* PE: the subject common name and organisation of the Authenticode signer certificate (the
  certificate whose issuer and serial number the PKCS#7 SignerInfo names).

The parsers are bounded and never raise: a file they cannot read has no identity shown.
`process_image` reads which executable a PID runs, for the attach check (`agent.attach_refusal`).
"""
from __future__ import annotations

import hashlib
import os
import platform
import sys
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

#: The most of a signature (or a load-command area) read.
_SIG_MAX = 4 * 1024 * 1024
#: Files above this are not hashed for the card ("too large to hash"): hashing gigabytes on
#: every approval would stall the turn.
HASH_MAX_BYTES = 1 << 30
#: Characters of an identifier shown.
_NAME_MAX = 120
#: Results kept per file version (device, inode, size, mtime, ctime).
_CACHE: Dict[Tuple[int, ...], Dict[str, Any]] = {}
_CACHE_MAX = 64


def _clean(text: str) -> str:
    """Printable text, clipped: control and format characters (bidi overrides, zero-width marks)
    become `?`; other Unicode is kept (a signer may be named in any script; the card makes the
    invisible visible itself)."""
    out = "".join("?" if unicodedata.category(ch)[0] in ("C", "Z") and ch != " " else ch
                  for ch in str(text or ""))
    return out[:_NAME_MAX]


def _version(st: os.stat_result) -> Tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_size, getattr(st, "st_mtime_ns", int(st.st_mtime)),
            getattr(st, "st_ctime_ns", int(st.st_ctime)))


def identify(path: str) -> Dict[str, Any]:
    """{"name", "sha256", "size", "signing"?} of the file at `path`, or {} when it cannot be read;
    {"name", "size", "too_large": True} past HASH_MAX_BYTES.

    `signing` is {"format", "identifier"?, "team_id"?, "slice"?, "subject"?, "organization"?,
    "verified": False}. Read through one descriptor; a file whose size, mtime or ctime changed
    while it was read gives {}."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
    except OSError:
        return {}
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            import stat as _stat
            if not _stat.S_ISREG(st.st_mode):
                return {}
            key = _version(st)
            if key in _CACHE:
                return dict(_CACHE[key])
            out: Dict[str, Any] = {"name": _clean(Path(path).name), "size": int(st.st_size)}
            if st.st_size > HASH_MAX_BYTES:
                out["too_large"] = True
            else:
                h = hashlib.sha256()
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
                out["sha256"] = h.hexdigest()
            signing = _signing_from(fh, st.st_size)
            if _version(os.fstat(fh.fileno())) != key:
                return {}
    except OSError:
        return {}
    if signing:
        out["signing"] = signing
    if len(_CACHE) >= _CACHE_MAX:
        _CACHE.clear()
    _CACHE[key] = dict(out)
    return out


#: version -> SHA-256 of the files `file_digest` hashed. Bounded.
_DIGESTS: Dict[Tuple[int, ...], str] = {}
_DIGESTS_MAX = 16


def file_version(path: str) -> Optional[Tuple[int, ...]]:
    """(device, inode, size, mtime, ctime) of the regular file at `path`, the final link not
    followed; None when it is not one."""
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return None
    import stat as _stat
    return _version(st) if _stat.S_ISREG(st.st_mode) else None


def file_digest(path: str) -> Tuple[str, Optional[Tuple[int, ...]]]:
    """(SHA-256, version) of the regular file at `path`, or ("", None): read through one
    descriptor that does not follow a final link or block on a FIFO, at most HASH_MAX_BYTES, and
    unchanged (size, mtime, ctime) while it was read. Cached per version. For the runtime
    identity rule (`engine.grounding.Context.target_digest`): call it off the event loop the
    first time (`grounding.prewarm`)."""
    try:
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_BINARY", 0))
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return "", None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            import stat as _stat
            if not _stat.S_ISREG(st.st_mode) or st.st_size > HASH_MAX_BYTES:
                return "", None
            key = _version(st)
            hit = _DIGESTS.get(key)
            if hit:
                return hit, key
            h = hashlib.sha256()
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
            if _version(os.fstat(fh.fileno())) != key:
                return "", None
    except OSError:
        return "", None
    if len(_DIGESTS) >= _DIGESTS_MAX:
        _DIGESTS.clear()
    _DIGESTS[key] = h.hexdigest()
    return _DIGESTS[key], key


def signing_identity(path: str) -> Optional[Dict[str, Any]]:
    """The code-signing identity the file carries, unverified, or None."""
    try:
        with open(path, "rb") as fh:
            return _signing_from(fh, os.fstat(fh.fileno()).st_size)
    except OSError:
        return None


def _signing_from(fh, size: int) -> Optional[Dict[str, Any]]:
    try:
        fh.seek(0)
        head = fh.read(4)
        if head[:2] == b"MZ":
            return _pe_signer(fh, size)
        return _macho_identity(fh, size)
    except Exception:  # noqa: BLE001 - a file we cannot judge has no identity shown
        return None


# --------------------------------------------------------------------------- Mach-O
_THIN = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")
_LC_CODE_SIGNATURE = 0x1D
_CPU_NAMES = {0x0100000C: "arm64", 0x01000007: "x86_64", 0x7: "i386", 0xC: "arm"}


def _host_cputype() -> int:
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        return 0x0100000C
    if machine in ("x86_64", "amd64"):
        return 0x01000007
    return -1


def _macho_slices(fh, size: int) -> List[Tuple[int, int]]:
    """(offset, cputype) of each image, distinct offsets only (a fat header may point all its
    entries at one image; it is read once)."""
    fh.seek(0)
    head = fh.read(8)
    if len(head) < 8:
        return []
    magic = int.from_bytes(head[:4], "big")
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        count = int.from_bytes(head[4:8], "big")
        if not 0 < count <= 64:
            return []
        entry = 20 if magic == 0xCAFEBABE else 32
        table = fh.read(count * entry)
        out: List[Tuple[int, int]] = []
        seen = set()
        for i in range(min(count, len(table) // entry)):
            rec = table[i * entry:(i + 1) * entry]
            cpu = int.from_bytes(rec[0:4], "big")
            off = int.from_bytes(rec[8:12] if entry == 20 else rec[8:16], "big")
            if 0 < off < size and off not in seen:
                seen.add(off)
                out.append((off, cpu))
        return out
    if head[:4] in _THIN:
        order = "little" if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else "big"
        return [(0, int.from_bytes(head[4:8], order))]
    return []


def _macho_identity(fh, size: int) -> Optional[Dict[str, Any]]:
    """The identity of the slice this machine would run; else of the first signed slice, with
    the slice named. At most two slices' signatures are read."""
    slices = _macho_slices(fh, size)
    host = _host_cputype()
    ordered = sorted(slices, key=lambda s: s[1] != host)[:2]
    fat = len(slices) > 1
    for base, cpu in ordered:
        found = _slice_identity(fh, base, size)
        if found:
            out = {"format": "Mach-O", **found, "verified": False}
            if fat:
                out["slice"] = _CPU_NAMES.get(cpu, hex(cpu))
            return out
    return None


def _slice_identity(fh, base: int, size: int) -> Optional[Dict[str, str]]:
    fh.seek(base)
    hdr = fh.read(32)
    if len(hdr) < 28 or hdr[:4] not in _THIN:
        return None
    order = "little" if hdr[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else "big"
    is64 = hdr[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    ncmds = int.from_bytes(hdr[16:20], order)
    sizeofcmds = int.from_bytes(hdr[20:24], order)
    if ncmds > 4096 or sizeofcmds > _SIG_MAX:
        return None
    fh.seek(base + (32 if is64 else 28))
    cmds = fh.read(sizeofcmds)
    pos = 0
    for _ in range(ncmds):
        if pos + 8 > len(cmds):
            return None
        cmd = int.from_bytes(cmds[pos:pos + 4], order)
        cmdsize = int.from_bytes(cmds[pos + 4:pos + 8], order)
        if cmdsize < 8:
            return None
        if cmd == _LC_CODE_SIGNATURE and pos + 16 <= len(cmds):
            dataoff = int.from_bytes(cmds[pos + 8:pos + 12], order)
            datasize = int.from_bytes(cmds[pos + 12:pos + 16], order)
            if datasize <= _SIG_MAX and base + dataoff + datasize <= size:
                fh.seek(base + dataoff)
                return _code_directory(fh.read(datasize))
            return None
        pos += cmdsize
    return None


def _code_directory(blob: bytes) -> Optional[Dict[str, str]]:
    def u32(off: int) -> int:
        return int.from_bytes(blob[off:off + 4], "big") if 0 <= off and off + 4 <= len(blob) else -1

    if u32(0) != 0xFADE0CC0:
        return None
    count = u32(8)
    if not 0 <= count <= 64:
        return None
    for i in range(count):
        slot, off = u32(12 + 8 * i), u32(16 + 8 * i)
        if slot != 0 or off < 0 or u32(off) != 0xFADE0C02:
            continue
        cd = blob[off:]
        if len(cd) < 44:
            return None
        version = int.from_bytes(cd[8:12], "big")
        ident = _cstr(cd, int.from_bytes(cd[20:24], "big"))
        team = _cstr(cd, int.from_bytes(cd[48:52], "big")) \
            if version >= 0x20200 and len(cd) >= 52 else ""
        out = {"identifier": _clean(ident)}
        if team:
            out["team_id"] = _clean(team)
        return out if ident else None
    return None


def _cstr(data: bytes, offset: int) -> str:
    if not 0 < offset < len(data):
        return ""
    end = data.find(b"\x00", offset, offset + 256)
    return data[offset:end if end > 0 else offset + 256].decode("ascii", "replace")


# --------------------------------------------------------------------------- PE (Authenticode)
_OID_CN = bytes.fromhex("550403")         # 2.5.4.3 commonName
_OID_O = bytes.fromhex("55040a")          # 2.5.4.10 organizationName


def _pe_security_directory(fh, size: int) -> Tuple[int, int]:
    """(file offset, size) of the PE security directory (Authenticode), read from the headers of
    the open file; (0, 0) when there is none or the headers do not parse."""
    fh.seek(0x3C)
    raw = fh.read(4)
    if len(raw) < 4:
        return 0, 0
    pe_off = int.from_bytes(raw, "little")
    if not 0 < pe_off < min(size, 1 << 24):
        return 0, 0
    fh.seek(pe_off)
    head = fh.read(4 + 20 + 2)
    if len(head) < 26 or head[:4] != b"PE\0\0":
        return 0, 0
    magic = int.from_bytes(head[24:26], "little")
    if magic == 0x10B:
        dirs_at, count_at = 96, 92               # PE32: data directories, NumberOfRvaAndSizes
    elif magic == 0x20B:
        dirs_at, count_at = 112, 108             # PE32+
    else:
        return 0, 0
    opt = pe_off + 24
    fh.seek(opt + count_at)
    count = int.from_bytes(fh.read(4), "little")
    if count <= 4:
        return 0, 0
    fh.seek(opt + dirs_at + 4 * 8)                # IMAGE_DIRECTORY_ENTRY_SECURITY
    entry = fh.read(8)
    if len(entry) < 8:
        return 0, 0
    # For this directory the "VirtualAddress" is a file offset.
    return int.from_bytes(entry[0:4], "little"), int.from_bytes(entry[4:8], "little")


def _pe_signer(fh, size: int) -> Optional[Dict[str, Any]]:
    """Subject CN / O of the Authenticode signer certificate, from the open file."""
    off, length = _pe_security_directory(fh, size)
    if not off or length < 8 or length > _SIG_MAX or off + length > size:
        return None
    fh.seek(off)
    blob = fh.read(length)
    if len(blob) < 8:
        return None
    cert_len = int.from_bytes(blob[0:4], "little")
    cert_type = int.from_bytes(blob[6:8], "little")
    if cert_type != 0x0002 or not 8 < cert_len <= len(blob):   # WIN_CERT_TYPE_PKCS_SIGNED_DATA
        return None
    subject = _pkcs7_signer_subject(blob[8:cert_len])
    if not subject:
        return {"format": "PE", "verified": False}            # signed; signer not readable
    return {"format": "PE", **subject, "verified": False}


def _tlv(data: bytes, pos: int) -> Tuple[int, int, int]:
    """(tag, start of value, end of value) of the DER element at `pos`; raises ValueError."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise ValueError("high tag number")
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if not 0 < n <= 4 or pos + n > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise ValueError("value past the end")
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int) -> List[Tuple[int, int, int, int]]:
    """(tag, element start, value start, value end) of each element in data[start:end]."""
    out = []
    pos = start
    while pos < end and len(out) < 4096:
        tag, vs, ve = _tlv(data, pos)
        if ve > end:
            raise ValueError("child past its parent")
        out.append((tag, pos, vs, ve))
        pos = ve
    return out


def _pkcs7_signer_subject(der: bytes) -> Dict[str, str]:
    try:
        tag, vs, ve = _tlv(der, 0)                       # ContentInfo
        ci = _children(der, vs, ve)
        if tag != 0x30 or len(ci) < 2 or ci[1][0] != 0xA0:
            return {}
        sd_tag, sd_vs, sd_ve = _tlv(der, ci[1][2])       # SignedData
        if sd_tag != 0x30:
            return {}
        parts = _children(der, sd_vs, sd_ve)
        certs = next((p for p in parts if p[0] == 0xA0), None)
        signer_infos = parts[-1] if parts and parts[-1][0] == 0x31 else None
        if certs is None or signer_infos is None:
            return {}
        infos = _children(der, signer_infos[2], signer_infos[3])
        if not infos:
            return {}
        si = _children(der, infos[0][2], infos[0][3])    # SignerInfo
        if len(si) < 2 or si[1][0] != 0x30:              # sid = IssuerAndSerialNumber (v1)
            return {}
        ias = _children(der, si[1][2], si[1][3])
        if len(ias) < 2:
            return {}
        issuer = der[ias[0][1]:ias[0][3]]
        serial = der[ias[1][2]:ias[1][3]]
        for _t, _s, cvs, cve in _children(der, certs[2], certs[3]):
            cert = _children(der, cvs, cve)
            if not cert or cert[0][0] != 0x30:
                continue
            tbs = _children(der, cert[0][2], cert[0][3])
            if tbs and tbs[0][0] == 0xA0:                 # [0] version
                tbs = tbs[1:]
            if len(tbs) < 5:
                continue
            if der[tbs[0][2]:tbs[0][3]] != serial or der[tbs[2][1]:tbs[2][3]] != issuer:
                continue
            return _name_fields(der, tbs[4][2], tbs[4][3])   # subject
    except (ValueError, IndexError):
        return {}
    return {}


def _name_fields(der: bytes, start: int, end: int) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for _t, _s, rvs, rve in _children(der, start, end):          # RDN SETs
        for _t2, _s2, avs, ave in _children(der, rvs, rve):      # AttributeTypeAndValue
            pair = _children(der, avs, ave)
            if len(pair) < 2 or pair[0][0] != 0x06:
                continue
            oid = der[pair[0][2]:pair[0][3]]
            raw = der[pair[1][2]:pair[1][3]]
            if pair[1][0] == 0x1E:                                # BMPString
                text = raw.decode("utf-16-be", "replace")
            else:
                text = raw.decode("utf-8", "replace")
            if oid == _OID_CN and "subject" not in out:
                out["subject"] = _clean(text)
            elif oid == _OID_O and "organization" not in out:
                out["organization"] = _clean(text)
    return out


def card_identity(path: str) -> Dict[str, Any]:
    """What the approval card shows: {"sha256"} or {"too_large": True, "size"}, and "signing"
    when the file carries one. Signing fields have control and format characters masked; the
    card labels them as read from the file and not verified."""
    ident = identify(path)
    if not ident:
        return {}
    out: Dict[str, Any] = ({"sha256": ident["sha256"]} if ident.get("sha256")
                           else {"too_large": True, "size": ident.get("size", 0)})
    if ident.get("signing"):
        out["signing"] = {k: v for k, v in ident["signing"].items()
                          if k in ("format", "identifier", "team_id", "slice", "subject",
                                   "organization", "verified")}
    return out


def process_image(pid: int) -> str:
    """The executable a running process was started from, as the operating system records it;
    "" when it cannot be read. Linux: /proc/<pid>/exe. macOS: libproc's proc_pidpath. Windows:
    QueryFullProcessImageNameW. Read by the host for the attach check, never from the model."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return ""
    if pid <= 0:
        return ""
    try:
        if sys.platform.startswith("linux"):
            return os.path.realpath(os.readlink(f"/proc/{pid}/exe"))
        import ctypes
        if sys.platform == "darwin":
            lib = ctypes.CDLL("/usr/lib/libproc.dylib")
            buf = ctypes.create_string_buffer(4096)
            n = lib.proc_pidpath(ctypes.c_int(pid), buf, ctypes.c_uint32(4096))
            return os.path.realpath(buf.raw[:n].decode("utf-8", "surrogateescape")) if n > 0 else ""
        if sys.platform == "win32":
            from ctypes import wintypes

            k32 = ctypes.windll.kernel32                     # type: ignore[attr-defined]
            # A HANDLE is pointer-sized: without restype it is cut to a 32-bit int on x64.
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            k32.QueryFullProcessImageNameW.argtypes = (
                wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
            k32.CloseHandle.argtypes = (wintypes.HANDLE,)
            handle = k32.OpenProcess(0x1000, False, pid)     # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return ""
            try:
                size = wintypes.DWORD(32768)
                buf = ctypes.create_unicode_buffer(size.value)
                if not k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    return ""
                return os.path.realpath(buf.value)
            finally:
                k32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 - unknown is answered as unknown
        return ""
    return ""


__all__ = ["identify", "signing_identity", "card_identity", "process_image"]
