"""Which file an approval would run: its SHA-256 and the code-signing identity it carries.

Shown on the approval card (W25-4, owed by W25-2) so the operator approves a specific file, not
a file name. Everything here is read by the host from the file itself, after the path was
confined (`workspace.safe_resolve`); nothing comes from model text.

The signing identity is READ, not verified: anyone can sign with any identifier, team id or
certificate subject (ad hoc, self-signed, or with a stolen name). It says which build this
claims to be, not who made it, and the card labels it so. Two formats:

* Mach-O: the CodeDirectory's identifier and team id (as `servers/fuzz_mcp.macho_check` and
  Frida's `instrumented:` header read them), from the first signed slice;
* PE: the subject common name and organisation of the Authenticode signer certificate (the
  certificate whose issuer and serial number the PKCS#7 SignerInfo names).

The parsers are bounded and never raise: a file they cannot read has no identity shown.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

#: The most of a signature (or a load-command area) read.
_SIG_MAX = 4 * 1024 * 1024
#: Characters of an identifier shown.
_NAME_MAX = 120
#: Results kept per file version (device, inode, size, mtime).
_CACHE: Dict[Tuple[int, int, int, int], Dict[str, Any]] = {}
_CACHE_MAX = 64


def _clean(text: str) -> str:
    """Printable ASCII only (anything else becomes `?`), clipped: the card shows it as data."""
    out = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in str(text or ""))
    return out[:_NAME_MAX]


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def identify(path: str) -> Dict[str, Any]:
    """{"name", "sha256", "size", "signing"?} of the file at `path`, or {} when it cannot be read.

    `signing` is {"format", "identifier"?, "team_id"?, "subject"?, "organization"?,
    "verified": False}. The hash is of the file as it is now; a file rewritten while it is hashed
    (its size or mtime changed) gives {}."""
    try:
        st = os.stat(path)
    except OSError:
        return {}
    if not os.path.isfile(path):
        return {}
    key = (st.st_dev, st.st_ino, st.st_size, getattr(st, "st_mtime_ns", int(st.st_mtime)))
    if key in _CACHE:
        return dict(_CACHE[key])
    try:
        digest = sha256_of(path)
        after = os.stat(path)
    except OSError:
        return {}
    if (after.st_size, getattr(after, "st_mtime_ns", int(after.st_mtime))) != key[2:]:
        return {}
    out: Dict[str, Any] = {"name": _clean(Path(path).name), "sha256": digest,
                           "size": int(st.st_size)}
    signing = signing_identity(path)
    if signing:
        out["signing"] = signing
    if len(_CACHE) >= _CACHE_MAX:
        _CACHE.clear()
    _CACHE[key] = dict(out)
    return out


def signing_identity(path: str) -> Optional[Dict[str, Any]]:
    """The code-signing identity the file carries, unverified, or None."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
            size = os.fstat(fh.fileno()).st_size
            if head[:2] == b"MZ":
                return _pe_signer(path)
            return _macho_identity(fh, size)
    except Exception:  # noqa: BLE001 - a file we cannot judge has no identity shown
        return None


# --------------------------------------------------------------------------- Mach-O
_THIN = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")
_LC_CODE_SIGNATURE = 0x1D


def _macho_slices(fh, size: int) -> List[int]:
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
        out = []
        for i in range(min(count, len(table) // entry)):
            rec = table[i * entry:(i + 1) * entry]
            off = int.from_bytes(rec[8:12] if entry == 20 else rec[8:16], "big")
            if 0 < off < size:
                out.append(off)
        return out
    return [0] if head[:4] in _THIN else []


def _macho_identity(fh, size: int) -> Optional[Dict[str, Any]]:
    for base in _macho_slices(fh, size):
        fh.seek(base)
        hdr = fh.read(32)
        if len(hdr) < 28 or hdr[:4] not in _THIN:
            continue
        order = "little" if hdr[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else "big"
        is64 = hdr[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        ncmds = int.from_bytes(hdr[16:20], order)
        sizeofcmds = int.from_bytes(hdr[20:24], order)
        if ncmds > 4096 or sizeofcmds > _SIG_MAX:
            continue
        fh.seek(base + (32 if is64 else 28))
        cmds = fh.read(sizeofcmds)
        pos = 0
        for _ in range(ncmds):
            if pos + 8 > len(cmds):
                break
            cmd = int.from_bytes(cmds[pos:pos + 4], order)
            cmdsize = int.from_bytes(cmds[pos + 4:pos + 8], order)
            if cmdsize < 8:
                break
            if cmd == _LC_CODE_SIGNATURE and pos + 16 <= len(cmds):
                dataoff = int.from_bytes(cmds[pos + 8:pos + 12], order)
                datasize = int.from_bytes(cmds[pos + 12:pos + 16], order)
                if datasize <= _SIG_MAX and base + dataoff + datasize <= size:
                    fh.seek(base + dataoff)
                    found = _code_directory(fh.read(datasize))
                    if found:
                        return {"format": "Mach-O", **found, "verified": False}
                break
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


def _pe_signer(path: str) -> Optional[Dict[str, Any]]:
    """Subject CN / O of the Authenticode signer certificate, read from the security directory."""
    import pefile

    pe = pefile.PE(path, fast_load=True)
    try:
        idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
        off, length = int(entry.VirtualAddress), int(entry.Size)   # a file offset for this one
    finally:
        pe.close()
    if not off or length < 8 or length > _SIG_MAX:
        return None
    with open(path, "rb") as fh:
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
    """What the approval card shows: {"sha256", "signing"?}. Signing fields are cleaned to
    printable ASCII; the card labels them as read from the file and not verified."""
    ident = identify(path)
    if not ident:
        return {}
    out: Dict[str, Any] = {"sha256": ident["sha256"]}
    if ident.get("signing"):
        out["signing"] = {k: v for k, v in ident["signing"].items()
                          if k in ("format", "identifier", "team_id", "subject", "organization",
                                   "verified")}
    return out


__all__ = ["identify", "signing_identity", "card_identity", "sha256_of"]
