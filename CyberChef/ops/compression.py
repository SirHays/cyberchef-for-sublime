"""Pure-Python implementations of all 21 CyberChef 'Compression' operations."""
import base64
import binascii
import bz2
import gzip
import io
import lzma
import re
import struct
import tarfile
import zipfile
import zlib

from .core import (
    bytes_to_str,
    latin1_bytes,
    normalize_args,
    register,
    to_bytes,
)


# ---------------------------------------------------------------------------
# Binary input / round-trip helpers
# ---------------------------------------------------------------------------

def _candidate_byte_inputs(data):
    """Yield candidate byte buffers (raw Latin-1 first, then hex, then base64) for resilient decompression."""
    if isinstance(data, (bytes, bytearray)):
        yield bytes(data)
        return
    s = str(data)
    raw = latin1_bytes(s)
    yield raw
    st = s.strip()
    if not st:
        return
    if len(st) >= 4 and re.fullmatch(r"(?:0x)?[0-9a-fA-F\s]+", st):
        cleaned = re.sub(r"^0x|\s+", "", st)
        if len(cleaned) % 2 == 0:
            try:
                yield bytes.fromhex(cleaned)
            except ValueError:
                pass
    if len(st) >= 4 and re.fullmatch(r"[A-Za-z0-9+/\-_=\s]+", st):
        b64 = re.sub(r"\s+", "", st).replace("-", "+").replace("_", "/")
        pad = b64 + "=" * ((4 - len(b64) % 4) % 4)
        try:
            yield base64.b64decode(pad)
        except Exception:
            pass


def _run_decompressor(data, fn):
    if not data:
        return b""
    last_err = None
    for cand in _candidate_byte_inputs(data):
        if not cand:
            continue
        try:
            return fn(cand)
        except Exception as exc:
            last_err = exc
    if last_err:
        raise last_err
    return b""


def _deflate_params(comp_type):
    ct = str(comp_type or "")
    if "None" in ct or "Store" in ct:
        return 0, zlib.Z_DEFAULT_STRATEGY
    if "Fixed" in ct:
        return 6, zlib.Z_FIXED
    return 6, zlib.Z_DEFAULT_STRATEGY


def _zlib_codec(data, args, op_name, wbits, decompress=False):
    a = normalize_args(op_name, args)
    if decompress:
        start_idx = max(0, int(a[0] or 0))
        return bytes_to_str(_run_decompressor(data, lambda b: zlib.decompress(b[start_idx:], wbits)))
    level, strat = _deflate_params(a[0])
    co = zlib.compressobj(level, zlib.DEFLATED, wbits, 8, strat)
    return (co.compress(to_bytes(data)) + co.flush()).decode("latin-1")


# ---------------------------------------------------------------------------
# 1-2. Raw Deflate / Raw Inflate
# ---------------------------------------------------------------------------

@register("Raw Deflate")
def op_raw_deflate(data, args):
    return _zlib_codec(data, args, "Raw Deflate", -15)


@register("Raw Inflate")
def op_raw_inflate(data, args):
    return _zlib_codec(data, args, "Raw Inflate", -15, decompress=True)


# ---------------------------------------------------------------------------
# 3-4. Zlib Deflate / Zlib Inflate
# ---------------------------------------------------------------------------

@register("Zlib Deflate")
def op_zlib_deflate(data, args):
    return _zlib_codec(data, args, "Zlib Deflate", 15)


@register("Zlib Inflate")
def op_zlib_inflate(data, args):
    return _zlib_codec(data, args, "Zlib Inflate", 15, decompress=True)


# ---------------------------------------------------------------------------
# 5-6. Gzip / Gunzip (RFC 1952)
# ---------------------------------------------------------------------------

@register("Gzip")
def op_gzip(data, args):
    a = normalize_args("Gzip", args)
    comp_type, fname, comment, fhcrc = a[0], str(a[1] or ""), str(a[2] or ""), bool(a[3])
    raw = to_bytes(data)
    level, strat = _deflate_params(comp_type)
    flags = 0
    if fhcrc:
        flags |= 0x02
    if fname:
        flags |= 0x08
    if comment:
        flags |= 0x10
    hdr = bytearray(b"\x1f\x8b\x08")
    hdr.append(flags)
    hdr.extend(struct.pack("<IBB", 0, 0, 255))
    if fname:
        hdr.extend(fname.encode("latin-1", "replace") + b"\x00")
    if comment:
        hdr.extend(comment.encode("latin-1", "replace") + b"\x00")
    if fhcrc:
        crc16 = binascii.crc32(bytes(hdr)) & 0xFFFF
        hdr.extend(struct.pack("<H", crc16))
    co = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strat)
    comp = co.compress(raw) + co.flush()
    trailer = struct.pack("<II", binascii.crc32(raw) & 0xFFFFFFFF, len(raw) & 0xFFFFFFFF)
    return (bytes(hdr) + comp + trailer).decode("latin-1")


@register("Gunzip")
def op_gunzip(data, args):
    return bytes_to_str(_run_decompressor(data, gzip.decompress))


# ---------------------------------------------------------------------------
# 7-8. Bzip2 Compress / Bzip2 Decompress
# ---------------------------------------------------------------------------

@register("Bzip2 Compress")
def op_bzip2_compress(data, args):
    a = normalize_args("Bzip2 Compress", args)
    blk = max(1, min(9, int(a[0] or 9)))
    return bz2.compress(to_bytes(data), compresslevel=blk).decode("latin-1")


@register("Bzip2 Decompress")
def op_bzip2_decompress(data, args):
    return bytes_to_str(_run_decompressor(data, bz2.decompress))


# ---------------------------------------------------------------------------
# 9-10. LZMA Compress / LZMA Decompress
# ---------------------------------------------------------------------------

@register("LZMA Compress")
def op_lzma_compress(data, args):
    a = normalize_args("LZMA Compress", args)
    preset = max(0, min(9, int(a[0] or 7)))
    out = lzma.compress(to_bytes(data), format=lzma.FORMAT_ALONE, preset=preset)
    return out.decode("latin-1")


@register("LZMA Decompress")
def op_lzma_decompress(data, args):
    return bytes_to_str(_run_decompressor(data, lambda b: lzma.decompress(b, format=lzma.FORMAT_AUTO)))


# ---------------------------------------------------------------------------
# 11-12. Zip / Unzip (with pure-Python PKWARE ZipCrypto support)
# ---------------------------------------------------------------------------

def _make_crc32_tbl():
    tbl = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c >> 1) ^ 0xEDB88320) if (c & 1) else (c >> 1)
        tbl.append(c & 0xFFFFFFFF)
    return tbl


_CRC32_TBL = _make_crc32_tbl()


def _zipcrypto_update(keys, byte):
    k0, k1, k2 = keys
    k0 = ((k0 >> 8) ^ _CRC32_TBL[(k0 ^ byte) & 0xFF]) & 0xFFFFFFFF
    k1 = (((k1 + (k0 & 0xFF)) & 0xFFFFFFFF) * 134775813 + 1) & 0xFFFFFFFF
    k2 = ((k2 >> 8) ^ _CRC32_TBL[(k2 ^ (k1 >> 24)) & 0xFF]) & 0xFFFFFFFF
    keys[0], keys[1], keys[2] = k0, k1, k2


def _zipcrypto_encrypt(payload, password_bytes, crc32_val):
    keys = [0x12345678, 0x23456789, 0x34567890]
    for b in password_bytes:
        _zipcrypto_update(keys, b)
    # 12-byte encryption header; last byte is high byte of CRC32
    header = b"CyberChef!!" + bytes([(crc32_val >> 24) & 0xFF])
    out = bytearray()
    for b in header + payload:
        temp = (keys[2] | 2) & 0xFFFF
        kbyte = ((temp * (temp ^ 1)) >> 8) & 0xFF
        out.append(b ^ kbyte)
        _zipcrypto_update(keys, b)
    return bytes(out)


@register("Zip")
def op_zip(data, args):
    a = normalize_args("Zip", args)
    fname = str(a[0] or "file.txt")
    comment = str(a[1] or "")
    pwd = str(a[2] or "")
    comp_method = str(a[3] or "Deflate")
    os_name = str(a[4] or "MSDOS")
    comp_type = str(a[5] or "Dynamic Huffman Coding")

    raw = to_bytes(data)
    use_store = "None" in comp_method or "Store" in comp_method or "None" in comp_type
    create_sys = {"MSDOS": 0, "Unix": 3, "Macintosh": 7}.get(os_name, 0)

    if not pwd:
        buf = io.BytesIO()
        zmethod = zipfile.ZIP_STORED if use_store else zipfile.ZIP_DEFLATED
        with zipfile.ZipFile(buf, "w", compression=zmethod) as zf:
            if comment:
                zf.comment = comment.encode("utf-8")
            zi = zipfile.ZipInfo(filename=fname, date_time=(2024, 1, 1, 0, 0, 0))
            zi.compress_type = zmethod
            zi.create_system = create_sys
            zf.writestr(zi, raw)
        return buf.getvalue().decode("latin-1")

    # Manual ZIP builder with ZipCrypto encryption (general purpose bit 0 = 1)
    crc = binascii.crc32(raw) & 0xFFFFFFFF
    if use_store:
        method_code = 0
        comp_body = raw
    else:
        method_code = 8
        level, strat = _deflate_params(comp_type)
        co = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strat)
        comp_body = co.compress(raw) + co.flush()
    enc_body = _zipcrypto_encrypt(comp_body, pwd.encode("latin-1", "replace"), crc)
    fn_bytes = fname.encode("utf-8")
    cmt_bytes = comment.encode("utf-8")
    # Local file header
    lfh = struct.pack(
        "<4sHHHHHIIIHH",
        b"PK\x03\x04",
        20,
        0x0001,  # encrypted flag
        method_code,
        0,
        0x21,
        crc,
        len(enc_body),
        len(raw),
        len(fn_bytes),
        0,
    ) + fn_bytes
    cd_offset = len(lfh) + len(enc_body)
    cdh = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        b"PK\x01\x02",
        (create_sys << 8) | 20,
        20,
        0x0001,
        method_code,
        0,
        0x21,
        crc,
        len(enc_body),
        len(raw),
        len(fn_bytes),
        0,
        0,
        0,
        0,
        0,
        0,
    ) + fn_bytes
    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        1,
        1,
        len(cdh),
        cd_offset,
        len(cmt_bytes),
    ) + cmt_bytes
    return (lfh + enc_body + cdh + eocd).decode("latin-1")


def _format_archive_entries(entries):
    if not entries:
        return b""
    if len(entries) == 1:
        return entries[0][1]
    return "\n\n".join(f"=== {name} ===\n{bytes_to_str(body)}" for name, body in entries).encode("utf-8")


@register("Unzip")
def op_unzip(data, args):
    a = normalize_args("Unzip", args)
    pwd_str = str(a[0] or "")
    pwd_bytes = pwd_str.encode("latin-1", "replace") if pwd_str else None

    def _extract(b):
        with zipfile.ZipFile(io.BytesIO(b), "r") as zf:
            infos = [zi for zi in zf.infolist() if not zi.filename.endswith("/")]
            return _format_archive_entries([(zi.filename, zf.read(zi, pwd=pwd_bytes)) for zi in infos])

    return bytes_to_str(_run_decompressor(data, _extract))


# ---------------------------------------------------------------------------
# 13-14. Tar / Untar
# ---------------------------------------------------------------------------

@register("Tar")
def op_tar(data, args):
    a = normalize_args("Tar", args)
    fname = str(a[0] or "file.txt")
    raw = to_bytes(data)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(name=fname)
        ti.size = len(raw)
        ti.mtime = 1704067200
        tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue().decode("latin-1")


@register("Untar")
def op_untar(data, args):
    def _extract(b):
        with tarfile.open(fileobj=io.BytesIO(b), mode="r:*") as tf:
            entries = []
            for m in tf.getmembers():
                if m.isfile():
                    f = tf.extractfile(m)
                    entries.append((m.name, f.read() if f else b""))
            return _format_archive_entries(entries)

    return bytes_to_str(_run_decompressor(data, _extract))


# ---------------------------------------------------------------------------
# 15-16. LZString Compress / LZString Decompress (Pieroxy's lz-string)
# ---------------------------------------------------------------------------

_LZS_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_LZS_B64_REV = {c: i for i, c in enumerate(_LZS_B64)}


def _lzstring_compress_core(uncompressed, bits_per_char, get_char):
    if uncompressed is None:
        return ""
    if uncompressed == "":
        return ""
    dictionary = {}
    dict_to_create = set()
    w = ""
    enlarge_in = 2
    dict_size = 3
    num_bits = 2
    out = []
    data_val = 0
    data_pos = 0

    def _write_bit(bit):
        nonlocal data_val, data_pos
        data_val = (data_val << 1) | (bit & 1)
        if data_pos == bits_per_char - 1:
            data_pos = 0
            out.append(get_char(data_val))
            data_val = 0
        else:
            data_pos += 1

    def _write_bits(nb, val):
        for _ in range(nb):
            _write_bit(val & 1)
            val >>= 1

    def _produce_w(word):
        nonlocal enlarge_in, num_bits
        if word in dict_to_create:
            code = ord(word[0])
            if code < 256:
                _write_bits(num_bits, 0)
                _write_bits(8, code)
            else:
                _write_bits(num_bits, 1)
                _write_bits(16, code)
            enlarge_in -= 1
            if enlarge_in == 0:
                enlarge_in = 1 << num_bits
                num_bits += 1
            dict_to_create.remove(word)
        else:
            _write_bits(num_bits, dictionary[word])
        enlarge_in -= 1
        if enlarge_in == 0:
            enlarge_in = 1 << num_bits
            num_bits += 1

    for c in uncompressed:
        if c not in dictionary:
            dictionary[c] = dict_size
            dict_size += 1
            dict_to_create.add(c)
        wc = w + c
        if wc in dictionary:
            w = wc
        else:
            _produce_w(w)
            dictionary[wc] = dict_size
            dict_size += 1
            w = c

    if w != "":
        _produce_w(w)

    # End-of-stream marker = 2
    _write_bits(num_bits, 2)
    while True:
        data_val <<= 1
        if data_pos == bits_per_char - 1:
            out.append(get_char(data_val))
            break
        data_pos += 1
    return "".join(out)


def _lzstring_decompress_core(length, reset_value, get_next_value):
    if length == 0:
        return ""
    dictionary = {0: 0, 1: 1, 2: 2}
    enlarge_in = 4
    dict_size = 4
    num_bits = 3
    data_val = get_next_value(0)
    data_pos = reset_value
    data_index = 1

    def _read_bits(nb):
        nonlocal data_val, data_pos, data_index
        bits = 0
        power = 1
        maxpower = 1 << nb
        while power != maxpower:
            resb = data_val & data_pos
            data_pos >>= 1
            if data_pos == 0:
                data_pos = reset_value
                data_val = get_next_value(data_index) if data_index < length else 0
                data_index += 1
            if resb > 0:
                bits |= power
            power <<= 1
        return bits

    nxt = _read_bits(2)
    if nxt == 0:
        c = chr(_read_bits(8))
    elif nxt == 1:
        c = chr(_read_bits(16))
    elif nxt == 2:
        return ""
    else:
        return ""

    dictionary[3] = c
    w = c
    result = [c]
    while True:
        if data_index > length + 1:
            return ""
        cc = _read_bits(num_bits)
        if cc == 0:
            dictionary[dict_size] = chr(_read_bits(8))
            cc = dict_size
            dict_size += 1
            enlarge_in -= 1
        elif cc == 1:
            dictionary[dict_size] = chr(_read_bits(16))
            cc = dict_size
            dict_size += 1
            enlarge_in -= 1
        elif cc == 2:
            return "".join(result)

        if enlarge_in == 0:
            enlarge_in = 1 << num_bits
            num_bits += 1

        if cc in dictionary:
            entry = dictionary[cc]
        elif cc == dict_size:
            entry = w + w[0]
        else:
            return ""
        result.append(entry)
        dictionary[dict_size] = w + entry[0]
        dict_size += 1
        enlarge_in -= 1
        w = entry
        if enlarge_in == 0:
            enlarge_in = 1 << num_bits
            num_bits += 1


@register("LZString Compress")
def op_lzstring_compress(data, args):
    a = normalize_args("LZString Compress", args)
    fmt = a[0]
    s = str(data)
    if not s:
        return ""
    if fmt == "Base64":
        res = _lzstring_compress_core(s, 6, lambda idx: _LZS_B64[idx])
        return res + "=" * ((4 - len(res) % 4) % 4)
    if fmt == "UTF16":
        return _lzstring_compress_core(s, 15, lambda idx: chr(idx + 32)) + " "
    return _lzstring_compress_core(s, 16, chr)


@register("LZString Decompress")
def op_lzstring_decompress(data, args):
    a = normalize_args("LZString Decompress", args)
    fmt = a[0]
    s = str(data)
    if not s:
        return ""
    if fmt == "Base64":
        s = s.strip()
        return _lzstring_decompress_core(len(s), 32, lambda i: _LZS_B64_REV.get(s[i], 0))
    if fmt == "UTF16":
        return _lzstring_decompress_core(len(s), 16384, lambda i: ord(s[i]) - 32)
    return _lzstring_decompress_core(len(s), 32768, lambda i: ord(s[i]))


# ---------------------------------------------------------------------------
# 17-18. LZ4 Compress / LZ4 Decompress (Pure-Python LZ4 Frame + Block + xxHash32)
# ---------------------------------------------------------------------------

_XXH_P1 = 0x9E3779B1
_XXH_P2 = 0x85EBCA77
_XXH_P3 = 0xC2B2AE3D
_XXH_P4 = 0x27D4EB2F
_XXH_P5 = 0x165667B1


def _rotl32(x, r):
    x &= 0xFFFFFFFF
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF


def _xxh32(data, seed=0):
    n = len(data)
    pos = 0
    if n >= 16:
        v1 = (seed + _XXH_P1 + _XXH_P2) & 0xFFFFFFFF
        v2 = (seed + _XXH_P2) & 0xFFFFFFFF
        v3 = seed & 0xFFFFFFFF
        v4 = (seed - _XXH_P1) & 0xFFFFFFFF
        while pos + 16 <= n:
            l1, l2, l3, l4 = struct.unpack_from("<IIII", data, pos)
            pos += 16
            v1 = (_rotl32((v1 + l1 * _XXH_P2) & 0xFFFFFFFF, 13) * _XXH_P1) & 0xFFFFFFFF
            v2 = (_rotl32((v2 + l2 * _XXH_P2) & 0xFFFFFFFF, 13) * _XXH_P1) & 0xFFFFFFFF
            v3 = (_rotl32((v3 + l3 * _XXH_P2) & 0xFFFFFFFF, 13) * _XXH_P1) & 0xFFFFFFFF
            v4 = (_rotl32((v4 + l4 * _XXH_P2) & 0xFFFFFFFF, 13) * _XXH_P1) & 0xFFFFFFFF
        h = (_rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12) + _rotl32(v4, 18)) & 0xFFFFFFFF
    else:
        h = (seed + _XXH_P5) & 0xFFFFFFFF
    h = (h + n) & 0xFFFFFFFF
    while pos + 4 <= n:
        k1 = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        h = (_rotl32((h + k1 * _XXH_P3) & 0xFFFFFFFF, 17) * _XXH_P4) & 0xFFFFFFFF
    while pos < n:
        h = (_rotl32((h + data[pos] * _XXH_P5) & 0xFFFFFFFF, 11) * _XXH_P1) & 0xFFFFFFFF
        pos += 1
    h ^= h >> 15
    h = (h * _XXH_P2) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * _XXH_P3) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def _lz4_write_len(out, extra):
    while extra >= 255:
        out.append(255)
        extra -= 255
    out.append(extra)


def _lz4_compress_block(src):
    n = len(src)
    if n == 0:
        return b""
    out = bytearray()
    ht = {}
    anchor = 0
    ip = 0
    match_limit = n - 5
    mf_limit = n - 12

    while ip <= mf_limit:
        key = src[ip:ip + 4]
        ref = ht.get(key, -1)
        ht[key] = ip
        if ref >= 0 and 0 < ip - ref <= 0xFFFF and src[ref:ref + 4] == key:
            # Extend match forward up to match_limit
            offset = ip - ref
            ml = 4
            while ip + ml < match_limit and src[ref + ml] == src[ip + ml]:
                ml += 1
            lit_len = ip - anchor
            t_lit = min(15, lit_len)
            t_ml = min(15, ml - 4)
            out.append((t_lit << 4) | t_ml)
            if lit_len >= 15:
                _lz4_write_len(out, lit_len - 15)
            out.extend(src[anchor:ip])
            out.extend(struct.pack("<H", offset))
            if ml - 4 >= 15:
                _lz4_write_len(out, ml - 4 - 15)
            ip += ml
            anchor = ip
            if ip <= mf_limit:
                ht[src[ip - 2:ip + 2]] = ip - 2
        else:
            ip += 1

    # Emit final literal sequence (required by LZ4 block spec)
    lit_len = n - anchor
    t_lit = min(15, lit_len)
    out.append(t_lit << 4)
    if lit_len >= 15:
        _lz4_write_len(out, lit_len - 15)
    out.extend(src[anchor:])
    return bytes(out)


def _lz4_decompress_block(src, out_buf=None):
    out = out_buf if out_buf is not None else bytearray()
    pos = 0
    n = len(src)
    while pos < n:
        token = src[pos]
        pos += 1
        lit_len = token >> 4
        if lit_len == 15:
            while pos < n:
                b = src[pos]
                pos += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[pos:pos + lit_len])
        pos += lit_len
        if pos >= n:
            break
        offset = struct.unpack_from("<H", src, pos)[0]
        pos += 2
        if offset == 0 or offset > len(out):
            raise ValueError("Invalid LZ4 match offset")
        match_len = (token & 0x0F) + 4
        if match_len == 19:
            while pos < n:
                b = src[pos]
                pos += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - offset
        if offset >= match_len:
            out.extend(out[start:start + match_len])
        else:
            for i in range(match_len):
                out.append(out[start + i])
    return bytes(out)


@register("LZ4 Compress")
def op_lz4_compress(data, args):
    raw = to_bytes(data)
    # Standard LZ4 Frame format: Magic 04 22 4D 18, FLG=0x64 (v01, B.Indep, C.Checksum), BD=0x70 (4MB)
    flg_bd = b"\x64\x70"
    hc = (_xxh32(flg_bd, 0) >> 8) & 0xFF
    frame = bytearray(b"\x04\x22\x4d\x18" + flg_bd + bytes([hc]))
    for i in range(0, len(raw), 65536):
        chunk = raw[i:i + 65536]
        cblk = _lz4_compress_block(chunk)
        if len(cblk) < len(chunk):
            frame.extend(struct.pack("<I", len(cblk)))
            frame.extend(cblk)
        else:
            frame.extend(struct.pack("<I", 0x80000000 | len(chunk)))
            frame.extend(chunk)
    frame.extend(b"\x00\x00\x00\x00")
    frame.extend(struct.pack("<I", _xxh32(raw, 0)))
    return bytes(frame).decode("latin-1")


def _lz4_decompress_any(b):
    if b.startswith(b"\x04\x22\x4d\x18"):
        pos = 4
        flg = b[pos]
        pos += 2  # FLG + BD
        has_b_chk = bool(flg & 0x10)
        has_c_size = bool(flg & 0x08)
        has_c_chk = bool(flg & 0x04)
        has_dict = bool(flg & 0x01)
        if has_c_size:
            pos += 8
        if has_dict:
            pos += 4
        pos += 1  # HC
        out = bytearray()
        while pos + 4 <= len(b):
            bsz = struct.unpack_from("<I", b, pos)[0]
            pos += 4
            if bsz == 0:
                if has_c_chk:
                    pos += 4
                break
            uncompressed = bool(bsz & 0x80000000)
            blen = bsz & 0x7FFFFFFF
            blk = b[pos:pos + blen]
            pos += blen
            if has_b_chk:
                pos += 4
            if uncompressed:
                out.extend(blk)
            else:
                _lz4_decompress_block(blk, out)
        return bytes(out)
    # Fallback: raw LZ4 block
    return _lz4_decompress_block(b)


@register("LZ4 Decompress")
def op_lz4_decompress(data, args):
    return bytes_to_str(_run_decompressor(data, _lz4_decompress_any))


# ---------------------------------------------------------------------------
# 19. LZNT1 Decompress ([MS-XCA] Section 2.5)
# ---------------------------------------------------------------------------

def _lznt1_decompress(buf):
    out = bytearray()
    pos = 0
    n = len(buf)
    while pos + 2 <= n:
        hdr = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        if hdr == 0:
            break
        compressed = bool(hdr & 0x8000)
        clen = (hdr & 0x0FFF) + 1
        end = min(n, pos + clen)
        if not compressed:
            out.extend(buf[pos:end])
            pos = end
            continue
        chunk_out = bytearray()
        cpos = pos
        while cpos < end:
            flags = buf[cpos]
            cpos += 1
            for bit in range(8):
                if cpos >= end:
                    break
                if (flags & (1 << bit)) == 0:
                    chunk_out.append(buf[cpos])
                    cpos += 1
                else:
                    if cpos + 2 > end:
                        cpos = end
                        break
                    tu = struct.unpack_from("<H", buf, cpos)[0]
                    cpos += 2
                    disp = len(chunk_out)
                    pow2 = 16
                    l_mask = 0x0FFF
                    o_shift = 12
                    while disp > pow2:
                        pow2 <<= 1
                        l_mask >>= 1
                        o_shift -= 1
                    length = (tu & l_mask) + 3
                    offset = (tu >> o_shift) + 1
                    if offset > len(chunk_out):
                        raise ValueError("Invalid LZNT1 match offset")
                    for _ in range(length):
                        chunk_out.append(chunk_out[-offset])
        out.extend(chunk_out)
        pos = end
    return bytes(out)


@register("LZNT1 Decompress")
def op_lznt1_decompress(data, args):
    return bytes_to_str(_run_decompressor(data, _lznt1_decompress))


# ---------------------------------------------------------------------------
# 20. XPRESS Decompress ([MS-XCA] Section 2.3 Plain LZ77)
# ---------------------------------------------------------------------------

def _xpress_plain_decompress(buf):
    out = bytearray()
    pos = 0
    n = len(buf)
    flags = 0
    flag_cnt = 0
    shared_nibble = None

    while pos < n:
        if flag_cnt == 0:
            if pos + 4 > n:
                break
            flags = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
            flag_cnt = 32
        flag_cnt -= 1
        if ((flags >> flag_cnt) & 1) == 0:
            if pos >= n:
                break
            out.append(buf[pos])
            pos += 1
        else:
            if pos == n:
                break
            if pos + 2 > n:
                raise ValueError("Truncated XPRESS match")
            mbytes = struct.unpack_from("<H", buf, pos)[0]
            pos += 2
            mlen = mbytes & 7
            moff = (mbytes >> 3) + 1
            if mlen == 7:
                if shared_nibble is None:
                    if pos >= n:
                        raise ValueError("Truncated XPRESS nibble")
                    nb = buf[pos]
                    pos += 1
                    mlen = nb & 0x0F
                    shared_nibble = (nb >> 4) & 0x0F
                else:
                    mlen = shared_nibble
                    shared_nibble = None
                if mlen == 15:
                    if pos >= n:
                        raise ValueError("Truncated XPRESS byte length")
                    mlen = buf[pos]
                    pos += 1
                    if mlen == 255:
                        if pos + 2 > n:
                            raise ValueError("Truncated XPRESS u16 length")
                        mlen = struct.unpack_from("<H", buf, pos)[0]
                        pos += 2
                        if mlen == 0:
                            mlen = struct.unpack_from("<I", buf, pos)[0]
                            pos += 4
                        if mlen < 22:
                            raise ValueError("Invalid XPRESS extended length")
                        mlen -= 22
                    mlen += 15
                mlen += 7
            mlen += 3
            if moff > len(out):
                raise ValueError("Invalid XPRESS match offset")
            for _ in range(mlen):
                out.append(out[-moff])
    return bytes(out)


@register("XPRESS Decompress")
def op_xpress_decompress(data, args):
    return bytes_to_str(_run_decompressor(data, _xpress_plain_decompress))


# ---------------------------------------------------------------------------
# 21. XPRESS LZ77+Huffman Decompress ([MS-XCA] Section 2.4)
# ---------------------------------------------------------------------------

def _xpress_huff_build_table(lengths):
    """Build 15-bit canonical Huffman lookup table (size 32768) mapping top-15 bits -> (sym, bit_len)."""
    max_bits = 15
    bl_count = [0] * (max_bits + 1)
    for ln in lengths:
        if ln > 0:
            bl_count[ln] += 1
    next_code = [0] * (max_bits + 1)
    code = 0
    for bits in range(1, max_bits + 1):
        code = (code + bl_count[bits - 1]) << 1
        next_code[bits] = code
    table = [None] * (1 << max_bits)
    for sym, ln in enumerate(lengths):
        if ln > 0:
            c = next_code[ln]
            next_code[ln] += 1
            shift = max_bits - ln
            base = c << shift
            fill = 1 << shift
            entry = (sym, ln)
            for k in range(base, min(len(table), base + fill)):
                table[k] = entry
    return table


def _xpress_huffman_decompress(buf, target_size):
    out = bytearray()
    pos = 0
    n = len(buf)
    if n == 0 or target_size <= 0:
        return b""

    while len(out) < target_size and pos < n:
        if pos + 256 > n:
            raise ValueError("Truncated XPRESS Huffman header")
        lengths = [0] * 512
        for i in range(256):
            b = buf[pos + i]
            lengths[2 * i] = b & 0x0F
            lengths[2 * i + 1] = (b >> 4) & 0x0F
        pos += 256
        table = _xpress_huff_build_table(lengths)

        # Preload two 16-bit LE words into 32-bit MSB shift register (top-aligned)
        w0 = struct.unpack_from("<H", buf, pos)[0] if pos + 2 <= n else 0
        w1 = struct.unpack_from("<H", buf, pos + 2)[0] if pos + 4 <= n else 0
        pos += 4
        bit_buf = ((w0 << 16) | w1) & 0xFFFFFFFF
        bit_cnt = 32

        def _refill():
            nonlocal bit_buf, bit_cnt, pos
            if bit_cnt < 16:
                w = struct.unpack_from("<H", buf, pos)[0] if pos + 2 <= n else 0
                pos += 2
                bit_buf |= (w & 0xFFFF) << (16 - bit_cnt)
                bit_buf &= 0xFFFFFFFF
                bit_cnt += 16

        def _peek15():
            return (bit_buf >> 17) & 0x7FFF

        def _drop(nb):
            nonlocal bit_buf, bit_cnt
            bit_buf = (bit_buf << nb) & 0xFFFFFFFF
            bit_cnt -= nb
            _refill()

        def _read_bits(nb):
            if nb == 0:
                return 0
            val = (bit_buf >> (32 - nb)) & ((1 << nb) - 1)
            _drop(nb)
            return val

        chunk_limit = min(target_size, len(out) + 65536)
        eof_reached = False
        while len(out) < chunk_limit:
            entry = table[_peek15()]
            if entry is None:
                raise ValueError("Invalid XPRESS Huffman code")
            sym, slen = entry
            _drop(slen)
            if sym < 256:
                out.append(sym)
            else:
                if sym == 256 and pos >= n and len(out) >= target_size:
                    eof_reached = True
                    break
                msym = sym - 256
                off_bits = (msym >> 4) & 0x0F
                mlen = msym & 0x0F
                if sym == 256 and pos > n and bit_buf == 0:
                    eof_reached = True
                    break
                # Per [MS-XCA] 2.4.4, extra length bytes are read from raw byte stream BEFORE offset bits!
                if mlen == 15:
                    if pos >= n:
                        raise ValueError("Truncated XPRESS Huffman extra length")
                    ext = buf[pos]
                    pos += 1
                    if ext == 255:
                        ext16 = struct.unpack_from("<H", buf, pos)[0]
                        pos += 2
                        if ext16 == 0:
                            ext32 = struct.unpack_from("<I", buf, pos)[0]
                            pos += 4
                            mlen = ext32
                        else:
                            mlen = ext16
                        if mlen < 15:
                            raise ValueError("Invalid XPRESS Huffman extended length")
                        mlen -= 15
                    else:
                        mlen = ext
                    mlen += 15
                mlen += 3
                moff = (1 << off_bits) + _read_bits(off_bits)
                if moff > len(out):
                    if sym == 256 and pos >= n:
                        eof_reached = True
                        break
                    raise ValueError("Invalid XPRESS Huffman match offset")
                for _ in range(mlen):
                    out.append(out[-moff])
                    if len(out) >= chunk_limit:
                        break
        if eof_reached:
            break
    return bytes(out[:target_size])


@register("XPRESS LZ77+Huffman Decompress")
def op_xpress_huffman_decompress(data, args):
    a = normalize_args("XPRESS LZ77+Huffman Decompress", args)
    decomp_sz = max(0, int(a[0] or 4096))
    return bytes_to_str(_run_decompressor(data, lambda b: _xpress_huffman_decompress(b, decomp_sz)))
