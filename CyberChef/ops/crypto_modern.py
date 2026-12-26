"""Pure-Python modern symmetric, authenticated, lightweight, and GOST ciphers for CyberChef."""
import hmac
import secrets
import struct

from .core import (
    decode_toggle,
    normalize_args,
    register,
)
from .crypto_ciphers import (
    _block_mode_decrypt,
    _block_mode_encrypt,
    _block_op,
    _fit_iv,
    _fit_key,
    _in_bytes,
    _in_cipher_raw,
    _inc_counter,
    _out_str,
    _pad_data,
    _unpad_data,
    _xor_bytes,
)
from .hashing import (
    M32,
    M64,
    _GOST94_SBOXES,
    _STREEBOG_PI,
    _ascon_p,
    _rotl32,
)


# ---------------------------------------------------------------------------
# 1-2. SM4 (GB/T 32907-2016)
# ---------------------------------------------------------------------------

_SM4_SBOX = (
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
    0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3, 0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9C, 0x42, 0x50, 0xF4, 0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
    0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA, 0x75, 0x8F, 0x3F, 0xA6,
    0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA, 0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8,
    0x68, 0x6B, 0x81, 0xB2, 0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
    0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B, 0x01, 0x21, 0x78, 0x87,
    0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52, 0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E,
    0xEA, 0xBF, 0x8A, 0xD2, 0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
    0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30, 0xF5, 0x8C, 0xB1, 0xE3,
    0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60, 0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F,
    0xD5, 0xDB, 0x37, 0x45, 0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
    0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41, 0x1F, 0x10, 0x5A, 0xD8,
    0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD, 0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0,
    0x89, 0x69, 0x97, 0x4A, 0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E, 0xD7, 0xCB, 0x39, 0x48,
)
_SM4_FK = (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)


def _sm4_tau(a):
    return (
        (_SM4_SBOX[(a >> 24) & 0xFF] << 24)
        | (_SM4_SBOX[(a >> 16) & 0xFF] << 16)
        | (_SM4_SBOX[(a >> 8) & 0xFF] << 8)
        | _SM4_SBOX[a & 0xFF]
    )


def _sm4_pair(key):
    mk = struct.unpack(">4I", _fit_iv(key, 16))
    k = [mk[i] ^ _SM4_FK[i] for i in range(4)]
    rk = []
    for i in range(32):
        ck = (
            (((4 * i) * 7) & 0xFF) << 24
            | (((4 * i + 1) * 7) & 0xFF) << 16
            | (((4 * i + 2) * 7) & 0xFF) << 8
            | (((4 * i + 3) * 7) & 0xFF)
        )
        b = _sm4_tau(k[1] ^ k[2] ^ k[3] ^ ck)
        rk_i = k[0] ^ b ^ _rotl32(b, 13) ^ _rotl32(b, 23)
        rk.append(rk_i)
        k = [k[1], k[2], k[3], rk_i]

    def _crypt(blk16, round_keys):
        x0, x1, x2, x3 = struct.unpack(">4I", blk16)
        for r in round_keys:
            b = _sm4_tau(x1 ^ x2 ^ x3 ^ r)
            t = x0 ^ b ^ _rotl32(b, 2) ^ _rotl32(b, 10) ^ _rotl32(b, 18) ^ _rotl32(b, 24)
            x0, x1, x2, x3 = x1, x2, x3, t
        return struct.pack(">4I", x3, x2, x1, x0)

    rk_rev = rk[::-1]
    return (lambda b: _crypt(b, rk)), (lambda b: _crypt(b, rk_rev))


@register("SM4 Encrypt")
def sm4_encrypt(data, args):
    return _block_op("SM4 Encrypt", data, args, _sm4_pair, 16, encrypt=True)


@register("SM4 Decrypt")
def sm4_decrypt(data, args):
    return _block_op("SM4 Decrypt", data, args, _sm4_pair, 16, encrypt=False)


# ---------------------------------------------------------------------------
# 3-4. Ascon-AEAD128 (NIST SP 800-232)
# ---------------------------------------------------------------------------

def _ascon_init(key16, nonce16, ad):
    k0, k1 = struct.unpack("<2Q", key16)
    n0, n1 = struct.unpack("<2Q", nonce16)
    s = [0x00001000808C0001, k0, k1, n0, n1]
    _ascon_p(s, 12)
    s[3] ^= k0
    s[4] ^= k1
    if ad:
        pos = 0
        while pos + 16 <= len(ad):
            b0, b1 = struct.unpack_from("<2Q", ad, pos)
            s[0] ^= b0
            s[1] ^= b1
            _ascon_p(s, 8)
            pos += 16
        rem = ad[pos:]
        b0, b1 = struct.unpack("<2Q", (rem + b"\x01").ljust(16, b"\x00"))
        s[0] ^= b0
        s[1] ^= b1
        _ascon_p(s, 8)
    s[4] ^= 1 << 63
    return s, k0, k1


@register("Ascon Encrypt")
def ascon_encrypt(data, args):
    a = normalize_args("Ascon Encrypt", args)
    key = _fit_iv(decode_toggle(a[0], "Hex"), 16)
    nonce = _fit_iv(decode_toggle(a[1], "Hex"), 16)
    ad = decode_toggle(a[2], "Hex")
    pt = _in_bytes(data, a[3])

    s, k0, k1 = _ascon_init(key, nonce, ad)
    ct = bytearray()
    pos = 0
    while pos + 16 <= len(pt):
        p0, p1 = struct.unpack_from("<2Q", pt, pos)
        s[0] ^= p0
        s[1] ^= p1
        ct.extend(struct.pack("<2Q", s[0], s[1]))
        _ascon_p(s, 8)
        pos += 16
    rem = pt[pos:]
    p0, p1 = struct.unpack("<2Q", (rem + b"\x01").ljust(16, b"\x00"))
    s[0] ^= p0
    s[1] ^= p1
    ct.extend(struct.pack("<2Q", s[0], s[1])[:len(rem)])

    s[2] ^= k0
    s[3] ^= k1
    _ascon_p(s, 12)
    tag = struct.pack("<2Q", s[3] ^ k0, s[4] ^ k1)
    return _out_str(bytes(ct) + tag, a[4], is_plaintext=False)


@register("Ascon Decrypt")
def ascon_decrypt(data, args):
    a = normalize_args("Ascon Decrypt", args)
    ct_all = _in_cipher_raw(data, a[3])
    if not ct_all:
        return ""
    if len(ct_all) < 16:
        raise ValueError("Ascon ciphertext too short to contain 16-byte authentication tag")
    key = _fit_iv(decode_toggle(a[0], "Hex"), 16)
    nonce = _fit_iv(decode_toggle(a[1], "Hex"), 16)
    ad = decode_toggle(a[2], "Hex")
    ct, tag = ct_all[:-16], ct_all[-16:]

    s, k0, k1 = _ascon_init(key, nonce, ad)
    pt = bytearray()
    pos = 0
    while pos + 16 <= len(ct):
        c0, c1 = struct.unpack_from("<2Q", ct, pos)
        pt.extend(struct.pack("<2Q", s[0] ^ c0, s[1] ^ c1))
        s[0], s[1] = c0, c1
        _ascon_p(s, 8)
        pos += 16
    rem = ct[pos:]
    sb = struct.pack("<2Q", s[0], s[1])
    pt.extend(bytes(x ^ y for x, y in zip(rem, sb[:len(rem)])))
    new_sb = rem + bytes([sb[len(rem)] ^ 0x01]) + sb[len(rem) + 1:]
    s[0], s[1] = struct.unpack("<2Q", new_sb)

    s[2] ^= k0
    s[3] ^= k1
    _ascon_p(s, 12)
    expected_tag = struct.pack("<2Q", s[3] ^ k0, s[4] ^ k1)
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Ascon authentication tag mismatch")
    return _out_str(bytes(pt), a[4], is_plaintext=True)


# ---------------------------------------------------------------------------
# 5-6. PRESENT (ISO/IEC 29192-2:2019)
# ---------------------------------------------------------------------------

_PRESENT_SBOX = (0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2)
_PRESENT_INV_SBOX = tuple(_PRESENT_SBOX.index(i) for i in range(16))


def _present_permute(val, inv=False):
    out = 0
    for i in range(63):
        if (val >> i) & 1:
            dst = (4 * i) % 63 if inv else (16 * i) % 63
            out |= 1 << dst
    return out | (val & (1 << 63))


def _present_pair(key):
    k_bytes = _fit_key(key, (10, 16), 10)
    k = int.from_bytes(k_bytes, "big")
    rk = []
    if len(k_bytes) == 10:
        m80 = (1 << 80) - 1
        for r in range(1, 32):
            rk.append((k >> 16) & M64)
            k = ((k << 61) | (k >> 19)) & m80
            top = _PRESENT_SBOX[(k >> 76) & 0xF]
            k = ((k & ((1 << 76) - 1)) | (top << 76)) ^ (r << 15)
        rk.append((k >> 16) & M64)
    else:
        m128 = (1 << 128) - 1
        for r in range(1, 32):
            rk.append((k >> 64) & M64)
            k = ((k << 61) | (k >> 67)) & m128
            hi = _PRESENT_SBOX[(k >> 124) & 0xF]
            lo = _PRESENT_SBOX[(k >> 120) & 0xF]
            k = ((k & ((1 << 120) - 1)) | (hi << 124) | (lo << 120)) ^ (r << 62)
        rk.append((k >> 64) & M64)

    def enc(blk8):
        s = int.from_bytes(blk8, "big")
        for r in range(31):
            s ^= rk[r]
            ns = 0
            for nib in range(16):
                ns |= _PRESENT_SBOX[(s >> (4 * nib)) & 0xF] << (4 * nib)
            s = _present_permute(ns, inv=False)
        return (s ^ rk[31]).to_bytes(8, "big")

    def dec(blk8):
        s = int.from_bytes(blk8, "big") ^ rk[31]
        for r in range(30, -1, -1):
            s = _present_permute(s, inv=True)
            ns = 0
            for nib in range(16):
                ns |= _PRESENT_INV_SBOX[(s >> (4 * nib)) & 0xF] << (4 * nib)
            s = ns ^ rk[r]
        return s.to_bytes(8, "big")

    return enc, dec


@register("PRESENT Encrypt")
def present_encrypt(data, args):
    return _block_op("PRESENT Encrypt", data, args, _present_pair, 8, encrypt=True, has_pad=True)


@register("PRESENT Decrypt")
def present_decrypt(data, args):
    return _block_op("PRESENT Decrypt", data, args, _present_pair, 8, encrypt=False, has_pad=True)


# ---------------------------------------------------------------------------
# 7-12. TEA, XTEA, XXTEA
# ---------------------------------------------------------------------------

_TEA_DELTA = 0x9E3779B9


def _tea_pair(key):
    k0, k1, k2, k3 = struct.unpack(">4I", _fit_iv(key, 16))

    def enc(blk8):
        v0, v1 = struct.unpack(">2I", blk8)
        s = 0
        for _ in range(32):
            s = (s + _TEA_DELTA) & M32
            v0 = (v0 + (((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1))) & M32
            v1 = (v1 + (((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3))) & M32
        return struct.pack(">2I", v0, v1)

    def dec(blk8):
        v0, v1 = struct.unpack(">2I", blk8)
        s = (_TEA_DELTA * 32) & M32
        for _ in range(32):
            v1 = (v1 - (((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3))) & M32
            v0 = (v0 - (((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1))) & M32
            s = (s - _TEA_DELTA) & M32
        return struct.pack(">2I", v0, v1)

    return enc, dec


def _xtea_pair(key, rounds=32):
    k = struct.unpack(">4I", _fit_iv(key, 16))
    rnds = max(1, int(rounds or 32))

    def enc(blk8):
        v0, v1 = struct.unpack(">2I", blk8)
        s = 0
        for _ in range(rnds):
            v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M32
            s = (s + _TEA_DELTA) & M32
            v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M32
        return struct.pack(">2I", v0, v1)

    def dec(blk8):
        v0, v1 = struct.unpack(">2I", blk8)
        s = (_TEA_DELTA * rnds) & M32
        for _ in range(rnds):
            v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M32
            s = (s - _TEA_DELTA) & M32
            v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M32
        return struct.pack(">2I", v0, v1)

    return enc, dec


@register("TEA Encrypt")
def tea_encrypt(data, args):
    return _block_op("TEA Encrypt", data, args, _tea_pair, 8, encrypt=True, has_pad=True)


@register("TEA Decrypt")
def tea_decrypt(data, args):
    return _block_op("TEA Decrypt", data, args, _tea_pair, 8, encrypt=False, has_pad=True)


@register("XTEA Encrypt")
def xtea_encrypt(data, args):
    return _block_op("XTEA Encrypt", data, args, lambda k, a: _xtea_pair(k, a[6]), 8, encrypt=True, has_pad=True, pass_args=True)


@register("XTEA Decrypt")
def xtea_decrypt(data, args):
    return _block_op("XTEA Decrypt", data, args, lambda k, a: _xtea_pair(k, a[6]), 8, encrypt=False, has_pad=True, pass_args=True)


def _xxtea_mx(z, y, s, k, p, e):
    return (
        ((((z >> 5) ^ ((y << 2) & M32)) + ((y >> 3) ^ ((z << 4) & M32))) & M32)
        ^ (((s ^ y) + (k[(p & 3) ^ e] ^ z)) & M32)
    )


@register("XXTEA Encrypt")
def xxtea_encrypt(data, args):
    a = normalize_args("XXTEA Encrypt", args)
    pt = _in_bytes(data, "Raw")
    if not pt:
        return ""
    k = struct.unpack("<4I", _fit_iv(decode_toggle(a[0], "Hex"), 16))
    pad_len = (-len(pt)) % 4
    words_bytes = pt + b"\x00" * pad_len
    v = list(struct.unpack(f"<{len(words_bytes) // 4}I", words_bytes)) + [len(pt)]
    n = len(v) - 1
    q = 6 + 52 // (n + 1)
    z = v[n]
    s = 0
    for _ in range(q):
        s = (s + _TEA_DELTA) & M32
        e = (s >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            v[p] = (v[p] + _xxtea_mx(z, y, s, k, p, e)) & M32
            z = v[p]
        y = v[0]
        v[n] = (v[n] + _xxtea_mx(z, y, s, k, n, e)) & M32
        z = v[n]
    out = struct.pack(f"<{len(v)}I", *v)
    return _out_str(out, "Raw", is_plaintext=False)


@register("XXTEA Decrypt")
def xxtea_decrypt(data, args):
    a = normalize_args("XXTEA Decrypt", args)
    ct = _in_cipher_raw(data, "Raw")
    if not ct:
        return ""
    if len(ct) < 8 or len(ct) % 4 != 0:
        raise ValueError("XXTEA ciphertext must be at least 8 bytes and a multiple of 4 bytes")
    k = struct.unpack("<4I", _fit_iv(decode_toggle(a[0], "Hex"), 16))
    v = list(struct.unpack(f"<{len(ct) // 4}I", ct))
    n = len(v) - 1
    q = 6 + 52 // (n + 1)
    s = (q * _TEA_DELTA) & M32
    y = v[0]
    for _ in range(q):
        e = (s >> 2) & 3
        for p in range(n, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _xxtea_mx(z, y, s, k, p, e)) & M32
            y = v[p]
        z = v[n]
        v[0] = (v[0] - _xxtea_mx(z, y, s, k, 0, e)) & M32
        y = v[0]
        s = (s - _TEA_DELTA) & M32
    raw = struct.pack(f"<{len(v)}I", *v)
    orig_len = v[-1]
    max_len = (len(v) - 1) * 4
    if orig_len < max_len - 3 or orig_len > max_len:
        raise ValueError("XXTEA decryption failed: invalid length trailer")
    return _out_str(raw[:orig_len], "Raw", is_plaintext=True)


# ---------------------------------------------------------------------------
# 13-14. LS47 (7x7 ElsieFour variant)
# ---------------------------------------------------------------------------

_LS47_ALPHA = "_abcdefghijklmnopqrstuvwxyz.0123456789,-+*/:?!'()"
_LS47_VEC = {ch: (idx % 7, idx // 7) for idx, ch in enumerate(_LS47_ALPHA)}


def _ls47_rotate_row(board, r, shift):
    shift %= 7
    if shift:
        board[r] = board[r][-shift:] + board[r][:-shift]


def _ls47_rotate_col(board, c, shift):
    shift %= 7
    if shift:
        col = [board[r][c] for r in range(7)]
        col = col[-shift:] + col[:-shift]
        for r in range(7):
            board[r][c] = col[r]


def _ls47_find(board, ch):
    for y in range(7):
        row = board[y]
        for x in range(7):
            if row[x] == ch:
                return x, y
    raise ValueError(f"Invalid LS47 character: {ch!r}")


def _ls47_norm(text):
    out = []
    for ch in str(text or ""):
        c = "_" if ch.isspace() else ch.lower()
        if c in _LS47_VEC:
            out.append(c)
    return "".join(out)


def _ls47_board(password):
    board = [list(_LS47_ALPHA[7 * r:7 * (r + 1)]) for r in range(7)]
    i = 0
    for ch in _ls47_norm(password):
        px, py = _ls47_find(board, ch)
        _ls47_rotate_row(board, i, px)
        _ls47_rotate_col(board, i, py)
        i = (i + 1) % 7
    return board


def _ls47_crypt(text, password, encrypt=True):
    board = _ls47_board(password)
    mx, my = 0, 0
    out = []
    for ch in text:
        mvx, mvy = _LS47_VEC[board[my][mx]]
        if encrypt:
            px, py = _ls47_find(board, ch)
            cx, cy = (px + mvx) % 7, (py + mvy) % 7
            c = board[cy][cx]
            out.append(c)
        else:
            cx, cy = _ls47_find(board, ch)
            px, py = (cx - mvx) % 7, (cy - mvy) % 7
            p = board[py][px]
            c = ch
            out.append(p)
        _ls47_rotate_row(board, py, 1)
        if my == py:
            mx = (mx + 1) % 7
        if cy == py:
            cx = (cx + 1) % 7
        _ls47_rotate_col(board, cx, 1)
        if mx == cx:
            my = (my + 1) % 7
        cvx, cvy = _LS47_VEC[c]
        mx = (mx + cvx) % 7
        my = (my + cvy) % 7
    return "".join(out)


@register("LS47 Encrypt")
def ls47_encrypt(data, args):
    a = normalize_args("LS47 Encrypt", args)
    password = str(a[0] or "")
    padding = max(0, int(a[1] if a[1] is not None else 10))
    sig = _ls47_norm(a[2] or "")
    pt = _ls47_norm(data)
    if not pt and padding == 0 and not sig:
        return ""
    pad_prefix = "".join(secrets.choice(_LS47_ALPHA) for _ in range(padding))
    return _ls47_crypt(pad_prefix + pt + sig, password, encrypt=True)


@register("LS47 Decrypt")
def ls47_decrypt(data, args):
    a = normalize_args("LS47 Decrypt", args)
    ct = _ls47_norm(data)
    if not ct:
        return ""
    password = str(a[0] or "")
    padding = max(0, int(a[1] if a[1] is not None else 10))
    pt = _ls47_crypt(ct, password, encrypt=False)
    return pt[padding:]


# ---------------------------------------------------------------------------
# 15-20. GOST 28147-89, Magma (GOST R 34.12-2015), Kuznyechik (GOST R 34.12-2015)
# ---------------------------------------------------------------------------

_GOST_SBOXES = {
    "E-TEST": _GOST94_SBOXES["E-TEST"],
    "D-TEST": _GOST94_SBOXES["E-TEST"],
    "E-A": _GOST94_SBOXES["E-A"],
    "D-A": _GOST94_SBOXES["D-A"],
    "E-B": (
        (8, 4, 11, 1, 3, 5, 0, 9, 2, 14, 10, 12, 13, 6, 7, 15),
        (0, 1, 2, 10, 4, 13, 5, 12, 9, 7, 3, 15, 11, 8, 6, 14),
        (14, 6, 0, 1, 2, 3, 9, 15, 5, 4, 12, 8, 13, 10, 7, 11),
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
        (7, 12, 5, 6, 13, 0, 9, 4, 3, 14, 15, 2, 8, 10, 1, 11),
        (4, 11, 10, 0, 7, 2, 1, 13, 3, 6, 8, 5, 9, 12, 15, 14),
        (6, 11, 2, 12, 5, 9, 15, 0, 10, 1, 3, 14, 4, 8, 7, 13),
    ),
    "E-C": (
        (1, 11, 12, 2, 9, 13, 0, 15, 4, 5, 8, 14, 10, 7, 6, 3),
        (0, 1, 7, 13, 11, 4, 5, 2, 8, 14, 15, 12, 9, 10, 6, 3),
        (8, 2, 5, 0, 4, 9, 15, 10, 3, 7, 12, 13, 6, 14, 1, 11),
        (3, 6, 0, 1, 5, 13, 10, 8, 11, 2, 9, 7, 14, 15, 12, 4),
        (8, 13, 11, 0, 4, 5, 1, 2, 9, 3, 12, 14, 6, 15, 10, 7),
        (3, 10, 13, 12, 1, 2, 0, 11, 7, 5, 9, 4, 8, 15, 14, 6),
        (1, 13, 2, 9, 7, 10, 6, 0, 8, 12, 4, 5, 15, 3, 11, 14),
        (11, 10, 15, 5, 0, 12, 14, 8, 6, 2, 3, 9, 1, 7, 13, 4),
    ),
    "E-D": (
        (15, 12, 2, 10, 6, 4, 5, 0, 7, 9, 14, 13, 1, 11, 8, 3),
        (11, 6, 3, 4, 12, 15, 14, 2, 7, 13, 8, 0, 5, 10, 9, 1),
        (1, 12, 11, 0, 15, 6, 9, 2, 7, 13, 10, 3, 14, 8, 5, 4),
        (1, 15, 13, 0, 5, 7, 10, 4, 9, 2, 3, 14, 6, 11, 8, 12),
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 10, 15, 5, 0, 12, 14, 8, 6, 2, 3, 9, 1, 7, 13, 4),
    ),
    "E-Z": (
        (12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1),
        (6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15),
        (11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0),
        (12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11),
        (7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12),
        (5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0),
        (8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7),
        (1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2),
    ),
}
_GOST_SBOXES["E-SC"] = _GOST_SBOXES["E-B"]
_GOST_SBOXES["D-SC"] = _GOST_SBOXES["D-A"]

_GOST_MESH_C = bytes.fromhex(
    "6900722264c904238d3adb9646e92ac4"
    "18feac9400ed0712c086dcc2ef4ca92b"
)

_GOST28147_ENC_SCHED = (
    0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7,
    7, 6, 5, 4, 3, 2, 1, 0,
)
_GOST28147_DEC_SCHED = (
    0, 1, 2, 3, 4, 5, 6, 7,
    7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0,
)


def _gost28147_rounds(blk8, keys, sbox, sched, swap_final=True, magma=False):
    endian = ">2I" if magma else "<2I"
    a, b = struct.unpack(endian, blk8)
    n1, n2 = (b, a) if magma else (a, b)
    for k_idx in sched:
        cm = (n1 + keys[k_idx]) & M32
        s = 0
        for i in range(8):
            s |= sbox[i][(cm >> (4 * i)) & 0x0F] << (4 * i)
        n1, n2 = _rotl32(s, 11) ^ n2, n1
    if swap_final:
        return struct.pack(endian, n1, n2) if magma else struct.pack(endian, n2, n1)
    return struct.pack(endian, n2, n1) if magma else struct.pack(endian, n1, n2)


def _gost28147_pair(key, sbox_name="E-TEST", magma=False):
    key32 = _fit_iv(key, 32)
    sbox = _GOST_SBOXES["E-Z"] if magma else _GOST_SBOXES.get(sbox_name, _GOST_SBOXES["E-TEST"])
    keys = struct.unpack(">8I" if magma else "<8I", key32)
    return (
        lambda b: _gost28147_rounds(b, keys, sbox, _GOST28147_ENC_SCHED, True, magma),
        lambda b: _gost28147_rounds(b, keys, sbox, _GOST28147_DEC_SCHED, True, magma),
    )


# Kuznyechik (GOST R 34.12-2015, RFC 7801)
_KUZ_PI = _STREEBOG_PI
_KUZ_PI_INV = tuple(_KUZ_PI.index(i) for i in range(256))
_KUZ_L_VEC = (148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1)


def _kuz_gf_mul(a, b):
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0xC3
        b >>= 1
    return res


_KUZ_GF_TBL = {c: tuple(_kuz_gf_mul(x, c) for x in range(256)) for c in set(_KUZ_L_VEC)}


def _kuz_r(state):
    acc = 0
    for x, c in zip(state, _KUZ_L_VEC):
        acc ^= _KUZ_GF_TBL[c][x]
    return bytes([acc]) + state[:-1]


def _kuz_r_inv(state):
    acc = state[0]
    tail = state[1:]
    for x, c in zip(tail, _KUZ_L_VEC[:-1]):
        acc ^= _KUZ_GF_TBL[c][x]
    return tail + bytes([acc])


def _kuz_l(state):
    for _ in range(16):
        state = _kuz_r(state)
    return state


def _kuz_l_inv(state):
    for _ in range(16):
        state = _kuz_r_inv(state)
    return state


def _kuz_lsx(state, key16):
    return _kuz_l(bytes(_KUZ_PI[b] for b in _xor_bytes(state, key16)))


_KUZ_C = tuple(_kuz_l(bytes(15) + bytes([i])) for i in range(1, 33))


def _kuz_pair(key):
    key32 = _fit_iv(key, 32)
    k1, k2 = key32[:16], key32[16:]
    rks = [k1, k2]
    for grp in range(4):
        for i in range(8):
            k1, k2 = _xor_bytes(_kuz_lsx(k1, _KUZ_C[8 * grp + i]), k2), k1
        rks.append(k1)
        rks.append(k2)

    def enc(blk16):
        s = blk16
        for i in range(9):
            s = _kuz_lsx(s, rks[i])
        return _xor_bytes(s, rks[9])

    def dec(blk16):
        s = _xor_bytes(blk16, rks[9])
        for i in range(8, -1, -1):
            s = _kuz_l_inv(s)
            s = bytes(_KUZ_PI_INV[b] for b in s)
            s = _xor_bytes(s, rks[i])
        return s

    return enc, dec


def _gost_cipher_spec(alg, key, sbox_name="E-TEST"):
    alg_s = str(alg or "").upper()
    if "KUZNYECHIK" in alg_s:
        enc, dec = _kuz_pair(key)
        return enc, dec, 16, False
    magma = "MAGMA" in alg_s
    enc, dec = _gost28147_pair(key, sbox_name, magma=magma)
    return enc, dec, 8, magma


def _gost_mesh_step(alg, key, sbox_name, iv, bs):
    enc, dec, _, _ = _gost_cipher_spec(alg, key, sbox_name)
    new_key = b"".join(dec(_GOST_MESH_C[i:i + bs]) for i in range(0, 32, bs))
    enc_new, _, _, _ = _gost_cipher_spec(alg, new_key, sbox_name)
    new_iv = enc_new(iv) if iv else iv
    return new_key, new_iv


def _gost_crypt(alg, key, sbox_name, data_bytes, mode, iv, padding, meshing, encrypt=True):
    if str(meshing or "NO").upper() != "CP":
        enc, dec, bs, _ = _gost_cipher_spec(alg, key, sbox_name)
        iv_b = _fit_iv(iv, bs)
        if encrypt:
            return _block_mode_encrypt(enc, bs, data_bytes, mode, iv_b, padding)
        return _block_mode_decrypt(enc, dec, bs, data_bytes, mode, iv_b, padding)

    bs = 16 if "KUZNYECHIK" in str(alg or "").upper() else 8
    m = str(mode or "ECB").upper()
    if encrypt:
        buf = _pad_data(data_bytes, bs, padding) if m in ("ECB", "CBC") else data_bytes
    else:
        if m in ("ECB", "CBC") and len(data_bytes) % bs != 0:
            raise ValueError(f"Ciphertext length must be a multiple of {bs}")
        buf = data_bytes

    out = bytearray()
    cur_key = _fit_iv(key, 32)
    cur_iv = _fit_iv(iv, bs)
    for off in range(0, len(buf), 1024):
        if off > 0:
            cur_key, cur_iv = _gost_mesh_step(alg, cur_key, sbox_name, cur_iv, bs)
        chunk = buf[off:off + 1024]
        e_fn, d_fn, _, _ = _gost_cipher_spec(alg, cur_key, sbox_name)
        if m in ("ECB", "CBC", "CFB"):
            res = (
                _block_mode_encrypt(e_fn, bs, chunk, m, cur_iv, "NO")
                if encrypt
                else _block_mode_decrypt(e_fn, d_fn, bs, chunk, m, cur_iv, "NO")
            )
            out.extend(res)
            if m in ("CBC", "CFB") and chunk:
                cur_iv = (res if encrypt else chunk)[-bs:]
        elif m == "OFB":
            for i in range(0, len(chunk), bs):
                seg = chunk[i:i + bs]
                cur_iv = e_fn(cur_iv)
                out.extend(_xor_bytes(seg, cur_iv[:len(seg)]))
        elif m == "CTR":
            for i in range(0, len(chunk), bs):
                seg = chunk[i:i + bs]
                out.extend(_xor_bytes(seg, e_fn(cur_iv)[:len(seg)]))
                cur_iv = _inc_counter(cur_iv)
        else:
            raise ValueError(f"Unsupported mode: {mode}")

    res_bytes = bytes(out)
    if not encrypt and m in ("ECB", "CBC"):
        res_bytes = _unpad_data(res_bytes, bs, padding)
    return res_bytes


@register("GOST Encrypt")
def gost_encrypt(data, args):
    a = normalize_args("GOST Encrypt", args)
    key = decode_toggle(a[0], "Hex")
    iv = decode_toggle(a[1], "Hex")
    pt = _in_bytes(data, a[2])
    ct = _gost_crypt(a[4], key, a[5], pt, a[6], iv, a[8], a[7], encrypt=True)
    return _out_str(ct, a[3], is_plaintext=False)


@register("GOST Decrypt")
def gost_decrypt(data, args):
    a = normalize_args("GOST Decrypt", args)
    ct = _in_cipher_raw(data, a[2])
    if not ct:
        return ""
    key = decode_toggle(a[0], "Hex")
    iv = decode_toggle(a[1], "Hex")
    pt = _gost_crypt(a[4], key, a[5], ct, a[6], iv, a[8], a[7], encrypt=False)
    return _out_str(pt, a[3], is_plaintext=True)


# GOST MAC (28147-89 IMIT & 34.13-2015 CMAC)
_GOST28147_IMIT_SCHED = (0, 1, 2, 3, 4, 5, 6, 7) * 2


def _cmac_subkeys(enc_fn, bs):
    rb = 0x1B if bs == 8 else 0x87
    mask = (1 << (8 * bs)) - 1
    l_val = int.from_bytes(enc_fn(b"\x00" * bs), "big")
    k1 = ((l_val << 1) & mask) ^ (rb if (l_val >> (8 * bs - 1)) & 1 else 0)
    k2 = ((k1 << 1) & mask) ^ (rb if (k1 >> (8 * bs - 1)) & 1 else 0)
    return k1.to_bytes(bs, "big"), k2.to_bytes(bs, "big")


def _gost_mac(alg, key, sbox_name, iv, msg, mac_bits=32):
    key32 = _fit_iv(key, 32)
    alg_s = str(alg or "").upper()
    if "KUZNYECHIK" in alg_s or "MAGMA" in alg_s:
        enc_fn, _, bs, _ = _gost_cipher_spec(alg, key32, sbox_name)
        k1, k2 = _cmac_subkeys(enc_fn, bs)
        state = _fit_iv(iv, bs) if iv else (b"\x00" * bs)
        n_blocks = max(1, (len(msg) + bs - 1) // bs)
        for i in range(n_blocks - 1):
            blk = msg[i * bs:(i + 1) * bs]
            state = enc_fn(_xor_bytes(state, blk))
        last = msg[(n_blocks - 1) * bs:]
        if len(msg) > 0 and len(last) == bs:
            last_blk = _xor_bytes(last, k1)
        else:
            last_blk = _xor_bytes((last + b"\x80").ljust(bs, b"\x00"), k2)
        tag = enc_fn(_xor_bytes(state, last_blk))
    else:
        sbox = _GOST_SBOXES.get(sbox_name, _GOST_SBOXES["E-TEST"])
        keys = struct.unpack("<8I", key32)
        state = _fit_iv(iv, 8) if iv else (b"\x00" * 8)
        padded = msg if (len(msg) >= 8 and len(msg) % 8 == 0) else (msg + b"\x00" * (8 - len(msg) % 8 if msg else 8))
        for i in range(0, len(padded), 8):
            state = _gost28147_rounds(_xor_bytes(state, padded[i:i + 8]), keys, sbox, _GOST28147_IMIT_SCHED, False)
        tag = state

    bits = max(1, min(len(tag) * 8, int(mac_bits or 32)))
    n_bytes = (bits + 7) // 8
    out = bytearray(tag[:n_bytes])
    rem_bits = bits % 8
    if rem_bits:
        out[-1] &= (0xFF << (8 - rem_bits)) & 0xFF
    return bytes(out)


@register("GOST Sign")
def gost_sign(data, args):
    a = normalize_args("GOST Sign", args)
    key = decode_toggle(a[0], "Hex")
    iv = decode_toggle(a[1], "Hex")
    msg = _in_bytes(data, a[2])
    mac = _gost_mac(a[4], key, a[5], iv, msg, a[6])
    return _out_str(mac, a[3], is_plaintext=False)


@register("GOST Verify")
def gost_verify(data, args):
    a = normalize_args("GOST Verify", args)
    key = decode_toggle(a[0], "Hex")
    iv = decode_toggle(a[1], "Hex")
    expected = decode_toggle(a[2], "Hex")
    if not expected:
        return "Verification failed"
    msg = _in_bytes(data, a[3])
    actual = _gost_mac(a[4], key, a[5], iv, msg, len(expected) * 8)
    return "Verified" if hmac.compare_digest(actual, expected) else "Verification failed"


# GOST Key Wrap / Unwrap (RFC 4357 §6.3 / §6.5)
def _gost_diversify_kek(alg, kek32, ukm8, sbox_name):
    cur = _fit_iv(kek32, 32)
    ukm = _fit_iv(ukm8, 8)
    for i in range(8):
        s1, s2 = 0, 0
        mask_byte = ukm[i]
        for j in range(8):
            w = struct.unpack_from("<I", cur, 4 * j)[0]
            if (mask_byte >> j) & 1:
                s1 = (s1 + w) & M32
            else:
                s2 = (s2 + w) & M32
        s_iv = struct.pack("<2I", s1, s2)
        cur = _gost_crypt(alg, cur, sbox_name, cur, "CFB", s_iv, "NO", "NO", encrypt=True)
    return cur


def _gost_wrap_kek(alg, kek, ukm, sbox_name, wrap_mode):
    wm = str(wrap_mode or "NO").upper()
    kek32 = _fit_iv(kek, 32)
    ukm8 = _fit_iv(ukm, 8)
    if wm == "CP":
        return _gost_diversify_kek(alg, kek32, ukm8, sbox_name), ukm8
    if wm == "SC":
        d_kek = _gost_diversify_kek(alg, kek32, bytes(b ^ 0x55 for b in ukm8), sbox_name)
        return d_kek, ukm8
    return kek32, ukm8


@register("GOST Key Wrap")
def gost_key_wrap(data, args):
    a = normalize_args("GOST Key Wrap", args)
    kek = decode_toggle(a[0], "Hex")
    ukm = decode_toggle(a[1], "Hex")
    cek = _in_bytes(data, a[2])
    alg, sbox_name, wrap_mode = a[4], a[5], a[6]
    _, _, bs, _ = _gost_cipher_spec(alg, kek, sbox_name)
    if len(cek) == 0:
        cek_padded = b"\x00" * bs
    elif len(cek) % bs != 0:
        cek_padded = cek + b"\x00" * (bs - len(cek) % bs)
    else:
        cek_padded = cek
    w_kek, iv_mac = _gost_wrap_kek(alg, kek, ukm, sbox_name, wrap_mode)
    cek_enc = _gost_crypt(alg, w_kek, sbox_name, cek_padded, "ECB", b"", "NO", "NO", encrypt=True)
    cek_mac = _gost_mac(alg, w_kek, sbox_name, iv_mac, cek_padded, 32)
    return _out_str(cek_enc + cek_mac, a[3], is_plaintext=False)


@register("GOST Key Unwrap")
def gost_key_unwrap(data, args):
    a = normalize_args("GOST Key Unwrap", args)
    wrapped = _in_cipher_raw(data, a[2])
    if not wrapped:
        return ""
    kek = decode_toggle(a[0], "Hex")
    ukm = decode_toggle(a[1], "Hex")
    alg, sbox_name, wrap_mode = a[4], a[5], a[6]
    _, _, bs, _ = _gost_cipher_spec(alg, kek, sbox_name)
    if len(wrapped) < bs + 4 or (len(wrapped) - 4) % bs != 0:
        raise ValueError("Invalid GOST wrapped key length")
    cek_enc, cek_mac = wrapped[:-4], wrapped[-4:]
    w_kek, iv_mac = _gost_wrap_kek(alg, kek, ukm, sbox_name, wrap_mode)
    cek = _gost_crypt(alg, w_kek, sbox_name, cek_enc, "ECB", b"", "NO", "NO", encrypt=False)
    expected_mac = _gost_mac(alg, w_kek, sbox_name, iv_mac, cek, 32)
    if not hmac.compare_digest(cek_mac, expected_mac):
        raise ValueError("GOST Key Unwrap MAC verification failed")
    return _out_str(cek, a[3], is_plaintext=True)
