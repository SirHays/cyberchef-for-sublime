"""Pure-Python symmetric ciphers, classical ciphers, KDFs, tokens, and rotor machines for CyberChef."""
import base64
import hashlib
import hmac
import math
import os
import struct
import time

from .core import (
    register,
    to_bytes,
    latin1_bytes,
    bytes_to_str,
    hex_to_bytes,
    decode_toggle,
    normalize_args,
)


# ---------------------------------------------------------------------------
# Input / Output helpers & Block Cipher Mode Engine
# ---------------------------------------------------------------------------

def _in_bytes(data, fmt):
    f = str(fmt or "Raw").strip().upper()
    if f == "HEX":
        return hex_to_bytes(data)
    if f == "BASE64":
        s = str(data).strip()
        s += "=" * ((4 - len(s) % 4) % 4)
        return base64.b64decode(s)
    if f == "LATIN1":
        return latin1_bytes(data)
    if f in ("UTF16", "UTF16LE"):
        return str(data).encode("utf-16-le")
    if f == "UTF16BE":
        return str(data).encode("utf-16-be")
    if f == "UTF8":
        return str(data).encode("utf-8")
    if isinstance(data, str) and any(0x80 <= ord(c) <= 0xFF for c in data[:128]) and not any(ord(c) > 0xFF for c in data):
        return latin1_bytes(data)
    return to_bytes(data)


def _in_cipher_raw(data, fmt):
    f = str(fmt or "Raw").strip().upper()
    return _in_bytes(data, f if f in ("HEX", "BASE64") else "LATIN1")


def _out_str(b, fmt, is_plaintext=False):
    f = str(fmt or "Hex").strip().upper()
    if f == "HEX":
        return b.hex()
    if f == "BASE64":
        return base64.b64encode(b).decode("ascii")
    if f == "LATIN1":
        return b.decode("latin-1")
    if f in ("UTF16", "UTF16LE"):
        return b.decode("utf-16-le", "replace")
    if f == "UTF16BE":
        return b.decode("utf-16-be", "replace")
    if f == "UTF8":
        return b.decode("utf-8", "replace")
    if is_plaintext:
        return bytes_to_str(b)
    return b.decode("latin-1")


def _fit_key(key, valid_sizes, default_size=16):
    if not key:
        return b"\x00" * default_size
    if len(key) in valid_sizes:
        return key
    for sz in sorted(valid_sizes):
        if len(key) < sz:
            return key + b"\x00" * (sz - len(key))
    max_sz = max(valid_sizes)
    return key[:max_sz]


def _fit_iv(iv, size):
    if not iv:
        return b"\x00" * size
    if len(iv) < size:
        return iv + b"\x00" * (size - len(iv))
    return iv[:size]


def _xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _pad_data(data, block_size, scheme="PKCS7"):
    sc = str(scheme or "PKCS7").upper()
    if sc in ("PKCS7", "PKCS5"):
        pad_len = block_size - (len(data) % block_size)
        return data + bytes([pad_len]) * pad_len
    if sc == "ZERO":
        rem = len(data) % block_size
        return data if rem == 0 and len(data) > 0 else data + b"\x00" * ((block_size - rem) % block_size)
    if sc == "BIT":
        rem = (len(data) + 1) % block_size
        zeros = (block_size - rem) % block_size
        return data + b"\x80" + b"\x00" * zeros
    if sc == "RANDOM":
        pad_len = block_size - (len(data) % block_size)
        return data + os.urandom(pad_len - 1) + bytes([pad_len])
    # NO padding: pad with zeros only if non-multiple so block loop stays aligned
    rem = len(data) % block_size
    if rem:
        return data + b"\x00" * (block_size - rem)
    return data


def _unpad_data(data, block_size, scheme="PKCS7"):
    if not data:
        return b""
    sc = str(scheme or "PKCS7").upper()
    if sc in ("PKCS7", "PKCS5"):
        pad_len = data[-1]
        if pad_len < 1 or pad_len > block_size or len(data) < pad_len:
            raise ValueError("Invalid PKCS#7 padding")
        if any(b != pad_len for b in data[-pad_len:]):
            raise ValueError("Invalid PKCS#7 padding bytes")
        return data[:-pad_len]
    if sc == "ZERO":
        return data.rstrip(b"\x00")
    if sc == "BIT":
        idx = data.rfind(b"\x80")
        if idx != -1 and all(b == 0 for b in data[idx + 1:]):
            return data[:idx]
        return data
    if sc == "RANDOM":
        pad_len = data[-1]
        if 1 <= pad_len <= block_size and len(data) >= pad_len:
            return data[:-pad_len]
        return data
    return data


def _inc_counter(ctr_bytes):
    val = (int.from_bytes(ctr_bytes, "big") + 1) & ((1 << (8 * len(ctr_bytes))) - 1)
    return val.to_bytes(len(ctr_bytes), "big")


def _inc_gcm_j(j_bytes):
    prefix = j_bytes[:12]
    c = (struct.unpack(">I", j_bytes[12:16])[0] + 1) & 0xFFFFFFFF
    return prefix + struct.pack(">I", c)


def _gf128_mul(x, y):
    """Multiply two 128-bit integers in GF(2^128) with GCM polynomial x^128 + x^7 + x^2 + x + 1."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h_int, aad, ct):
    def _blocks(buf):
        rem = len(buf) % 16
        if rem:
            buf = buf + b"\x00" * (16 - rem)
        for i in range(0, len(buf), 16):
            yield int.from_bytes(buf[i:i + 16], "big")

    y = 0
    for blk in _blocks(aad):
        y = _gf128_mul(y ^ blk, h_int)
    for blk in _blocks(ct):
        y = _gf128_mul(y ^ blk, h_int)
    lengths = ((len(aad) * 8) << 64) | (len(ct) * 8)
    y = _gf128_mul(y ^ lengths, h_int)
    return y.to_bytes(16, "big")


def _gcm_init_j0(h_int, iv):
    if len(iv) == 12:
        return iv + b"\x00\x00\x00\x01"
    return _ghash(h_int, b"", iv)


def _gcm_gctr(enc_block, icb, data):
    if not data:
        return b""
    out = bytearray()
    cb = icb
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        ks = enc_block(cb)
        out.extend(_xor_bytes(chunk, ks[:len(chunk)]))
        cb = _inc_gcm_j(cb)
    return bytes(out)


def _gcm_encrypt(enc_block, pt, iv, aad=b""):
    h_int = int.from_bytes(enc_block(b"\x00" * 16), "big")
    j0 = _gcm_init_j0(h_int, iv)
    ct = _gcm_gctr(enc_block, _inc_gcm_j(j0), pt)
    s = _ghash(h_int, aad, ct)
    tag = _xor_bytes(enc_block(j0), s)
    return ct, tag


def _gcm_decrypt(enc_block, ct, iv, tag, aad=b""):
    h_int = int.from_bytes(enc_block(b"\x00" * 16), "big")
    j0 = _gcm_init_j0(h_int, iv)
    s = _ghash(h_int, aad, ct)
    expected_tag = _xor_bytes(enc_block(j0), s)
    if not hmac.compare_digest(expected_tag[:len(tag)], tag) or len(tag) < 4:
        raise ValueError("GCM authentication tag mismatch")
    return _gcm_gctr(enc_block, _inc_gcm_j(j0), ct)


def _block_mode_encrypt(enc_block, block_size, pt, mode, iv=b"", padding="PKCS7"):
    m_raw = str(mode or "CBC").upper()
    if "/" in m_raw:
        m_base, pad_part = m_raw.split("/", 1)
        if "NOPADDING" in pad_part:
            padding = "NO"
    else:
        m_base = m_raw
    iv_b = _fit_iv(iv, block_size)

    if m_base == "ECB":
        padded = _pad_data(pt, block_size, padding)
        return b"".join(enc_block(padded[i:i + block_size]) for i in range(0, len(padded), block_size))
    if m_base == "CBC":
        padded = _pad_data(pt, block_size, padding)
        out = bytearray()
        prev = iv_b
        for i in range(0, len(padded), block_size):
            prev = enc_block(_xor_bytes(padded[i:i + block_size], prev))
            out.extend(prev)
        return bytes(out)
    if m_base == "CFB":
        out = bytearray()
        prev = iv_b
        for i in range(0, len(pt), block_size):
            chunk = pt[i:i + block_size]
            ks = enc_block(prev)
            c = _xor_bytes(chunk, ks[:len(chunk)])
            out.extend(c)
            prev = c if len(c) == block_size else (prev[len(c):] + c)
        return bytes(out)
    if m_base == "OFB":
        out = bytearray()
        prev = iv_b
        for i in range(0, len(pt), block_size):
            chunk = pt[i:i + block_size]
            prev = enc_block(prev)
            out.extend(_xor_bytes(chunk, prev[:len(chunk)]))
        return bytes(out)
    if m_base == "CTR":
        out = bytearray()
        ctr = iv_b
        for i in range(0, len(pt), block_size):
            chunk = pt[i:i + block_size]
            ks = enc_block(ctr)
            out.extend(_xor_bytes(chunk, ks[:len(chunk)]))
            ctr = _inc_counter(ctr)
        return bytes(out)
    raise ValueError(f"Unsupported mode: {mode}")


def _block_mode_decrypt(enc_block, dec_block, block_size, ct, mode, iv=b"", padding="PKCS7"):
    m_raw = str(mode or "CBC").upper()
    if "/" in m_raw:
        m_base, pad_part = m_raw.split("/", 1)
        if "NOPADDING" in pad_part:
            padding = "NO"
    else:
        m_base = m_raw
    iv_b = _fit_iv(iv, block_size)

    if m_base == "ECB":
        if len(ct) % block_size != 0:
            raise ValueError(f"Ciphertext length must be a multiple of {block_size}")
        raw = b"".join(dec_block(ct[i:i + block_size]) for i in range(0, len(ct), block_size))
        return _unpad_data(raw, block_size, padding)
    if m_base == "CBC":
        if len(ct) % block_size != 0:
            raise ValueError(f"Ciphertext length must be a multiple of {block_size}")
        out = bytearray()
        prev = iv_b
        for i in range(0, len(ct), block_size):
            blk = ct[i:i + block_size]
            out.extend(_xor_bytes(dec_block(blk), prev))
            prev = blk
        return _unpad_data(bytes(out), block_size, padding)
    if m_base == "CFB":
        out = bytearray()
        prev = iv_b
        for i in range(0, len(ct), block_size):
            chunk = ct[i:i + block_size]
            ks = enc_block(prev)
            p = _xor_bytes(chunk, ks[:len(chunk)])
            out.extend(p)
            prev = chunk if len(chunk) == block_size else (prev[len(chunk):] + chunk)
        return bytes(out)
    if m_base == "OFB":
        return _block_mode_encrypt(enc_block, block_size, ct, "OFB", iv_b, "NO")
    if m_base == "CTR":
        return _block_mode_encrypt(enc_block, block_size, ct, "CTR", iv_b, "NO")
    raise ValueError(f"Unsupported mode: {mode}")


def _block_op(op_name, data, args, pair_fn, block_size, encrypt=True, has_pad=False, pass_args=False):
    a = normalize_args(op_name, args)
    key = decode_toggle(a[0], "Hex")
    iv = decode_toggle(a[1], "Hex")
    pad = a[5] if has_pad else "PKCS7"
    if encrypt:
        raw = _in_bytes(data, a[3])
    else:
        raw = _in_cipher_raw(data, a[3])
        if not raw:
            return ""
    pair = pair_fn(key, a) if pass_args else pair_fn(key)
    enc, dec = pair[0], pair[1]
    bs = pair[2] if len(pair) > 2 else block_size
    res = _block_mode_encrypt(enc, bs, raw, a[2], iv, pad) if encrypt else _block_mode_decrypt(enc, dec, bs, raw, a[2], iv, pad)
    return _out_str(res, a[4], is_plaintext=not encrypt)


# ---------------------------------------------------------------------------
# 1. AES (FIPS 197), RFC 3394 Key Wrap, and Fernet
# ---------------------------------------------------------------------------

_AES_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_AES_INV_SBOX = [0] * 256
for _idx, _val in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_val] = _idx

_AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
_GF_MUL2 = [((x << 1) ^ 0x11B) & 0xFF if (x & 0x80) else (x << 1) for x in range(256)]
_GF_MUL3 = [_GF_MUL2[x] ^ x for x in range(256)]
_GF_MUL9 = [_GF_MUL2[_GF_MUL2[_GF_MUL2[x]]] ^ x for x in range(256)]
_GF_MUL11 = [_GF_MUL2[_GF_MUL2[_GF_MUL2[x]] ^ x] ^ x for x in range(256)]
_GF_MUL13 = [_GF_MUL2[_GF_MUL2[_GF_MUL2[x] ^ x]] ^ x for x in range(256)]
_GF_MUL14 = [_GF_MUL2[_GF_MUL2[_GF_MUL2[x] ^ x] ^ x] for x in range(256)]


def _aes_expand_key(key):
    key = _fit_key(key, (16, 24, 32), 16)
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    total = 4 * (nr + 1)
    for i in range(nk, total):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // nk], _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        elif nk > 6 and i % nk == 4:
            temp = [_AES_SBOX[b] for b in temp]
        prev = w[i - nk]
        w.append([prev[j] ^ temp[j] for j in range(4)])
    rks = []
    for r in range(nr + 1):
        rk = []
        for c in range(4):
            rk.extend(w[4 * r + c])
        rks.append(rk)
    return rks, nr


def _aes_cipher_pair(key):
    rks, nr = _aes_expand_key(key)
    sbox = _AES_SBOX
    isbox = _AES_INV_SBOX
    m2, m3 = _GF_MUL2, _GF_MUL3
    m9, m11, m13, m14 = _GF_MUL9, _GF_MUL11, _GF_MUL13, _GF_MUL14

    def enc(blk):
        s = [blk[i] ^ rks[0][i] for i in range(16)]
        for r in range(1, nr):
            rk = rks[r]
            t0, t1, t2, t3 = sbox[s[0]], sbox[s[5]], sbox[s[10]], sbox[s[15]]
            t4, t5, t6, t7 = sbox[s[4]], sbox[s[9]], sbox[s[14]], sbox[s[3]]
            t8, t9, t10, t11 = sbox[s[8]], sbox[s[13]], sbox[s[2]], sbox[s[7]]
            t12, t13, t14, t15 = sbox[s[12]], sbox[s[1]], sbox[s[6]], sbox[s[11]]
            s = [
                m2[t0] ^ m3[t1] ^ t2 ^ t3 ^ rk[0],
                t0 ^ m2[t1] ^ m3[t2] ^ t3 ^ rk[1],
                t0 ^ t1 ^ m2[t2] ^ m3[t3] ^ rk[2],
                m3[t0] ^ t1 ^ t2 ^ m2[t3] ^ rk[3],
                m2[t4] ^ m3[t5] ^ t6 ^ t7 ^ rk[4],
                t4 ^ m2[t5] ^ m3[t6] ^ t7 ^ rk[5],
                t4 ^ t5 ^ m2[t6] ^ m3[t7] ^ rk[6],
                m3[t4] ^ t5 ^ t6 ^ m2[t7] ^ rk[7],
                m2[t8] ^ m3[t9] ^ t10 ^ t11 ^ rk[8],
                t8 ^ m2[t9] ^ m3[t10] ^ t11 ^ rk[9],
                t8 ^ t9 ^ m2[t10] ^ m3[t11] ^ rk[10],
                m3[t8] ^ t9 ^ t10 ^ m2[t11] ^ rk[11],
                m2[t12] ^ m3[t13] ^ t14 ^ t15 ^ rk[12],
                t12 ^ m2[t13] ^ m3[t14] ^ t15 ^ rk[13],
                t12 ^ t13 ^ m2[t14] ^ m3[t15] ^ rk[14],
                m3[t12] ^ t13 ^ t14 ^ m2[t15] ^ rk[15],
            ]
        rk = rks[nr]
        return bytes([
            sbox[s[0]] ^ rk[0], sbox[s[5]] ^ rk[1], sbox[s[10]] ^ rk[2], sbox[s[15]] ^ rk[3],
            sbox[s[4]] ^ rk[4], sbox[s[9]] ^ rk[5], sbox[s[14]] ^ rk[6], sbox[s[3]] ^ rk[7],
            sbox[s[8]] ^ rk[8], sbox[s[13]] ^ rk[9], sbox[s[2]] ^ rk[10], sbox[s[7]] ^ rk[11],
            sbox[s[12]] ^ rk[12], sbox[s[1]] ^ rk[13], sbox[s[6]] ^ rk[14], sbox[s[11]] ^ rk[15],
        ])

    def dec(blk):
        s = [blk[i] ^ rks[nr][i] for i in range(16)]
        for r in range(nr - 1, 0, -1):
            rk = rks[r]
            t0, t1, t2, t3 = isbox[s[0]] ^ rk[0], isbox[s[13]] ^ rk[1], isbox[s[10]] ^ rk[2], isbox[s[7]] ^ rk[3]
            t4, t5, t6, t7 = isbox[s[4]] ^ rk[4], isbox[s[1]] ^ rk[5], isbox[s[14]] ^ rk[6], isbox[s[11]] ^ rk[7]
            t8, t9, t10, t11 = isbox[s[8]] ^ rk[8], isbox[s[5]] ^ rk[9], isbox[s[2]] ^ rk[10], isbox[s[15]] ^ rk[11]
            t12, t13, t14, t15 = isbox[s[12]] ^ rk[12], isbox[s[9]] ^ rk[13], isbox[s[6]] ^ rk[14], isbox[s[3]] ^ rk[15]
            s = [
                m14[t0] ^ m11[t1] ^ m13[t2] ^ m9[t3],
                m9[t0] ^ m14[t1] ^ m11[t2] ^ m13[t3],
                m13[t0] ^ m9[t1] ^ m14[t2] ^ m11[t3],
                m11[t0] ^ m13[t1] ^ m9[t2] ^ m14[t3],
                m14[t4] ^ m11[t5] ^ m13[t6] ^ m9[t7],
                m9[t4] ^ m14[t5] ^ m11[t6] ^ m13[t7],
                m13[t4] ^ m9[t5] ^ m14[t6] ^ m11[t7],
                m11[t4] ^ m13[t5] ^ m9[t6] ^ m14[t7],
                m14[t8] ^ m11[t9] ^ m13[t10] ^ m9[t11],
                m9[t8] ^ m14[t9] ^ m11[t10] ^ m13[t11],
                m13[t8] ^ m9[t9] ^ m14[t10] ^ m11[t11],
                m11[t8] ^ m13[t9] ^ m9[t10] ^ m14[t11],
                m14[t12] ^ m11[t13] ^ m13[t14] ^ m9[t15],
                m9[t12] ^ m14[t13] ^ m11[t14] ^ m13[t15],
                m13[t12] ^ m9[t13] ^ m14[t14] ^ m11[t15],
                m11[t12] ^ m13[t13] ^ m9[t14] ^ m14[t15],
            ]
        rk = rks[0]
        return bytes([
            isbox[s[0]] ^ rk[0], isbox[s[13]] ^ rk[1], isbox[s[10]] ^ rk[2], isbox[s[7]] ^ rk[3],
            isbox[s[4]] ^ rk[4], isbox[s[1]] ^ rk[5], isbox[s[14]] ^ rk[6], isbox[s[11]] ^ rk[7],
            isbox[s[8]] ^ rk[8], isbox[s[5]] ^ rk[9], isbox[s[2]] ^ rk[10], isbox[s[15]] ^ rk[11],
            isbox[s[12]] ^ rk[12], isbox[s[9]] ^ rk[13], isbox[s[6]] ^ rk[14], isbox[s[3]] ^ rk[15],
        ])

    return enc, dec


@register("AES Encrypt")
def aes_encrypt(data, args):
    a = normalize_args("AES Encrypt", args)
    key = decode_toggle(a[0], "Hex")
    iv_raw = decode_toggle(a[1], "Hex")
    mode = str(a[2] or "CBC")
    in_fmt, out_fmt = a[3], a[4]
    aad = decode_toggle(a[5], "Hex")
    inc_iv = str(a[6] or "Off")
    pt = _in_bytes(data, in_fmt)
    enc, _ = _aes_cipher_pair(key)
    if mode.upper() == "GCM":
        iv = iv_raw if iv_raw else (b"\x00" * 16)
        ct, tag = _gcm_encrypt(enc, pt, iv, aad)
        res = ct + tag
    else:
        iv = _fit_iv(iv_raw, 16)
        res = _block_mode_encrypt(enc, 16, pt, mode, iv)
    if inc_iv == "Prepend":
        res = iv + res
    elif inc_iv == "Append":
        res = res + iv
    return _out_str(res, out_fmt, is_plaintext=False)


@register("AES Decrypt")
def aes_decrypt(data, args):
    a = normalize_args("AES Decrypt", args)
    key = decode_toggle(a[0], "Hex")
    iv_raw = decode_toggle(a[1], "Hex")
    iv_len = max(1, int(a[2] or 16))
    mode = str(a[3] or "CBC")
    in_fmt, out_fmt = a[4], a[5]
    gcm_tag = decode_toggle(a[6], "Hex")
    aad = decode_toggle(a[7], "Hex")
    iv_from_input = str(a[8] or "Off")
    ct = _in_cipher_raw(data, in_fmt)

    if iv_from_input == "From start" and len(ct) >= iv_len:
        iv_raw, ct = ct[:iv_len], ct[iv_len:]
    elif iv_from_input == "From end" and len(ct) >= iv_len:
        ct, iv_raw = ct[:-iv_len], ct[-iv_len:]

    enc, dec = _aes_cipher_pair(key)
    if mode.upper() == "GCM":
        iv = iv_raw if iv_raw else (b"\x00" * 16)
        if gcm_tag:
            try:
                pt = _gcm_decrypt(enc, ct, iv, gcm_tag, aad)
            except ValueError:
                if ct.endswith(gcm_tag):
                    pt = _gcm_decrypt(enc, ct[:-len(gcm_tag)], iv, gcm_tag, aad)
                else:
                    raise
        else:
            if len(ct) < 16:
                raise ValueError("GCM ciphertext too short to contain 16-byte tag")
            pt = _gcm_decrypt(enc, ct[:-16], iv, ct[-16:], aad)
    else:
        iv = _fit_iv(iv_raw, 16)
        pt = _block_mode_decrypt(enc, dec, 16, ct, mode, iv)
    return _out_str(pt, out_fmt, is_plaintext=True)


def _rfc3394_wrap(kek, data, iv=b"\xa6" * 8):
    if len(data) < 8 or len(data) % 8 != 0:
        raise ValueError("RFC 3394 wrap input must be at least 8 bytes and a multiple of 8 bytes")
    enc, _ = _aes_cipher_pair(kek)
    n = len(data) // 8
    a_val = int.from_bytes(_fit_iv(iv, 8), "big")
    r = [data[8 * i:8 * (i + 1)] for i in range(n)]
    for j in range(6):
        for i in range(n):
            b = enc(a_val.to_bytes(8, "big") + r[i])
            a_val = int.from_bytes(b[:8], "big") ^ (n * j + i + 1)
            r[i] = b[8:]
    return a_val.to_bytes(8, "big") + b"".join(r)


def _rfc3394_unwrap(kek, data, iv=b"\xa6" * 8):
    if len(data) < 16 or len(data) % 8 != 0:
        raise ValueError("Wrapped key must be at least 16 bytes and a multiple of 8 bytes")
    _, dec = _aes_cipher_pair(kek)
    n = (len(data) // 8) - 1
    a_val = int.from_bytes(data[:8], "big")
    r = [data[8 * (i + 1):8 * (i + 2)] for i in range(n)]
    for j in range(5, -1, -1):
        for i in range(n - 1, -1, -1):
            b = dec((a_val ^ (n * j + i + 1)).to_bytes(8, "big") + r[i])
            a_val = int.from_bytes(b[:8], "big")
            r[i] = b[8:]
    if not hmac.compare_digest(a_val.to_bytes(8, "big"), _fit_iv(iv, 8)):
        raise ValueError("AES Key Unwrap integrity check failed")
    return b"".join(r)


@register("AES Key Wrap")
def aes_key_wrap(data, args):
    a = normalize_args("AES Key Wrap", args)
    kek = decode_toggle(a[0], "Hex")
    iv = _fit_iv(decode_toggle(a[1], "Hex") or bytes.fromhex("a6a6a6a6a6a6a6a6"), 8)
    pt = _in_bytes(data, a[2])
    if len(pt) < 16:
        pt = pt + b"\x00" * (16 - len(pt))
    elif len(pt) % 8 != 0:
        pt = pt + b"\x00" * (8 - (len(pt) % 8))
    return _out_str(_rfc3394_wrap(kek, pt, iv), a[3], is_plaintext=False)


@register("AES Key Unwrap")
def aes_key_unwrap(data, args):
    a = normalize_args("AES Key Unwrap", args)
    kek = decode_toggle(a[0], "Hex")
    iv = _fit_iv(decode_toggle(a[1], "Hex") or bytes.fromhex("a6a6a6a6a6a6a6a6"), 8)
    ct = _in_cipher_raw(data, a[2])
    if len(ct) < 24 or len(ct) % 8 != 0:
        raise ValueError("Wrapped key must be at least 24 bytes and a multiple of 8 bytes")
    return _out_str(_rfc3394_unwrap(kek, ct, iv), a[3], is_plaintext=True)


def _decode_fernet_key(key_str):
    s = str(key_str or "").strip()
    if not s:
        return b"\x00" * 32
    pad = s + "=" * ((4 - len(s) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(pad)
        if len(raw) == 32:
            return raw
    except Exception:
        pass
    b = to_bytes(s)
    if len(b) == 32:
        return b
    return hashlib.sha256(b).digest()


@register("Fernet Encrypt")
def fernet_encrypt(data, args):
    a = normalize_args("Fernet Encrypt", args)
    key = _decode_fernet_key(a[0])
    sign_key, enc_key = key[:16], key[16:32]
    iv = os.urandom(16)
    enc, _ = _aes_cipher_pair(enc_key)
    ct = _block_mode_encrypt(enc, 16, to_bytes(data), "CBC", iv, "PKCS7")
    ts = struct.pack(">Q", int(time.time()))
    payload = b"\x80" + ts + iv + ct
    mac = hmac.new(sign_key, payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(payload + mac).decode("ascii")


@register("Fernet Decrypt")
def fernet_decrypt(data, args):
    a = normalize_args("Fernet Decrypt", args)
    key = _decode_fernet_key(a[0])
    sign_key, enc_key = key[:16], key[16:32]
    s = str(data).strip()
    s += "=" * ((4 - len(s) % 4) % 4)
    token = base64.urlsafe_b64decode(s)
    if len(token) < 57 or token[0] != 0x80:
        raise ValueError("Invalid Fernet token")
    payload, mac = token[:-32], token[-32:]
    expected = hmac.new(sign_key, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError("Invalid Fernet HMAC signature")
    iv = payload[9:25]
    ct = payload[25:]
    enc, dec = _aes_cipher_pair(enc_key)
    pt = _block_mode_decrypt(enc, dec, 16, ct, "CBC", iv, "PKCS7")
    return bytes_to_str(pt)


# ---------------------------------------------------------------------------
# 2. DES & Triple DES (FIPS 46-3)
# ---------------------------------------------------------------------------

_DES_IP = [
    58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,  59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7,
]
_DES_FP = [
    40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25,
]
_DES_E = [
    32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
    16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1,
]
_DES_P = [
    16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,    19,13,30,6,22,11,4,25,
]
_DES_PC1 = [
    57,49,41,33,25,17,9,  1,58,50,42,34,26,18,
    10,2,59,51,43,35,27,  19,11,3,60,52,44,36,
    63,55,47,39,31,23,15, 7,62,54,46,38,30,22,
    14,6,61,53,45,37,29,  21,13,5,28,20,12,4,
]
_DES_PC2 = [
    14,17,11,24,1,5,  3,28,15,6,21,10,
    23,19,12,4,26,8,  16,7,27,20,13,2,
    41,52,31,37,47,55, 30,40,51,45,33,48,
    44,49,39,56,34,53, 46,42,50,36,29,32,
]
_DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
_DES_SBOX = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8, 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5, 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1, 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9, 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6, 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8, 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6, 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2, 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
]


def _des_permute(val, width, table):
    out = 0
    for pos in table:
        out = (out << 1) | ((val >> (width - pos)) & 1)
    return out


def _des_subkeys(key8):
    key8 = _fit_iv(key8, 8)
    k64 = int.from_bytes(key8, "big")
    k56 = _des_permute(k64, 64, _DES_PC1)
    c = (k56 >> 28) & 0x0FFFFFFF
    d = k56 & 0x0FFFFFFF
    subkeys = []
    for sh in _DES_SHIFTS:
        c = ((c << sh) | (c >> (28 - sh))) & 0x0FFFFFFF
        d = ((d << sh) | (d >> (28 - sh))) & 0x0FFFFFFF
        subkeys.append(_des_permute((c << 28) | d, 56, _DES_PC2))
    return subkeys


def _des_crypt_block(blk8, subkeys):
    x = _des_permute(int.from_bytes(blk8, "big"), 64, _DES_IP)
    l, r = (x >> 32) & 0xFFFFFFFF, x & 0xFFFFFFFF
    for sk in subkeys:
        er = _des_permute(r, 32, _DES_E) ^ sk
        s_out = 0
        for i in range(8):
            chunk = (er >> (42 - 6 * i)) & 0x3F
            row = ((chunk & 0x20) >> 4) | (chunk & 1)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _DES_SBOX[i][row * 16 + col]
        f_val = _des_permute(s_out, 32, _DES_P)
        l, r = r, l ^ f_val
    pre = (r << 32) | l
    return _des_permute(pre, 64, _DES_FP).to_bytes(8, "big")


def _des_pair(key):
    sk = _des_subkeys(key)
    sk_rev = list(reversed(sk))
    return (lambda b: _des_crypt_block(b, sk)), (lambda b: _des_crypt_block(b, sk_rev))


def _tdes_pair(key):
    if not key:
        k1 = k2 = k3 = b"\x00" * 8
    elif len(key) <= 8:
        k1 = k2 = k3 = _fit_iv(key, 8)
    elif len(key) <= 16:
        k1 = key[:8]
        k2 = _fit_iv(key[8:], 8)
        k3 = k1
    else:
        k1, k2, k3 = key[:8], key[8:16], _fit_iv(key[16:24], 8)
    e1, d1 = _des_pair(k1)
    e2, d2 = _des_pair(k2)
    e3, d3 = _des_pair(k3)
    return (lambda b: e3(d2(e1(b)))), (lambda b: d1(e2(d3(b))))


@register("DES Encrypt")
def des_encrypt(data, args):
    return _block_op("DES Encrypt", data, args, _des_pair, 8, encrypt=True)


@register("DES Decrypt")
def des_decrypt(data, args):
    return _block_op("DES Decrypt", data, args, _des_pair, 8, encrypt=False)


@register("Triple DES Encrypt")
def tdes_encrypt(data, args):
    return _block_op("Triple DES Encrypt", data, args, _tdes_pair, 8, encrypt=True)


@register("Triple DES Decrypt")
def tdes_decrypt(data, args):
    return _block_op("Triple DES Decrypt", data, args, _tdes_pair, 8, encrypt=False)


# ---------------------------------------------------------------------------
# 3. Blowfish & Pure-Python EksBlowfish Bcrypt
# ---------------------------------------------------------------------------

_BF_PI_CACHE = None


def _blowfish_init_state():
    global _BF_PI_CACHE
    if _BF_PI_CACHE is None:
        bits = 1042 * 32 + 64

        def _arccot(x):
            x2 = x * x
            term = (1 << bits) // x
            total = term
            k = 3
            sign = -1
            while term:
                term //= x2
                d = term // k
                total += sign * d
                sign = -sign
                k += 2
            return total

        pi_frac = (16 * _arccot(5) - 4 * _arccot(239) - (3 << bits)) >> 64
        words = struct.unpack(">1042I", pi_frac.to_bytes(1042 * 4, "big"))
        _BF_PI_CACHE = (words[:18], tuple(words[18 + i * 256:18 + (i + 1) * 256] for i in range(4)))
    p0, s0 = _BF_PI_CACHE
    return list(p0), [list(box) for box in s0]


def _bf_encrypt_words(l, r, P, S0, S1, S2, S3):
    for i in range(0, 16, 2):
        l ^= P[i]
        f = (((S0[(l >> 24) & 0xFF] + S1[(l >> 16) & 0xFF]) & 0xFFFFFFFF) ^ S2[(l >> 8) & 0xFF]) + S3[l & 0xFF]
        r ^= f & 0xFFFFFFFF
        r ^= P[i + 1]
        f2 = (((S0[(r >> 24) & 0xFF] + S1[(r >> 16) & 0xFF]) & 0xFFFFFFFF) ^ S2[(r >> 8) & 0xFF]) + S3[r & 0xFF]
        l ^= f2 & 0xFFFFFFFF
    return r ^ P[17], l ^ P[16]


def _bf_decrypt_words(l, r, P, S0, S1, S2, S3):
    for i in range(17, 1, -2):
        l ^= P[i]
        f = (((S0[(l >> 24) & 0xFF] + S1[(l >> 16) & 0xFF]) & 0xFFFFFFFF) ^ S2[(l >> 8) & 0xFF]) + S3[l & 0xFF]
        r ^= f & 0xFFFFFFFF
        r ^= P[i - 1]
        f2 = (((S0[(r >> 24) & 0xFF] + S1[(r >> 16) & 0xFF]) & 0xFFFFFFFF) ^ S2[(r >> 8) & 0xFF]) + S3[r & 0xFF]
        l ^= f2 & 0xFFFFFFFF
    return r ^ P[0], l ^ P[1]


def _bf_expand_key(P, S, key, salt=None):
    klen = len(key)
    kidx = 0
    for i in range(18):
        val = 0
        for _ in range(4):
            val = ((val << 8) | key[kidx]) & 0xFFFFFFFF
            kidx = (kidx + 1) % klen
        P[i] ^= val
    S0, S1, S2, S3 = S
    sw = struct.unpack(">4I", salt) if salt is not None else None
    si = 0
    l = r = 0
    for arr in (P, S0, S1, S2, S3):
        for i in range(0, len(arr), 2):
            if sw is not None:
                l ^= sw[si & 3]
                r ^= sw[(si + 1) & 3]
                si += 2
            l, r = _bf_encrypt_words(l, r, P, S0, S1, S2, S3)
            arr[i], arr[i + 1] = l, r


def _blowfish_pair(key):
    key = key if key else b"\x00"
    if len(key) > 56:
        key = key[:56]
    P, S = _blowfish_init_state()
    _bf_expand_key(P, S, key)
    S0, S1, S2, S3 = S

    def enc(blk):
        l, r = struct.unpack(">2I", blk)
        l, r = _bf_encrypt_words(l, r, P, S0, S1, S2, S3)
        return struct.pack(">2I", l, r)

    def dec(blk):
        l, r = struct.unpack(">2I", blk)
        l, r = _bf_decrypt_words(l, r, P, S0, S1, S2, S3)
        return struct.pack(">2I", l, r)

    return enc, dec


@register("Blowfish Encrypt")
def blowfish_encrypt(data, args):
    return _block_op("Blowfish Encrypt", data, args, _blowfish_pair, 8, encrypt=True)


@register("Blowfish Decrypt")
def blowfish_decrypt(data, args):
    return _block_op("Blowfish Decrypt", data, args, _blowfish_pair, 8, encrypt=False)


_BCRYPT_ALPHA = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _bcrypt_b64_encode(raw):
    out = []
    i = 0
    n = len(raw)
    while i < n:
        c1 = raw[i]
        i += 1
        out.append(_BCRYPT_ALPHA[(c1 >> 2) & 0x3F])
        c1 = (c1 & 0x03) << 4
        if i >= n:
            out.append(_BCRYPT_ALPHA[c1 & 0x3F])
            break
        c2 = raw[i]
        i += 1
        c1 |= (c2 >> 4) & 0x0F
        out.append(_BCRYPT_ALPHA[c1 & 0x3F])
        c1 = (c2 & 0x0F) << 2
        if i >= n:
            out.append(_BCRYPT_ALPHA[c1 & 0x3F])
            break
        c2 = raw[i]
        i += 1
        c1 |= (c2 >> 6) & 0x03
        out.append(_BCRYPT_ALPHA[c1 & 0x3F])
        out.append(_BCRYPT_ALPHA[c2 & 0x3F])
    return "".join(out)


def _eksblowfish_hash(pw_bytes, salt16, cost):
    pw_nt = pw_bytes[:72] + b"\x00"
    P, S = _blowfish_init_state()
    _bf_expand_key(P, S, pw_nt, salt16)
    for _ in range(1 << cost):
        _bf_expand_key(P, S, pw_nt, None)
        _bf_expand_key(P, S, salt16, None)
    S0, S1, S2, S3 = S
    ctext = list(struct.unpack(">6I", b"OrpheanBeholderScryDoubt"))
    for j in range(0, 6, 2):
        l, r = ctext[j], ctext[j + 1]
        for _ in range(64):
            l, r = _bf_encrypt_words(l, r, P, S0, S1, S2, S3)
        ctext[j], ctext[j + 1] = l, r
    digest = struct.pack(">6I", *ctext)[:23]
    return f"$2b${cost:02d}${_bcrypt_b64_encode(salt16)}{_bcrypt_b64_encode(digest)}"


@register("Bcrypt")
def bcrypt_op(data, args):
    a = normalize_args("Bcrypt", args)
    rounds = max(4, min(14, int(a[0] or 10)))
    salt = os.urandom(16)
    return _eksblowfish_hash(to_bytes(data), salt, rounds)


# ---------------------------------------------------------------------------
# 4. Twofish (128-bit block, 128/192/256-bit key)
# ---------------------------------------------------------------------------

def _tf_gf_mul(a, b, poly):
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return res & 0xFF


def _tf_make_q(t0, t1, t2, t3):
    q = [0] * 256
    for x in range(256):
        a0, b0 = (x >> 4) & 0xF, x & 0xF
        a1 = a0 ^ b0
        b1 = a0 ^ ((b0 >> 1) | ((b0 & 1) << 3)) ^ ((8 * a0) & 0xF)
        a2, b2 = t0[a1], t1[b1]
        a3 = a2 ^ b2
        b3 = a2 ^ ((b2 >> 1) | ((b2 & 1) << 3)) ^ ((8 * a2) & 0xF)
        a4, b4 = t2[a3], t3[b3]
        q[x] = (b4 << 4) | a4
    return q


_TF_Q0 = _tf_make_q(
    [0x8,0x1,0x7,0xD,0x6,0xF,0x3,0x2,0x0,0xB,0x5,0x9,0xE,0xC,0xA,0x4],
    [0xE,0xC,0xB,0x8,0x1,0x2,0x3,0x5,0xF,0x4,0xA,0x6,0x7,0x0,0x9,0xD],
    [0xB,0xA,0x5,0xE,0x6,0xD,0x9,0x0,0xC,0x8,0xF,0x3,0x2,0x4,0x7,0x1],
    [0xD,0x7,0xF,0x4,0x1,0x2,0x6,0xE,0x9,0xB,0x3,0x0,0x8,0x5,0xC,0xA],
)
_TF_Q1 = _tf_make_q(
    [0x2,0x8,0xB,0xD,0xF,0x7,0x6,0xE,0x3,0x1,0x9,0x4,0x0,0xA,0xC,0x5],
    [0x1,0xE,0x2,0xB,0x4,0xC,0x3,0x7,0x6,0xD,0xA,0x5,0xF,0x9,0x0,0x8],
    [0x4,0xC,0x7,0x5,0x1,0x6,0x9,0xA,0x0,0xE,0xD,0x8,0x2,0xB,0x3,0xF],
    [0xB,0x9,0x5,0x1,0xC,0x3,0xD,0xE,0x6,0x4,0x7,0xF,0x2,0x0,0x8,0xA],
)
_TF_MDS = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
]
_TF_RS = [
    [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
    [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
    [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
    [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
]


def _tf_rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _tf_rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _tf_h(x_word, l_words):
    y = [x_word & 0xFF, (x_word >> 8) & 0xFF, (x_word >> 16) & 0xFF, (x_word >> 24) & 0xFF]
    k = len(l_words)
    if k == 4:
        lw = l_words[3]
        y = [_TF_Q1[y[0]] ^ (lw & 0xFF), _TF_Q0[y[1]] ^ ((lw >> 8) & 0xFF), _TF_Q0[y[2]] ^ ((lw >> 16) & 0xFF), _TF_Q1[y[3]] ^ ((lw >> 24) & 0xFF)]
    if k >= 3:
        lw = l_words[2]
        y = [_TF_Q1[y[0]] ^ (lw & 0xFF), _TF_Q1[y[1]] ^ ((lw >> 8) & 0xFF), _TF_Q0[y[2]] ^ ((lw >> 16) & 0xFF), _TF_Q0[y[3]] ^ ((lw >> 24) & 0xFF)]
    lw1, lw0 = l_words[1], l_words[0]
    y = [
        _TF_Q1[_TF_Q0[_TF_Q0[y[0]] ^ (lw1 & 0xFF)] ^ (lw0 & 0xFF)],
        _TF_Q0[_TF_Q0[_TF_Q1[y[1]] ^ ((lw1 >> 8) & 0xFF)] ^ ((lw0 >> 8) & 0xFF)],
        _TF_Q1[_TF_Q1[_TF_Q0[y[2]] ^ ((lw1 >> 16) & 0xFF)] ^ ((lw0 >> 16) & 0xFF)],
        _TF_Q0[_TF_Q1[_TF_Q1[y[3]] ^ ((lw1 >> 24) & 0xFF)] ^ ((lw0 >> 24) & 0xFF)],
    ]
    z = [0, 0, 0, 0]
    for r in range(4):
        acc = 0
        for c in range(4):
            acc ^= _tf_gf_mul(_TF_MDS[r][c], y[c], 0x169)
        z[r] = acc
    return z[0] | (z[1] << 8) | (z[2] << 16) | (z[3] << 24)


def _twofish_pair(key):
    key = _fit_key(key, (16, 24, 32), 16)
    k = len(key) // 8
    m_words = list(struct.unpack(f"<{2 * k}I", key))
    me = [m_words[2 * i] for i in range(k)]
    mo = [m_words[2 * i + 1] for i in range(k)]
    s_keys = []
    for i in range(k):
        chunk = key[8 * i:8 * i + 8]
        sb = [0, 0, 0, 0]
        for r in range(4):
            acc = 0
            for c in range(8):
                acc ^= _tf_gf_mul(_TF_RS[r][c], chunk[c], 0x14D)
            sb[r] = acc
        s_keys.append(sb[0] | (sb[1] << 8) | (sb[2] << 16) | (sb[3] << 24))
    s_rev = list(reversed(s_keys))

    rho = 0x01010101
    subkeys = []
    for i in range(20):
        a = _tf_h(2 * i * rho, me)
        b = _tf_rotl32(_tf_h((2 * i + 1) * rho, mo), 8)
        k2i = (a + b) & 0xFFFFFFFF
        k2i1 = _tf_rotl32((a + 2 * b) & 0xFFFFFFFF, 9)
        subkeys.extend((k2i, k2i1))

    def g_fn(x):
        return _tf_h(x, s_rev)

    def enc(blk):
        r0, r1, r2, r3 = struct.unpack("<4I", blk)
        r0 ^= subkeys[0]; r1 ^= subkeys[1]; r2 ^= subkeys[2]; r3 ^= subkeys[3]
        for rnd in range(16):
            t0 = g_fn(r0)
            t1 = g_fn(_tf_rotl32(r1, 8))
            f0 = (t0 + t1 + subkeys[2 * rnd + 8]) & 0xFFFFFFFF
            f1 = (t0 + 2 * t1 + subkeys[2 * rnd + 9]) & 0xFFFFFFFF
            c2 = _tf_rotr32(r2 ^ f0, 1)
            c3 = _tf_rotl32(r3, 1) ^ f1
            r0, r1, r2, r3 = c2, c3, r0, r1
        c0, c1, c2, c3 = r2 ^ subkeys[4], r3 ^ subkeys[5], r0 ^ subkeys[6], r1 ^ subkeys[7]
        return struct.pack("<4I", c0, c1, c2, c3)

    def dec(blk):
        c0, c1, c2, c3 = struct.unpack("<4I", blk)
        r2, r3, r0, r1 = c0 ^ subkeys[4], c1 ^ subkeys[5], c2 ^ subkeys[6], c3 ^ subkeys[7]
        for rnd in range(15, -1, -1):
            r0, r1, c2, c3 = r2, r3, r0, r1
            t0 = g_fn(r0)
            t1 = g_fn(_tf_rotl32(r1, 8))
            f0 = (t0 + t1 + subkeys[2 * rnd + 8]) & 0xFFFFFFFF
            f1 = (t0 + 2 * t1 + subkeys[2 * rnd + 9]) & 0xFFFFFFFF
            r2 = _tf_rotl32(c2, 1) ^ f0
            r3 = _tf_rotr32(c3 ^ f1, 1)
        p0, p1, p2, p3 = r0 ^ subkeys[0], r1 ^ subkeys[1], r2 ^ subkeys[2], r3 ^ subkeys[3]
        return struct.pack("<4I", p0, p1, p2, p3)

    return enc, dec


@register("Twofish Encrypt")
def twofish_encrypt(data, args):
    return _block_op("Twofish Encrypt", data, args, _twofish_pair, 16, encrypt=True, has_pad=True)


@register("Twofish Decrypt")
def twofish_decrypt(data, args):
    return _block_op("Twofish Decrypt", data, args, _twofish_pair, 16, encrypt=False, has_pad=True)


# ---------------------------------------------------------------------------
# 5. RC2 (RFC 2268), RC4, RC4 Drop, CipherSaber2, RC6
# ---------------------------------------------------------------------------

_RC2_PI = [
    0xd9,0x78,0xf9,0xc4,0x19,0xdd,0xb5,0xed,0x28,0xe9,0xfd,0x79,0x4a,0xa0,0xd8,0x9d,
    0xc6,0x7e,0x37,0x83,0x2b,0x76,0x53,0x8e,0x62,0x4c,0x64,0x88,0x44,0x8b,0xfb,0xa2,
    0x17,0x9a,0x59,0xf5,0x87,0xb3,0x4f,0x13,0x61,0x45,0x6d,0x8d,0x09,0x81,0x7d,0x32,
    0xbd,0x8f,0x40,0xeb,0x86,0xb7,0x7b,0x0b,0xf0,0x95,0x21,0x22,0x5c,0x6b,0x4e,0x82,
    0x54,0xd6,0x65,0x93,0xce,0x60,0xb2,0x1c,0x73,0x56,0xc0,0x14,0xa7,0x8c,0xf1,0xdc,
    0x12,0x75,0xca,0x1f,0x3b,0xbe,0xe4,0xd1,0x42,0x3d,0xd4,0x30,0xa3,0x3c,0xb6,0x26,
    0x6f,0xbf,0x0e,0xda,0x46,0x69,0x07,0x57,0x27,0xf2,0x1d,0x9b,0xbc,0x94,0x43,0x03,
    0xf8,0x11,0xc7,0xf6,0x90,0xef,0x3e,0xe7,0x06,0xc3,0xd5,0x2f,0xc8,0x66,0x1e,0xd7,
    0x08,0xe8,0xea,0xde,0x80,0x52,0xee,0xf7,0x84,0xaa,0x72,0xac,0x35,0x4d,0x6a,0x2a,
    0x96,0x1a,0xd2,0x71,0x5a,0x15,0x49,0x74,0x4b,0x9f,0xd0,0x5e,0x04,0x18,0xa4,0xec,
    0xc2,0xe0,0x41,0x6e,0x0f,0x51,0xcb,0xcc,0x24,0x91,0xaf,0x50,0xa1,0xf4,0x70,0x39,
    0x99,0x7c,0x3a,0x85,0x23,0xb8,0xb4,0x7a,0xfc,0x02,0x36,0x5b,0x25,0x55,0x97,0x31,
    0x2d,0x5d,0xfa,0x98,0xe3,0x8a,0x92,0xae,0x05,0xdf,0x29,0x10,0x67,0x6c,0xba,0xc9,
    0xd3,0x00,0xe6,0xcf,0xe1,0x9e,0xa8,0x2c,0x63,0x16,0x01,0x3f,0x58,0xe2,0x89,0xa9,
    0x0d,0x38,0x34,0x1b,0xab,0x33,0xff,0xb0,0xbb,0x48,0x0c,0x5f,0xb9,0xb1,0xcd,0x2e,
    0xc5,0xf3,0xdb,0x47,0xe5,0xa5,0x9c,0x77,0x0a,0xa6,0x20,0x68,0xfe,0x7f,0xc1,0xad,
]


def _rc2_expand_key(key, t1_bits=None):
    key = key if key else b"\x00"
    if len(key) > 128:
        key = key[:128]
    t = len(key)
    t1 = t1_bits if t1_bits is not None else min(1024, 8 * t)
    l_buf = list(key) + [0] * (128 - t)
    for i in range(t, 128):
        l_buf[i] = _RC2_PI[(l_buf[i - 1] + l_buf[i - t]) & 0xFF]
    t8 = (t1 + 7) // 8
    tm = 255 >> ((8 * t8 - t1) & 7)
    l_buf[128 - t8] = _RC2_PI[l_buf[128 - t8] & tm]
    for i in range(127 - t8, -1, -1):
        l_buf[i] = _RC2_PI[l_buf[i + 1] ^ l_buf[i + t8]]
    return [l_buf[2 * i] | (l_buf[2 * i + 1] << 8) for i in range(64)]


def _rc2_pair(key):
    K = _rc2_expand_key(key)
    rot_s = (1, 2, 3, 5)

    def _rol16(v, n):
        return ((v << n) | (v >> (16 - n))) & 0xFFFF

    def _ror16(v, n):
        return ((v >> n) | (v << (16 - n))) & 0xFFFF

    def enc(blk):
        r = list(struct.unpack("<4H", blk))
        j = 0
        for rnd in range(16):
            for i in range(4):
                r[i] = _rol16((r[i] + K[j] + (r[(i - 1) & 3] & r[(i - 2) & 3]) + ((~r[(i - 1) & 3]) & r[(i - 3) & 3])) & 0xFFFF, rot_s[i])
                j += 1
            if rnd in (4, 10):
                for i in range(4):
                    r[i] = (r[i] + K[r[(i - 1) & 3] & 63]) & 0xFFFF
        return struct.pack("<4H", *r)

    def dec(blk):
        r = list(struct.unpack("<4H", blk))
        j = 63
        for rnd in range(15, -1, -1):
            if rnd in (4, 10):
                for i in range(3, -1, -1):
                    r[i] = (r[i] - K[r[(i - 1) & 3] & 63]) & 0xFFFF
            for i in range(3, -1, -1):
                r[i] = (_ror16(r[i], rot_s[i]) - K[j] - (r[(i - 1) & 3] & r[(i - 2) & 3]) - ((~r[(i - 1) & 3]) & r[(i - 3) & 3])) & 0xFFFF
                j -= 1
        return struct.pack("<4H", *r)

    return enc, dec


@register("RC2 Encrypt")
def rc2_encrypt(data, args):
    a = normalize_args("RC2 Encrypt", args)
    enc, _ = _rc2_pair(decode_toggle(a[0], "Hex"))
    iv = decode_toggle(a[1], "Hex")
    mode = "CBC" if iv else "ECB"
    ct = _block_mode_encrypt(enc, 8, _in_bytes(data, a[2]), mode, iv)
    return _out_str(ct, a[3], is_plaintext=False)


@register("RC2 Decrypt")
def rc2_decrypt(data, args):
    a = normalize_args("RC2 Decrypt", args)
    enc, dec = _rc2_pair(decode_toggle(a[0], "Hex"))
    iv = decode_toggle(a[1], "Hex")
    mode = "CBC" if iv else "ECB"
    pt = _block_mode_decrypt(enc, dec, 8, _in_cipher_raw(data, a[2]), mode, iv)
    return _out_str(pt, a[3], is_plaintext=True)


def _rc4_crypt(key, data, ksa_rounds=1, drop_bytes=0):
    key = key if key else b"\x00"
    klen = len(key)
    s = list(range(256))
    j = 0
    for _ in range(max(1, ksa_rounds)):
        for i in range(256):
            j = (j + s[i] + key[i % klen]) & 0xFF
            s[i], s[j] = s[j], s[i]
    i = j = 0
    for _ in range(drop_bytes):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


@register("RC4")
def rc4_op(data, args):
    a = normalize_args("RC4", args)
    key = decode_toggle(a[0], "UTF8")
    raw = _in_bytes(data, a[1])
    out = _rc4_crypt(key, raw)
    return _out_str(out, a[2])


@register("RC4 Drop")
def rc4_drop_op(data, args):
    a = normalize_args("RC4 Drop", args)
    key = decode_toggle(a[0], "UTF8")
    raw = _in_bytes(data, a[1])
    dwords = max(0, int(a[3] if a[3] is not None else 192))
    out = _rc4_crypt(key, raw, drop_bytes=dwords * 4)
    return _out_str(out, a[2])


@register("CipherSaber2 Encrypt")
def ciphersaber2_encrypt(data, args):
    a = normalize_args("CipherSaber2 Encrypt", args)
    key = decode_toggle(a[0], "UTF8")
    rounds = max(1, int(a[1] or 20))
    iv = os.urandom(10)
    ct = iv + _rc4_crypt(key + iv, to_bytes(data), ksa_rounds=rounds)
    return ct.decode("latin-1")


@register("CipherSaber2 Decrypt")
def ciphersaber2_decrypt(data, args):
    a = normalize_args("CipherSaber2 Decrypt", args)
    key = decode_toggle(a[0], "UTF8")
    rounds = max(1, int(a[1] or 20))
    raw = latin1_bytes(data)
    if len(raw) < 10:
        raise ValueError("CipherSaber2 input must be at least 10 bytes (IV)")
    iv, ct = raw[:10], raw[10:]
    pt = _rc4_crypt(key + iv, ct, ksa_rounds=rounds)
    return bytes_to_str(pt)


def _rc6_constants(w):
    if w == 32:
        return 0xB7E15163, 0x9E3779B9
    if w == 16:
        return 0xB7E1, 0x9E37
    if w == 64:
        return 0xB7E151628AED2A6B, 0x9E3779B97F4A7C15
    # Arbitrary w = multiple of 8
    pw = int((math.e - 2.0) * (1 << w)) | 1
    qw = int(((1.0 + math.sqrt(5.0)) / 2.0 - 1.0) * (1 << w)) | 1
    return pw, qw


def _rc6_pair(key, w=32, r=20):
    w = max(8, int(w or 32))
    if w % 8 != 0:
        w = 32
    r = max(1, int(r or 20))
    u = w // 8
    mask = (1 << w) - 1
    lgw = int(math.log2(w))
    pw, qw = _rc6_constants(w)

    def _rotl(x, n):
        n %= w
        return ((x << n) | (x >> (w - n))) & mask if n else (x & mask)

    def _rotr(x, n):
        n %= w
        return ((x >> n) | (x << (w - n))) & mask if n else (x & mask)

    key_b = key if key else b"\x00" * 16
    c = max(1, (len(key_b) + u - 1) // u)
    key_padded = key_b + b"\x00" * (c * u - len(key_b))
    L = [int.from_bytes(key_padded[i * u:(i + 1) * u], "little") for i in range(c)]
    t_len = 2 * r + 4
    S = [0] * t_len
    S[0] = pw
    for i in range(1, t_len):
        S[i] = (S[i - 1] + qw) & mask
    A = B = i = j = 0
    v = 3 * max(c, t_len)
    for _ in range(v):
        A = S[i] = _rotl((S[i] + A + B) & mask, 3)
        B = L[j] = _rotl((L[j] + A + B) & mask, (A + B) % w)
        i = (i + 1) % t_len
        j = (j + 1) % c

    blk_size = 4 * u

    def enc(blk):
        a0 = int.from_bytes(blk[0:u], "little")
        b0 = int.from_bytes(blk[u:2 * u], "little")
        c0 = int.from_bytes(blk[2 * u:3 * u], "little")
        d0 = int.from_bytes(blk[3 * u:4 * u], "little")
        b0 = (b0 + S[0]) & mask
        d0 = (d0 + S[1]) & mask
        for rnd in range(1, r + 1):
            t_val = _rotl((b0 * ((2 * b0 + 1) & mask)) & mask, lgw)
            u_val = _rotl((d0 * ((2 * d0 + 1) & mask)) & mask, lgw)
            a0 = (_rotl(a0 ^ t_val, u_val) + S[2 * rnd]) & mask
            c0 = (_rotl(c0 ^ u_val, t_val) + S[2 * rnd + 1]) & mask
            a0, b0, c0, d0 = b0, c0, d0, a0
        a0 = (a0 + S[2 * r + 2]) & mask
        c0 = (c0 + S[2 * r + 3]) & mask
        return a0.to_bytes(u, "little") + b0.to_bytes(u, "little") + c0.to_bytes(u, "little") + d0.to_bytes(u, "little")

    def dec(blk):
        a0 = int.from_bytes(blk[0:u], "little")
        b0 = int.from_bytes(blk[u:2 * u], "little")
        c0 = int.from_bytes(blk[2 * u:3 * u], "little")
        d0 = int.from_bytes(blk[3 * u:4 * u], "little")
        c0 = (c0 - S[2 * r + 3]) & mask
        a0 = (a0 - S[2 * r + 2]) & mask
        for rnd in range(r, 0, -1):
            a0, b0, c0, d0 = d0, a0, b0, c0
            u_val = _rotl((d0 * ((2 * d0 + 1) & mask)) & mask, lgw)
            t_val = _rotl((b0 * ((2 * b0 + 1) & mask)) & mask, lgw)
            c0 = _rotr((c0 - S[2 * rnd + 1]) & mask, t_val) ^ u_val
            a0 = _rotr((a0 - S[2 * rnd]) & mask, u_val) ^ t_val
        d0 = (d0 - S[1]) & mask
        b0 = (b0 - S[0]) & mask
        return a0.to_bytes(u, "little") + b0.to_bytes(u, "little") + c0.to_bytes(u, "little") + d0.to_bytes(u, "little")

    return enc, dec, blk_size


@register("RC6 Encrypt")
def rc6_encrypt(data, args):
    return _block_op("RC6 Encrypt", data, args, lambda k, a: _rc6_pair(k, a[6], a[7]), 16, encrypt=True, has_pad=True, pass_args=True)


@register("RC6 Decrypt")
def rc6_decrypt(data, args):
    return _block_op("RC6 Decrypt", data, args, lambda k, a: _rc6_pair(k, a[6], a[7]), 16, encrypt=False, has_pad=True, pass_args=True)


# ---------------------------------------------------------------------------
# 6. ChaCha, Salsa20, XSalsa20, Rabbit
# ---------------------------------------------------------------------------

def _rotl32(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _chacha_qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha_salsa_setup(key):
    key = _fit_key(key, (16, 32), 32)
    c = struct.unpack("<4I", b"expand 32-byte k" if len(key) == 32 else b"expand 16-byte k")
    k = struct.unpack("<8I", key if len(key) == 32 else (key + key))
    return c, k


def _chacha_crypt(key, nonce, counter, rounds, data):
    c_words, k_words = _chacha_salsa_setup(key)
    use_12 = len(nonce) > 8
    nonce_b = _fit_iv(nonce, 12 if use_12 else 8)
    n_words = struct.unpack("<3I" if use_12 else "<2I", nonce_b)
    rounds = int(rounds or 20)
    ctr = int(counter or 0)
    out = bytearray()
    for off in range(0, len(data), 64):
        if use_12:
            st = list(c_words) + list(k_words) + [ctr & 0xFFFFFFFF, n_words[0], n_words[1], n_words[2]]
        else:
            st = list(c_words) + list(k_words) + [ctr & 0xFFFFFFFF, (ctr >> 32) & 0xFFFFFFFF, n_words[0], n_words[1]]
        w = list(st)
        for _ in range(rounds // 2):
            _chacha_qr(w, 0, 4, 8, 12)
            _chacha_qr(w, 1, 5, 9, 13)
            _chacha_qr(w, 2, 6, 10, 14)
            _chacha_qr(w, 3, 7, 11, 15)
            _chacha_qr(w, 0, 5, 10, 15)
            _chacha_qr(w, 1, 6, 11, 12)
            _chacha_qr(w, 2, 7, 8, 13)
            _chacha_qr(w, 3, 4, 9, 14)
        ks = struct.pack("<16I", *(((w[i] + st[i]) & 0xFFFFFFFF) for i in range(16)))
        chunk = data[off:off + 64]
        out.extend(_xor_bytes(chunk, ks[:len(chunk)]))
        ctr += 1
    return bytes(out)


@register("ChaCha")
def chacha_op(data, args):
    a = normalize_args("ChaCha", args)
    res = _chacha_crypt(decode_toggle(a[0], "Hex"), decode_toggle(a[1], "Hex"), a[2], a[3], _in_bytes(data, a[4]))
    return _out_str(res, a[5], is_plaintext=(str(a[5]).upper() == "RAW"))


def _salsa_qr(x, a, b, c, d):
    x[b] ^= _rotl32((x[a] + x[d]) & 0xFFFFFFFF, 7)
    x[c] ^= _rotl32((x[b] + x[a]) & 0xFFFFFFFF, 9)
    x[d] ^= _rotl32((x[c] + x[b]) & 0xFFFFFFFF, 13)
    x[a] ^= _rotl32((x[d] + x[c]) & 0xFFFFFFFF, 18)


def _salsa_core(st, rounds, add_feedforward=True):
    w = list(st)
    for _ in range(rounds // 2):
        _salsa_qr(w, 0, 4, 8, 12)
        _salsa_qr(w, 5, 9, 13, 1)
        _salsa_qr(w, 10, 14, 2, 6)
        _salsa_qr(w, 15, 3, 7, 11)
        _salsa_qr(w, 0, 1, 2, 3)
        _salsa_qr(w, 5, 6, 7, 4)
        _salsa_qr(w, 10, 11, 8, 9)
        _salsa_qr(w, 15, 12, 13, 14)
    if add_feedforward:
        return [((w[i] + st[i]) & 0xFFFFFFFF) for i in range(16)]
    return w


def _salsa20_crypt(key, nonce8, counter, rounds, data):
    c, k = _chacha_salsa_setup(key)
    n0, n1 = struct.unpack("<2I", _fit_iv(nonce8, 8))
    rounds = int(rounds or 20)
    ctr = int(counter or 0)
    out = bytearray()
    for off in range(0, len(data), 64):
        st = [
            c[0], k[0], k[1], k[2],
            k[3], c[1], n0, n1,
            ctr & 0xFFFFFFFF, (ctr >> 32) & 0xFFFFFFFF, c[2], k[4],
            k[5], k[6], k[7], c[3],
        ]
        ks = struct.pack("<16I", *_salsa_core(st, rounds, True))
        chunk = data[off:off + 64]
        out.extend(_xor_bytes(chunk, ks[:len(chunk)]))
        ctr += 1
    return bytes(out)


@register("Salsa20")
def salsa20_op(data, args):
    a = normalize_args("Salsa20", args)
    res = _salsa20_crypt(decode_toggle(a[0], "Hex"), decode_toggle(a[1], "Hex"), a[2], a[3], _in_bytes(data, a[4]))
    return _out_str(res, a[5], is_plaintext=(str(a[5]).upper() == "RAW"))


@register("XSalsa20")
def xsalsa20_op(data, args):
    a = normalize_args("XSalsa20", args)
    c, k = _chacha_salsa_setup(decode_toggle(a[0], "Hex"))
    nonce24 = _fit_iv(decode_toggle(a[1], "Hex"), 24)
    rounds = int(a[3] or 20)
    n = struct.unpack("<4I", nonce24[:16])
    st = [
        c[0], k[0], k[1], k[2],
        k[3], c[1], n[0], n[1],
        n[2], n[3], c[2], k[4],
        k[5], k[6], k[7], c[3],
    ]
    w = _salsa_core(st, rounds, False)
    subkey = struct.pack("<8I", w[0], w[5], w[10], w[15], w[6], w[7], w[8], w[9])
    res = _salsa20_crypt(subkey, nonce24[16:24], a[2], rounds, _in_bytes(data, a[4]))
    return _out_str(res, a[5], is_plaintext=(str(a[5]).upper() == "RAW"))


_RABBIT_A = [0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3]


def _rabbit_g(u, v):
    s = (u + v) & 0xFFFFFFFF
    sq = s * s
    return ((sq ^ (sq >> 32)) & 0xFFFFFFFF)


def _rabbit_next_state(X, C, carry):
    for j in range(8):
        temp = C[j] + _RABBIT_A[j] + carry
        carry = 1 if temp >= 0x100000000 else 0
        C[j] = temp & 0xFFFFFFFF
    G = [_rabbit_g(X[j], C[j]) for j in range(8)]
    X[0] = (G[0] + _rotl32(G[7], 16) + _rotl32(G[6], 16)) & 0xFFFFFFFF
    X[1] = (G[1] + _rotl32(G[0], 8) + G[7]) & 0xFFFFFFFF
    X[2] = (G[2] + _rotl32(G[1], 16) + _rotl32(G[0], 16)) & 0xFFFFFFFF
    X[3] = (G[3] + _rotl32(G[2], 8) + G[1]) & 0xFFFFFFFF
    X[4] = (G[4] + _rotl32(G[3], 16) + _rotl32(G[2], 16)) & 0xFFFFFFFF
    X[5] = (G[5] + _rotl32(G[4], 8) + G[3]) & 0xFFFFFFFF
    X[6] = (G[6] + _rotl32(G[5], 16) + _rotl32(G[4], 16)) & 0xFFFFFFFF
    X[7] = (G[7] + _rotl32(G[6], 8) + G[5]) & 0xFFFFFFFF
    return carry


def _rabbit_crypt(key16, iv, big_endian, data):
    key16 = _fit_iv(key16, 16)
    if big_endian:
        key_le = key16[::-1]
    else:
        key_le = key16
    k = struct.unpack("<8H", key_le)
    X = [0] * 8
    C = [0] * 8
    for j in range(8):
        if j % 2 == 0:
            X[j] = (k[(j + 1) & 7] << 16) | k[j]
            C[j] = (k[(j + 4) & 7] << 16) | k[(j + 5) & 7]
        else:
            X[j] = (k[(j + 5) & 7] << 16) | k[(j + 4) & 7]
            C[j] = (k[j] << 16) | k[(j + 1) & 7]
    carry = 0
    for _ in range(4):
        carry = _rabbit_next_state(X, C, carry)
    for j in range(8):
        C[j] ^= X[(j + 4) & 7]
    if iv:
        iv8 = _fit_iv(iv, 8)
        if big_endian:
            iv8 = iv8[::-1]
        i0, i2 = struct.unpack("<2I", iv8)
        i1 = ((i0 >> 16) | (i2 & 0xFFFF0000)) & 0xFFFFFFFF
        i3 = ((i2 << 16) | (i0 & 0x0000FFFF)) & 0xFFFFFFFF
        C[0] ^= i0; C[1] ^= i1; C[2] ^= i2; C[3] ^= i3
        C[4] ^= i0; C[5] ^= i1; C[6] ^= i2; C[7] ^= i3
        for _ in range(4):
            carry = _rabbit_next_state(X, C, carry)

    out = bytearray()
    for off in range(0, len(data), 16):
        carry = _rabbit_next_state(X, C, carry)
        s0 = ((X[0] & 0xFFFF) ^ (X[5] >> 16)) | ((((X[0] >> 16) ^ (X[3] & 0xFFFF)) & 0xFFFF) << 16)
        s1 = ((X[2] & 0xFFFF) ^ (X[7] >> 16)) | ((((X[2] >> 16) ^ (X[5] & 0xFFFF)) & 0xFFFF) << 16)
        s2 = ((X[4] & 0xFFFF) ^ (X[1] >> 16)) | ((((X[4] >> 16) ^ (X[7] & 0xFFFF)) & 0xFFFF) << 16)
        s3 = ((X[6] & 0xFFFF) ^ (X[3] >> 16)) | ((((X[6] >> 16) ^ (X[1] & 0xFFFF)) & 0xFFFF) << 16)
        ks = struct.pack("<4I", s0, s1, s2, s3)
        if big_endian:
            ks = ks[::-1]
        chunk = data[off:off + 16]
        out.extend(_xor_bytes(chunk, ks[:len(chunk)]))
    return bytes(out)


@register("Rabbit")
def rabbit_op(data, args):
    a = normalize_args("Rabbit", args)
    big_endian = str(a[2] or "Big").upper().startswith("BIG")
    res = _rabbit_crypt(decode_toggle(a[0], "Hex"), decode_toggle(a[1], "Hex"), big_endian, _in_bytes(data, a[3]))
    return _out_str(res, a[4], is_plaintext=(str(a[4]).upper() == "RAW"))
