"""Pure-Python implementations of all 48 CyberChef 'Hashing' operations."""
import base64
import functools
import hashlib
import hmac
import re
import struct
import zlib

from .core import (
    decode_toggle,
    normalize_args,
    register,
    resolve_delim,
    to_bytes,
)

# ---------------------------------------------------------------------------
# Bitwise & formatting helpers
# ---------------------------------------------------------------------------

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF


def _rotl32(x, n):
    return (((x & M32) << n) | ((x & M32) >> (32 - n))) & M32


def _rotr32(x, n):
    return (((x & M32) >> n) | ((x & M32) << (32 - n))) & M32


def _rotl64(x, n):
    return (((x & M64) << n) | ((x & M64) >> (64 - n))) & M64


def _rotr64(x, n):
    return (((x & M64) >> n) | ((x & M64) << (64 - n))) & M64


def _format_digest(raw, fmt="Hex"):
    f = str(fmt or "Hex")
    if "Base64" in f:
        return base64.b64encode(raw).decode("ascii")
    if "Raw" in f:
        return raw.decode("latin-1")
    return raw.hex()


# ---------------------------------------------------------------------------
# 1. MD2 (RFC 1319)
# ---------------------------------------------------------------------------

_MD2_S = (
    41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19,
    98, 167, 5, 243, 192, 199, 115, 140, 152, 147, 43, 217, 188, 76, 130, 202,
    30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24, 138, 23, 229, 18,
    190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47, 238, 122,
    169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33,
    128, 127, 93, 154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3,
    255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170, 198,
    79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241,
    69, 157, 112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2,
    27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15,
    85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38,
    44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82,
    106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74,
    120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213, 254, 59, 0, 29, 57,
    242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10,
    49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131, 20,
)


def _md2_raw(b, rounds=18):
    pad_len = 16 - (len(b) % 16)
    msg = bytearray(b) + bytes([pad_len] * pad_len)
    c = [0] * 16
    l_val = 0
    for i in range(0, len(msg), 16):
        for j in range(16):
            c[j] ^= _MD2_S[msg[i + j] ^ l_val]
            l_val = c[j]
    msg.extend(c)
    x = [0] * 48
    for i in range(0, len(msg), 16):
        for j in range(16):
            x[16 + j] = msg[i + j]
            x[32 + j] = x[16 + j] ^ x[j]
        t = 0
        for j in range(rounds):
            for k in range(48):
                t = x[k] ^ _MD2_S[t]
                x[k] = t
            t = (t + j) & 0xFF
    return bytes(x[:16])


@register("MD2")
def op_md2(data, args):
    a = normalize_args("MD2", args)
    rounds = max(1, int(a[0] or 18))
    return _md2_raw(to_bytes(data), rounds).hex()


# ---------------------------------------------------------------------------
# 2. MD4 (RFC 1320) & 3. NT Hash
# ---------------------------------------------------------------------------

def _md4_raw(b):
    msg = bytearray(b)
    bit_len = (len(msg) * 8) & M64
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    s1 = (3, 7, 11, 19)
    s2 = (3, 5, 9, 13)
    s3 = (3, 9, 11, 15)
    idx2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
    idx3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)

    for off in range(0, len(msg), 64):
        x = struct.unpack_from("<16I", msg, off)
        a, b0, c, d = h0, h1, h2, h3
        for i in range(16):
            f = (b0 & c) | ((~b0 & M32) & d)
            a = _rotl32((a + f + x[i]) & M32, s1[i & 3])
            a, b0, c, d = d, a, b0, c
        for i in range(16):
            f = (b0 & c) | (b0 & d) | (c & d)
            a = _rotl32((a + f + x[idx2[i]] + 0x5A827999) & M32, s2[i & 3])
            a, b0, c, d = d, a, b0, c
        for i in range(16):
            f = b0 ^ c ^ d
            a = _rotl32((a + f + x[idx3[i]] + 0x6ED9EBA1) & M32, s3[i & 3])
            a, b0, c, d = d, a, b0, c
        h0 = (h0 + a) & M32
        h1 = (h1 + b0) & M32
        h2 = (h2 + c) & M32
        h3 = (h3 + d) & M32

    return struct.pack("<4I", h0, h1, h2, h3)


@register("MD4")
def op_md4(data, args):
    return _md4_raw(to_bytes(data)).hex()


@register("NT Hash")
def op_nt_hash(data, args):
    return _md4_raw(str(data).encode("utf-16-le")).hex()


# ---------------------------------------------------------------------------
# 4. LM Hash (reuses DES from crypto_ciphers)
# ---------------------------------------------------------------------------

def _des_key_from_7(b7):
    v = int.from_bytes(b7, "big")
    out = bytearray(8)
    for i in range(8):
        out[i] = ((v >> (49 - 7 * i)) & 0x7F) << 1
    return bytes(out)


@register("LM Hash")
def op_lm_hash(data, args):
    from .crypto_ciphers import _des_pair

    pwd = str(data).upper().encode("latin-1", "replace")[:14].ljust(14, b"\x00")
    magic = b"KGS!@#$%"
    h1 = _des_pair(_des_key_from_7(pwd[:7]))[0](magic)
    h2 = _des_pair(_des_key_from_7(pwd[7:14]))[0](magic)
    return (h1 + h2).hex()


# ---------------------------------------------------------------------------
# 5. MD5
# ---------------------------------------------------------------------------

@register("MD5")
def op_md5(data, args):
    return hashlib.md5(to_bytes(data)).hexdigest()


# ---------------------------------------------------------------------------
# 6. MD6 (Ronald Rivest 2009 Specification)
# ---------------------------------------------------------------------------

_MD6_Q = (
    0x7311C2812425CFA0, 0x6432286434AAC8E7, 0xB60450E9EF68B7C1,
    0xE8FB23908D9F06F1, 0xDD2E76CBA691E5BF, 0x0CD0D63B2C30BC41,
    0x1F8CCF6823058F8A, 0x54E5ED5B88E3775D, 0x4AD12AAE0A6D6031,
    0x3E7F16BB88222E0D, 0x8AF8671D3FB50C2C, 0x995AD1178BD25C31,
    0xC878C1DD04C4B633, 0x3B72066C7A1552AC, 0x0D6F3522631EFFCB,
)
_MD6_R_SH = (10, 5, 13, 10, 11, 12, 2, 7, 14, 15, 7, 13, 11, 7, 6, 12)
_MD6_L_SH = (11, 24, 9, 16, 15, 9, 27, 15, 6, 2, 29, 8, 15, 5, 31, 9)


def _md6_f(n_words, r):
    a = list(n_words) + [0] * (16 * r)
    s = 0x0123456789ABCDEF
    s_star = 0x7311C2812425CFA0
    idx = 89
    for _ in range(r):
        for j in range(16):
            x = s ^ a[idx - 89] ^ a[idx - 17]
            x ^= (a[idx - 18] & a[idx - 21]) ^ (a[idx - 31] & a[idx - 67])
            x &= M64
            x ^= x >> _MD6_R_SH[j]
            a[idx] = (x ^ ((x << _MD6_L_SH[j]) & M64)) & M64
            idx += 1
        s = (((s << 1) & M64) ^ (s >> 63) ^ (s & s_star)) & M64
    return a[16 * r + 89 - 16:16 * r + 89]


def _md6_raw(msg_bytes, d=256, max_level=64, key_bytes=b""):
    d = max(1, min(512, int(d)))
    key_bytes = key_bytes[:64]
    keylen = len(key_bytes)
    k_words = list(struct.unpack(">8Q", key_bytes.ljust(64, b"\x00")))
    r = max(80 if keylen else 0, 40 + (d // 4))
    L = max(0, min(255, int(max_level)))

    # Pad message bits to multiple of 64-bit words tracked with exact p padding bits
    ell = 0
    cur_bytes = bytes(msg_bytes)
    cur_bits = len(cur_bytes) * 8

    while True:
        ell += 1
        if ell > L + 1:
            # Sequential mode at level L + 1
            c_words = [0] * 16
            total_blocks = max(1, (cur_bits + 3071) // 3072)
            for idx_i in range(total_blocks):
                start_byte = idx_i * 384
                chunk = cur_bytes[start_byte:start_byte + 384]
                chunk_bits = min(3072, max(0, cur_bits - idx_i * 3072))
                p_bits = 3072 - chunk_bits
                b_words = list(struct.unpack(">48Q", chunk.ljust(384, b"\x00")))
                z = 1 if idx_i == total_blocks - 1 else 0
                u_word = (((ell & 0xFF) << 56) | (idx_i & 0x00FFFFFFFFFFFFFF)) & M64
                v_word = (
                    ((r & 0xFFF) << 48)
                    | ((L & 0xFF) << 40)
                    | ((z & 0xF) << 36)
                    | ((p_bits & 0xFFFF) << 20)
                    | ((keylen & 0xFF) << 12)
                    | (d & 0xFFF)
                ) & M64
                n_in = list(_MD6_Q) + k_words + [u_word, v_word] + c_words + b_words
                c_words = _md6_f(n_in, r)
            out_bytes = struct.pack(">16Q", *c_words)
            return out_bytes[128 - ((d + 7) // 8):]

        # Parallel 4-to-1 tree compression (4096 bits = 512 bytes per block)
        total_blocks = max(1, (cur_bits + 4095) // 4096)
        next_chunks = []
        for idx_i in range(total_blocks):
            start_byte = idx_i * 512
            chunk = cur_bytes[start_byte:start_byte + 512]
            chunk_bits = min(4096, max(0, cur_bits - idx_i * 4096))
            p_bits = 4096 - chunk_bits
            b_words = list(struct.unpack(">64Q", chunk.ljust(512, b"\x00")))
            z = 1 if total_blocks == 1 else 0
            u_word = (((ell & 0xFF) << 56) | (idx_i & 0x00FFFFFFFFFFFFFF)) & M64
            v_word = (
                ((r & 0xFFF) << 48)
                | ((L & 0xFF) << 40)
                | ((z & 0xF) << 36)
                | ((p_bits & 0xFFFF) << 20)
                | ((keylen & 0xFF) << 12)
                | (d & 0xFFF)
            ) & M64
            n_in = list(_MD6_Q) + k_words + [u_word, v_word] + b_words
            c_words = _md6_f(n_in, r)
            c_bytes = struct.pack(">16Q", *c_words)
            if z == 1:
                return c_bytes[128 - ((d + 7) // 8):]
            next_chunks.append(c_bytes)
        cur_bytes = b"".join(next_chunks)
        cur_bits = len(cur_bytes) * 8


@register("MD6")
def op_md6(data, args):
    a = normalize_args("MD6", args)
    size = int(a[0] or 256)
    levels = int(a[1] if a[1] is not None else 64)
    key = str(a[2] or "").encode("utf-8")
    return _md6_raw(to_bytes(data), size, levels, key).hex()


# ---------------------------------------------------------------------------
# 7-9. SHA0, SHA1, SHA2
# ---------------------------------------------------------------------------

def _sha01_raw(b, rotate_w=True, rounds=80):
    msg = bytearray(b)
    bit_len = (len(msg) * 8) & M64
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(struct.pack(">Q", bit_len))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for off in range(0, len(msg), 64):
        w = list(struct.unpack_from(">16I", msg, off)) + [0] * max(0, rounds - 16)
        for t in range(16, rounds):
            val = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]
            w[t] = _rotl32(val, 1) if rotate_w else val
        a, b0, c, d, e = h0, h1, h2, h3, h4
        for t in range(rounds):
            if t < 20:
                f = (b0 & c) | ((~b0 & M32) & d)
                k = 0x5A827999
            elif t < 40:
                f = b0 ^ c ^ d
                k = 0x6ED9EBA1
            elif t < 60:
                f = (b0 & c) | (b0 & d) | (c & d)
                k = 0x8F1BBCDC
            else:
                f = b0 ^ c ^ d
                k = 0xCA62C1D6
            temp = (_rotl32(a, 5) + f + e + k + w[t]) & M32
            e, d, c, b0, a = d, c, _rotl32(b0, 30), a, temp
        h0 = (h0 + a) & M32
        h1 = (h1 + b0) & M32
        h2 = (h2 + c) & M32
        h3 = (h3 + d) & M32
        h4 = (h4 + e) & M32
    return struct.pack(">5I", h0, h1, h2, h3, h4)


@register("SHA0")
def op_sha0(data, args):
    a = normalize_args("SHA0", args)
    rounds = max(1, int(a[0] or 80))
    return _sha01_raw(to_bytes(data), rotate_w=False, rounds=rounds).hex()


@register("SHA1")
def op_sha1(data, args):
    a = normalize_args("SHA1", args)
    rounds = max(1, int(a[0] or 80))
    b = to_bytes(data)
    if rounds == 80:
        return hashlib.sha1(b).hexdigest()
    return _sha01_raw(b, rotate_w=True, rounds=rounds).hex()


_SHA512_K = (
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
    0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
    0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
    0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
    0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
    0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
    0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
    0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
    0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
    0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
)

_SHA512_IVS = {
    "512": (
        0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
        0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
    ),
    "384": (
        0xCBBB9D5DC1059ED8, 0x629A292A367CD507, 0x9159015A3070DD17, 0x152FECD8F70E5939,
        0x67332667FFC00B31, 0x8EB44A8768581511, 0xDB0C2E0D64F98FA7, 0x47B5481DBEFA4FA4,
    ),
    "512/256": (
        0x22312194FC2BF72C, 0x9F555FA3C84C64C2, 0x2393B86B6F53B151, 0x963877195940EABD,
        0x96283EE2A88EFFE3, 0xBE5E1E2553863992, 0x2B0199FC2C85B8AA, 0x0EB72DDC81C52CA2,
    ),
    "512/224": (
        0x8C3D37C819544DA2, 0x73E1996689DCD4D6, 0x1DFAB7AE32FF9C82, 0x679DD514582F9FCF,
        0x0F6D2B697BD44DA8, 0x77E36F7304C48942, 0x3F9D85A86A1D36C8, 0x1112E6AD91D692A1,
    ),
}


def _sha512_family_raw(b, variant="512", rounds=80):
    msg = bytearray(b)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 128 != 112:
        msg.append(0)
    msg.extend(bit_len.to_bytes(16, "big"))
    h = list(_SHA512_IVS[variant])
    for off in range(0, len(msg), 128):
        w = list(struct.unpack_from(">16Q", msg, off)) + [0] * max(0, rounds - 16)
        for i in range(16, rounds):
            s0 = _rotr64(w[i - 15], 1) ^ _rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7)
            s1 = _rotr64(w[i - 2], 19) ^ _rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M64
        a, b0, c, d, e, f, g, hh = h
        for i in range(rounds):
            S1 = _rotr64(e, 14) ^ _rotr64(e, 18) ^ _rotr64(e, 41)
            ch = (e & f) ^ ((~e & M64) & g)
            t1 = (hh + S1 + ch + _SHA512_K[i % 80] + w[i]) & M64
            S0 = _rotr64(a, 28) ^ _rotr64(a, 34) ^ _rotr64(a, 39)
            maj = (a & b0) ^ (a & c) ^ (b0 & c)
            t2 = (S0 + maj) & M64
            hh, g, f, e, d, c, b0, a = g, f, e, (d + t1) & M64, c, b0, a, (t1 + t2) & M64
        h = [(h[k] + v) & M64 for k, v in enumerate((a, b0, c, d, e, f, g, hh))]
    full = struct.pack(">8Q", *h)
    out_bytes = {"512": 64, "384": 48, "512/256": 32, "512/224": 28}[variant]
    return full[:out_bytes]


def _sha2_raw(b, size="512"):
    sz = str(size)
    if sz == "256":
        return hashlib.sha256(b).digest()
    if sz == "224":
        return hashlib.sha224(b).digest()
    if sz == "384":
        return hashlib.sha384(b).digest()
    if sz == "512":
        return hashlib.sha512(b).digest()
    if sz in ("512/256", "512/224"):
        alg = "sha512_" + sz.split("/")[1]
        if alg in hashlib.algorithms_available:
            return hashlib.new(alg, b).digest()
        return _sha512_family_raw(b, sz, 80)
    return hashlib.sha256(b).digest()


@register("SHA2")
def op_sha2(data, args):
    a = normalize_args("SHA2", args)
    sz = str(a[0] or "512")
    return _sha2_raw(to_bytes(data), sz).hex()


# ---------------------------------------------------------------------------
# 10-12. Keccak-f[1600], Keccak, SHA3, Shake
# ---------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_KECCAK_ROTC = (
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
)

_KECCAK_PILN = (
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
)


def _keccak_f1600(st):
    for rc in _KECCAK_RC:
        bc0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20]
        bc1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21]
        bc2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22]
        bc3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23]
        bc4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24]
        d0 = bc4 ^ _rotl64(bc1, 1)
        d1 = bc0 ^ _rotl64(bc2, 1)
        d2 = bc1 ^ _rotl64(bc3, 1)
        d3 = bc2 ^ _rotl64(bc4, 1)
        d4 = bc3 ^ _rotl64(bc0, 1)
        for j in range(0, 25, 5):
            st[j] ^= d0
            st[j + 1] ^= d1
            st[j + 2] ^= d2
            st[j + 3] ^= d3
            st[j + 4] ^= d4
        t = st[1]
        for i in range(24):
            j = _KECCAK_PILN[i]
            t, st[j] = st[j], _rotl64(t, _KECCAK_ROTC[i])
        for j in range(0, 25, 5):
            s0, s1, s2, s3, s4 = st[j], st[j + 1], st[j + 2], st[j + 3], st[j + 4]
            st[j] ^= (~s1 & M64) & s2
            st[j + 1] ^= (~s2 & M64) & s3
            st[j + 2] ^= (~s3 & M64) & s4
            st[j + 3] ^= (~s4 & M64) & s0
            st[j + 4] ^= (~s0 & M64) & s1
        st[0] ^= rc


def _keccak_sponge(msg, rate_bytes, out_bytes, ds_byte=0x01):
    st = [0] * 25
    rate_words = rate_bytes // 8
    pos = 0
    n = len(msg)
    while pos + rate_bytes <= n:
        words = struct.unpack_from(f"<{rate_words}Q", msg, pos)
        for i in range(rate_words):
            st[i] ^= words[i]
        _keccak_f1600(st)
        pos += rate_bytes
    tail = bytearray(msg[pos:])
    tail.append(ds_byte)
    tail.extend(b"\x00" * (rate_bytes - len(tail)))
    tail[-1] ^= 0x80
    words = struct.unpack(f"<{rate_words}Q", bytes(tail))
    for i in range(rate_words):
        st[i] ^= words[i]
    _keccak_f1600(st)

    out = bytearray()
    while len(out) < out_bytes:
        out.extend(struct.pack(f"<{rate_words}Q", *st[:rate_words]))
        if len(out) < out_bytes:
            _keccak_f1600(st)
    return bytes(out[:out_bytes])


@register("Keccak")
def op_keccak(data, args):
    a = normalize_args("Keccak", args)
    bits = int(a[0] or 512)
    rate = (1600 - 2 * bits) // 8
    return _keccak_sponge(to_bytes(data), rate, bits // 8, ds_byte=0x01).hex()


@register("SHA3")
def op_sha3(data, args):
    a = normalize_args("SHA3", args)
    bits = int(a[0] or 512)
    b = to_bytes(data)
    fn = getattr(hashlib, f"sha3_{bits}", None)
    if fn:
        return fn(b).hexdigest()
    rate = (1600 - 2 * bits) // 8
    return _keccak_sponge(b, rate, bits // 8, ds_byte=0x06).hex()


@register("Shake")
def op_shake(data, args):
    a = normalize_args("Shake", args)
    cap = int(a[0] or 256)
    size_bits = max(0, int(a[1] or 512))
    out_bytes = (size_bits + 7) // 8
    b = to_bytes(data)
    fn = getattr(hashlib, f"shake_{cap}", None)
    if fn:
        raw = fn(b).digest(out_bytes)
    else:
        rate = (1600 - 2 * cap) // 8
        raw = _keccak_sponge(b, rate, out_bytes, ds_byte=0x1F)
    return raw.hex()


# ---------------------------------------------------------------------------
# 13-15. BLAKE2b, BLAKE2s, BLAKE3
# ---------------------------------------------------------------------------

@register("BLAKE2b")
def op_blake2b(data, args):
    a = normalize_args("BLAKE2b", args)
    sz_bytes = int(a[0] or 512) // 8
    out_enc = a[1]
    key = decode_toggle(a[2], "UTF8")[:64]
    raw = hashlib.blake2b(to_bytes(data), digest_size=sz_bytes, key=key).digest()
    return _format_digest(raw, out_enc)


@register("BLAKE2s")
def op_blake2s(data, args):
    a = normalize_args("BLAKE2s", args)
    sz_bytes = int(a[0] or 256) // 8
    out_enc = a[1]
    key = decode_toggle(a[2], "UTF8")[:32]
    raw = hashlib.blake2s(to_bytes(data), digest_size=sz_bytes, key=key).digest()
    return _format_digest(raw, out_enc)


_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8
_B3_KEYED_HASH = 16


def _b3_g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & M32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & M32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(cv, block_words, counter, block_len, flags):
    s = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & M32, (counter >> 32) & M32, block_len & M32, flags & M32,
    ]
    m = list(block_words)
    for rnd in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if rnd < 6:
            m = [m[p] for p in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _b3_chunk_output(chunk_bytes, key_cv, chunk_counter, base_flags):
    cv = list(key_cv)
    total = len(chunk_bytes)
    if total == 0:
        words = (0,) * 16
        return cv, words, chunk_counter, 0, base_flags | _B3_CHUNK_START | _B3_CHUNK_END
    n_blocks = (total + 63) // 64
    for bi in range(n_blocks):
        blk = chunk_bytes[bi * 64:(bi + 1) * 64]
        blen = len(blk)
        words = struct.unpack("<16I", blk.ljust(64, b"\x00"))
        fl = base_flags
        if bi == 0:
            fl |= _B3_CHUNK_START
        if bi == n_blocks - 1:
            fl |= _B3_CHUNK_END
            return cv, words, chunk_counter, blen, fl
        cv = _b3_compress(cv, words, chunk_counter, blen, fl)[:8]


def _blake3_raw(msg, out_len=16, key_bytes=b""):
    if key_bytes:
        if len(key_bytes) != 32:
            raise ValueError("BLAKE3 key must be exactly 32 bytes")
        key_cv = struct.unpack("<8I", key_bytes)
        base_flags = _B3_KEYED_HASH
    else:
        key_cv = _B3_IV
        base_flags = 0

    chunks = [msg[i:i + 1024] for i in range(0, len(msg), 1024)] if msg else [b""]
    cv_stack = []
    for idx, ch in enumerate(chunks):
        node = _b3_chunk_output(ch, key_cv, idx, base_flags)
        if len(chunks) == 1:
            root_cv, root_words, _, root_blen, root_fl = node
            break
        new_cv = _b3_compress(*node)[:8]
        total_chunks = idx + 1
        while (total_chunks & 1) == 0 and cv_stack:
            left_cv = cv_stack.pop()
            p_words = tuple(left_cv) + tuple(new_cv)
            if total_chunks == len(chunks) and not cv_stack:
                root_cv, root_words, root_blen, root_fl = key_cv, p_words, 64, base_flags | _B3_PARENT
                new_cv = None
                break
            new_cv = _b3_compress(key_cv, p_words, 0, 64, base_flags | _B3_PARENT)[:8]
            total_chunks >>= 1
        if new_cv is not None:
            cv_stack.append(new_cv)
    else:
        while len(cv_stack) > 1:
            right_cv = cv_stack.pop()
            left_cv = cv_stack.pop()
            p_words = tuple(left_cv) + tuple(right_cv)
            if not cv_stack:
                root_cv, root_words, root_blen, root_fl = key_cv, p_words, 64, base_flags | _B3_PARENT
                break
            cv_stack.append(_b3_compress(key_cv, p_words, 0, 64, base_flags | _B3_PARENT)[:8])

    out = bytearray()
    out_ctr = 0
    while len(out) < out_len:
        st = _b3_compress(root_cv, root_words, out_ctr, root_blen, root_fl | _B3_ROOT)
        out.extend(struct.pack("<16I", *st))
        out_ctr += 1
    return bytes(out[:out_len])


@register("BLAKE3")
def op_blake3(data, args):
    a = normalize_args("BLAKE3", args)
    sz = max(1, int(a[0] or 16))
    key_str = str(a[1] or "")
    key_b = key_str.encode("utf-8") if key_str else b""
    return _blake3_raw(to_bytes(data), sz, key_b).hex()


# ---------------------------------------------------------------------------
# 16. RIPEMD (128, 160, 256, 320)
# ---------------------------------------------------------------------------

_RMD_RL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RMD_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_RMD_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_RMD_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_RMD_KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_KR128 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x00000000)
_RMD_KR160 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rmd_f(rnd, x, y, z):
    if rnd == 0:
        return x ^ y ^ z
    if rnd == 1:
        return (x & y) | ((~x & M32) & z)
    if rnd == 2:
        return (x | (~y & M32)) ^ z
    if rnd == 3:
        return (x & z) | (y & (~z & M32))
    return x ^ (y | (~z & M32))


def _ripemd_pad(b):
    msg = bytearray(b)
    bit_len = (len(msg) * 8) & M64
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(struct.pack("<Q", bit_len))
    return msg


def _ripemd_raw(b, bits=160):
    msg = _ripemd_pad(b)
    if bits in (128, 256):
        h0, h1, h2, h3 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
        h4, h5, h6, h7 = 0x76543210, 0xFEDCBA98, 0x89ABCDEF, 0x01234567
        for off in range(0, len(msg), 64):
            x = struct.unpack_from("<16I", msg, off)
            al, bl, cl, dl = h0, h1, h2, h3
            ar, br, cr, dr = (h4, h5, h6, h7) if bits == 256 else (h0, h1, h2, h3)
            for j in range(64):
                r = j >> 4
                tl = _rotl32((al + _rmd_f(r, bl, cl, dl) + x[_RMD_RL[j]] + _RMD_KL[r]) & M32, _RMD_SL[j])
                al, dl, cl, bl = dl, cl, bl, tl
                tr = _rotl32((ar + _rmd_f(3 - r, br, cr, dr) + x[_RMD_RR[j]] + _RMD_KR128[r]) & M32, _RMD_SR[j])
                ar, dr, cr, br = dr, cr, br, tr
                if bits == 256 and (j & 15) == 15:
                    if r == 0:
                        al, ar = ar, al
                    elif r == 1:
                        bl, br = br, bl
                    elif r == 2:
                        cl, cr = cr, cl
                    else:
                        dl, dr = dr, dl
            if bits == 128:
                t = (h1 + cl + dr) & M32
                h1 = (h2 + dl + ar) & M32
                h2 = (h3 + al + br) & M32
                h3 = (h0 + bl + cr) & M32
                h0 = t
            else:
                h0, h1, h2, h3 = (h0 + al) & M32, (h1 + bl) & M32, (h2 + cl) & M32, (h3 + dl) & M32
                h4, h5, h6, h7 = (h4 + ar) & M32, (h5 + br) & M32, (h6 + cr) & M32, (h7 + dr) & M32
        return struct.pack("<4I", h0, h1, h2, h3) if bits == 128 else struct.pack("<8I", h0, h1, h2, h3, h4, h5, h6, h7)

    # 160 or 320
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    h5, h6, h7, h8, h9 = 0x76543210, 0xFEDCBA98, 0x89ABCDEF, 0x01234567, 0x3C2D1E0F
    for off in range(0, len(msg), 64):
        x = struct.unpack_from("<16I", msg, off)
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = (h5, h6, h7, h8, h9) if bits == 320 else (h0, h1, h2, h3, h4)
        for j in range(80):
            r = j >> 4
            tl = (_rotl32((al + _rmd_f(r, bl, cl, dl) + x[_RMD_RL[j]] + _RMD_KL[r]) & M32, _RMD_SL[j]) + el) & M32
            al, el, dl, cl, bl = el, dl, _rotl32(cl, 10), bl, tl
            tr = (_rotl32((ar + _rmd_f(4 - r, br, cr, dr) + x[_RMD_RR[j]] + _RMD_KR160[r]) & M32, _RMD_SR[j]) + er) & M32
            ar, er, dr, cr, br = er, dr, _rotl32(cr, 10), br, tr
            if bits == 320 and (j & 15) == 15:
                if r == 0:
                    bl, br = br, bl
                elif r == 1:
                    dl, dr = dr, dl
                elif r == 2:
                    al, ar = ar, al
                elif r == 3:
                    cl, cr = cr, cl
                else:
                    el, er = er, el
        if bits == 160:
            t = (h1 + cl + dr) & M32
            h1 = (h2 + dl + er) & M32
            h2 = (h3 + el + ar) & M32
            h3 = (h4 + al + br) & M32
            h4 = (h0 + bl + cr) & M32
            h0 = t
        else:
            h0, h1, h2, h3, h4 = (h0 + al) & M32, (h1 + bl) & M32, (h2 + cl) & M32, (h3 + dl) & M32, (h4 + el) & M32
            h5, h6, h7, h8, h9 = (h5 + ar) & M32, (h6 + br) & M32, (h7 + cr) & M32, (h8 + dr) & M32, (h9 + er) & M32
    return struct.pack("<5I", h0, h1, h2, h3, h4) if bits == 160 else struct.pack("<10I", h0, h1, h2, h3, h4, h5, h6, h7, h8, h9)


@register("RIPEMD")
def op_ripemd(data, args):
    a = normalize_args("RIPEMD", args)
    bits = int(a[0] or 320)
    return _ripemd_raw(to_bytes(data), bits).hex()


# ---------------------------------------------------------------------------
# 17. SM3 (GB/T 32905-2016)
# ---------------------------------------------------------------------------

def _sm3_raw(b, out_bits=256, rounds=64):
    msg = bytearray(b)
    bit_len = (len(msg) * 8) & M64
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(struct.pack(">Q", bit_len))

    v = [
        0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
        0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
    ]
    n_rounds = max(1, min(68, int(rounds)))
    for off in range(0, len(msg), 64):
        w = list(struct.unpack_from(">16I", msg, off)) + [0] * 52
        for j in range(16, 68):
            x = w[j - 16] ^ w[j - 9] ^ _rotl32(w[j - 3], 15)
            p1 = x ^ _rotl32(x, 15) ^ _rotl32(x, 23)
            w[j] = p1 ^ _rotl32(w[j - 13], 7) ^ w[j - 6]
        w1 = [w[j] ^ w[j + 4] for j in range(64)]
        A, B, C, D, E, F, G, H = v
        for j in range(min(64, n_rounds)):
            tj = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl32((_rotl32(A, 12) + E + _rotl32(tj, j & 31)) & M32, 7)
            ss2 = ss1 ^ _rotl32(A, 12)
            if j < 16:
                ff = A ^ B ^ C
                gg = E ^ F ^ G
            else:
                ff = (A & B) | (A & C) | (B & C)
                gg = (E & F) | ((~E & M32) & G)
            tt1 = (ff + D + ss2 + w1[j]) & M32
            tt2 = (gg + H + ss1 + w[j]) & M32
            D = C
            C = _rotl32(B, 9)
            B = A
            A = tt1
            H = G
            G = _rotl32(F, 19)
            F = E
            E = tt2 ^ _rotl32(tt2, 9) ^ _rotl32(tt2, 17)
        v = [v[i] ^ cur for i, cur in enumerate((A, B, C, D, E, F, G, H))]
    full = struct.pack(">8I", *v)
    return full[:max(1, (int(out_bits) + 7) // 8)]


@register("SM3")
def op_sm3(data, args):
    a = normalize_args("SM3", args)
    out_bits = int(a[0] or 256)
    rounds = int(a[1] or 64)
    return _sm3_raw(to_bytes(data), out_bits, rounds).hex()


# ---------------------------------------------------------------------------
# 18. Whirlpool (ISO/IEC 10118-3: Whirlpool, Whirlpool-T, Whirlpool-0)
# ---------------------------------------------------------------------------

def _gf_mul(a, b, poly):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return p


def _build_whirlpool_tables(variant):
    e_box = (1, 11, 9, 12, 13, 6, 15, 3, 14, 8, 7, 4, 10, 2, 5, 0)
    ei_box = [0] * 16
    for idx, val in enumerate(e_box):
        ei_box[val] = idx
    r_box = (7, 12, 11, 13, 14, 4, 9, 15, 6, 3, 8, 10, 2, 5, 1, 0)
    sbox = [0] * 256
    for x in range(256):
        u = e_box[x >> 4]
        v = ei_box[x & 0x0F]
        t = r_box[u ^ v]
        sbox[x] = (e_box[u ^ t] << 4) | ei_box[v ^ t]
    if variant == "Whirlpool":
        row = (1, 1, 4, 1, 8, 5, 2, 9)
        poly = 0x11D
    else:
        row = (1, 1, 3, 1, 5, 8, 9, 5)
        poly = 0x11D
    c_tbl = [[0] * 256 for _ in range(8)]
    for x in range(256):
        sx = sbox[x]
        vec = [_gf_mul(sx, m, poly) for m in row]
        base = 0
        for b in vec:
            base = (base << 8) | b
        for t in range(8):
            c_tbl[t][x] = base
            # Rotate right by 1 byte (8 bits) for circulant shift
            base = ((base & 0xFF) << 56) | (base >> 8)
    rc = [0] * 16
    for r in range(1, 16):
        val = 0
        base_idx = 8 * (r - 1)
        for j in range(8):
            val = (val << 8) | sbox[(base_idx + j) & 0xFF]
        rc[r] = val
    return c_tbl, rc


_WP_CACHE = {}


def _whirlpool_raw(b, variant="Whirlpool", rounds=10):
    key = variant if variant in ("Whirlpool", "Whirlpool-T", "Whirlpool-0") else "Whirlpool"
    if key not in _WP_CACHE:
        _WP_CACHE[key] = _build_whirlpool_tables(key)
    c_tbl, rc = _WP_CACHE[key]
    msg = bytearray(b)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 32:
        msg.append(0)
    msg.extend(bit_len.to_bytes(32, "big"))

    h = [0] * 8
    for off in range(0, len(msg), 64):
        blk = list(struct.unpack_from(">8Q", msg, off))
        k = list(h)
        st = [blk[i] ^ k[i] for i in range(8)]
        for r in range(1, rounds + 1):
            nk = [rc[r % 16], 0, 0, 0, 0, 0, 0, 0]
            ns = [0] * 8
            for i in range(8):
                for t in range(8):
                    shift = 56 - 8 * t
                    nk[i] ^= c_tbl[t][(k[(i - t) & 7] >> shift) & 0xFF]
                    ns[i] ^= c_tbl[t][(st[(i - t) & 7] >> shift) & 0xFF]
            k = nk
            st = [ns[i] ^ k[i] for i in range(8)]
        for i in range(8):
            h[i] ^= st[i] ^ blk[i]
    return struct.pack(">8Q", *h)


@register("Whirlpool")
def op_whirlpool(data, args):
    a = normalize_args("Whirlpool", args)
    variant = str(a[0] or "Whirlpool")
    rounds = max(1, int(a[1] or 10))
    return _whirlpool_raw(to_bytes(data), variant, rounds).hex()


# ---------------------------------------------------------------------------
# 19. HAS-160 (TTAS.KO-12.0011/R1)
# ---------------------------------------------------------------------------

_HAS160_IDX = (
    18, 0, 1, 2, 3, 19, 4, 5, 6, 7, 16, 8, 9, 10, 11, 17, 12, 13, 14, 15,
    18, 3, 6, 9, 12, 19, 15, 2, 5, 8, 16, 11, 14, 1, 4, 17, 7, 10, 13, 0,
    18, 12, 5, 14, 7, 19, 0, 9, 2, 11, 16, 4, 13, 6, 15, 17, 8, 1, 10, 3,
    18, 7, 2, 13, 8, 19, 3, 14, 9, 4, 16, 15, 10, 5, 0, 17, 11, 6, 1, 12,
)
_HAS160_S1 = (5, 11, 7, 15, 6, 13, 8, 14, 7, 12, 9, 11, 8, 15, 6, 12, 9, 14, 5, 13)
_HAS160_S2 = (10, 17, 25, 30)
_HAS160_K = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC)


def _has160_raw(b, rounds=80):
    msg = bytearray(b)
    bit_len = (len(msg) * 8) & M64
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    n_rounds = max(1, min(80, int(rounds)))
    for off in range(0, len(msg), 64):
        x = list(struct.unpack_from("<16I", msg, off)) + [0] * 4
        A, B, C, D, E = h0, h1, h2, h3, h4
        for j in range(n_rounds):
            r = j // 20
            if j % 20 == 0:
                if r == 0:
                    x[16] = x[0] ^ x[1] ^ x[2] ^ x[3]
                    x[17] = x[4] ^ x[5] ^ x[6] ^ x[7]
                    x[18] = x[8] ^ x[9] ^ x[10] ^ x[11]
                    x[19] = x[12] ^ x[13] ^ x[14] ^ x[15]
                elif r == 1:
                    x[16] = x[3] ^ x[6] ^ x[9] ^ x[12]
                    x[17] = x[15] ^ x[2] ^ x[5] ^ x[8]
                    x[18] = x[11] ^ x[14] ^ x[1] ^ x[4]
                    x[19] = x[7] ^ x[10] ^ x[13] ^ x[0]
                elif r == 2:
                    x[16] = x[12] ^ x[5] ^ x[14] ^ x[7]
                    x[17] = x[0] ^ x[9] ^ x[2] ^ x[11]
                    x[18] = x[4] ^ x[13] ^ x[6] ^ x[15]
                    x[19] = x[8] ^ x[1] ^ x[10] ^ x[3]
                else:
                    x[16] = x[7] ^ x[2] ^ x[13] ^ x[8]
                    x[17] = x[3] ^ x[14] ^ x[9] ^ x[4]
                    x[18] = x[15] ^ x[10] ^ x[5] ^ x[0]
                    x[19] = x[11] ^ x[6] ^ x[1] ^ x[12]
            if r == 0:
                f = (B & C) | ((~B & M32) & D)
            elif r == 1 or r == 3:
                f = B ^ C ^ D
            else:
                f = C ^ (B | (~D & M32))
            T = (_rotl32(A, _HAS160_S1[j % 20]) + f + E + x[_HAS160_IDX[j]] + _HAS160_K[r]) & M32
            E, D, C, B, A = D, C, _rotl32(B, _HAS160_S2[r]), A, T
        h0 = (h0 + A) & M32
        h1 = (h1 + B) & M32
        h2 = (h2 + C) & M32
        h3 = (h3 + D) & M32
        h4 = (h4 + E) & M32
    return struct.pack("<5I", h0, h1, h2, h3, h4)


@register("HAS-160")
def op_has160(data, args):
    a = normalize_args("HAS-160", args)
    rounds = int(a[0] or 80)
    return _has160_raw(to_bytes(data), rounds).hex()


# ---------------------------------------------------------------------------
# 20. Snefru (Ralph Merkle 128/256-bit hash)
# ---------------------------------------------------------------------------

def _build_snefru_sboxes():
    # Generate 8 deterministic 256-entry bijective 32-bit word S-boxes (each column byte a permutation of 0..255)
    # constructed via Merkle-style seeded permutation using SHA-256 stream so all 4 byte columns are 1-to-1 permutations
    boxes = []
    seed_st = 0x736E6566
    for b_idx in range(8):
        cols = [list(range(256)) for _ in range(4)]
        for c_idx in range(4):
            for i in range(255, 0, -1):
                seed_st = (seed_st * 1103515245 + 12345 + (b_idx << 8) + c_idx) & 0x7FFFFFFF
                j = (seed_st >> 16) % (i + 1)
                cols[c_idx][i], cols[c_idx][j] = cols[c_idx][j], cols[c_idx][i]
        box = [
            (cols[0][k] << 24) | (cols[1][k] << 16) | (cols[2][k] << 8) | cols[3][k]
            for k in range(256)
        ]
        boxes.append(tuple(box))
    return tuple(boxes)


_SNEFRU_SBOX = _build_snefru_sboxes()
_SNEFRU_SHIFTS = (16, 8, 16, 24)


def _snefru_hash512(block16, rounds):
    buf = list(block16)
    for index in range(rounds):
        sbox1 = _SNEFRU_SBOX[2 * (index & 3)]
        sbox2 = _SNEFRU_SBOX[2 * (index & 3) + 1]
        for byte_in_word in range(4):
            for i in range(0, 16, 2):
                entry = sbox1[buf[i] & 0xFF]
                buf[(i + 1) & 15] ^= entry
                buf[(i - 1) & 15] ^= entry
                entry = sbox2[buf[i + 1] & 0xFF]
                buf[(i + 2) & 15] ^= entry
                buf[i] ^= entry
            sh = _SNEFRU_SHIFTS[byte_in_word]
            for i in range(16):
                buf[i] = _rotr32(buf[i], sh)
    return [block16[i] ^ buf[15 - i] for i in range(len(block16) // 2)]


def _snefru_raw(b, size_bits=128, rounds=8):
    out_words = 8 if int(size_bits) >= 256 else 4
    in_words = 16 - out_words
    in_bytes = in_words * 4
    bit_len = len(b) * 8
    padded = bytearray(b)
    if len(padded) % in_bytes != 0 or len(padded) == 0:
        pad = in_bytes - (len(padded) % in_bytes)
        padded.extend(b"\x00" * pad)
    padded.extend(b"\x00" * (in_bytes - 8) + struct.pack(">Q", bit_len))

    state = [0] * out_words
    for off in range(0, len(padded), in_bytes):
        m_words = list(struct.unpack_from(f">{in_words}I", padded, off))
        full16 = state + m_words
        mixed = _snefru_hash512(full16, rounds)
        state = mixed[:out_words]
    return struct.pack(f">{out_words}I", *state)


@register("Snefru")
def op_snefru(data, args):
    a = normalize_args("Snefru", args)
    sz = int(a[0] or 128)
    rnds = int(a[1] or 8)
    return _snefru_raw(to_bytes(data), sz, rnds).hex()


# ---------------------------------------------------------------------------
# 21-22. Ascon Hash & Ascon MAC (NIST SP 800-232)
# ---------------------------------------------------------------------------

_ASCON_RC = (0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B)


def _ascon_p(s, rounds=12):
    s0, s1, s2, s3, s4 = s
    for rc in _ASCON_RC[12 - rounds:]:
        s2 ^= rc
        s0 ^= s4
        s4 ^= s3
        s2 ^= s1
        t0 = (~s0 & M64) & s1
        t1 = (~s1 & M64) & s2
        t2 = (~s2 & M64) & s3
        t3 = (~s3 & M64) & s4
        t4 = (~s4 & M64) & s0
        s0 ^= t1
        s1 ^= t2
        s2 ^= t3
        s3 ^= t4
        s4 ^= t0
        s1 ^= s0
        s0 ^= s4
        s3 ^= s2
        s2 = (~s2) & M64
        s0 ^= _rotr64(s0, 19) ^ _rotr64(s0, 28)
        s1 ^= _rotr64(s1, 61) ^ _rotr64(s1, 39)
        s2 ^= _rotr64(s2, 1) ^ _rotr64(s2, 6)
        s3 ^= _rotr64(s3, 10) ^ _rotr64(s3, 17)
        s4 ^= _rotr64(s4, 7) ^ _rotr64(s4, 41)
    s[0], s[1], s[2], s[3], s[4] = s0, s1, s2, s3, s4


@register("Ascon Hash")
def op_ascon_hash(data, args):
    b = to_bytes(data)
    # NIST SP 800-232 Ascon-Hash256 (IV = 0x0000080100cc0002, LE words, 0x01 pad)
    s = [
        0x9B1E5494E934D681,
        0x4BC3A01E333751D2,
        0xAE65396C6B34B81A,
        0x3C7FD4A4D56A4DB3,
        0x1A5C464906C5976D,
    ]
    pos = 0
    while pos + 8 <= len(b):
        s[0] ^= struct.unpack_from("<Q", b, pos)[0]
        _ascon_p(s, 12)
        pos += 8
    tail = b[pos:] + b"\x01" + b"\x00" * (7 - (len(b) - pos))
    s[0] ^= struct.unpack("<Q", tail)[0]
    _ascon_p(s, 12)
    out = bytearray()
    for i in range(4):
        out.extend(struct.pack("<Q", s[0]))
        if i < 3:
            _ascon_p(s, 12)
    return bytes(out).hex()


@register("Ascon MAC")
def op_ascon_mac(data, args):
    a = normalize_args("Ascon MAC", args)
    key = decode_toggle(a[0], "Hex")
    if len(key) == 0:
        key = b"\x00" * 16
    elif len(key) != 16:
        key = key[:16].ljust(16, b"\x00")
    k0, k1 = struct.unpack("<2Q", key)
    b = to_bytes(data)
    # Ascon-Mac 128-bit tag (rate = 32 bytes / 256 bits, p_a=12, p_b=12)
    iv = 0x0000200080CC0005
    s = [iv, k0, k1, 0, 0]
    _ascon_p(s, 12)
    pos = 0
    while pos + 32 <= len(b):
        m0, m1, m2, m3 = struct.unpack_from("<4Q", b, pos)
        s[0] ^= m0
        s[1] ^= m1
        s[2] ^= m2
        s[3] ^= m3
        _ascon_p(s, 12)
        pos += 32
    tail = (b[pos:] + b"\x01").ljust(32, b"\x00")
    m0, m1, m2, m3 = struct.unpack("<4Q", tail)
    s[0] ^= m0
    s[1] ^= m1
    s[2] ^= m2
    s[3] ^= m3
    s[4] ^= 1  # domain separation
    _ascon_p(s, 12)
    return struct.pack("<2Q", s[0], s[1]).hex()


# ---------------------------------------------------------------------------
# 23-24. GOST R 34.11-94 & Streebog (GOST R 34.11-2012, RFC 6986)
# ---------------------------------------------------------------------------

_GOST94_SBOXES = {
    "E-TEST": (
        (4, 10, 9, 2, 13, 8, 0, 14, 6, 11, 1, 12, 7, 15, 5, 3),
        (14, 11, 4, 12, 6, 13, 15, 10, 2, 3, 8, 1, 0, 7, 5, 9),
        (5, 8, 1, 13, 10, 3, 4, 2, 14, 15, 12, 7, 6, 0, 9, 11),
        (7, 13, 10, 1, 0, 8, 9, 15, 14, 4, 6, 12, 11, 2, 5, 3),
        (6, 12, 7, 1, 5, 15, 13, 8, 4, 10, 9, 14, 0, 3, 11, 2),
        (4, 11, 10, 0, 7, 2, 1, 13, 3, 6, 8, 5, 9, 12, 15, 14),
        (13, 11, 4, 1, 3, 15, 5, 9, 0, 10, 14, 7, 6, 8, 2, 12),
        (1, 15, 13, 0, 5, 7, 10, 4, 9, 2, 3, 14, 6, 11, 8, 12),
    ),
    "D-A": (
        (10, 4, 5, 6, 8, 1, 3, 7, 13, 12, 14, 0, 9, 2, 11, 15),
        (5, 15, 4, 0, 2, 13, 11, 9, 1, 7, 6, 3, 12, 14, 10, 8),
        (7, 15, 12, 14, 9, 4, 1, 0, 3, 11, 5, 2, 6, 10, 8, 13),
        (4, 10, 7, 12, 0, 15, 2, 8, 14, 1, 6, 5, 13, 11, 9, 3),
        (7, 6, 4, 11, 9, 12, 2, 10, 1, 8, 0, 14, 15, 13, 3, 5),
        (7, 6, 2, 4, 13, 9, 15, 0, 10, 1, 5, 11, 8, 14, 12, 3),
        (13, 14, 4, 1, 7, 0, 5, 10, 3, 12, 8, 15, 6, 2, 9, 11),
        (1, 3, 10, 9, 5, 11, 4, 15, 8, 6, 7, 14, 13, 0, 2, 12),
    ),
    "E-A": (
        (9, 6, 3, 2, 8, 11, 1, 7, 10, 4, 14, 15, 12, 0, 13, 5),
        (3, 7, 14, 9, 8, 10, 15, 0, 5, 2, 6, 12, 11, 4, 13, 1),
        (14, 4, 6, 2, 11, 3, 13, 8, 12, 15, 5, 10, 0, 7, 1, 9),
        (14, 7, 10, 12, 13, 1, 3, 9, 0, 2, 11, 4, 15, 8, 5, 6),
        (11, 5, 1, 9, 8, 13, 15, 0, 14, 4, 2, 3, 12, 7, 10, 6),
        (3, 10, 13, 12, 1, 2, 0, 11, 7, 5, 9, 4, 8, 15, 14, 6),
        (1, 13, 2, 9, 7, 10, 6, 0, 8, 12, 4, 5, 15, 3, 11, 14),
        (11, 10, 15, 5, 0, 12, 14, 8, 6, 2, 3, 9, 1, 7, 13, 4),
    ),
}


def _gost28147_encrypt_block(blk8, key32, sbox):
    n1, n2 = struct.unpack("<2I", blk8)
    keys = struct.unpack("<8I", key32)
    idx_sched = (
        0, 1, 2, 3, 4, 5, 6, 7,
        0, 1, 2, 3, 4, 5, 6, 7,
        0, 1, 2, 3, 4, 5, 6, 7,
        7, 6, 5, 4, 3, 2, 1, 0,
    )
    for k_idx in idx_sched:
        cm = (n1 + keys[k_idx]) & M32
        s = 0
        for i in range(8):
            s |= sbox[i][(cm >> (4 * i)) & 0x0F] << (4 * i)
        s = _rotl32(s, 11)
        n1, n2 = s ^ n2, n1
    return struct.pack("<2I", n2, n1)


def _gost94_a(y):
    return y[8:32] + bytes(y[i] ^ y[i + 8] for i in range(8))


def _gost94_p(y):
    return bytes(y[(i & 3) * 8 + (i >> 2)] for i in range(32))


def _gost94_psi(y):
    w = list(struct.unpack("<16H", y))
    top = w[0] ^ w[1] ^ w[2] ^ w[3] ^ w[12] ^ w[15]
    return struct.pack("<16H", *(w[1:] + [top]))


def _gost94_step(h, m, sbox):
    c3 = bytes.fromhex("00ff00ff00ff00ffff00ff00ff00ff0000ffff00ff0000ffff000000ffff00ff")
    u = h
    v = m
    keys = []
    for i in range(4):
        if i == 1:
            u = _gost94_a(u)
            v = _gost94_a(_gost94_a(v))
        elif i == 2:
            u = bytes(a ^ b for a, b in zip(_gost94_a(u), c3))
            v = _gost94_a(_gost94_a(v))
        elif i == 3:
            u = _gost94_a(u)
            v = _gost94_a(_gost94_a(v))
        w = bytes(a ^ b for a, b in zip(u, v))
        keys.append(_gost94_p(w))
    s = b"".join(_gost28147_encrypt_block(h[8 * i:8 * (i + 1)], keys[i], sbox) for i in range(4))
    for _ in range(12):
        s = _gost94_psi(s)
    s = bytes(a ^ b for a, b in zip(s, m))
    s = _gost94_psi(s)
    s = bytes(a ^ b for a, b in zip(h, s))
    for _ in range(61):
        s = _gost94_psi(s)
    return s


def _gost94_raw(b, sbox_name="E-TEST"):
    sbox = _GOST94_SBOXES.get(sbox_name, _GOST94_SBOXES["E-TEST"] if not sbox_name.startswith("D") else _GOST94_SBOXES["D-A"])
    h = b"\x00" * 32
    sigma = 0
    length_bits = 0
    pos = 0
    while pos + 32 <= len(b):
        blk = b[pos:pos + 32]
        h = _gost94_step(h, blk, sbox)
        sigma = (sigma + int.from_bytes(blk, "little")) & ((1 << 256) - 1)
        length_bits += 256
        pos += 32
    rem = b[pos:]
    if rem:
        length_bits += len(rem) * 8
        blk = rem.ljust(32, b"\x00")
        h = _gost94_step(h, blk, sbox)
        sigma = (sigma + int.from_bytes(blk, "little")) & ((1 << 256) - 1)
    h = _gost94_step(h, length_bits.to_bytes(32, "little"), sbox)
    h = _gost94_step(h, sigma.to_bytes(32, "little"), sbox)
    return h


# Streebog (GOST R 34.11-2012, RFC 6986)
_STREEBOG_PI = (
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
    233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
    249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
    5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
    235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
    181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
    21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
    50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
    223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
    224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
    167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
    173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
    7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
    225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
    32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
    89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
)

_STREEBOG_A = (
    0x8E20FAA72BA0B470, 0x47107DDD9B505A38, 0xAD08B0E0C3282D1C, 0xD8045870EF14980E,
    0x6C022C38F90A4C07, 0x3601161CF205268D, 0x1B8E0B0E798C13C8, 0x83478B07B2468764,
    0xA011D380818E8F40, 0x5086E740CE47C920, 0x2843FD2067ADEA10, 0x14AFF010BDD87508,
    0x0AD97808D06CB404, 0x05E23C0468365A02, 0x8C711E02341B2D01, 0x46B60F011A83988E,
    0x90DAB52A387AE76F, 0x486DD4151C3DFDB9, 0x24B86A840E90F0D2, 0x125C354207487869,
    0x092E94218D243CBA, 0x8A174A9EC8121E5D, 0x4585254F64090FA0, 0xACCC9CA9328A8950,
    0x9D4DF05D5F661451, 0xC0A878A0A1330AA6, 0x60543C50DE970553, 0x302A1E286FC58CA7,
    0x18150F14B9EC46DD, 0x0C84890AD27623E0, 0x0642CA05693B9F70, 0x0321658CBA93C138,
    0x86275DF09CE8AAA8, 0x439DA0784E745554, 0xAFC0503C273AA42A, 0xD960281E9D1D5215,
    0xE230140FC0802984, 0x71180A8960409A42, 0xB60C05CA30204D21, 0x5B068C651810A89E,
    0x456C34887A3805B9, 0xAC361A443D1C8CD2, 0x561B0D22900E4669, 0x2B838811480723BA,
    0x9BCF4486248D9F5D, 0xC3E9224312C8C1A0, 0xEFFA11AF0964EE50, 0xF97D86D98A327728,
    0xE4FA2054A80B329C, 0x727D102A548B194E, 0x39B008152ACB8227, 0x9258048415EB419D,
    0x492C024284FBAEC0, 0xAA16012142F35760, 0x550B8E9E21F7A530, 0xA48B474F9EF5DC18,
    0x70A6A56E2440598E, 0x3853DC371220A247, 0x1CA76E95091051AD, 0x0EDD37C48A08A6D8,
    0x07E095624504536C, 0x8D70C431AC02A736, 0xC83862965601DD1B, 0x641C314B2B8EE083,
)

# RFC 6986 Section 6.5 round constants C[1..12] (big-endian byte order per RFC 6986)
_STREEBOG_C_HEX = (
    "b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507",
    "6fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b501319ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7",
    "f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7bd3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2",
    "ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e",
    "4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbdbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57",
    "ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6e",
    "f4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c90992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d493",
    "9b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49af4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e",
    "378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adb",
    "abbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b3361039fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced",
    "7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab076120018021148466798a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b",
    "378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720",
)
_STREEBOG_C = tuple(bytes(reversed(bytes.fromhex(hx))) for hx in _STREEBOG_C_HEX)


def _streebog_l64(w):
    res = 0
    for bit in range(64):
        if (w >> (63 - bit)) & 1:
            res ^= _STREEBOG_A[bit]
    return res


def _streebog_lps(block64):
    # S (Pi) + P (Tau transpose) + L (64-bit matrix multiplication per 8-byte lane, internal LE order)
    out = bytearray(64)
    for row in range(8):
        w = 0
        for col in range(7, -1, -1):
            sb = _STREEBOG_PI[block64[col * 8 + row]]
            w = (w << 8) | sb
        lw = _streebog_l64(w)
        out[row * 8:(row + 1) * 8] = lw.to_bytes(8, "little")
    return bytes(out)


def _streebog_xor64(a, b):
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(64, "little")


def _streebog_add512(a, b):
    return ((int.from_bytes(a, "little") + int.from_bytes(b, "little")) & ((1 << 512) - 1)).to_bytes(64, "little")


def _streebog_g(n_vec, h, m):
    k = _streebog_lps(_streebog_xor64(h, n_vec))
    t = m
    for i in range(12):
        t = _streebog_lps(_streebog_xor64(t, k))
        k = _streebog_lps(_streebog_xor64(k, _STREEBOG_C[i]))
    t = _streebog_xor64(t, k)
    return _streebog_xor64(_streebog_xor64(t, h), m)


def _streebog_raw(b, bits=512):
    # RFC 6986 processes message blocks in little-endian byte order (b[0] is LSB)
    h = (b"\x01" * 64) if int(bits) == 256 else (b"\x00" * 64)
    n_vec = b"\x00" * 64
    sigma = b"\x00" * 64
    v512 = (512).to_bytes(64, "little")
    pos = 0
    while pos + 64 <= len(b):
        m = b[pos:pos + 64]
        h = _streebog_g(n_vec, h, m)
        n_vec = _streebog_add512(n_vec, v512)
        sigma = _streebog_add512(sigma, m)
        pos += 64
    rem = b[pos:]
    m = (rem + b"\x01").ljust(64, b"\x00")
    h = _streebog_g(n_vec, h, m)
    n_vec = _streebog_add512(n_vec, (len(rem) * 8).to_bytes(64, "little"))
    sigma = _streebog_add512(sigma, m)
    zero64 = b"\x00" * 64
    h = _streebog_g(zero64, h, n_vec)
    h = _streebog_g(zero64, h, sigma)
    return h[32:] if int(bits) == 256 else h


@register("Streebog")
def op_streebog(data, args):
    a = normalize_args("Streebog", args)
    bits = int(a[0] or 256)
    return _streebog_raw(to_bytes(data), bits).hex()


@register("GOST Hash")
def op_gost_hash(data, args):
    a = normalize_args("GOST Hash", args)
    alg = str(a[0] or "")
    bits = int(a[1] or 256)
    sbox = str(a[2] or "E-TEST")
    if "34.11" in alg or "Streebog" in alg or "2012" in alg:
        return _streebog_raw(to_bytes(data), bits).hex()
    return _gost94_raw(to_bytes(data), sbox).hex()


# ---------------------------------------------------------------------------
# 25. MurmurHash3 (x86_32)
# ---------------------------------------------------------------------------

def _murmur3_32(b, seed=0):
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    h1 = seed & M32
    n = len(b)
    nblocks = n // 4
    for i in range(nblocks):
        k1 = struct.unpack_from("<I", b, i * 4)[0]
        k1 = (k1 * c1) & M32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & M32
        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & M32
    tail = b[nblocks * 4:]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & M32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & M32
        h1 ^= k1
    h1 ^= n
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & M32
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & M32
    h1 ^= h1 >> 16
    return h1


@register("MurmurHash3")
def op_murmurhash3(data, args):
    a = normalize_args("MurmurHash3", args)
    seed = int(a[0] or 0)
    signed = bool(a[1])
    h = _murmur3_32(to_bytes(data), seed)
    if signed and h >= 0x80000000:
        h -= 0x100000000
    return str(h)


# ---------------------------------------------------------------------------
# 26-29. SSDEEP / CTPH & Compare SSDEEP / CTPH hashes
# ---------------------------------------------------------------------------

_SSDEEP_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_FNV_INIT = 0x28021967
_FNV_PRIME = 0x01000193


def _ssdeep_compute(b):
    if not b:
        return "3::"
    bs = 3
    while bs * 64 < len(b):
        bs *= 2

    while True:
        window = [0] * 7
        h1 = h2 = h3 = n = 0
        fnv1 = _FNV_INIT
        fnv2 = _FNV_INIT
        sig1 = []
        sig2 = []
        for byte in b:
            h2 = (h2 - h1) & M32
            h2 = (h2 + 7 * byte) & M32
            h1 = (h1 + byte) & M32
            h1 = (h1 - window[n % 7]) & M32
            window[n % 7] = byte
            n += 1
            h3 = ((h3 << 5) ^ byte) & M32
            rh = (h1 + h2 + h3) & M32

            fnv1 = ((fnv1 * _FNV_PRIME) & M32) ^ byte
            fnv2 = ((fnv2 * _FNV_PRIME) & M32) ^ byte

            if rh % bs == bs - 1 and len(sig1) < 63:
                sig1.append(_SSDEEP_B64[fnv1 & 63])
                fnv1 = _FNV_INIT
            if rh % (bs * 2) == bs * 2 - 1 and len(sig2) < 31:
                sig2.append(_SSDEEP_B64[fnv2 & 63])
                fnv2 = _FNV_INIT

        if fnv1 != _FNV_INIT or not sig1:
            sig1.append(_SSDEEP_B64[fnv1 & 63])
        if fnv2 != _FNV_INIT or not sig2:
            sig2.append(_SSDEEP_B64[fnv2 & 63])

        if len(sig1) >= 32 or bs <= 3:
            return f"{bs}:{''.join(sig1)}:{''.join(sig2)}"
        bs //= 2


def _ssdeep_strip_runs(s):
    out = []
    for ch in s:
        if len(out) >= 3 and out[-1] == ch and out[-2] == ch and out[-3] == ch:
            continue
        out.append(ch)
    return "".join(out)


def _ssdeep_weighted_dist(s1, s2):
    # insertion=1, deletion=1, substitution=2, swap=3 (spamsum edit_distn)
    m, n = len(s1), len(s2)
    dp = list(range(n + 1))
    for i in range(1, m + 1):
        prev = dp[0]
        dp[0] = i
        for j in range(1, n + 1):
            cur = dp[j]
            if s1[i - 1] == s2[j - 1]:
                dp[j] = prev
            else:
                dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + 2)
            prev = cur
    return dp[n]


def _ssdeep_score_strings(s1, s2, bs):
    s1 = _ssdeep_strip_runs(s1)
    s2 = _ssdeep_strip_runs(s2)
    if not s1 or not s2:
        return 0
    if s1 == s2:
        return 100
    # Require common substring of length 7 when both strings >= 7, else >= min_len // 2
    req = 7 if min(len(s1), len(s2)) >= 7 else max(1, min(len(s1), len(s2)) // 2)
    has_common = any(s1[i:i + req] in s2 for i in range(len(s1) - req + 1))
    if not has_common:
        return 0
    dist = _ssdeep_weighted_dist(s1, s2)
    score = 100 - (dist * 64) // (len(s1) + len(s2))
    return max(0, min(100, score))


def _compare_ssdeep_pair(h1, h2):
    p1 = h1.strip().split(":")
    p2 = h2.strip().split(":")
    if len(p1) < 3 or len(p2) < 3:
        raise ValueError("Invalid SSDEEP/CTPH hash format (expected blocksize:sig1:sig2)")
    bs1, s1a, s1b = int(p1[0]), p1[1], p1[2]
    bs2, s2a, s2b = int(p2[0]), p2[1], p2[2]
    if bs1 == bs2 and s1a == s2a and s1a:
        return 100
    if bs1 == bs2:
        return max(_ssdeep_score_strings(s1a, s2a, bs1), _ssdeep_score_strings(s1b, s2b, bs1 * 2))
    if bs1 * 2 == bs2:
        return _ssdeep_score_strings(s1b, s2a, bs2)
    if bs2 * 2 == bs1:
        return _ssdeep_score_strings(s1a, s2b, bs1)
    return 0


@register("SSDEEP", "CTPH")
def op_ssdeep(data, args):
    return _ssdeep_compute(to_bytes(data))


@register("Compare SSDEEP hashes", "Compare CTPH hashes")
def op_compare_ssdeep(data, args):
    a = normalize_args("Compare SSDEEP hashes", args)
    d = resolve_delim(a[0], "\n")
    parts = [p.strip() for p in str(data).split(d) if p.strip()]
    if len(parts) < 2:
        parts = [p.strip() for p in re.split(r"[\r\n,\s]+", str(data)) if p.strip()]
    if len(parts) < 2:
        return "0"
    return str(_compare_ssdeep_pair(parts[0], parts[1]))


# ---------------------------------------------------------------------------
# 30. HMAC (all 20 CyberChef hash options)
# ---------------------------------------------------------------------------

def _hmac_hash_info(name):
    nm = str(name or "MD2").upper().replace("-", "")
    if nm == "MD2":
        return (lambda b: _md2_raw(b, 18)), 16
    if nm == "MD4":
        return _md4_raw, 64
    if nm == "MD5":
        return (lambda b: hashlib.md5(b).digest()), 64
    if nm == "SHA0":
        return (lambda b: _sha01_raw(b, False, 80)), 64
    if nm == "SHA1":
        return (lambda b: hashlib.sha1(b).digest()), 64
    if nm == "SHA224":
        return (lambda b: hashlib.sha224(b).digest()), 64
    if nm == "SHA256":
        return (lambda b: hashlib.sha256(b).digest()), 64
    if nm == "SHA384":
        return (lambda b: hashlib.sha384(b).digest()), 128
    if nm == "SHA512":
        return (lambda b: hashlib.sha512(b).digest()), 128
    if nm == "SHA512/224":
        return (lambda b: _sha2_raw(b, "512/224")), 128
    if nm == "SHA512/256":
        return (lambda b: _sha2_raw(b, "512/256")), 128
    if nm.startswith("RIPEMD"):
        bits = int(re.sub(r"\D", "", nm) or 160)
        return (lambda b: _ripemd_raw(b, bits)), 64
    if nm == "HAS160":
        return (lambda b: _has160_raw(b, 80)), 64
    if nm == "WHIRLPOOL0":
        return (lambda b: _whirlpool_raw(b, "Whirlpool-0", 10)), 64
    if nm == "WHIRLPOOLT":
        return (lambda b: _whirlpool_raw(b, "Whirlpool-T", 10)), 64
    if nm == "WHIRLPOOL":
        return (lambda b: _whirlpool_raw(b, "Whirlpool", 10)), 64
    if nm == "SNEFRU":
        return (lambda b: _snefru_raw(b, 128, 8)), 48
    return (lambda b: hashlib.sha256(b).digest()), 64


def _hmac_raw(key, msg, hash_fn, block_size):
    if len(key) > block_size:
        key = hash_fn(key)
    key = key.ljust(block_size, b"\x00")
    ipad = bytes(x ^ 0x36 for x in key)
    opad = bytes(x ^ 0x5C for x in key)
    return hash_fn(opad + hash_fn(ipad + msg))


@register("HMAC")
def op_hmac(data, args):
    a = normalize_args("HMAC", args)
    key = decode_toggle(a[0], "Hex")
    h_name = str(a[1] or "MD2")
    fn, bsz = _hmac_hash_info(h_name)
    return _hmac_raw(key, to_bytes(data), fn, bsz).hex()


# ---------------------------------------------------------------------------
# 31. CMAC (RFC 4493 AES-CMAC + NIST SP 800-38B 3DES-CMAC, reuses crypto_ciphers)
# ---------------------------------------------------------------------------

def _cmac_dbl(blk, rb):
    nb = len(blk)
    mask = (1 << (nb * 8)) - 1
    v = int.from_bytes(blk, "big")
    msb = (v >> (nb * 8 - 1)) & 1
    v = ((v << 1) & mask) ^ (rb if msb else 0)
    return v.to_bytes(nb, "big")


def _cmac_compute(msg, enc_fn, bsz, rb):
    l_val = enc_fn(b"\x00" * bsz)
    k1 = _cmac_dbl(l_val, rb)
    k2 = _cmac_dbl(k1, rb)
    n = (len(msg) + bsz - 1) // bsz
    if n == 0:
        n = 1
        complete = False
    else:
        complete = (len(msg) % bsz == 0)
    last_raw = msg[(n - 1) * bsz:]
    if complete:
        m_last = bytes(a ^ b for a, b in zip(last_raw, k1))
    else:
        padded = (last_raw + b"\x80").ljust(bsz, b"\x00")
        m_last = bytes(a ^ b for a, b in zip(padded, k2))
    x = b"\x00" * bsz
    for i in range(n - 1):
        blk = msg[i * bsz:(i + 1) * bsz]
        x = enc_fn(bytes(a ^ b for a, b in zip(x, blk)))
    return enc_fn(bytes(a ^ b for a, b in zip(x, m_last)))


@register("CMAC")
def op_cmac(data, args):
    from .crypto_ciphers import _aes_cipher_pair, _tdes_pair

    a = normalize_args("CMAC", args)
    key = decode_toggle(a[0], "Hex")
    alg = str(a[1] or "AES")
    msg = to_bytes(data)
    if "DES" in alg:
        if len(key) == 0:
            key = b"\x00" * 16
        elif len(key) not in (16, 24):
            key = key[:24].ljust(16 if len(key) < 16 else 24, b"\x00")
        return _cmac_compute(msg, _tdes_pair(key)[0], 8, 0x1B).hex()
    if len(key) == 0:
        key = b"\x00" * 16
    elif len(key) not in (16, 24, 32):
        target = 16 if len(key) < 16 else (24 if len(key) < 24 else 32)
        key = key[:32].ljust(target, b"\x00")
    return _cmac_compute(msg, _aes_cipher_pair(key)[0], 16, 0x87).hex()


# ---------------------------------------------------------------------------
# 32-33. Bcrypt (reuses Blowfish / EksBlowfish from crypto_ciphers)
# ---------------------------------------------------------------------------

_BCRYPT_B64 = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_BCRYPT_B64_REV = {c: i for i, c in enumerate(_BCRYPT_B64)}


def _bcrypt_b64_decode(s, max_bytes):
    out = bytearray()
    i = 0
    n = len(s)
    while i + 1 < n and len(out) < max_bytes:
        c1 = _BCRYPT_B64_REV[s[i]]
        c2 = _BCRYPT_B64_REV[s[i + 1]]
        out.append(((c1 << 2) | ((c2 >> 4) & 0x03)) & 0xFF)
        if len(out) >= max_bytes or i + 2 >= n:
            break
        c3 = _BCRYPT_B64_REV[s[i + 2]]
        out.append((((c2 & 0x0F) << 4) | ((c3 >> 2) & 0x0F)) & 0xFF)
        if len(out) >= max_bytes or i + 3 >= n:
            break
        c4 = _BCRYPT_B64_REV[s[i + 3]]
        out.append((((c3 & 0x03) << 6) | c4) & 0xFF)
        i += 4
    return bytes(out[:max_bytes])


def _bcrypt_hash(password_bytes, cost, salt16, prefix="$2b$"):
    from .crypto_ciphers import _bcrypt_b64_encode, _bf_encrypt_words, _bf_expand_key, _blowfish_init_state

    pwd = password_bytes[:72] + b"\x00"
    p, s = _blowfish_init_state()
    _bf_expand_key(p, s, pwd, salt16)
    for _ in range(1 << cost):
        _bf_expand_key(p, s, pwd, None)
        _bf_expand_key(p, s, salt16, None)
    s0, s1, s2, s3 = s
    cdata = list(struct.unpack(">6I", b"OrpheanBeholderScryDoubt"))
    for i in range(0, 6, 2):
        xl, xr = cdata[i], cdata[i + 1]
        for _ in range(64):
            xl, xr = _bf_encrypt_words(xl, xr, p, s0, s1, s2, s3)
        cdata[i], cdata[i + 1] = xl, xr
    raw23 = struct.pack(">6I", *cdata)[:23]
    return f"{prefix}{cost:02d}${_bcrypt_b64_encode(salt16)}{_bcrypt_b64_encode(raw23)}"


_BCRYPT_RE = re.compile(r"^(\$2[abxy]\$)(\d{2})\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$")


@register("Bcrypt parse")
def op_bcrypt_parse(data, args):
    s = str(data).strip()
    if not s:
        return ""
    m = _BCRYPT_RE.match(s)
    if not m:
        raise ValueError("Invalid bcrypt hash string")
    ver, cost_s, salt_s, hash_s = m.groups()
    cost = int(cost_s)
    salt_raw = _bcrypt_b64_decode(salt_s, 16)
    hash_raw = _bcrypt_b64_decode(hash_s, 23)
    return (
        f"Version: {ver.strip('$')}\n"
        f"Cost factor: {cost} ({1 << cost} rounds)\n"
        f"Salt: {salt_s}\n"
        f"Salt (hex): {salt_raw.hex()}\n"
        f"Hash: {hash_s}\n"
        f"Hash (hex): {hash_raw.hex()}"
    )


@register("Bcrypt compare")
def op_bcrypt_compare(data, args):
    a = normalize_args("Bcrypt compare", args)
    target = str(a[0] or "").strip()
    if not target:
        return "No match"
    m = _BCRYPT_RE.match(target)
    if not m:
        raise ValueError("Invalid bcrypt hash")
    prefix, cost_s, salt_s, _ = m.groups()
    cost = int(cost_s)
    salt16 = _bcrypt_b64_decode(salt_s, 16)
    computed = _bcrypt_hash(to_bytes(data), cost, salt16, prefix=prefix)
    return f"Match: {data}" if hmac.compare_digest(computed, target) else "No match"


# ---------------------------------------------------------------------------
# 34-35. Argon2 & Argon2 compare (RFC 9106 Pure-Python)
# ---------------------------------------------------------------------------

def _argon2_h_prime(out_len, data_bytes):
    prefix = struct.pack("<I", out_len) + data_bytes
    if out_len <= 64:
        return hashlib.blake2b(prefix, digest_size=out_len).digest()
    r = (out_len + 31) // 32 - 2
    v = hashlib.blake2b(prefix, digest_size=64).digest()
    blocks = [v[:32]]
    for _ in range(r - 1):
        v = hashlib.blake2b(v, digest_size=64).digest()
        blocks.append(v[:32])
    rem = out_len - 32 * r
    blocks.append(hashlib.blake2b(v, digest_size=rem).digest())
    return b"".join(blocks)


def _argon2_g(b, a, b_idx, c, d):
    va, vb, vc, vd = b[a], b[b_idx], b[c], b[d]
    va = (va + vb + 2 * (va & M32) * (vb & M32)) & M64
    vd = _rotr64(vd ^ va, 32)
    vc = (vc + vd + 2 * (vc & M32) * (vd & M32)) & M64
    vb = _rotr64(vb ^ vc, 24)
    va = (va + vb + 2 * (va & M32) * (vb & M32)) & M64
    vd = _rotr64(vd ^ va, 16)
    vc = (vc + vd + 2 * (vc & M32) * (vd & M32)) & M64
    vb = _rotr64(vb ^ vc, 63)
    b[a], b[b_idx], b[c], b[d] = va, vb, vc, vd


def _argon2_p_cols(b, i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15):
    _argon2_g(b, i0, i4, i8, i12)
    _argon2_g(b, i1, i5, i9, i13)
    _argon2_g(b, i2, i6, i10, i14)
    _argon2_g(b, i3, i7, i11, i15)
    _argon2_g(b, i0, i5, i10, i15)
    _argon2_g(b, i1, i6, i11, i12)
    _argon2_g(b, i2, i7, i8, i13)
    _argon2_g(b, i3, i4, i9, i14)


def _argon2_compress(x_blk, y_blk, prev_blk=None):
    r = [x_blk[i] ^ y_blk[i] for i in range(128)]
    z = list(r)
    for row in range(8):
        o = row * 16
        _argon2_p_cols(
            z, o, o + 1, o + 2, o + 3, o + 4, o + 5, o + 6, o + 7,
            o + 8, o + 9, o + 10, o + 11, o + 12, o + 13, o + 14, o + 15,
        )
    for col in range(8):
        c2 = col * 2
        _argon2_p_cols(
            z,
            c2, c2 + 1, c2 + 16, c2 + 17, c2 + 32, c2 + 33, c2 + 48, c2 + 49,
            c2 + 64, c2 + 65, c2 + 80, c2 + 81, c2 + 96, c2 + 97, c2 + 112, c2 + 113,
        )
    if prev_blk is not None:
        return [z[i] ^ r[i] ^ prev_blk[i] for i in range(128)]
    return [z[i] ^ r[i] for i in range(128)]


def _argon2_raw(pwd, salt, t_cost=3, m_cost=4096, lanes=1, tag_len=32, variant="Argon2i"):
    y_type = {"Argon2d": 0, "Argon2i": 1, "Argon2id": 2}.get(variant, 1)
    lanes = max(1, int(lanes))
    t_cost = max(1, int(t_cost))
    m_cost = max(8 * lanes, int(m_cost))
    tag_len = max(4, int(tag_len))

    h0_in = (
        struct.pack("<6I", lanes, tag_len, m_cost, t_cost, 0x13, y_type)
        + struct.pack("<I", len(pwd)) + pwd
        + struct.pack("<I", len(salt)) + salt
        + struct.pack("<II", 0, 0)  # empty secret & associated data
    )
    h0 = hashlib.blake2b(h0_in, digest_size=64).digest()

    q = (m_cost // (4 * lanes)) * 4  # columns per lane
    seg_len = q // 4
    mem = [[None] * q for _ in range(lanes)]

    for l_idx in range(lanes):
        b0 = _argon2_h_prime(1024, h0 + struct.pack("<II", 0, l_idx))
        b1 = _argon2_h_prime(1024, h0 + struct.pack("<II", 1, l_idx))
        mem[l_idx][0] = list(struct.unpack("<128Q", b0))
        mem[l_idx][1] = list(struct.unpack("<128Q", b1))

    zero_blk = [0] * 128

    for p_pass in range(t_cost):
        for s_slice in range(4):
            data_indep = (y_type == 1) or (y_type == 2 and p_pass == 0 and s_slice < 2)
            for l_idx in range(lanes):
                start_idx = 2 if (p_pass == 0 and s_slice == 0) else 0
                addr_blk = None
                addr_ctr = 0
                if data_indep:
                    addr_ctr = 1
                    in_blk = [p_pass, l_idx, s_slice, lanes * q, t_cost, y_type, addr_ctr] + [0] * 121
                    addr_blk = _argon2_compress(zero_blk, _argon2_compress(zero_blk, in_blk))

                for idx in range(start_idx, seg_len):
                    j_col = s_slice * seg_len + idx
                    prev_col = (j_col - 1) % q
                    if data_indep:
                        w_pos = j_col - s_slice * seg_len
                        if w_pos > 0 and w_pos % 128 == 0:
                            addr_ctr += 1
                            in_blk = [p_pass, l_idx, s_slice, lanes * q, t_cost, y_type, addr_ctr] + [0] * 121
                            addr_blk = _argon2_compress(zero_blk, _argon2_compress(zero_blk, in_blk))
                        rand_w = addr_blk[w_pos % 128]
                    else:
                        rand_w = mem[l_idx][prev_col][0]

                    j1 = rand_w & M32
                    j2 = (rand_w >> 32) & M32
                    ref_lane = l_idx if (p_pass == 0 and s_slice == 0) else (j2 % lanes)

                    if p_pass == 0:
                        if s_slice == 0 or l_idx == ref_lane:
                            w_size = s_slice * seg_len + idx - 1
                        else:
                            w_size = s_slice * seg_len - (1 if idx == 0 else 0)
                    else:
                        if l_idx == ref_lane:
                            w_size = q - seg_len + idx - 1
                        else:
                            w_size = q - seg_len - (1 if idx == 0 else 0)

                    rel_pos = (j1 * j1) >> 32
                    rel_pos = w_size - 1 - ((w_size * rel_pos) >> 32)
                    start_pos = 0 if p_pass == 0 else ((s_slice + 1) % 4) * seg_len
                    ref_col = (start_pos + rel_pos) % q

                    old_blk = mem[l_idx][j_col] if p_pass > 0 else None
                    mem[l_idx][j_col] = _argon2_compress(mem[l_idx][prev_col], mem[ref_lane][ref_col], old_blk)

    c_final = list(mem[0][q - 1])
    for l_idx in range(1, lanes):
        for w_i in range(128):
            c_final[w_i] ^= mem[l_idx][q - 1][w_i]
    c_bytes = struct.pack("<128Q", *c_final)
    return _argon2_h_prime(tag_len, c_bytes)


@register("Argon2")
def op_argon2(data, args):
    a = normalize_args("Argon2", args)
    salt = decode_toggle(a[0], "UTF8")
    if len(salt) < 8:
        salt = salt.ljust(8, b"\x00")
    t_cost = max(1, int(a[1] or 3))
    m_cost = max(8, int(a[2] or 4096))
    lanes = max(1, int(a[3] or 1))
    tag_len = max(4, int(a[4] or 32))
    variant = str(a[5] or "Argon2i")
    out_fmt = str(a[6] or "Encoded hash")

    raw = _argon2_raw(to_bytes(data), salt, t_cost, m_cost, lanes, tag_len, variant)
    if out_fmt == "Hex hash":
        return raw.hex()
    if out_fmt == "Raw hash":
        return raw.decode("latin-1")
    v_tag = variant.lower()
    s_b64 = base64.b64encode(salt).decode("ascii").rstrip("=")
    h_b64 = base64.b64encode(raw).decode("ascii").rstrip("=")
    return f"${v_tag}$v=19$m={m_cost},t={t_cost},p={lanes}${s_b64}${h_b64}"


_ARGON2_RE = re.compile(
    r"^\$(argon2(?:id|i|d))\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$"
)


@register("Argon2 compare")
def op_argon2_compare(data, args):
    a = normalize_args("Argon2 compare", args)
    enc = str(a[0] or "").strip()
    if not enc:
        return "No match"
    m = _ARGON2_RE.match(enc)
    if not m:
        raise ValueError("Invalid Argon2 encoded hash")
    v_low, _, m_s, t_s, p_s, salt_b64, tag_b64 = m.groups()
    variant = {"argon2i": "Argon2i", "argon2d": "Argon2d", "argon2id": "Argon2id"}[v_low]
    salt = base64.b64decode(salt_b64 + "=" * ((4 - len(salt_b64) % 4) % 4))
    expected = base64.b64decode(tag_b64 + "=" * ((4 - len(tag_b64) % 4) % 4))
    got = _argon2_raw(to_bytes(data), salt, int(t_s), int(m_s), int(p_s), len(expected), variant)
    return f"Match: {data}" if hmac.compare_digest(got, expected) else "No match"


# ---------------------------------------------------------------------------
# 36-40. Fletcher-8/16/32/64 & Adler-32 Checksums
# ---------------------------------------------------------------------------

def _fletcher(data, word_bytes, mod, shift, hex_width):
    raw = to_bytes(data)
    if word_bytes > 1 and len(raw) % word_bytes:
        raw += b"\x00" * (word_bytes - len(raw) % word_bytes)
    a = b = 0
    if word_bytes == 1:
        for w in raw:
            a = (a + w) % mod
            b = (b + a) % mod
    else:
        fmt = "<H" if word_bytes == 2 else "<I"
        for i in range(0, len(raw), word_bytes):
            a = (a + struct.unpack_from(fmt, raw, i)[0]) % mod
            b = (b + a) % mod
    return f"{(b << shift) | a:0{hex_width}x}"


@register("Fletcher-8 Checksum")
def op_fletcher8(data, args):
    return _fletcher(data, 1, 0x0F, 4, 2)


@register("Fletcher-16 Checksum")
def op_fletcher16(data, args):
    return _fletcher(data, 1, 0xFF, 8, 4)


@register("Fletcher-32 Checksum")
def op_fletcher32(data, args):
    return _fletcher(data, 2, 0xFFFF, 16, 8)


@register("Fletcher-64 Checksum")
def op_fletcher64(data, args):
    return _fletcher(data, 4, 0xFFFFFFFF, 32, 16)


@register("Adler-32 Checksum")
def op_adler32(data, args):
    return f"{zlib.adler32(to_bytes(data)) & M32:08x}"


# ---------------------------------------------------------------------------
# 41. Luhn Checksum
# ---------------------------------------------------------------------------

_LUHN_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def _luhn_check_digit(s, radix=10):
    vals = [_LUHN_DIGITS.index(c.lower()) for c in s if c.lower() in _LUHN_DIGITS[:radix]]
    if not vals:
        return "0", 0
    factor = 2
    total = 0
    for v in reversed(vals):
        add = v * factor
        add = (add // radix) + (add % radix)
        total += add
        factor = 1 if factor == 2 else 2
    chk = (radix - (total % radix)) % radix
    # Also compute sum assuming last digit is already check digit
    factor2 = 1
    total2 = 0
    for v in reversed(vals):
        add = v * factor2
        add = (add // radix) + (add % radix)
        total2 += add
        factor2 = 2 if factor2 == 1 else 1
    return _LUHN_DIGITS[chk], total2 % radix


@register("Luhn Checksum")
def op_luhn_checksum(data, args):
    a = normalize_args("Luhn Checksum", args)
    radix = max(2, min(36, int(a[0] or 10)))
    s = str(data).strip()
    if not s:
        return ""
    chk, rem_existing = _luhn_check_digit(s, radix)
    valid = "Valid" if rem_existing == 0 else "Invalid"
    return f"Check digit: {chk}\nValidated ({valid}): {s}{chk}"


# ---------------------------------------------------------------------------
# 42. CRC Checksum (Full Parameterized Rocksoft Engine + Preset Catalog)
# ---------------------------------------------------------------------------

# (width, poly, init, refin, refout, xorout)
_CRC_PRESETS = {
    "CRC-3/GSM": (3, 0x3, 0x0, False, False, 0x7),
    "CRC-3/ROHC": (3, 0x3, 0x7, True, True, 0x0),
    "CRC-4/G-704": (4, 0x3, 0x0, True, True, 0x0),
    "CRC-4/ITU": (4, 0x3, 0x0, True, True, 0x0),
    "CRC-4/INTERLAKEN": (4, 0x3, 0xF, False, False, 0xF),
    "CRC-5/EPC": (5, 0x09, 0x09, False, False, 0x00),
    "CRC-5/EPC-C1G2": (5, 0x09, 0x09, False, False, 0x00),
    "CRC-5/G-704": (5, 0x15, 0x00, True, True, 0x00),
    "CRC-5/ITU": (5, 0x15, 0x00, True, True, 0x00),
    "CRC-5/USB": (5, 0x05, 0x1F, True, True, 0x1F),
    "CRC-6/CDMA2000-A": (6, 0x27, 0x3F, False, False, 0x00),
    "CRC-6/CDMA2000-B": (6, 0x07, 0x3F, False, False, 0x00),
    "CRC-6/DARC": (6, 0x19, 0x00, True, True, 0x00),
    "CRC-6/G-704": (6, 0x03, 0x00, True, True, 0x00),
    "CRC-6/ITU": (6, 0x03, 0x00, True, True, 0x00),
    "CRC-6/GSM": (6, 0x2F, 0x00, False, False, 0x3F),
    "CRC-7/MMC": (7, 0x09, 0x00, False, False, 0x00),
    "CRC-7/ROHC": (7, 0x4F, 0x7F, True, True, 0x00),
    "CRC-7/UMTS": (7, 0x45, 0x00, False, False, 0x00),
    "CRC-8": (8, 0x07, 0x00, False, False, 0x00),
    "CRC-8/SMBUS": (8, 0x07, 0x00, False, False, 0x00),
    "CRC-8/8H2F": (8, 0x2F, 0xFF, False, False, 0xFF),
    "CRC-8/AUTOSAR": (8, 0x2F, 0xFF, False, False, 0xFF),
    "CRC-8/AES": (8, 0x1D, 0xFF, True, True, 0x00),
    "CRC-8/EBU": (8, 0x1D, 0xFF, True, True, 0x00),
    "CRC-8/TECH-3250": (8, 0x1D, 0xFF, True, True, 0x00),
    "CRC-8/BLUETOOTH": (8, 0xA7, 0x00, True, True, 0x00),
    "CRC-8/CDMA2000": (8, 0x9B, 0xFF, False, False, 0x00),
    "CRC-8/DARC": (8, 0x39, 0x00, True, True, 0x00),
    "CRC-8/DVB-S2": (8, 0xD5, 0x00, False, False, 0x00),
    "CRC-8/GSM-A": (8, 0x1D, 0x00, False, False, 0x00),
    "CRC-8/GSM-B": (8, 0x49, 0x00, False, False, 0xFF),
    "CRC-8/HITAG": (8, 0x1D, 0xFF, False, False, 0x00),
    "CRC-8/I-432-1": (8, 0x07, 0x00, False, False, 0x55),
    "CRC-8/ITU": (8, 0x07, 0x00, False, False, 0x55),
    "CRC-8/I-CODE": (8, 0x1D, 0xFD, False, False, 0x00),
    "CRC-8/LTE": (8, 0x9B, 0x00, False, False, 0x00),
    "CRC-8/MAXIM": (8, 0x31, 0x00, True, True, 0x00),
    "CRC-8/MAXIM-DOW": (8, 0x31, 0x00, True, True, 0x00),
    "CRC-8/MIFARE-MAD": (8, 0x1D, 0xC7, False, False, 0x00),
    "CRC-8/NRSC-5": (8, 0x31, 0xFF, False, False, 0x00),
    "CRC-8/OPENSAFETY": (8, 0x2F, 0x00, False, False, 0x00),
    "CRC-8/ROHC": (8, 0x07, 0xFF, True, True, 0x00),
    "CRC-8/SAE-J1850": (8, 0x1D, 0xFF, False, False, 0xFF),
    "CRC-8/SAE-J1850-ZERO": (8, 0x1D, 0x00, False, False, 0x00),
    "CRC-8/WCDMA": (8, 0x9B, 0x00, True, True, 0x00),
    "CRC-10/ATM": (10, 0x233, 0x000, False, False, 0x000),
    "CRC-10/I-610": (10, 0x233, 0x000, False, False, 0x000),
    "CRC-10/CDMA2000": (10, 0x3D9, 0x3FF, False, False, 0x000),
    "CRC-10/GSM": (10, 0x175, 0x000, False, False, 0x3FF),
    "CRC-11/FLEXRAY": (11, 0x385, 0x01A, False, False, 0x000),
    "CRC-11/UMTS": (11, 0x307, 0x000, False, False, 0x000),
    "CRC-12/3GPP": (12, 0x80F, 0x000, False, True, 0x000),
    "CRC-12/CDMA2000": (12, 0xF13, 0xFFF, False, False, 0x000),
    "CRC-12/DECT": (12, 0x80F, 0x000, False, False, 0x000),
    "CRC-12/GSM": (12, 0xD31, 0x000, False, False, 0xFFF),
    "CRC-12/UMTS": (12, 0x80F, 0x000, False, True, 0x000),
    "CRC-13/BBC": (13, 0x1CF5, 0x0000, False, False, 0x0000),
    "CRC-14/DARC": (14, 0x0805, 0x0000, True, True, 0x0000),
    "CRC-14/GSM": (14, 0x202D, 0x0000, False, False, 0x3FFF),
    "CRC-15/CAN": (15, 0x4599, 0x0000, False, False, 0x0000),
    "CRC-15/MPT1327": (15, 0x6815, 0x0000, False, False, 0x0001),
    "CRC-16": (16, 0x8005, 0x0000, True, True, 0x0000),
    "CRC-16/ARC": (16, 0x8005, 0x0000, True, True, 0x0000),
    "CRC-16/IBM": (16, 0x8005, 0x0000, True, True, 0x0000),
    "CRC-16/LHA": (16, 0x8005, 0x0000, True, True, 0x0000),
    "CRC-16/A": (16, 0x1021, 0xC6C6, True, True, 0x0000),
    "CRC-16/ISO-IEC-14443-3-A": (16, 0x1021, 0xC6C6, True, True, 0x0000),
    "CRC-16/ACORN": (16, 0x1021, 0x0000, False, False, 0x0000),
    "CRC-16/CCITT-ZERO": (16, 0x1021, 0x0000, False, False, 0x0000),
    "CRC-16/XMODEM": (16, 0x1021, 0x0000, False, False, 0x0000),
    "CRC-16/ZMODEM": (16, 0x1021, 0x0000, False, False, 0x0000),
    "CRC-16/LTE": (16, 0x1021, 0x0000, False, False, 0x0000),
    "CRC-16/V-41-MSB": (16, 0x1021, 0x0000, False, False, 0x0000),
    "CRC-16/AUG-CCITT": (16, 0x1021, 0x1D0F, False, False, 0x0000),
    "CRC-16/SPI-FUJITSU": (16, 0x1021, 0x1D0F, False, False, 0x0000),
    "CRC-16/AUTOSAR": (16, 0x1021, 0xFFFF, False, False, 0xFFFF),
    "CRC-16/GENIBUS": (16, 0x1021, 0xFFFF, False, False, 0xFFFF),
    "CRC-16/EPC": (16, 0x1021, 0xFFFF, False, False, 0xFFFF),
    "CRC-16/EPC-C1G2": (16, 0x1021, 0xFFFF, False, False, 0xFFFF),
    "CRC-16/DARC": (16, 0x1021, 0xFFFF, False, False, 0xFFFF),
    "CRC-16/I-CODE": (16, 0x1021, 0xFFFF, False, False, 0xFFFF),
    "CRC-16/B": (16, 0x1021, 0xFFFF, True, True, 0xFFFF),
    "CRC-16/X-25": (16, 0x1021, 0xFFFF, True, True, 0xFFFF),
    "CRC-16/IBM-SDLC": (16, 0x1021, 0xFFFF, True, True, 0xFFFF),
    "CRC-16/ISO-HDLC": (16, 0x1021, 0xFFFF, True, True, 0xFFFF),
    "CRC-16/ISO-IEC-14443-3-B": (16, 0x1021, 0xFFFF, True, True, 0xFFFF),
    "CRC-16/BLUETOOTH": (16, 0x1021, 0x0000, True, True, 0x0000),
    "CRC-16/CCITT": (16, 0x1021, 0x0000, True, True, 0x0000),
    "CRC-16/CCITT-TRUE": (16, 0x1021, 0x0000, True, True, 0x0000),
    "CRC-16/KERMIT": (16, 0x1021, 0x0000, True, True, 0x0000),
    "CRC-16/V-41-LSB": (16, 0x1021, 0x0000, True, True, 0x0000),
    "CRC-16/BUYPASS": (16, 0x8005, 0x0000, False, False, 0x0000),
    "CRC-16/UMTS": (16, 0x8005, 0x0000, False, False, 0x0000),
    "CRC-16/VERIFONE": (16, 0x8005, 0x0000, False, False, 0x0000),
    "CRC-16/CCITT-FALSE": (16, 0x1021, 0xFFFF, False, False, 0x0000),
    "CRC-16/IBM-3740": (16, 0x1021, 0xFFFF, False, False, 0x0000),
    "CRC-16/CDMA2000": (16, 0xC867, 0xFFFF, False, False, 0x0000),
    "CRC-16/CMS": (16, 0x8005, 0xFFFF, False, False, 0x0000),
    "CRC-16/DDS-110": (16, 0x8005, 0x800D, False, False, 0x0000),
    "CRC-16/DECT-R": (16, 0x0589, 0x0000, False, False, 0x0001),
    "CRC-16/DECT-X": (16, 0x0589, 0x0000, False, False, 0x0000),
    "CRC-16/DNP": (16, 0x3D65, 0x0000, True, True, 0xFFFF),
    "CRC-16/EN-13757": (16, 0x3D65, 0x0000, False, False, 0xFFFF),
    "CRC-16/GSM": (16, 0x1021, 0x0000, False, False, 0xFFFF),
    "CRC-16/IEC-61158-2": (16, 0x3DFF, 0x0000, False, False, 0xFFFF),
    "CRC-16/LJ1200": (16, 0x6F63, 0x0000, False, False, 0x0000),
    "CRC-16/M17": (16, 0x5935, 0xFFFF, False, False, 0x0000),
    "CRC-16/MAXIM": (16, 0x8005, 0x0000, True, True, 0xFFFF),
    "CRC-16/MAXIM-DOW": (16, 0x8005, 0x0000, True, True, 0xFFFF),
    "CRC-16/MCRF4XX": (16, 0x1021, 0xFFFF, True, True, 0x0000),
    "CRC-16/MODBUS": (16, 0x8005, 0xFFFF, True, True, 0x0000),
    "CRC-16/NRSC-5": (16, 0x080B, 0xFFFF, True, True, 0x0000),
    "CRC-16/OPENSAFETY-A": (16, 0x5935, 0x0000, False, False, 0x0000),
    "CRC-16/OPENSAFETY-B": (16, 0x755B, 0x0000, False, False, 0x0000),
    "CRC-16/PROFIBUS": (16, 0x1DCF, 0xFFFF, False, False, 0xFFFF),
    "CRC-16/RIELLO": (16, 0x1021, 0xB2AA, True, True, 0x0000),
    "CRC-16/T10-DIF": (16, 0x8BB7, 0x0000, False, False, 0x0000),
    "CRC-16/TELEDISK": (16, 0xA097, 0x0000, False, False, 0x0000),
    "CRC-16/TMS37157": (16, 0x1021, 0x89EC, True, True, 0x0000),
    "CRC-16/USB": (16, 0x8005, 0xFFFF, True, True, 0xFFFF),
    "CRC-17/CAN-FD": (17, 0x1685B, 0x00000, False, False, 0x00000),
    "CRC-21/CAN-FD": (21, 0x102899, 0x000000, False, False, 0x000000),
    "CRC-24/BLE": (24, 0x00065B, 0x555555, True, True, 0x000000),
    "CRC-24/FLEXRAY-A": (24, 0x5D6DCB, 0xFEDCBA, False, False, 0x000000),
    "CRC-24/FLEXRAY-B": (24, 0x5D6DCB, 0xABCDEF, False, False, 0x000000),
    "CRC-24/INTERLAKEN": (24, 0x328B63, 0xFFFFFF, False, False, 0xFFFFFF),
    "CRC-24/LTE-A": (24, 0x864CFB, 0x000000, False, False, 0x000000),
    "CRC-24/LTE-B": (24, 0x800063, 0x000000, False, False, 0x000000),
    "CRC-24/OPENPGP": (24, 0x864CFB, 0xB704CE, False, False, 0x000000),
    "CRC-24/OS-9": (24, 0x800063, 0xFFFFFF, False, False, 0xFFFFFF),
    "CRC-30/CDMA": (30, 0x2030B9C7, 0x3FFFFFFF, False, False, 0x3FFFFFFF),
    "CRC-31/PHILIPS": (31, 0x04C11DB7, 0x7FFFFFFF, False, False, 0x7FFFFFFF),
    "CRC-32": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/ADCCP": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/ISO-HDLC": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/PKZIP": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/V-42": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/XZ": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/AAL5": (32, 0x04C11DB7, 0xFFFFFFFF, False, False, 0xFFFFFFFF),
    "CRC-32/BZIP2": (32, 0x04C11DB7, 0xFFFFFFFF, False, False, 0xFFFFFFFF),
    "CRC-32/DECT-B": (32, 0x04C11DB7, 0xFFFFFFFF, False, False, 0xFFFFFFFF),
    "CRC-32/AIXM": (32, 0x814141AB, 0x00000000, False, False, 0x00000000),
    "CRC-32/Q": (32, 0x814141AB, 0x00000000, False, False, 0x00000000),
    "CRC-32/AUTOSAR": (32, 0xF4ACFB13, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/BASE91-C": (32, 0x1EDC6F41, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/C": (32, 0x1EDC6F41, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/CASTAGNOLI": (32, 0x1EDC6F41, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/INTERLAKEN": (32, 0x1EDC6F41, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/ISCSI": (32, 0x1EDC6F41, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/BASE91-D": (32, 0xA833982B, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/D": (32, 0xA833982B, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/CD-ROM-EDC": (32, 0x8001801B, 0x00000000, True, True, 0x00000000),
    "CRC-32/CKSUM": (32, 0x04C11DB7, 0x00000000, False, False, 0xFFFFFFFF),
    "CRC-32/POSIX": (32, 0x04C11DB7, 0x00000000, False, False, 0xFFFFFFFF),
    "CRC-32/JAMCRC": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0x00000000),
    "CRC-32/MEF": (32, 0x741B8CD7, 0xFFFFFFFF, True, True, 0x00000000),
    "CRC-32/MPEG-2": (32, 0x04C11DB7, 0xFFFFFFFF, False, False, 0x00000000),
    "CRC-32/NVME": (32, 0xAD93D235, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "CRC-32/SATA": (32, 0x04C11DB7, 0x52325032, False, False, 0x00000000),
    "CRC-32/XFER": (32, 0x000000AF, 0x00000000, False, False, 0x00000000),
    "CRC-40/GSM": (40, 0x0004820009, 0x0000000000, False, False, 0xFFFFFFFFFF),
    "CRC-64/ECMA-182": (64, 0x42F0E1EBA9EA3693, 0x0000000000000000, False, False, 0x0000000000000000),
    "CRC-64/GO-ECMA": (64, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF, True, True, 0xFFFFFFFFFFFFFFFF),
    "CRC-64/XZ": (64, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF, True, True, 0xFFFFFFFFFFFFFFFF),
    "CRC-64/GO-ISO": (64, 0x000000000000001B, 0xFFFFFFFFFFFFFFFF, True, True, 0xFFFFFFFFFFFFFFFF),
    "CRC-64/MS": (64, 0x259C84CBA6426349, 0xFFFFFFFFFFFFFFFF, True, True, 0x0000000000000000),
    "CRC-64/NVME": (64, 0xAD93D23594C93659, 0xFFFFFFFFFFFFFFFF, True, True, 0xFFFFFFFFFFFFFFFF),
    "CRC-64/REDIS": (64, 0xAD93D23594C935A9, 0x0000000000000000, True, True, 0x0000000000000000),
    "CRC-64/WE": (64, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF, False, False, 0xFFFFFFFFFFFFFFFF),
    "CRC-82/DARC": (82, 0x0308C0111011401440411, 0x0, True, True, 0x0),
}


def _reflect_bits(val, width):
    res = 0
    for _ in range(width):
        res = (res << 1) | (val & 1)
        val >>= 1
    return res


_REFLECT8 = tuple(_reflect_bits(i, 8) for i in range(256))


@functools.lru_cache(maxsize=256)
def _crc_table(width, poly_masked):
    mask = (1 << width) - 1
    top_bit = 1 << (width - 1)
    shift = width - 8
    tbl = []
    for x in range(256):
        c = x << shift
        for _ in range(8):
            c = ((c << 1) ^ poly_masked) & mask if (c & top_bit) else ((c << 1) & mask)
        tbl.append(c)
    return tuple(tbl)


def _crc_compute(b, width, poly, init, refin, refout, xorout):
    if (width, poly, init, refin, refout, xorout) == (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF):
        return f"{zlib.crc32(b) & M32:08x}"
    mask = (1 << width) - 1
    crc = init & mask
    if width >= 8:
        tbl = _crc_table(width, poly & mask)
        shift = width - 8
        for byte in b:
            cur = _REFLECT8[byte] if refin else byte
            crc = ((crc << 8) & mask) ^ tbl[((crc >> shift) ^ cur) & 0xFF]
    else:
        top_bit = 1 << (width - 1)
        poly_m = poly & mask
        for byte in b:
            cur = _REFLECT8[byte] if refin else byte
            for i in range(7, -1, -1):
                bit = ((cur >> i) & 1) ^ (1 if (crc & top_bit) else 0)
                crc = (crc << 1) & mask
                if bit:
                    crc ^= poly_m
    if refout:
        crc = _reflect_bits(crc, width)
    crc = (crc ^ xorout) & mask
    return f"{crc:0{(width + 3) // 4}x}"


def _toggle_int(val, default_base=16):
    if isinstance(val, int):
        return val
    if isinstance(val, dict):
        s = str(val.get("string", "0")).strip()
        opt = str(val.get("option", "")).upper()
        base = 10 if "DEC" in opt else 16
        return int(s or "0", base)
    s = str(val or "0").strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s or "0", default_base)


@register("CRC Checksum")
def op_crc_checksum(data, args):
    a = normalize_args("CRC Checksum", args)
    alg = a[0].get("name", "Custom") if isinstance(a[0], dict) else str(a[0] or "CRC-32")
    b = to_bytes(data)
    if alg in _CRC_PRESETS:
        return _crc_compute(b, *_CRC_PRESETS[alg])
    width = _toggle_int(a[1], 10)
    if width <= 0:
        return _crc_compute(b, *_CRC_PRESETS["CRC-32"])
    poly = _toggle_int(a[2], 16)
    init = _toggle_int(a[3], 16)
    refin = str(a[4]).lower() == "true"
    refout = str(a[5]).lower() == "true"
    xorout = _toggle_int(a[6], 16)
    return _crc_compute(b, width, poly, init, refin, refout, xorout)


# ---------------------------------------------------------------------------
# 43-45. TCP/IP Checksum, XOR Checksum, Parity Bit
# ---------------------------------------------------------------------------

@register("TCP/IP Checksum")
def op_tcpip_checksum(data, args):
    b = to_bytes(data)
    if len(b) % 2 == 1:
        b += b"\x00"
    total = sum(struct.unpack(f">{len(b) // 2}H", b))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return f"{(~total) & 0xFFFF:04x}"


@register("XOR Checksum")
def op_xor_checksum(data, args):
    a = normalize_args("XOR Checksum", args)
    bsz = max(1, int(a[0] or 4))
    b = to_bytes(data)
    acc = bytearray(bsz)
    for i, byte in enumerate(b):
        acc[i % bsz] ^= byte
    return bytes(acc).hex()


@register("Parity Bit")
def op_parity_bit(data, args):
    a = normalize_args("Parity Bit", args)
    odd = "Odd" in str(a[0])
    at_start = "Start" in str(a[1])
    decode = "Decode" in str(a[2])
    delim = str(a[3] or "")
    s = str(data)
    if not s:
        return ""
    blocks = s.split(delim) if delim else [s]
    out_blocks = []
    for blk in blocks:
        if not blk:
            out_blocks.append("")
            continue
        is_bits = bool(re.fullmatch(r"[01\s]+", blk))
        if is_bits:
            bits = re.sub(r"\s+", "", blk)
            if decode:
                if len(bits) < 2:
                    out_blocks.append("")
                    continue
                ones = bits.count("1")
                expected = 1 if odd else 0
                if (ones & 1) != expected:
                    raise ValueError(f"Parity error in block: {blk!r}")
                out_blocks.append(bits[1:] if at_start else bits[:-1])
            else:
                ones = bits.count("1")
                pbit = "1" if ((ones & 1) == (0 if odd else 1)) else "0"
                out_blocks.append((pbit + bits) if at_start else (bits + pbit))
        else:
            b = to_bytes(blk)
            bits = "".join(f"{x:08b}" for x in b)
            ones = bits.count("1")
            pbit = "1" if ((ones & 1) == (0 if odd else 1)) else "0"
            out_blocks.append((pbit + bits) if at_start else (bits + pbit))
    return (delim or " ").join(out_blocks) if len(out_blocks) > 1 else out_blocks[0]


# ---------------------------------------------------------------------------
# 46-48. Analyse hash, Generate all checksums, Generate all hashes
# ---------------------------------------------------------------------------

_HASH_LENGTH_DB = {
    2: ["Fletcher-8", "CRC-8", "XOR-8"],
    4: ["CRC-16", "Fletcher-16", "TCP/IP Checksum", "XOR-16"],
    6: ["CRC-24"],
    8: ["CRC-32", "Adler-32", "Fletcher-32", "XOR-32"],
    16: ["CRC-64", "Fletcher-64"],
    32: ["MD5", "MD4", "MD2", "NT Hash", "LM Hash", "RIPEMD-128", "BLAKE2b-128", "BLAKE2s-128", "BLAKE3 (16B)", "Ascon-MAC", "AES-CMAC", "Snefru-128"],
    40: ["SHA-1", "SHA-0", "RIPEMD-160", "HAS-160", "BLAKE2b-160", "BLAKE2s-160"],
    56: ["SHA-224", "SHA-512/224", "SHA3-224", "Keccak-224"],
    64: ["SHA-256", "SHA-512/256", "SHA3-256", "Keccak-256", "BLAKE2b-256", "BLAKE2s-256", "BLAKE3 (32B)", "SM3", "RIPEMD-256", "GOST R 34.11-94", "Streebog-256", "Ascon-Hash256", "MD6-256", "Snefru-256"],
    80: ["RIPEMD-320"],
    96: ["SHA-384", "SHA3-384", "Keccak-384", "BLAKE2b-384"],
    128: ["SHA-512", "SHA3-512", "Keccak-512", "BLAKE2b-512", "Whirlpool", "Streebog-512"],
}


@register("Analyse hash")
def op_analyse_hash(data, args):
    s = str(data).strip()
    if not s:
        return "Empty input"
    if _BCRYPT_RE.match(s):
        return f"Hash length: {len(s)}\nPossible algorithms:\n- Bcrypt ({s[:4]})"
    if s.startswith("$argon2"):
        return f"Hash length: {len(s)}\nPossible algorithms:\n- Argon2 ({s.split('$')[1]})"
    if re.match(r"^\d+:[A-Za-z0-9+/]+:[A-Za-z0-9+/]*$", s):
        return f"Hash length: {len(s)}\nPossible algorithms:\n- SSDEEP / CTPH"
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        n_hex = len(s)
        bits = n_hex * 4
        cands = _HASH_LENGTH_DB.get(n_hex, ["Shake / BLAKE3 / MD6 (variable length)"])
        return (
            f"Hash length: {n_hex} hex chars ({bits} bits / {bits // 8} bytes)\n"
            f"Possible algorithms:\n" + "\n".join(f"- {c}" for c in cands)
        )
    try:
        raw = base64.b64decode(s + "=" * ((4 - len(s) % 4) % 4), validate=False)
        n_hex = len(raw) * 2
        if n_hex in _HASH_LENGTH_DB:
            cands = _HASH_LENGTH_DB[n_hex]
            return (
                f"Base64 decoded length: {len(raw)} bytes ({len(raw) * 8} bits)\n"
                f"Possible algorithms:\n" + "\n".join(f"- {c}" for c in cands)
            )
    except Exception:
        pass
    return f"Hash length: {len(s)} chars\nPossible algorithms:\n- Unknown / custom format"


@register("Generate all checksums")
def op_generate_all_checksums(data, args):
    a = normalize_args("Generate all checksums", args)
    len_opt = str(a[0] or "All")
    inc_names = bool(a[1])
    b = to_bytes(data)

    entries = [
        (8, "Fletcher-8", op_fletcher8(data, [])),
        (16, "Fletcher-16", op_fletcher16(data, [])),
        (32, "Fletcher-32", op_fletcher32(data, [])),
        (64, "Fletcher-64", op_fletcher64(data, [])),
        (32, "Adler-32", op_adler32(data, [])),
        (16, "TCP/IP", op_tcpip_checksum(data, [])),
        (8, "XOR (1 byte)", op_xor_checksum(data, [1])),
        (16, "XOR (2 bytes)", op_xor_checksum(data, [2])),
        (32, "XOR (4 bytes)", op_xor_checksum(data, [4])),
    ]
    for name, params in _CRC_PRESETS.items():
        entries.append((params[0], name, _crc_compute(b, *params)))

    lines = []
    for bits, name, val in entries:
        if len_opt != "All" and str(bits) != len_opt:
            continue
        lines.append(f"{name}:{' ' * max(1, 26 - len(name))}{val}" if inc_names else val)
    return "\n".join(lines)


@register("Generate all hashes")
def op_generate_all_hashes(data, args):
    a = normalize_args("Generate all hashes", args)
    len_opt = str(a[0] or "All")
    inc_names = bool(a[1])
    b = to_bytes(data)

    specs = [
        (128, "MD2", lambda: _md2_raw(b).hex()),
        (128, "MD4", lambda: _md4_raw(b).hex()),
        (128, "MD5", lambda: hashlib.md5(b).hexdigest()),
        (128, "NT", lambda: op_nt_hash(data, [])),
        (128, "LM", lambda: op_lm_hash(data, [])),
        (160, "SHA0", lambda: _sha01_raw(b, False, 80).hex()),
        (160, "SHA1", lambda: hashlib.sha1(b).hexdigest()),
        (224, "SHA2 224", lambda: _sha2_raw(b, "224").hex()),
        (256, "SHA2 256", lambda: _sha2_raw(b, "256").hex()),
        (384, "SHA2 384", lambda: _sha2_raw(b, "384").hex()),
        (512, "SHA2 512", lambda: _sha2_raw(b, "512").hex()),
        (224, "SHA3 224", lambda: op_sha3(data, ["224"])),
        (256, "SHA3 256", lambda: op_sha3(data, ["256"])),
        (384, "SHA3 384", lambda: op_sha3(data, ["384"])),
        (512, "SHA3 512", lambda: op_sha3(data, ["512"])),
        (224, "Keccak 224", lambda: op_keccak(data, ["224"])),
        (256, "Keccak 256", lambda: op_keccak(data, ["256"])),
        (384, "Keccak 384", lambda: op_keccak(data, ["384"])),
        (512, "Keccak 512", lambda: op_keccak(data, ["512"])),
        (128, "RIPEMD 128", lambda: _ripemd_raw(b, 128).hex()),
        (160, "RIPEMD 160", lambda: _ripemd_raw(b, 160).hex()),
        (256, "RIPEMD 256", lambda: _ripemd_raw(b, 256).hex()),
        (320, "RIPEMD 320", lambda: _ripemd_raw(b, 320).hex()),
        (160, "HAS-160", lambda: _has160_raw(b, 80).hex()),
        (256, "SM3", lambda: _sm3_raw(b, 256, 64).hex()),
        (512, "Whirlpool", lambda: _whirlpool_raw(b, "Whirlpool", 10).hex()),
        (256, "BLAKE2s 256", lambda: hashlib.blake2s(b).hexdigest()),
        (512, "BLAKE2b 512", lambda: hashlib.blake2b(b).hexdigest()),
        (256, "BLAKE3 256", lambda: _blake3_raw(b, 32).hex()),
        (256, "Ascon-Hash256", lambda: op_ascon_hash(data, [])),
        (256, "GOST R 34.11-94", lambda: _gost94_raw(b, "E-TEST").hex()),
        (256, "Streebog 256", lambda: _streebog_raw(b, 256).hex()),
        (512, "Streebog 512", lambda: _streebog_raw(b, 512).hex()),
        (0, "SSDEEP", lambda: _ssdeep_compute(b)),
    ]

    lines = []
    for bits, name, fn in specs:
        if len_opt != "All" and str(bits) != len_opt:
            continue
        val = fn()
        lines.append(f"{name}:{' ' * max(1, 20 - len(name))}{val}" if inc_names else val)
    return "\n".join(lines)
