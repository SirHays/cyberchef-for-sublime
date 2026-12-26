"""Pure-Python classical ciphers, KDFs, tokens, PRNGs, Morse, and XOR operations for CyberChef."""
import base64
import datetime
import hashlib
import hmac
import json
import math
import re
import secrets
import time
import zlib

from .core import (
    bytes_to_str,
    decode_toggle,
    normalize_args,
    register,
    resolve_delim,
    to_bytes,
    unescape_c,
)
from .crypto_ciphers import _in_bytes


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------

def _modinv(a, m):
    """Modular multiplicative inverse (Python 3.7 compatible)."""
    a %= m
    if m <= 0:
        raise ValueError("Modulus must be positive")
    t, new_t = 0, 1
    r, new_r = m, a
    while new_r != 0:
        q = r // new_r
        t, new_t = new_t, t - q * new_t
        r, new_r = new_r, r - q * new_r
    if r != 1:
        raise ValueError(f"{a} is not invertible modulo {m}")
    return t % m


def _raw_bytes_in(data):
    return _in_bytes(data, "Raw")


def _b64u_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64u_decode(s):
    cleaned = re.sub(r"\s+", "", str(s)).replace("-", "+").replace("_", "/")
    cleaned += "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.b64decode(cleaned)


def _kdf_hash_name(name):
    nm = str(name or "SHA1").strip().lower().replace("-", "")
    if nm in ("sha1", "sha256", "sha384", "sha512", "md5"):
        return nm
    raise ValueError(f"Unsupported hashing function: {name}")


# ---------------------------------------------------------------------------
# 1-2. A1Z26 Cipher Encode / Decode
# ---------------------------------------------------------------------------

@register("A1Z26 Cipher Encode")
def a1z26_cipher_encode(data, args):
    a = normalize_args("A1Z26 Cipher Encode", args)
    delim = resolve_delim(a[0], " ")
    nums = []
    for ch in str(data):
        o = ord(ch.lower())
        if 97 <= o <= 122:
            nums.append(str(o - 96))
    return delim.join(nums)


@register("A1Z26 Cipher Decode")
def a1z26_cipher_decode(data, args):
    a = normalize_args("A1Z26 Cipher Decode", args)
    s = str(data)
    if not s.strip():
        return ""
    delim = resolve_delim(a[0], " ")
    tokens = s.split(delim) if delim else list(s)
    out = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        try:
            num = int(t)
        except ValueError:
            raise ValueError(f"Invalid A1Z26 number: {t!r}")
        if not (1 <= num <= 26):
            raise ValueError(f"A1Z26 number out of range (1-26): {num}")
        out.append(chr(96 + num))
    return "".join(out)


# ---------------------------------------------------------------------------
# 3-4. Affine Cipher Encode / Decode
# ---------------------------------------------------------------------------

@register("Affine Cipher Encode")
def affine_cipher_encode(data, args):
    a_val, b_val = normalize_args("Affine Cipher Encode", args)
    a_num = int(a_val if a_val is not None else 1)
    b_num = int(b_val if b_val is not None else 0)
    out = []
    for ch in str(data):
        o = ord(ch)
        if 65 <= o <= 90:
            out.append(chr(65 + ((a_num * (o - 65) + b_num) % 26)))
        elif 97 <= o <= 122:
            out.append(chr(97 + ((a_num * (o - 97) + b_num) % 26)))
        else:
            out.append(ch)
    return "".join(out)


@register("Affine Cipher Decode")
def affine_cipher_decode(data, args):
    a_val, b_val = normalize_args("Affine Cipher Decode", args)
    a_num = int(a_val if a_val is not None else 1)
    b_num = int(b_val if b_val is not None else 0)
    if math.gcd(a_num, 26) != 1:
        raise ValueError("'a' must be coprime with 26")
    a_inv = _modinv(a_num, 26)
    return affine_cipher_encode(data, [a_inv, (-a_inv * b_num) % 26])


# ---------------------------------------------------------------------------
# 5. Atbash Cipher
# ---------------------------------------------------------------------------

@register("Atbash Cipher")
def atbash_cipher(data, args):
    out = []
    for ch in str(data):
        o = ord(ch)
        if 65 <= o <= 90:
            out.append(chr(90 - (o - 65)))
        elif 97 <= o <= 122:
            out.append(chr(122 - (o - 97)))
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# 6-7. Bacon Cipher Encode / Decode
# ---------------------------------------------------------------------------

_BACON_STD_ALPHA = "ABCDEFGHIKLMNOPQRSTUVWXZ"
_BACON_COMP_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _bacon_alpha_index(ch, standard):
    u = ch.upper()
    if standard:
        if u == "J":
            u = "I"
        elif u == "V":
            u = "U"
        return _BACON_STD_ALPHA.find(u)
    return _BACON_COMP_ALPHA.find(u)


@register("Bacon Cipher Encode")
def bacon_cipher_encode(data, args):
    a = normalize_args("Bacon Cipher Encode", args)
    standard = "STANDARD" in str(a[0] or "Standard").upper()
    trans = str(a[1] or "0/1").strip()
    keep_extra = bool(a[2])
    invert = bool(a[3])

    sym0, sym1 = ("A", "B") if trans.upper() == "A/B" else ("0", "1")
    if invert:
        sym0, sym1 = sym1, sym0

    out = []
    for ch in str(data):
        idx = _bacon_alpha_index(ch, standard)
        if idx >= 0:
            bits = f"{idx:05b}"
            out.append("".join(sym1 if b == "1" else sym0 for b in bits))
        elif keep_extra:
            out.append(ch)
    return "".join(out)


@register("Bacon Cipher Decode")
def bacon_cipher_decode(data, args):
    a = normalize_args("Bacon Cipher Decode", args)
    standard = "STANDARD" in str(a[0] or "Standard").upper()
    trans = str(a[1] or "0/1").strip().upper()
    invert = bool(a[2])
    alpha = _BACON_STD_ALPHA if standard else _BACON_COMP_ALPHA

    s = str(data)
    bits = []
    if trans == "0/1":
        for ch in s:
            if ch in ("0", "1"):
                bits.append(int(ch))
    elif trans == "A/B":
        for ch in s:
            u = ch.upper()
            if u == "A":
                bits.append(0)
            elif u == "B":
                bits.append(1)
    elif trans == "CASE":
        for ch in s:
            if "a" <= ch <= "z":
                bits.append(0)
            elif "A" <= ch <= "Z":
                bits.append(1)
    elif trans.startswith("A-M"):
        for word in re.findall(r"[A-Za-z]+", s):
            o = ord(word[0].upper())
            bits.append(0 if o <= 77 else 1)
    else:
        for ch in s:
            if ch in ("0", "1"):
                bits.append(int(ch))

    if invert:
        bits = [1 - b for b in bits]

    out = []
    for i in range(0, len(bits) - (len(bits) % 5), 5):
        val = (bits[i] << 4) | (bits[i + 1] << 3) | (bits[i + 2] << 2) | (bits[i + 3] << 1) | bits[i + 4]
        if val < len(alpha):
            out.append(alpha[val])
    return "".join(out)


# ---------------------------------------------------------------------------
# 8-9. Bifid Cipher Encode / Decode
# ---------------------------------------------------------------------------

_BIFID_BASE = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


def _bifid_square(keyword):
    seen = []
    used = set()
    for ch in str(keyword or "").upper() + _BIFID_BASE:
        if ch == "J":
            ch = "I"
        if ch in _BIFID_BASE and ch not in used:
            used.add(ch)
            seen.append(ch)
    pos = {}
    grid = [[""] * 5 for _ in range(5)]
    for idx, ch in enumerate(seen):
        r, c = divmod(idx, 5)
        grid[r][c] = ch
        pos[ch] = (r, c)
    return grid, pos


def _bifid_crypt(data, keyword, decode=False):
    grid, pos = _bifid_square(keyword)
    chars = list(str(data))
    slots, rows, cols, combined = [], [], [], []
    for i, ch in enumerate(chars):
        u = "I" if ch.upper() == "J" else ch.upper()
        if u in pos:
            r, c = pos[u]
            slots.append((i, ch.isupper()))
            if decode:
                combined.extend((r, c))
            else:
                rows.append(r)
                cols.append(c)
    if not slots:
        return "".join(chars)
    if decode:
        half = len(slots)
        pairs = zip(combined[:half], combined[half:])
    else:
        comb = rows + cols
        pairs = ((comb[2 * k], comb[2 * k + 1]) for k in range(len(slots)))
    for (idx, was_upper), (r, c) in zip(slots, pairs):
        ch = grid[r][c]
        chars[idx] = ch if was_upper else ch.lower()
    return "".join(chars)


@register("Bifid Cipher Encode")
def bifid_cipher_encode(data, args):
    return _bifid_crypt(data, normalize_args("Bifid Cipher Encode", args)[0], decode=False)


@register("Bifid Cipher Decode")
def bifid_cipher_decode(data, args):
    return _bifid_crypt(data, normalize_args("Bifid Cipher Decode", args)[0], decode=True)


# ---------------------------------------------------------------------------
# 10. Caesar Box Cipher
# ---------------------------------------------------------------------------

@register("Caesar Box Cipher")
def caesar_box_cipher(data, args):
    a = normalize_args("Caesar Box Cipher", args)
    height = int(a[0] if a[0] is not None else 1)
    if height < 1:
        raise ValueError("Box Height must be at least 1")
    s = str(data)
    n = len(s)
    if height == 1 or n <= 1:
        return s
    width = (n + height - 1) // height
    out = []
    for col in range(width):
        for row in range(height):
            idx = row * width + col
            if idx < n:
                out.append(s[idx])
    return "".join(out)


# ---------------------------------------------------------------------------
# 11-12. Cetacean Cipher Encode / Decode
# ---------------------------------------------------------------------------

@register("Cetacean Cipher Encode")
def cetacean_cipher_encode(data, args):
    out = []
    for ch in str(data):
        code = ord(ch)
        if code <= 0xFFFF:
            bits = f"{code:016b}"
            out.append("".join("e" if b == "1" else "E" for b in bits))
        else:
            # UTF-16 surrogate pair
            u16 = ch.encode("utf-16-be")
            for i in range(0, len(u16), 2):
                unit = (u16[i] << 8) | u16[i + 1]
                bits = f"{unit:016b}"
                out.append("".join("e" if b == "1" else "E" for b in bits))
    return "".join(out)


@register("Cetacean Cipher Decode")
def cetacean_cipher_decode(data, args):
    bits = "".join("1" if ch == "e" else "0" for ch in str(data) if ch in ("E", "e"))
    if not bits:
        return ""
    units = []
    for i in range(0, len(bits) - (len(bits) % 16), 16):
        units.append(int(bits[i:i + 16], 2))
    raw_u16 = b"".join(u.to_bytes(2, "big") for u in units)
    return raw_u16.decode("utf-16-be", "replace")


# ---------------------------------------------------------------------------
# 13-14. Citrix CTX1 Encode / Decode
# ---------------------------------------------------------------------------

@register("Citrix CTX1 Encode")
def citrix_ctx1_encode(data, args):
    raw = to_bytes(data)
    prev = 0
    out = []
    for b in raw:
        enc = b ^ 0xA5 ^ prev
        prev = enc
        out.append(chr(0x41 + ((enc >> 4) & 0x0F)))
        out.append(chr(0x41 + (enc & 0x0F)))
    return "".join(out)


@register("Citrix CTX1 Decode")
def citrix_ctx1_decode(data, args):
    s = re.sub(r"\s+", "", str(data))
    if not s:
        return ""
    if len(s) % 2 != 0:
        raise ValueError("Citrix CTX1 input length must be even")
    prev = 0
    out = bytearray()
    for i in range(0, len(s), 2):
        hi = ord(s[i].upper()) - 0x41
        lo = ord(s[i + 1].upper()) - 0x41
        if not (0 <= hi <= 15 and 0 <= lo <= 15):
            raise ValueError(f"Invalid Citrix CTX1 character pair: {s[i:i + 2]!r}")
        enc = (hi << 4) | lo
        out.append(enc ^ 0xA5 ^ prev)
        prev = enc
    return bytes_to_str(bytes(out))


# ---------------------------------------------------------------------------
# 15-17. Key Derivation Functions (EVP, HKDF, PBKDF2) & Scrypt
# ---------------------------------------------------------------------------

@register("Derive EVP key")
def derive_evp_key(data, args):
    a = normalize_args("Derive EVP key", args)
    password = decode_toggle(a[0], "UTF8")
    key_bits = int(a[1] if a[1] is not None else 128)
    key_len = max(1, (key_bits + 7) // 8)
    iterations = max(1, int(a[2] if a[2] is not None else 1))
    algo = _kdf_hash_name(a[3])
    salt = decode_toggle(a[4], "Hex")
    if not salt:
        salt = secrets.token_bytes(8)

    derived = bytearray()
    prev = b""
    while len(derived) < key_len:
        cur = hashlib.new(algo, prev + password + salt).digest()
        for _ in range(iterations - 1):
            cur = hashlib.new(algo, cur).digest()
        prev = cur
        derived.extend(cur)
    return bytes(derived[:key_len]).hex()


@register("Derive PBKDF2 key")
def derive_pbkdf2_key(data, args):
    a = normalize_args("Derive PBKDF2 key", args)
    password = decode_toggle(a[0], "UTF8")
    key_bits = int(a[1] if a[1] is not None else 128)
    key_len = max(1, (key_bits + 7) // 8)
    iterations = max(1, int(a[2] if a[2] is not None else 1))
    algo = _kdf_hash_name(a[3])
    salt = decode_toggle(a[4], "Hex")
    if not salt:
        salt = secrets.token_bytes(16)
    return hashlib.pbkdf2_hmac(algo, password, salt, iterations, key_len).hex()


@register("Derive HKDF key")
def derive_hkdf_key(data, args):
    from .hashing import _hmac_hash_info, _hmac_raw

    a = normalize_args("Derive HKDF key", args)
    salt = decode_toggle(a[0], "Hex")
    info = decode_toggle(a[1], "Hex")
    hash_fn, block_size = _hmac_hash_info(a[2])
    hash_len = len(hash_fn(b""))
    extract_mode = str(a[3] or "with salt").strip().lower()
    out_len = int(a[4] if a[4] is not None else 16)
    if out_len < 0:
        raise ValueError("Output length L must be non-negative")
    if out_len > 255 * hash_len:
        raise ValueError(f"Output length L ({out_len}) exceeds 255 * HashLen ({255 * hash_len})")

    ikm = _raw_bytes_in(data)
    if extract_mode == "skip":
        prk = ikm
    else:
        if extract_mode == "no salt" or not salt:
            salt_bytes = b"\x00" * hash_len
        else:
            salt_bytes = salt
        prk = _hmac_raw(salt_bytes, ikm, hash_fn, block_size)

    t = b""
    okm = bytearray()
    n = (out_len + hash_len - 1) // hash_len
    for i in range(1, n + 1):
        t = _hmac_raw(prk, t + info + bytes([i]), hash_fn, block_size)
        okm.extend(t)
    return bytes(okm[:out_len]).hex()


@register("Scrypt")
def scrypt_op(data, args):
    a = normalize_args("Scrypt", args)
    salt = decode_toggle(a[0], "Hex")
    n = int(a[1] if a[1] is not None else 16384)
    r = int(a[2] if a[2] is not None else 8)
    p = int(a[3] if a[3] is not None else 1)
    dklen = max(1, int(a[4] if a[4] is not None else 64))
    password = to_bytes(data)
    maxmem = max(32 * 1024 * 1024, 128 * n * r * 2)
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=dklen).hex()


# ---------------------------------------------------------------------------
# 18-20. Flask Session Decode / Sign / Verify (itsdangerous)
# ---------------------------------------------------------------------------

_ITSDANGEROUS_EPOCH = 1293840000


def _flask_digestmod(alg_name):
    nm = str(alg_name or "sha1").strip().lower()
    if nm == "sha256":
        return hashlib.sha256
    return hashlib.sha1


def _flask_decode_parts(token):
    s = str(token).strip()
    if not s:
        return None
    compressed = s.startswith(".")
    body = s[1:] if compressed else s
    parts = body.split(".")
    if len(parts) < 2:
        raise ValueError("Invalid Flask session cookie format")
    payload_b64 = parts[0]
    raw_payload = _b64u_decode(payload_b64)
    if compressed:
        raw_payload = zlib.decompress(raw_payload)
    payload_obj = json.loads(raw_payload.decode("utf-8"))
    ts_b64 = parts[1] if len(parts) >= 2 else ""
    sig_b64 = parts[2] if len(parts) >= 3 else ""
    signed_data = ("." if compressed else "") + ".".join(parts[:-1])
    return payload_obj, ts_b64, sig_b64, signed_data


def _flask_format_ts(ts_b64):
    if not ts_b64:
        return None
    raw_ts = _b64u_decode(ts_b64)
    val = int.from_bytes(raw_ts, "big")
    # Support both itsdangerous 1.x (offset from 2011-01-01) and 2.x (Unix epoch)
    unix_ts = val + _ITSDANGEROUS_EPOCH if val < _ITSDANGEROUS_EPOCH else val
    dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@register("Flask Session Decode")
def flask_session_decode(data, args):
    a = normalize_args("Flask Session Decode", args)
    view_ts = bool(a[0])
    parsed = _flask_decode_parts(data)
    if parsed is None:
        return ""
    payload_obj, ts_b64, _sig_b64, _signed = parsed
    out = json.dumps(payload_obj, indent=4)
    if view_ts and ts_b64:
        ts_str = _flask_format_ts(ts_b64)
        if ts_str:
            out += f"\n\nTimestamp: {ts_str}"
    return out


@register("Flask Session Sign")
def flask_session_sign(data, args):
    a = normalize_args("Flask Session Sign", args)
    key = decode_toggle(a[0], "Hex")
    salt = decode_toggle(a[1], "UTF8")
    digestmod = _flask_digestmod(a[2])

    s = str(data).strip()
    payload_obj = json.loads(s) if s else {}
    raw_json = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    compressed_bytes = zlib.compress(raw_json)
    if len(compressed_bytes) < len(raw_json) - 1:
        prefix = "."
        payload_b64 = _b64u_encode(compressed_bytes)
    else:
        prefix = ""
        payload_b64 = _b64u_encode(raw_json)

    ts = int(time.time())
    ts_bytes = ts.to_bytes(max(1, (ts.bit_length() + 7) // 8), "big")
    ts_b64 = _b64u_encode(ts_bytes)
    value = f"{prefix}{payload_b64}.{ts_b64}"

    derived_key = hmac.new(key, salt + b"signer", digestmod).digest()
    sig_b64 = _b64u_encode(hmac.new(derived_key, value.encode("ascii"), digestmod).digest())
    return f"{value}.{sig_b64}"


@register("Flask Session Verify")
def flask_session_verify(data, args):
    a = normalize_args("Flask Session Verify", args)
    key = decode_toggle(a[0], "Hex")
    salt = decode_toggle(a[1], "UTF8")
    digestmod = _flask_digestmod(a[2])
    view_ts = bool(a[3])

    s = str(data).strip()
    if not s:
        return ""
    try:
        parsed = _flask_decode_parts(s)
    except Exception:
        return "Verification failed"
    if parsed is None:
        return ""
    payload_obj, ts_b64, sig_b64, signed_data = parsed
    if not sig_b64:
        return "Verification failed"

    derived_key = hmac.new(key, salt + b"signer", digestmod).digest()
    expected_sig = _b64u_encode(hmac.new(derived_key, signed_data.encode("ascii"), digestmod).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        return "Verification failed"

    out = json.dumps(payload_obj, indent=4)
    if view_ts and ts_b64:
        ts_str = _flask_format_ts(ts_b64)
        if ts_str:
            out += f"\n\nTimestamp: {ts_str}"
    return out


# ---------------------------------------------------------------------------
# 21-22. To Morse Code / From Morse Code
# ---------------------------------------------------------------------------

_MORSE_TABLE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".",
    "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---",
    "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---",
    "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
    "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--",
    "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
    "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    '"': ".-..-.", "$": "...-..-", "@": ".--.-.",
}
_MORSE_REVERSE = {v: k for k, v in _MORSE_TABLE.items()}


@register("To Morse Code")
def to_morse_code(data, args):
    a = normalize_args("To Morse Code", args)
    fmt = str(a[0] or "-/.")
    letter_delim = resolve_delim(a[1], " ")
    word_delim = resolve_delim(a[2], "\n")

    dash, dot = "-", "."
    if fmt == "_/.":
        dash, dot = "_", "."
    elif fmt == "Dash/Dot":
        dash, dot = "Dash", "Dot"
    elif fmt == "DASH/DOT":
        dash, dot = "DASH", "DOT"
    elif fmt == "dash/dot":
        dash, dot = "dash", "dot"

    s = str(data)
    if not s:
        return ""
    words_out = []
    for word in re.split(r"\s+", s.strip()):
        if not word:
            continue
        letters_out = []
        for ch in word:
            code = _MORSE_TABLE.get(ch.upper())
            if code is not None:
                letters_out.append(code.replace("-", dash).replace(".", dot))
        if letters_out:
            words_out.append(letter_delim.join(letters_out))
    return word_delim.join(words_out)


@register("From Morse Code")
def from_morse_code(data, args):
    a = normalize_args("From Morse Code", args)
    s = str(data)
    if not s.strip():
        return ""
    letter_delim = resolve_delim(a[0], " ")
    word_delim = resolve_delim(a[1], "\n")

    # Normalize alternative dash/dot representations
    norm = s.replace("DASH", "-").replace("Dash", "-").replace("dash", "-")
    norm = norm.replace("DOT", ".").replace("Dot", ".").replace("dot", ".")
    norm = norm.replace("_", "-")

    words = norm.split(word_delim) if word_delim else [norm]
    words_out = []
    for word in words:
        tokens = word.split(letter_delim) if letter_delim else [word]
        letters_out = []
        for tok in tokens:
            t = tok.strip()
            if not t:
                continue
            ch = _MORSE_REVERSE.get(t)
            if ch is not None:
                letters_out.append(ch)
        if letters_out:
            words_out.append("".join(letters_out))
    return " ".join(words_out)


# ---------------------------------------------------------------------------
# 23-25. JWT Decode / Sign / Verify
# ---------------------------------------------------------------------------

_JWT_HASH_ALG = {
    "HS256": (hashlib.sha256, "SHA-256"),
    "HS384": (hashlib.sha384, "SHA-384"),
    "HS512": (hashlib.sha512, "SHA-512"),
    "RS256": (hashlib.sha256, "SHA-256"),
    "RS384": (hashlib.sha384, "SHA-384"),
    "RS512": (hashlib.sha512, "SHA-512"),
    "ES256": (hashlib.sha256, "SHA-256"),
    "ES384": (hashlib.sha384, "SHA-384"),
    "ES512": (hashlib.sha512, "SHA-512"),
}


@register("JWT Decode")
def jwt_decode(data, args):
    s = str(data).strip()
    if not s:
        return ""
    parts = s.split(".")
    if len(parts) not in (2, 3):
        raise ValueError("Invalid JWT format")
    # Validate header JSON safely (supports HS/RS/ES/none)
    json.loads(_b64u_decode(parts[0]).decode("utf-8"))
    payload = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
    return json.dumps(payload, indent=4)


@register("JWT Sign")
def jwt_sign(data, args):
    a = normalize_args("JWT Sign", args)
    key_str = str(a[0] if a[0] is not None else "secret")
    alg = str(a[1] or "HS256").strip()
    header_raw = str(a[2] or "{}").strip()
    header = json.loads(header_raw) if header_raw else {}
    if not isinstance(header, dict):
        raise ValueError("JWT Header must be a JSON object")

    s = str(data).strip()
    payload = json.loads(s) if s else {}

    alg_norm = "none" if alg.lower() == "none" else alg.upper()
    header.setdefault("typ", "JWT")
    header["alg"] = alg_norm

    h_b64 = _b64u_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    if alg_norm == "none":
        return f"{h_b64}.{p_b64}."

    if alg_norm.startswith("HS"):
        hfn, _ = _JWT_HASH_ALG[alg_norm]
        sig = hmac.new(key_str.encode("utf-8"), signing_input, hfn).digest()
        return f"{h_b64}.{p_b64}.{_b64u_encode(sig)}"

    if alg_norm.startswith("RS"):
        from .public_key import _get_hash_fn, _parse_pem_key, _rsa_crt_pow

        kd = _parse_pem_key(key_str, prefer_private=True)
        if kd["kty"] != "RSA" or not kd.get("is_private"):
            raise ValueError("RSA private key required for RS* JWT signing")
        _, hash_name = _JWT_HASH_ALG[alg_norm]
        hfn, _, prefix = _get_hash_fn(hash_name)
        t = prefix + hfn(signing_input).digest()
        k = (kd["n"].bit_length() + 7) // 8
        if k < len(t) + 11:
            raise ValueError("RSA key too short for signature")
        em = b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t
        s_int = _rsa_crt_pow(int.from_bytes(em, "big"), kd)
        return f"{h_b64}.{p_b64}.{_b64u_encode(s_int.to_bytes(k, 'big'))}"

    if alg_norm.startswith("ES"):
        from .public_key import _ecdsa_sign_raw, _parse_pem_key

        kd = _parse_pem_key(key_str, prefer_private=True)
        if kd["kty"] != "EC" or not kd.get("is_private"):
            raise ValueError("EC private key required for ES* JWT signing")
        _, hash_name = _JWT_HASH_ALG[alg_norm]
        r, s_int = _ecdsa_sign_raw(kd["curve"], kd["d"], signing_input, hash_name)
        coord_sz = kd["curve"]["size"]
        sig = r.to_bytes(coord_sz, "big") + s_int.to_bytes(coord_sz, "big")
        return f"{h_b64}.{p_b64}.{_b64u_encode(sig)}"

    raise ValueError(f"Unsupported JWT signing algorithm: {alg}")


@register("JWT Verify")
def jwt_verify(data, args):
    a = normalize_args("JWT Verify", args)
    key_str = str(a[0] if a[0] is not None else "secret")
    s = str(data).strip()
    if not s:
        return ""
    parts = s.split(".")
    if len(parts) != 3:
        return "Verification failed"

    try:
        header = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
        sig_bytes = _b64u_decode(parts[2])
    except Exception:
        return "Verification failed"

    alg = str(header.get("alg", "")).upper()
    if not alg or alg == "NONE":
        return "Verification failed"

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    if alg in ("HS256", "HS384", "HS512"):
        hfn, _ = _JWT_HASH_ALG[alg]
        expected = hmac.new(key_str.encode("utf-8"), signing_input, hfn).digest()
        if hmac.compare_digest(sig_bytes, expected):
            return json.dumps(payload, indent=4)
        return "Verification failed"

    if alg in ("RS256", "RS384", "RS512"):
        from .public_key import _get_hash_fn, _parse_pem_key

        try:
            kd = _parse_pem_key(key_str, prefer_private=False)
            if kd["kty"] != "RSA":
                return "Verification failed"
            k = (kd["n"].bit_length() + 7) // 8
            if len(sig_bytes) != k:
                return "Verification failed"
            s_int = int.from_bytes(sig_bytes, "big")
            if s_int >= kd["n"]:
                return "Verification failed"
            _, hash_name = _JWT_HASH_ALG[alg]
            hfn, _, prefix = _get_hash_fn(hash_name)
            t = prefix + hfn(signing_input).digest()
            if k < len(t) + 11:
                return "Verification failed"
            expected_em = b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t
            em = pow(s_int, kd["e"], kd["n"]).to_bytes(k, "big")
            if hmac.compare_digest(em, expected_em):
                return json.dumps(payload, indent=4)
        except Exception:
            pass
        return "Verification failed"

    if alg in ("ES256", "ES384", "ES512"):
        from .public_key import _ecdsa_verify_raw, _parse_pem_key

        try:
            kd = _parse_pem_key(key_str, prefer_private=False)
            if kd["kty"] != "EC":
                return "Verification failed"
            coord_sz = kd["curve"]["size"]
            if len(sig_bytes) != 2 * coord_sz:
                return "Verification failed"
            r = int.from_bytes(sig_bytes[:coord_sz], "big")
            s_int = int.from_bytes(sig_bytes[coord_sz:], "big")
            _, hash_name = _JWT_HASH_ALG[alg]
            if _ecdsa_verify_raw(kd["curve"], (kd["x"], kd["y"]), signing_input, r, s_int, hash_name):
                return json.dumps(payload, indent=4)
        except Exception:
            pass
        return "Verification failed"

    return "Verification failed"


# ---------------------------------------------------------------------------
# 26-27. Pseudo-Random Number Generator & Pseudo-Random Prime Generator
# ---------------------------------------------------------------------------

@register("Pseudo-Random Number Generator")
def pseudo_random_number_generator(data, args):
    a = normalize_args("Pseudo-Random Number Generator", args)
    num_bytes = max(0, int(a[0] if a[0] is not None else 32))
    out_fmt = str(a[1] or "Hex").strip().lower()
    raw = secrets.token_bytes(num_bytes)
    if out_fmt == "integer":
        return str(int.from_bytes(raw, "big")) if raw else "0"
    if out_fmt == "byte array":
        return json.dumps(list(raw))
    if out_fmt == "raw":
        return raw.decode("latin-1")
    return raw.hex()


_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
    239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317,
    331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
    421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503,
    509, 521, 523, 541,
)
_DET_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
_DET_LIMIT = 3317044064679887385961981


def _is_prime_mr(n, rounds=7):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    if n < _SMALL_PRIMES[-1] * _SMALL_PRIMES[-1]:
        return True

    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1

    if n < _DET_LIMIT:
        bases = _DET_BASES
    else:
        bases = [secrets.randbelow(n - 3) + 2 for _ in range(rounds)]

    for a in bases:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


@register("Pseudo-Random Prime Generator")
def pseudo_random_prime_generator(data, args):
    a = normalize_args("Pseudo-Random Prime Generator", args)
    bits = int(a[0] if a[0] is not None else 512)
    if bits < 2:
        raise ValueError("Bit length must be at least 2")
    crypto_grade = bool(a[1])
    out_fmt = str(a[2] or "Decimal").strip().lower()
    rounds = 40 if crypto_grade else 7

    if bits == 2:
        prime = secrets.choice((2, 3))
    else:
        msb = 1 << (bits - 1)
        while True:
            cand = secrets.randbits(bits) | msb | 1
            if _is_prime_mr(cand, rounds):
                prime = cand
                break

    if out_fmt.startswith("hex"):
        return f"{prime:x}"
    return str(prime)


# ---------------------------------------------------------------------------
# 28-33. ROR13, ROT13, ROT13 Brute Force, ROT47, ROT47 Brute Force, ROT8000
# ---------------------------------------------------------------------------

@register("ROR13")
def ror13(data, args):
    h = 0
    for b in to_bytes(data):
        h = ((h >> 13) | (h << 19)) & 0xFFFFFFFF
        h = (h + b) & 0xFFFFFFFF
    return f"{h:08x}"


def _rot13_apply(text, rot_lower, rot_upper, rot_numbers, amount):
    alpha_amt = amount % 26
    num_amt = amount % 10
    out = []
    for ch in text:
        o = ord(ch)
        if rot_lower and 97 <= o <= 122:
            out.append(chr(97 + ((o - 97 + alpha_amt) % 26)))
        elif rot_upper and 65 <= o <= 90:
            out.append(chr(65 + ((o - 65 + alpha_amt) % 26)))
        elif rot_numbers and 48 <= o <= 57:
            out.append(chr(48 + ((o - 48 + num_amt) % 10)))
        else:
            out.append(ch)
    return "".join(out)


@register("ROT13")
def rot13(data, args):
    a = normalize_args("ROT13", args)
    rot_lower = bool(a[0])
    rot_upper = bool(a[1])
    rot_numbers = bool(a[2])
    amount = int(a[3] if a[3] is not None else 13)
    return _rot13_apply(str(data), rot_lower, rot_upper, rot_numbers, amount)


def _rot_brute(data, sample_len, sample_off, print_amt, crib, max_amt, apply_fn):
    s = str(data)
    off = max(0, int(sample_off if sample_off is not None else 0))
    slen = int(sample_len if sample_len is not None else 100)
    sample = s[off:off + slen] if slen > 0 else s[off:]
    lines = []
    for amt in range(1, max_amt):
        cand = apply_fn(sample, amt)
        if crib and crib not in cand:
            continue
        lines.append(f"Amount = {amt:2d}: {cand}" if print_amt else cand)
    return "\n".join(lines)


@register("ROT13 Brute Force")
def rot13_brute_force(data, args):
    a = normalize_args("ROT13 Brute Force", args)
    rot_lower, rot_upper, rot_numbers = bool(a[0]), bool(a[1]), bool(a[2])
    max_amt = 26 if (rot_lower or rot_upper) else (10 if rot_numbers else 1)
    return _rot_brute(
        data, a[3], a[4], bool(a[5]), str(a[6] or ""), max_amt,
        lambda s, amt: _rot13_apply(s, rot_lower, rot_upper, rot_numbers, amt),
    )


def _rot47_apply(text, amount):
    shift = amount % 94
    out = []
    for ch in text:
        o = ord(ch)
        if 33 <= o <= 126:
            out.append(chr(33 + ((o - 33 + shift) % 94)))
        else:
            out.append(ch)
    return "".join(out)


@register("ROT47")
def rot47(data, args):
    a = normalize_args("ROT47", args)
    amount = int(a[0] if a[0] is not None else 47)
    return _rot47_apply(str(data), amount)


@register("ROT47 Brute Force")
def rot47_brute_force(data, args):
    a = normalize_args("ROT47 Brute Force", args)
    return _rot_brute(data, a[0], a[1], bool(a[2]), str(a[3] or ""), 94, _rot47_apply)


def _rot8000_valid(cp):
    if cp <= 0x20 or (0x7F <= cp <= 0x9F) or (0xD800 <= cp <= 0xDFFF):
        return False
    return True


@register("ROT8000")
def rot8000(data, args):
    out = []
    for ch in str(data):
        cp = ord(ch)
        if cp < 0x10000:
            partner = cp ^ 0x8000
            if _rot8000_valid(cp) and _rot8000_valid(partner):
                out.append(chr(partner))
            else:
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# 34-35. Rail Fence Cipher Encode / Decode
# ---------------------------------------------------------------------------

def _rail_pattern(length, key, offset):
    cycle = 2 * (key - 1)
    rails = []
    for i in range(length):
        pos = (i + offset) % cycle
        rails.append(pos if pos < key else cycle - pos)
    return rails


@register("Rail Fence Cipher Encode")
def rail_fence_cipher_encode(data, args):
    a = normalize_args("Rail Fence Cipher Encode", args)
    key = int(a[0] if a[0] is not None else 2)
    offset = int(a[1] if a[1] is not None else 0)
    if key < 1:
        raise ValueError("Key must be at least 1")
    s = str(data)
    if key == 1 or len(s) <= 1:
        return s
    buckets = [[] for _ in range(key)]
    for ch, r in zip(s, _rail_pattern(len(s), key, offset)):
        buckets[r].append(ch)
    return "".join("".join(b) for b in buckets)


@register("Rail Fence Cipher Decode")
def rail_fence_cipher_decode(data, args):
    a = normalize_args("Rail Fence Cipher Decode", args)
    key = int(a[0] if a[0] is not None else 2)
    offset = int(a[1] if a[1] is not None else 0)
    if key < 1:
        raise ValueError("Key must be at least 1")
    s = str(data)
    if key == 1 or len(s) <= 1:
        return s
    pattern = _rail_pattern(len(s), key, offset)
    counts = [0] * key
    for r in pattern:
        counts[r] += 1
    rails = []
    pos = 0
    for c in counts:
        rails.append(s[pos:pos + c])
        pos += c
    idx = [0] * key
    out = []
    for r in pattern:
        out.append(rails[r][idx[r]])
        idx[r] += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# 36. Substitute
# ---------------------------------------------------------------------------

def _parse_sub_spec(spec):
    """Parse binaryString spec with escape sequences and byte ranges like '0-9' or '\\x00-\\x1f'."""
    s = "" if spec is None else str(spec)
    tokens = []  # list of (byte_val, is_escaped)
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "n":
                tokens.append((10, True)); i += 2; continue
            if nxt == "r":
                tokens.append((13, True)); i += 2; continue
            if nxt == "t":
                tokens.append((9, True)); i += 2; continue
            if nxt == "0":
                tokens.append((0, True)); i += 2; continue
            if nxt in ("\\", "-", "'", '"'):
                tokens.append((ord(nxt), True)); i += 2; continue
            if nxt == "x" and i + 3 < n:
                try:
                    tokens.append((int(s[i + 2:i + 4], 16), True))
                    i += 4
                    continue
                except ValueError:
                    pass
        for b in ch.encode("latin-1", "replace"):
            tokens.append((b, False))
        i += 1

    out = bytearray()
    j = 0
    m = len(tokens)
    while j < m:
        b, esc = tokens[j]
        if (
            j + 2 < m
            and tokens[j + 1] == (45, False)
        ):
            end_b = tokens[j + 2][0]
            step = 1 if b <= end_b else -1
            for val in range(b, end_b + step, step):
                out.append(val)
            j += 3
        else:
            out.append(b)
            j += 1
    return bytes(out)


@register("Substitute")
def substitute(data, args):
    a = normalize_args("Substitute", args)
    pt_bytes = _parse_sub_spec(a[0])
    ct_bytes = _parse_sub_spec(a[1])
    ignore_case = bool(a[2])

    mapping = {}
    for p, c in zip(pt_bytes, ct_bytes):
        mapping[p] = c
        if ignore_case:
            if 65 <= p <= 90 and (p + 32) not in mapping:
                mapping[p + 32] = (c + 32) if (65 <= c <= 90) else c
            elif 97 <= p <= 122 and (p - 32) not in mapping:
                mapping[p - 32] = (c - 32) if (97 <= c <= 122) else c

    raw = _raw_bytes_in(data)
    res = bytes(mapping.get(b, b) for b in raw)
    return bytes_to_str(res)


# ---------------------------------------------------------------------------
# 37-38. Vigenère Encode / Decode
# ---------------------------------------------------------------------------

def _vigenere(data, key, decode=False):
    shifts = [ord(ch.lower()) - 97 for ch in str(key or "") if "a" <= ch.lower() <= "z"]
    if not shifts:
        return str(data)
    klen = len(shifts)
    ki = 0
    out = []
    for ch in str(data):
        o = ord(ch)
        if 65 <= o <= 90:
            s = shifts[ki % klen]
            ki += 1
            out.append(chr(65 + ((o - 65 + (-s if decode else s)) % 26)))
        elif 97 <= o <= 122:
            s = shifts[ki % klen]
            ki += 1
            out.append(chr(97 + ((o - 97 + (-s if decode else s)) % 26)))
        else:
            out.append(ch)
    return "".join(out)


@register("Vigenère Encode")
def vigenere_encode(data, args):
    a = normalize_args("Vigenère Encode", args)
    return _vigenere(data, a[0], decode=False)


@register("Vigenère Decode")
def vigenere_decode(data, args):
    a = normalize_args("Vigenère Decode", args)
    return _vigenere(data, a[0], decode=True)


# ---------------------------------------------------------------------------
# 39-40. XOR & XOR Brute Force
# ---------------------------------------------------------------------------

def _xor_apply(raw, key, scheme="Standard", null_preserving=False):
    if not key:
        return raw
    sc = str(scheme or "Standard").strip().lower()
    klen = len(key)
    cur_key = key[0]
    out = bytearray(len(raw))
    for i, b in enumerate(raw):
        k = key[i % klen] if sc == "standard" else cur_key
        if null_preserving and (b == 0 or b == k):
            out[i] = b
            continue
        x = b ^ k
        out[i] = x
        if sc == "input differential":
            cur_key = b
        elif sc == "output differential":
            cur_key = x
        elif sc == "cascade":
            cur_key = (b << 1) & 0xFF
    return bytes(out)


@register("XOR")
def xor_op(data, args):
    a = normalize_args("XOR", args)
    key = decode_toggle(a[0], "Hex")
    scheme = a[1]
    null_preserving = bool(a[2])
    raw = _raw_bytes_in(data)
    res = _xor_apply(raw, key, scheme=scheme, null_preserving=null_preserving)
    return bytes_to_str(res)


@register("XOR Brute Force")
def xor_brute_force(data, args):
    a = normalize_args("XOR Brute Force", args)
    key_len = int(a[0] if a[0] is not None else 1)
    if key_len not in (1, 2):
        raise ValueError("Key length must be 1 or 2")
    sample_len = int(a[1] if a[1] is not None else 100)
    sample_off = max(0, int(a[2] if a[2] is not None else 0))
    scheme = str(a[3] or "Standard")
    null_preserving = bool(a[4])
    print_key = bool(a[5])
    output_as_hex = bool(a[6])
    crib_str = unescape_c(a[7]) if a[7] else ""
    crib_bytes = to_bytes(crib_str) if crib_str else b""

    raw = _raw_bytes_in(data)
    sample = raw[sample_off:sample_off + sample_len] if sample_len > 0 else raw[sample_off:]

    lines = []
    limit = 256 if key_len == 1 else 65536
    for kv in range(limit):
        key_bytes = bytes([kv]) if key_len == 1 else bytes([kv >> 8, kv & 0xFF])
        res = _xor_apply(sample, key_bytes, scheme=scheme, null_preserving=null_preserving)
        if crib_bytes and crib_bytes not in res:
            continue
        if output_as_hex:
            cand = res.hex()
        else:
            cand = "".join(chr(b) if 32 <= b <= 126 else "." for b in res)
        lines.append(f"Key = {key_bytes.hex()}: {cand}" if print_key else cand)
    return "\n".join(lines)
