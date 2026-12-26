"""Pure-Python implementations of all 80 CyberChef 'Data format' operations."""
import base64
import codecs
import csv
import email
import email.header
import email.policy
import html
import html.entities
import io
import ipaddress
import json
import quopri
import re
import struct
import unicodedata
import urllib.parse
import zlib

from .core import (
    asn1_format_tree,
    asn1_parse,
    bytes_to_str,
    hex_to_bytes,
    latin1_bytes,
    make_hexdump,
    normalize_args,
    parse_hexdump,
    register,
    resolve_delim,
    to_bytes,
    unescape_c,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _binary_or_hex_input(data, magic=None):
    b = latin1_bytes(data)
    if magic and b.startswith(magic):
        return b
    s = str(data).strip()
    if s and len(s) >= 2 and re.fullmatch(r"(?:0x)?[0-9a-fA-F\s]+", s):
        cleaned = re.sub(r"^0x|\s+", "", s)
        if len(cleaned) % 2 == 0:
            try:
                cand = bytes.fromhex(cleaned)
                if not magic or cand.startswith(magic):
                    return cand
            except ValueError:
                pass
    return b


def expand_alphabet(spec):
    """Expand CyberChef range notation like 'A-Za-z0-9+/=' or '!-u' or 'A-Za-z0-9+\\-='."""
    if isinstance(spec, dict):
        spec = spec.get("value", spec.get("name", ""))
    s = str(spec)
    tokens = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "n":
                tokens.append(("\n", True))
            elif nxt == "r":
                tokens.append(("\r", True))
            elif nxt == "t":
                tokens.append(("\t", True))
            elif nxt == "x" and i + 3 < n:
                try:
                    tokens.append((chr(int(s[i + 2:i + 4], 16)), True))
                    i += 4
                    continue
                except ValueError:
                    tokens.append((nxt, True))
            else:
                tokens.append((nxt, True))
            i += 2
        else:
            tokens.append((s[i], False))
            i += 1
    out = []
    j = 0
    m = len(tokens)
    while j < m:
        if (
            j + 2 < m
            and tokens[j + 1] == ("-", False)
            and ord(tokens[j][0]) <= ord(tokens[j + 2][0])
        ):
            for code in range(ord(tokens[j][0]), ord(tokens[j + 2][0]) + 1):
                out.append(chr(code))
            j += 3
        else:
            out.append(tokens[j][0])
            j += 1
    return "".join(out)


def _int_to_base(n, base, digits="0123456789abcdefghijklmnopqrstuvwxyz"):
    if base < 2 or base > len(digits):
        raise ValueError(f"Unsupported base: {base}")
    if n == 0:
        return digits[0]
    neg = n < 0
    n = abs(n)
    chars = []
    while n > 0:
        n, rem = divmod(n, base)
        chars.append(digits[rem])
    if neg:
        chars.append("-")
    return "".join(reversed(chars))


def _json_loads_lenient(s):
    s = s.strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except Exception:
        return s


# ---------------------------------------------------------------------------
# 1-2. Hexdump
# ---------------------------------------------------------------------------

@register("To Hexdump")
def op_to_hexdump(data, args):
    a = normalize_args("To Hexdump", args)
    return make_hexdump(
        data,
        width=max(1, int(a[0] or 16)),
        upper=bool(a[1]),
        include_ascii=True,
        include_offset=True,
        unix_fmt=bool(a[3]),
        include_final_len=bool(a[2]),
    )


@register("From Hexdump")
def op_from_hexdump(data, args):
    b = parse_hexdump(data)
    return bytes_to_str(b)


# ---------------------------------------------------------------------------
# 3-4. Hex
# ---------------------------------------------------------------------------

def _format_delimited_hex(items, delim_name, bytes_per_line=0):
    items = list(items)
    if not items:
        return ""
    bpl = int(bytes_per_line or 0)

    def _join_row(row):
        if delim_name == "0x":
            return "".join("0x" + x for x in row)
        if delim_name == "0x with comma":
            return ",".join("0x" + x for x in row)
        if delim_name == "\\x":
            return "".join("\\x" + x for x in row)
        if delim_name == "Percent":
            return "".join("%" + x for x in row)
        d = resolve_delim(delim_name, " ")
        return d.join(row)

    if bpl > 0:
        rows = [_join_row(items[i:i + bpl]) for i in range(0, len(items), bpl)]
        return "\n".join(rows)
    return _join_row(items)


@register("To Hex")
def op_to_hex(data, args):
    a = normalize_args("To Hex", args)
    delim_name = a[0]
    bpl = int(a[1] or 0)
    b = to_bytes(data)
    return _format_delimited_hex((f"{x:02x}" for x in b), delim_name, bpl)


@register("From Hex")
def op_from_hex(data, args):
    a = normalize_args("From Hex", args)
    delim_name = a[0]
    s = str(data)
    if not s.strip():
        return ""
    if delim_name in ("Auto", "None", "0x", "0x with comma", "\\x", "Percent", None, ""):
        cleaned = re.sub(r"0x|\\x|%|[^0-9a-fA-F]", "", s)
        if len(cleaned) % 2 == 1:
            cleaned = "0" + cleaned
        return bytes_to_str(bytes.fromhex(cleaned))
    d = resolve_delim(delim_name, " ")
    parts = s.split(d) if d else [s[i:i + 2] for i in range(0, len(s), 2)]
    out = bytearray()
    for p in parts:
        p = re.sub(r"^0x|^\\x|^%|[^0-9a-fA-F]", "", p.strip())
        if not p:
            continue
        if len(p) % 2 == 1:
            p = "0" + p
        out.extend(bytes.fromhex(p))
    return bytes_to_str(bytes(out))


# ---------------------------------------------------------------------------
# 5-6. Charcode
# ---------------------------------------------------------------------------

@register("To Charcode")
def op_to_charcode(data, args):
    a = normalize_args("To Charcode", args)
    d = resolve_delim(a[0], " ")
    base = int(a[1] or 16)
    out = []
    for ch in str(data):
        cp = ord(ch)
        rep = _int_to_base(cp, base)
        if base == 16 and len(rep) % 2 == 1:
            rep = "0" + rep
        elif base == 2:
            rep = rep.zfill(max(8, ((len(rep) + 7) // 8) * 8))
        out.append(rep)
    return d.join(out)


@register("From Charcode")
def op_from_charcode(data, args):
    a = normalize_args("From Charcode", args)
    d = resolve_delim(a[0], " ")
    base = int(a[1] or 16)
    s = str(data).strip()
    if not s:
        return ""
    tokens = s.split(d) if d else s.split()
    chars = []
    for tok in tokens:
        tok = tok.strip()
        if not tok:
            continue
        if base == 16 and tok.lower().startswith("0x"):
            tok = tok[2:]
        chars.append(chr(int(tok, base)))
    return "".join(chars)


# ---------------------------------------------------------------------------
# 7-8. Decimal
# ---------------------------------------------------------------------------

@register("To Decimal")
def op_to_decimal(data, args):
    a = normalize_args("To Decimal", args)
    d = resolve_delim(a[0], " ")
    signed = bool(a[1])
    b = to_bytes(data)
    if signed:
        return d.join(str(x - 256 if x >= 128 else x) for x in b)
    return d.join(str(x) for x in b)


@register("From Decimal")
def op_from_decimal(data, args):
    a = normalize_args("From Decimal", args)
    delim_name = a[0]
    s = str(data).strip()
    if not s:
        return ""
    if delim_name == "Auto" or not delim_name:
        nums = [int(x) & 0xFF for x in re.findall(r"-?\d+", s)]
    else:
        d = resolve_delim(delim_name, " ")
        nums = [int(tok.strip()) & 0xFF for tok in s.split(d) if tok.strip()]
    return bytes_to_str(bytes(nums))


# ---------------------------------------------------------------------------
# 9-10. Float (IEEE 754)
# ---------------------------------------------------------------------------

@register("To Float")
def op_to_float(data, args):
    a = normalize_args("To Float", args)
    big = str(a[0]).startswith("Big")
    is_double = "8" in str(a[1]) or "Double" in str(a[1])
    d = resolve_delim(a[2], " ")
    b = latin1_bytes(data)
    step = 8 if is_double else 4
    fmt = (">" if big else "<") + ("d" if is_double else "f")
    vals = []
    for i in range(0, len(b) - step + 1, step):
        v = struct.unpack(fmt, b[i:i + step])[0]
        vals.append(f"{v:.7g}" if not is_double else repr(v))
    return d.join(vals)


@register("From Float")
def op_from_float(data, args):
    a = normalize_args("From Float", args)
    big = str(a[0]).startswith("Big")
    is_double = "8" in str(a[1]) or "Double" in str(a[1])
    d = resolve_delim(a[2], " ")
    s = str(data).strip()
    if not s:
        return ""
    fmt = (">" if big else "<") + ("d" if is_double else "f")
    parts = s.split(d) if d else s.split()
    out = bytearray()
    for p in parts:
        p = p.strip()
        if not p:
            continue
        out.extend(struct.pack(fmt, float(p)))
    return out.decode("latin-1")


# ---------------------------------------------------------------------------
# 11-12. Binary
# ---------------------------------------------------------------------------

@register("To Binary")
def op_to_binary(data, args):
    a = normalize_args("To Binary", args)
    d = resolve_delim(a[0], " ")
    byte_len = max(1, int(a[1] or 8))
    b = to_bytes(data)
    return d.join(format(x, "b").zfill(byte_len) for x in b)


@register("From Binary")
def op_from_binary(data, args):
    a = normalize_args("From Binary", args)
    delim_name = a[0]
    byte_len = max(1, int(a[1] or 8))
    s = str(data).strip()
    if not s:
        return ""
    if delim_name == "None":
        bits = re.sub(r"[^01]", "", s)
        chunks = [bits[i:i + byte_len] for i in range(0, len(bits), byte_len) if bits[i:i + byte_len]]
    else:
        d = resolve_delim(delim_name, " ")
        raw_parts = s.split(d) if d else [s[i:i + byte_len] for i in range(0, len(s), byte_len)]
        chunks = []
        for p in raw_parts:
            bits = re.sub(r"[^01]", "", p)
            if len(bits) > byte_len and len(raw_parts) == 1:
                chunks.extend(bits[i:i + byte_len] for i in range(0, len(bits), byte_len))
            elif bits:
                chunks.append(bits)
    return bytes_to_str(bytes(int(c, 2) & 0xFF for c in chunks))


# ---------------------------------------------------------------------------
# 13-14. Octal
# ---------------------------------------------------------------------------

@register("To Octal")
def op_to_octal(data, args):
    a = normalize_args("To Octal", args)
    d = resolve_delim(a[0], " ")
    b = to_bytes(data)
    return d.join(format(x, "o") for x in b)


@register("From Octal")
def op_from_octal(data, args):
    a = normalize_args("From Octal", args)
    d = resolve_delim(a[0], " ")
    s = str(data).strip()
    if not s:
        return ""
    parts = s.split(d) if d else [s[i:i + 3] for i in range(0, len(s), 3)]
    return bytes_to_str(bytes(int(p.strip(), 8) & 0xFF for p in parts if p.strip()))


_B32_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567="
_B58_BTC = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="


def _bits_encode(b, alpha, bits, std_alpha=None, std_fn=None):
    if not b:
        return ""
    if std_alpha and alpha == std_alpha:
        return std_fn(b).decode("ascii")
    n_alpha = 1 << bits
    chunk_bytes = 5 if bits == 5 else 3
    total_bits = chunk_bytes * 8
    full_chars = total_bits // bits
    mask = n_alpha - 1
    pad = alpha[n_alpha] if len(alpha) > n_alpha else ""
    chars = alpha[:n_alpha]
    out = []
    for i in range(0, len(b), chunk_bytes):
        chunk = b[i:i + chunk_bytes]
        val = int.from_bytes(chunk.ljust(chunk_bytes, b"\x00"), "big")
        n_chars = (len(chunk) * 8 + bits - 1) // bits
        for k in range(n_chars):
            out.append(chars[(val >> (total_bits - bits * (k + 1))) & mask])
        if pad:
            out.append(pad * (full_chars - n_chars))
    return "".join(out)


def _bits_decode(s, alpha, bits, remove_non=True, strict=False, reject_rem1=False):
    n_alpha = 1 << bits
    pad = alpha[n_alpha] if len(alpha) > n_alpha else ""
    rev = {c: i for i, c in enumerate(alpha[:n_alpha])}
    if remove_non:
        s = "".join(c for c in s if c in rev or (pad and c == pad))
    else:
        s = s.strip()
    if pad:
        s = s.rstrip(pad)
    if not s:
        return b""
    if reject_rem1 and strict and len(s) % 4 == 1:
        raise ValueError("Invalid Base64 length in strict mode")
    acc = 0
    nbits = 0
    out = bytearray()
    for c in s:
        if c == pad:
            break
        if c not in rev:
            if strict:
                raise ValueError(f"Invalid Base{n_alpha} character: {c!r}")
            continue
        acc = (acc << bits) | rev[c]
        nbits += bits
        if nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 0xFF)
    return bytes(out)


def _base_encode_bytes(data, alpha):
    b = to_bytes(data)
    if not b:
        return ""
    zeros = 0
    while zeros < len(b) and b[zeros] == 0:
        zeros += 1
    num = int.from_bytes(b, "big")
    chars = []
    base = len(alpha)
    while num > 0:
        num, rem = divmod(num, base)
        chars.append(alpha[rem])
    return alpha[0] * zeros + "".join(reversed(chars))


def _base_decode_bytes(data, alpha, remove_non=True):
    rev = {ch: i for i, ch in enumerate(alpha)}
    s = str(data)
    s = "".join(c for c in s if c in rev) if remove_non else s.strip()
    if not s:
        return ""
    zeros = 0
    while zeros < len(s) and s[zeros] == alpha[0]:
        zeros += 1
    num = 0
    base = len(alpha)
    for c in s[zeros:]:
        num = num * base + rev[c]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return bytes_to_str(b"\x00" * zeros + body)


# ---------------------------------------------------------------------------
# 15-16. Base32
# ---------------------------------------------------------------------------

@register("To Base32")
def op_to_base32(data, args):
    a = normalize_args("To Base32", args)
    alpha = expand_alphabet(a[0] or "A-Z2-7=")
    return _bits_encode(to_bytes(data), alpha, 5, _B32_STD, base64.b32encode)


@register("From Base32")
def op_from_base32(data, args):
    a = normalize_args("From Base32", args)
    alpha = expand_alphabet(a[0] or "A-Z2-7=")
    return bytes_to_str(_bits_decode(str(data), alpha, 5, remove_non=bool(a[1]), strict=True))


# ---------------------------------------------------------------------------
# 17-18. Base45 (RFC 9285)
# ---------------------------------------------------------------------------

@register("To Base45")
def op_to_base45(data, args):
    a = normalize_args("To Base45", args)
    alpha = expand_alphabet(a[0] or "0-9A-Z $%*+\\-./:")
    b = to_bytes(data)
    out = []
    for i in range(0, len(b), 2):
        if i + 1 < len(b):
            v = (b[i] << 8) + b[i + 1]
            e, rem = divmod(v, 45 * 45)
            d, c = divmod(rem, 45)
            out.append(alpha[c] + alpha[d] + alpha[e])
        else:
            d, c = divmod(b[i], 45)
            out.append(alpha[c] + alpha[d])
    return "".join(out)


@register("From Base45")
def op_from_base45(data, args):
    a = normalize_args("From Base45", args)
    alpha = expand_alphabet(a[0] or "0-9A-Z $%*+\\-./:")
    remove_non = bool(a[1])
    rev = {ch: i for i, ch in enumerate(alpha)}
    s = str(data)
    if remove_non:
        s = "".join(c for c in s if c in rev)
    if not s:
        return ""
    out = bytearray()
    for i in range(0, len(s), 3):
        chunk = s[i:i + 3]
        if len(chunk) == 3:
            v = rev[chunk[0]] + rev[chunk[1]] * 45 + rev[chunk[2]] * 2025
            if v > 0xFFFF:
                raise ValueError("Base45 value overflow")
            out.append((v >> 8) & 0xFF)
            out.append(v & 0xFF)
        elif len(chunk) == 2:
            v = rev[chunk[0]] + rev[chunk[1]] * 45
            if v > 0xFF:
                raise ValueError("Base45 tail overflow")
            out.append(v)
        else:
            raise ValueError("Invalid Base45 length")
    return bytes_to_str(bytes(out))


# ---------------------------------------------------------------------------
# 19-20. Base58
# ---------------------------------------------------------------------------

@register("To Base58")
def op_to_base58(data, args):
    a = normalize_args("To Base58", args)
    return _base_encode_bytes(data, expand_alphabet(a[0] or _B58_BTC))


@register("From Base58")
def op_from_base58(data, args):
    a = normalize_args("From Base58", args)
    return _base_decode_bytes(data, expand_alphabet(a[0] or _B58_BTC), remove_non=bool(a[1]))


# ---------------------------------------------------------------------------
# 21-22. Base62
# ---------------------------------------------------------------------------

@register("To Base62")
def op_to_base62(data, args):
    a = normalize_args("To Base62", args)
    return _base_encode_bytes(data, expand_alphabet(a[0] or "0-9A-Za-z"))


@register("From Base62")
def op_from_base62(data, args):
    a = normalize_args("From Base62", args)
    return _base_decode_bytes(data, expand_alphabet(a[0] or "0-9A-Za-z"), remove_non=True)


# ---------------------------------------------------------------------------
# 23-25. Base64 & Show Base64 offsets
# ---------------------------------------------------------------------------

def _b64_encode_bytes(b, alpha):
    return _bits_encode(b, alpha, 6, _B64_STD, base64.b64encode)


def _b64_decode_bytes(s, alpha, remove_non=True, strict=False):
    return _bits_decode(s, alpha, 6, remove_non=remove_non, strict=strict, reject_rem1=True)


@register("To Base64")
def op_to_base64(data, args):
    a = normalize_args("To Base64", args)
    alpha = expand_alphabet(a[0] or "A-Za-z0-9+/=")
    return _b64_encode_bytes(to_bytes(data), alpha)


@register("From Base64")
def op_from_base64(data, args):
    a = normalize_args("From Base64", args)
    alpha = expand_alphabet(a[0] or "A-Za-z0-9+/=")
    remove_non = bool(a[1])
    strict = bool(a[2])
    return bytes_to_str(_b64_decode_bytes(str(data), alpha, remove_non, strict))


@register("Show Base64 offsets")
def op_show_base64_offsets(data, args):
    a = normalize_args("Show Base64 offsets", args)
    alpha = expand_alphabet(a[0] or "A-Za-z0-9+/=")
    show_var = bool(a[1])
    in_fmt = a[2]
    b = _b64_decode_bytes(str(data), alpha) if in_fmt == "Base64" else to_bytes(data)
    if not b:
        return ""
    lines = []
    for off in range(3):
        padded = b"\x00" * off + b
        enc = _b64_encode_bytes(padded, alpha)
        # Fixed invariant slice calculation:
        # First `off` bytes touch first `off+1` b64 chars (off=0 -> 0 variable prefix chars; off=1 -> 2 chars where char 1 is variable; off=2 -> 3 chars where char 2 is variable)
        start_fixed = 0 if off == 0 else (2 if off == 1 else 3)
        total_bytes = off + len(b)
        rem = total_bytes % 3
        raw_chars = (total_bytes // 3) * 4 + (0 if rem == 0 else rem + 1)
        end_fixed = raw_chars if rem == 0 else raw_chars - 1
        fixed = enc[start_fixed:max(start_fixed, end_fixed)]
        if show_var:
            prefix = enc[:start_fixed]
            suffix = enc[max(start_fixed, end_fixed):]
            lines.append(f"Offset {off}: {prefix}[{fixed}]{suffix}" if fixed else f"Offset {off}: {enc}")
        else:
            lines.append(fixed)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 26-27. Base85 (Ascii85 / Z85 / RFC 1924)
# ---------------------------------------------------------------------------

@register("To Base85")
def op_to_base85(data, args):
    a = normalize_args("To Base85", args)
    raw_spec = a[0] or "!-u"
    alpha = expand_alphabet(raw_spec)
    include_delim = bool(a[1])
    is_std = alpha.startswith("!\"#$%&") and alpha.endswith("tu")
    b = to_bytes(data)
    out = []
    for i in range(0, len(b), 4):
        chunk = b[i:i + 4]
        if len(chunk) == 4 and chunk == b"\x00\x00\x00\x00" and is_std:
            out.append("z")
            continue
        val = int.from_bytes(chunk.ljust(4, b"\x00"), "big")
        block = []
        for _ in range(5):
            val, rem = divmod(val, 85)
            block.append(alpha[rem])
        block.reverse()
        out.append("".join(block[:len(chunk) + 1]))
    res = "".join(out)
    return f"<~{res}~>" if include_delim else res


@register("From Base85")
def op_from_base85(data, args):
    a = normalize_args("From Base85", args)
    alpha = expand_alphabet(a[0] or "!-u")
    remove_non = bool(a[1])
    zero_ch = str(a[2] or "z")
    s = str(data).strip()
    if s.startswith("<~") and s.endswith("~>"):
        s = s[2:-2]
    rev = {c: i for i, c in enumerate(alpha)}
    if remove_non:
        s = "".join(c for c in s if c in rev or (zero_ch and c == zero_ch))
    if not s:
        return ""
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        if zero_ch and s[i] == zero_ch and zero_ch not in rev:
            out.extend(b"\x00\x00\x00\x00")
            i += 1
            continue
        chunk = s[i:i + 5]
        i += len(chunk)
        if len(chunk) == 1:
            break
        padded = chunk + alpha[84] * (5 - len(chunk))
        val = 0
        for c in padded:
            val = val * 85 + rev[c]
        val_bytes = (val & 0xFFFFFFFF).to_bytes(4, "big")
        out.extend(val_bytes[:len(chunk) - 1])
    return bytes_to_str(bytes(out))


# ---------------------------------------------------------------------------
# 28-29. Base92
# ---------------------------------------------------------------------------

def _b92_chr(val):
    if val == 0:
        return "!"
    if val <= 61:
        return chr(ord("#") + val - 1)
    return chr(ord("a") + val - 62)


def _b92_ord(ch):
    if ch == "!":
        return 0
    if "#" <= ch <= "_":
        return ord(ch) - ord("#") + 1
    if "a" <= ch <= "}":
        return ord(ch) - ord("a") + 62
    raise ValueError(f"Invalid Base92 character: {ch!r}")


@register("To Base92")
def op_to_base92(data, args):
    b = to_bytes(data)
    if not b:
        return "~"
    bitstr = "".join(f"{x:08b}" for x in b)
    out = []
    i = 0
    while i + 13 <= len(bitstr):
        v = int(bitstr[i:i + 13], 2)
        out.append(_b92_chr(v // 91))
        out.append(_b92_chr(v % 91))
        i += 13
    rem = bitstr[i:]
    if rem:
        if len(rem) < 7:
            v = int(rem.ljust(6, "0"), 2)
            out.append(_b92_chr(v))
        else:
            v = int(rem.ljust(13, "0"), 2)
            out.append(_b92_chr(v // 91))
            out.append(_b92_chr(v % 91))
    return "".join(out)


@register("From Base92")
def op_from_base92(data, args):
    s = str(data).strip()
    if not s or s == "~":
        return ""
    bits = []
    for i in range(0, len(s) - 1, 2):
        v = _b92_ord(s[i]) * 91 + _b92_ord(s[i + 1])
        bits.append(f"{v:013b}")
    if len(s) % 2 == 1:
        v = _b92_ord(s[-1])
        bits.append(f"{v:06b}")
    bitstr = "".join(bits)
    n_bytes = len(bitstr) // 8
    out = bytes(int(bitstr[i * 8:(i + 1) * 8], 2) for i in range(n_bytes))
    return bytes_to_str(out)


# ---------------------------------------------------------------------------
# 30-31. Bech32 / Bech32m (BIP-173 / BIP-350)
# ---------------------------------------------------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_REV = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp, data5, spec_const):
    values = _bech32_hrp_expand(hrp) + list(data5)
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ spec_const
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise ValueError("Invalid value for convertbits")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("Invalid padding in Bech32 data")
    return ret


@register("To Bech32")
def op_to_bech32(data, args):
    a = normalize_args("To Bech32", args)
    hrp = str(a[0] or "bc").strip().lower()
    enc = a[1]
    in_fmt = a[2]
    mode = a[3]
    witver = int(a[4] or 0)
    raw = hex_to_bytes(data) if in_fmt == "Hex" else to_bytes(data)
    if mode == "Bitcoin SegWit":
        data5 = [witver] + _convertbits(raw, 8, 5, True)
        spec_const = _BECH32M_CONST if (witver > 0 or enc == "Bech32m") else _BECH32_CONST
    else:
        data5 = _convertbits(raw, 8, 5, True)
        spec_const = _BECH32M_CONST if enc == "Bech32m" else _BECH32_CONST
    chk = _bech32_create_checksum(hrp, data5, spec_const)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data5 + chk)


@register("From Bech32")
def op_from_bech32(data, args):
    a = normalize_args("From Bech32", args)
    enc_pref = a[0]
    out_fmt = a[1]
    bech = str(data).strip()
    if not bech:
        return ""
    if bech.lower() != bech and bech.upper() != bech:
        raise ValueError("Mixed-case Bech32 string")
    bech = bech.lower()
    pos = bech.rfind("1")
    if pos < 1 or pos + 7 > len(bech):
        raise ValueError("Invalid Bech32 separator")
    hrp = bech[:pos]
    vals = [_BECH32_REV[c] for c in bech[pos + 1:]]
    pm = _bech32_polymod(_bech32_hrp_expand(hrp) + vals)
    if pm == _BECH32_CONST:
        detected = "Bech32"
    elif pm == _BECH32M_CONST:
        detected = "Bech32m"
    else:
        raise ValueError("Invalid Bech32 checksum")
    if enc_pref not in ("Auto-detect", detected):
        raise ValueError(f"Expected {enc_pref}, got {detected}")
    data5 = vals[:-6]
    is_segwit = hrp in ("bc", "tb", "bcrt") and len(data5) >= 1 and 0 <= data5[0] <= 16
    if out_fmt == "Bitcoin scriptPubKey":
        witver = data5[0] if data5 else 0
        prog = bytes(_convertbits(data5[1:], 5, 8, False))
        op_v = 0x00 if witver == 0 else (0x50 + witver)
        return bytes([op_v, len(prog)]).hex() + prog.hex()
    if is_segwit and out_fmt == "JSON":
        prog = bytes(_convertbits(data5[1:], 5, 8, False))
        return json.dumps({"hrp": hrp, "encoding": detected, "witnessVersion": data5[0], "data": prog.hex()})
    try:
        decoded = bytes(_convertbits(data5, 5, 8, False))
    except ValueError:
        decoded = bytes(_convertbits(data5[1:], 5, 8, False))
    if out_fmt == "Hex":
        return decoded.hex()
    if out_fmt == "HRP: Hex":
        return f"{hrp}: {decoded.hex()}"
    if out_fmt == "JSON":
        return json.dumps({"hrp": hrp, "encoding": detected, "data": decoded.hex()})
    return bytes_to_str(decoded)


# ---------------------------------------------------------------------------
# 32-33. To Base / From Base
# ---------------------------------------------------------------------------

@register("To Base")
def op_to_base(data, args):
    a = normalize_args("To Base", args)
    radix = int(a[0] or 36)
    s = str(data).strip()
    if not s:
        return ""

    def _conv(m):
        return _int_to_base(int(m.group(0), 10), radix)

    return re.sub(r"-?\d+", _conv, s)


@register("From Base")
def op_from_base(data, args):
    a = normalize_args("From Base", args)
    radix = int(a[0] or 36)
    s = str(data).strip()
    if not s:
        return ""
    tokens = re.split(r"(\s+)", s)
    out = []
    for t in tokens:
        if not t or t.isspace():
            out.append(t)
        else:
            out.append(str(int(t, radix)))
    return "".join(out)


# ---------------------------------------------------------------------------
# 34-35. BCD (Binary-Coded Decimal)
# ---------------------------------------------------------------------------

_BCD_TABLES = {
    "8 4 2 1": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    "7 4 2 1": [0, 1, 2, 3, 4, 5, 6, 8, 9, 10],
    "4 2 2 1": [0, 1, 2, 3, 6, 9, 12, 13, 14, 15],
    "2 4 2 1": [0, 1, 2, 3, 4, 11, 12, 13, 14, 15],
    "8 4 -2 -1": [0, 7, 6, 5, 4, 11, 10, 9, 8, 15],
    "Excess-3": [3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
    "IBM 8 4 2 1": [10, 1, 2, 3, 4, 5, 6, 7, 8, 9],
}


@register("To BCD")
def op_to_bcd(data, args):
    a = normalize_args("To BCD", args)
    scheme, packed, signed, out_fmt = a[0], bool(a[1]), bool(a[2]), a[3]
    tbl = _BCD_TABLES.get(scheme, _BCD_TABLES["8 4 2 1"])
    s = str(data).strip()
    if not s:
        return ""
    neg = s.startswith("-")
    digits = [int(c) for c in re.findall(r"\d", s)]
    nibbles = [tbl[d] for d in digits]
    if signed:
        nibbles.append(0x0D if neg else 0x0C)
    if packed:
        if len(nibbles) % 2 == 1:
            nibbles.insert(0, tbl[0])
        byte_vals = [(nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles), 2)]
    else:
        byte_vals = list(nibbles)
    if out_fmt == "Raw":
        return bytes(byte_vals).decode("latin-1")
    if out_fmt == "Bytes":
        return " ".join(f"{b:08b}" for b in byte_vals)
    # Nibbles
    all_nibs = []
    for b in byte_vals:
        if packed:
            all_nibs.append(f"{(b >> 4) & 0xF:04b}")
            all_nibs.append(f"{b & 0xF:04b}")
        else:
            all_nibs.append(f"0000 {b & 0xF:04b}")
    return " ".join(all_nibs)


@register("From BCD")
def op_from_bcd(data, args):
    a = normalize_args("From BCD", args)
    scheme, packed, signed, in_fmt = a[0], bool(a[1]), bool(a[2]), a[3]
    tbl = _BCD_TABLES.get(scheme, _BCD_TABLES["8 4 2 1"])
    rev = {v: i for i, v in enumerate(tbl)}
    if in_fmt == "Raw":
        b = latin1_bytes(data)
        nibbles = []
        for x in b:
            if packed:
                nibbles.extend([(x >> 4) & 0xF, x & 0xF])
            else:
                nibbles.append(x & 0xF)
    else:
        bits = re.sub(r"[^01]", "", str(data))
        if not bits:
            return ""
        raw_nibs = [int(bits[i:i + 4], 2) for i in range(0, len(bits), 4) if len(bits[i:i + 4]) == 4]
        if not packed and len(raw_nibs) % 2 == 0 and all(raw_nibs[i] == 0 for i in range(0, len(raw_nibs), 2)):
            nibbles = [raw_nibs[i + 1] for i in range(0, len(raw_nibs), 2)]
        else:
            nibbles = raw_nibs
    if not nibbles:
        return ""
    sign_prefix = ""
    if signed and nibbles[-1] in (0x0C, 0x0D, 0x0F):
        if nibbles[-1] == 0x0D:
            sign_prefix = "-"
        nibbles = nibbles[:-1]
    digits = "".join(str(rev[n]) for n in nibbles if n in rev)
    digits = digits.lstrip("0") or "0"
    return sign_prefix + digits


# ---------------------------------------------------------------------------
# 36. Text-Integer Conversion
# ---------------------------------------------------------------------------

@register("Text-Integer Conversion")
def op_text_integer(data, args):
    a = normalize_args("Text-Integer Conversion", args)
    out_fmt = a[0]
    s = str(data).strip()
    if not s:
        return ""
    if re.fullmatch(r"\d+", s):
        val = int(s, 10)
    elif re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
        val = int(s, 16)
    else:
        if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
            s = s[1:-1]
        b = s.encode("latin-1")
        val = int.from_bytes(b, "big")
    if out_fmt == "Decimal":
        return str(val)
    if out_fmt == "Hexadecimal":
        return hex(val)
    if val == 0:
        return "\x00"
    b = val.to_bytes((val.bit_length() + 7) // 8, "big")
    return b.decode("latin-1")


# ---------------------------------------------------------------------------
# 37-38. HTML Entity
# ---------------------------------------------------------------------------

@register("To HTML Entity")
def op_to_html_entity(data, args):
    a = normalize_args("To HTML Entity", args)
    conv_all = bool(a[0])
    mode = a[1]
    out = []
    for ch in str(data):
        cp = ord(ch)
        is_special = ch in '&<>"\'' or cp > 126 or cp in html.entities.codepoint2name
        if not conv_all and not is_special:
            out.append(ch)
            continue
        if mode == "Named entities" and cp in html.entities.codepoint2name:
            out.append(f"&{html.entities.codepoint2name[cp]};")
        elif mode == "Hex entities":
            out.append(f"&#x{cp:x};")
        else:
            out.append(f"&#{cp};")
    return "".join(out)


@register("From HTML Entity")
def op_from_html_entity(data, args):
    return html.unescape(str(data))


# ---------------------------------------------------------------------------
# 39-40. URL Encode / Decode
# ---------------------------------------------------------------------------

@register("URL Encode")
def op_url_encode(data, args):
    a = normalize_args("URL Encode", args)
    encode_all = bool(a[0])
    b = to_bytes(data)
    if encode_all:
        return "".join(
            chr(x) if (48 <= x <= 57 or 65 <= x <= 90 or 97 <= x <= 122) else f"%{x:02X}"
            for x in b
        )
    return urllib.parse.quote_from_bytes(b, safe="-_.~!*'();:@&=+$,/?#[]")


@register("URL Decode")
def op_url_decode(data, args):
    a = normalize_args("URL Decode", args)
    plus_space = bool(a[0])
    s = str(data)
    if plus_space:
        s = s.replace("+", " ")
    return urllib.parse.unquote(s)


# ---------------------------------------------------------------------------
# 41-44. Unicode Escape / Unescape / Normalise / Smart Characters
# ---------------------------------------------------------------------------

@register("Escape Unicode Characters")
def op_escape_unicode(data, args):
    a = normalize_args("Escape Unicode Characters", args)
    prefix = str(a[0] or "\\u")
    encode_all = bool(a[1])
    pad = max(1, int(a[2] or 4))
    upper = bool(a[3])
    out = []
    for ch in str(data):
        cp = ord(ch)
        if not encode_all and 32 <= cp <= 126:
            out.append(ch)
            continue
        if cp > 0xFFFF and pad <= 4 and prefix in ("\\u", "%u"):
            u16 = ch.encode("utf-16-be")
            hi, lo = struct.unpack(">HH", u16)
            for unit in (hi, lo):
                hx = f"{unit:X}" if upper else f"{unit:x}"
                out.append(prefix + hx.zfill(pad))
        else:
            hx = f"{cp:X}" if upper else f"{cp:x}"
            out.append(prefix + hx.zfill(pad))
    return "".join(out)


@register("Unescape Unicode Characters")
def op_unescape_unicode(data, args):
    a = normalize_args("Unescape Unicode Characters", args)
    prefix = str(a[0] or "\\u")
    s = str(data)
    if prefix == "\\u":
        s = re.sub(r"\\u\{([0-9a-fA-F]{1,6})\}", lambda m: chr(int(m.group(1), 16)), s)
        s = re.sub(r"\\U([0-9a-fA-F]{8})", lambda m: chr(int(m.group(1), 16)), s)
        s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    elif prefix == "%u":
        s = re.sub(r"%u([0-9a-fA-F]{4,6})", lambda m: chr(int(m.group(1), 16)), s)
    elif prefix == "U+":
        s = re.sub(r"U\+([0-9a-fA-F]{4,6})", lambda m: chr(int(m.group(1), 16)), s)
    # Recombine UTF-16 surrogate pairs if present
    try:
        s = s.encode("utf-16", "surrogatepass").decode("utf-16")
    except Exception:
        pass
    return s


@register("Normalise Unicode")
def op_normalise_unicode(data, args):
    a = normalize_args("Normalise Unicode", args)
    form = str(a[0] or "NFD")
    if form not in ("NFC", "NFD", "NFKC", "NFKD"):
        form = "NFD"
    return unicodedata.normalize(form, str(data))


_SMART_MAP = {
    "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'", "\u2039": "<", "\u203a": ">",
    "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u201f": '"', "\u00ab": '"', "\u00bb": '"',
    "\u2013": "-", "\u2014": "--", "\u2015": "--", "\u2212": "-", "\u2010": "-", "\u2011": "-",
    "\u2026": "...", "\u00a0": " ", "\u2002": " ", "\u2003": " ", "\u2009": " ", "\u200b": "",
    "\u00a9": "(c)", "\u00ae": "(r)", "\u2122": "(tm)", "\u2022": "*", "\u00b7": "*",
    "\u2190": "<-", "\u2192": "->", "\u2194": "<->", "\u21d0": "<=", "\u21d2": "=>",
    "\u00bc": "1/4", "\u00bd": "1/2", "\u00be": "3/4", "\u00d7": "x", "\u00f7": "/",
    "\u2264": "<=", "\u2265": ">=", "\u2260": "!=", "\u00b1": "+/-",
}


@register("Escape Smart Characters")
def op_escape_smart_chars(data, args):
    a = normalize_args("Escape Smart Characters", args)
    unmappable = str(a[0] or "Include")
    out = []
    for ch in str(data):
        if ord(ch) < 128:
            out.append(ch)
        elif ch in _SMART_MAP:
            out.append(_SMART_MAP[ch])
        else:
            decomp = unicodedata.normalize("NFKD", ch).encode("ascii", "ignore").decode("ascii")
            if decomp:
                out.append(decomp)
            elif unmappable == "Remove":
                pass
            elif "Replace" in unmappable:
                out.append(".")
            else:
                out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# 45-46. Quoted Printable
# ---------------------------------------------------------------------------

@register("To Quoted Printable")
def op_to_qp(data, args):
    return quopri.encodestring(to_bytes(data)).decode("ascii")


@register("From Quoted Printable")
def op_from_qp(data, args):
    return bytes_to_str(quopri.decodestring(to_bytes(data)))


# ---------------------------------------------------------------------------
# 47-48. Punycode
# ---------------------------------------------------------------------------

@register("To Punycode")
def op_to_punycode(data, args):
    a = normalize_args("To Punycode", args)
    idn = bool(a[0])
    s = str(data)
    if not s:
        return ""
    if idn:
        return s.encode("idna").decode("ascii")
    return s.encode("punycode").decode("ascii")


@register("From Punycode")
def op_from_punycode(data, args):
    a = normalize_args("From Punycode", args)
    idn = bool(a[0])
    s = str(data)
    if not s:
        return ""
    if idn:
        return s.encode("ascii").decode("idna")
    return s.encode("ascii").decode("punycode")


# ---------------------------------------------------------------------------
# 49-50. AMF0 & AMF3 Encode / Decode
# ---------------------------------------------------------------------------

def _amf0_encode(val):
    if val is None:
        return b"\x05"
    if isinstance(val, bool):
        return b"\x01" + (b"\x01" if val else b"\x00")
    if isinstance(val, (int, float)):
        return b"\x00" + struct.pack(">d", float(val))
    if isinstance(val, str):
        b = val.encode("utf-8")
        if len(b) <= 0xFFFF:
            return b"\x02" + struct.pack(">H", len(b)) + b
        return b"\x0c" + struct.pack(">I", len(b)) + b
    if isinstance(val, list):
        body = b"".join(_amf0_encode(x) for x in val)
        return b"\x0a" + struct.pack(">I", len(val)) + body
    if isinstance(val, dict):
        out = bytearray(b"\x03")
        for k, v in val.items():
            kb = str(k).encode("utf-8")
            out.extend(struct.pack(">H", len(kb)))
            out.extend(kb)
            out.extend(_amf0_encode(v))
        out.extend(b"\x00\x00\x09")
        return bytes(out)
    return _amf0_encode(str(val))


def _amf0_decode(buf, pos=0, refs=None):
    if refs is None:
        refs = []
    marker = buf[pos]
    pos += 1
    if marker == 0x00:
        return struct.unpack_from(">d", buf, pos)[0], pos + 8
    if marker == 0x01:
        return bool(buf[pos]), pos + 1
    if marker == 0x02:
        ln = struct.unpack_from(">H", buf, pos)[0]
        pos += 2
        return buf[pos:pos + ln].decode("utf-8", "replace"), pos + ln
    if marker in (0x03, 0x08):
        if marker == 0x08:
            pos += 4  # associative count hint
        obj = {}
        refs.append(obj)
        while pos + 3 <= len(buf):
            klen = struct.unpack_from(">H", buf, pos)[0]
            pos += 2
            if klen == 0 and buf[pos] == 0x09:
                pos += 1
                break
            key = buf[pos:pos + klen].decode("utf-8", "replace")
            pos += klen
            val, pos = _amf0_decode(buf, pos, refs)
            obj[key] = val
        return obj, pos
    if marker in (0x05, 0x06):
        return None, pos
    if marker == 0x07:
        idx = struct.unpack_from(">H", buf, pos)[0]
        return refs[idx] if idx < len(refs) else None, pos + 2
    if marker == 0x0A:
        cnt = struct.unpack_from(">I", buf, pos)[0]
        pos += 4
        arr = []
        refs.append(arr)
        for _ in range(cnt):
            v, pos = _amf0_decode(buf, pos, refs)
            arr.append(v)
        return arr, pos
    if marker == 0x0B:
        ms = struct.unpack_from(">d", buf, pos)[0]
        return ms, pos + 10
    if marker == 0x0C:
        ln = struct.unpack_from(">I", buf, pos)[0]
        pos += 4
        return buf[pos:pos + ln].decode("utf-8", "replace"), pos + ln
    if marker == 0x11:
        return _amf3_decode(buf, pos)
    raise ValueError(f"Unsupported AMF0 marker: 0x{marker:02x}")


def _amf3_pack_u29(n):
    n &= 0x1FFFFFFF
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return bytes([((n >> 7) & 0x7F) | 0x80, n & 0x7F])
    if n < 0x200000:
        return bytes([((n >> 14) & 0x7F) | 0x80, ((n >> 7) & 0x7F) | 0x80, n & 0x7F])
    return bytes([
        ((n >> 22) & 0x7F) | 0x80,
        ((n >> 15) & 0x7F) | 0x80,
        ((n >> 8) & 0x7F) | 0x80,
        n & 0xFF,
    ])


def _amf3_unpack_u29(buf, pos):
    acc = 0
    for i in range(4):
        b = buf[pos]
        pos += 1
        if i < 3:
            acc = (acc << 7) | (b & 0x7F)
            if not (b & 0x80):
                return acc, pos
        else:
            acc = (acc << 8) | b
            return acc, pos
    return acc, pos


def _amf3_encode_str_raw(s):
    b = s.encode("utf-8")
    return _amf3_pack_u29((len(b) << 1) | 1) + b


def _amf3_encode(val):
    if val is None:
        return b"\x01"
    if val is False:
        return b"\x02"
    if val is True:
        return b"\x03"
    if isinstance(val, int) and -268435456 <= val <= 268435455:
        return b"\x04" + _amf3_pack_u29(val & 0x1FFFFFFF)
    if isinstance(val, (int, float)):
        return b"\x05" + struct.pack(">d", float(val))
    if isinstance(val, str):
        return b"\x06" + _amf3_encode_str_raw(val)
    if isinstance(val, list):
        hdr = _amf3_pack_u29((len(val) << 1) | 1) + b"\x01"
        return b"\x09" + hdr + b"".join(_amf3_encode(x) for x in val)
    if isinstance(val, dict):
        # 0x0A Object, 0x0B = inline, inline-class, dynamic, 0 sealed members, empty class name \x01
        out = bytearray(b"\x0a\x0b\x01")
        for k, v in val.items():
            out.extend(_amf3_encode_str_raw(str(k)))
            out.extend(_amf3_encode(v))
        out.append(0x01)  # empty string terminates dynamic members
        return bytes(out)
    return _amf3_encode(str(val))


def _amf3_decode_str(buf, pos, srefs):
    u, pos = _amf3_unpack_u29(buf, pos)
    if (u & 1) == 0:
        idx = u >> 1
        return srefs[idx] if idx < len(srefs) else "", pos
    ln = u >> 1
    s = buf[pos:pos + ln].decode("utf-8", "replace")
    pos += ln
    if s:
        srefs.append(s)
    return s, pos


def _amf3_decode(buf, pos=0, srefs=None, orefs=None, trefs=None):
    if srefs is None:
        srefs, orefs, trefs = [], [], []
    m = buf[pos]
    pos += 1
    if m in (0x00, 0x01):
        return None, pos
    if m == 0x02:
        return False, pos
    if m == 0x03:
        return True, pos
    if m == 0x04:
        u, pos = _amf3_unpack_u29(buf, pos)
        if u & 0x10000000:
            u -= 0x20000000
        return u, pos
    if m == 0x05:
        return struct.unpack_from(">d", buf, pos)[0], pos + 8
    if m == 0x06:
        return _amf3_decode_str(buf, pos, srefs)
    if m == 0x09:
        u, pos = _amf3_unpack_u29(buf, pos)
        if (u & 1) == 0:
            return orefs[u >> 1], pos
        cnt = u >> 1
        assoc = {}
        while True:
            k, pos = _amf3_decode_str(buf, pos, srefs)
            if k == "":
                break
            v, pos = _amf3_decode(buf, pos, srefs, orefs, trefs)
            assoc[k] = v
        arr = []
        orefs.append(assoc if assoc else arr)
        for _ in range(cnt):
            v, pos = _amf3_decode(buf, pos, srefs, orefs, trefs)
            arr.append(v)
        if assoc:
            for idx_i, item in enumerate(arr):
                assoc[str(idx_i)] = item
            return assoc, pos
        return arr, pos
    if m == 0x0A:
        u, pos = _amf3_unpack_u29(buf, pos)
        if (u & 1) == 0:
            return orefs[u >> 1], pos
        if (u & 2) == 0:
            trait = trefs[u >> 2]
        else:
            dynamic = bool(u & 8)
            sealed_cnt = u >> 4
            cls_name, pos = _amf3_decode_str(buf, pos, srefs)
            sealed_names = []
            for _ in range(sealed_cnt):
                sn, pos = _amf3_decode_str(buf, pos, srefs)
                sealed_names.append(sn)
            trait = (cls_name, dynamic, sealed_names)
            trefs.append(trait)
        obj = {}
        orefs.append(obj)
        _, dynamic, sealed_names = trait
        for sn in sealed_names:
            v, pos = _amf3_decode(buf, pos, srefs, orefs, trefs)
            obj[sn] = v
        if dynamic:
            while True:
                k, pos = _amf3_decode_str(buf, pos, srefs)
                if k == "":
                    break
                v, pos = _amf3_decode(buf, pos, srefs, orefs, trefs)
                obj[k] = v
        return obj, pos
    if m == 0x0C:
        u, pos = _amf3_unpack_u29(buf, pos)
        if (u & 1) == 0:
            return orefs[u >> 1], pos
        ln = u >> 1
        raw = buf[pos:pos + ln].hex()
        orefs.append(raw)
        return raw, pos + ln
    raise ValueError(f"Unsupported AMF3 marker: 0x{m:02x}")


@register("AMF Encode")
def op_amf_encode(data, args):
    a = normalize_args("AMF Encode", args)
    fmt = a[0]
    val = _json_loads_lenient(str(data))
    b = _amf0_encode(val) if fmt == "AMF0" else _amf3_encode(val)
    return b.decode("latin-1")


@register("AMF Decode")
def op_amf_decode(data, args):
    a = normalize_args("AMF Decode", args)
    fmt = a[0]
    b = _binary_or_hex_input(data)
    if not b:
        return ""
    val, _ = _amf0_decode(b, 0) if fmt == "AMF0" else _amf3_decode(b, 0)
    return json.dumps(val)


# ---------------------------------------------------------------------------
# 51-52. Hex Content (SNORT |hh hh|)
# ---------------------------------------------------------------------------

@register("To Hex Content")
def op_to_hex_content(data, args):
    a = normalize_args("To Hex Content", args)
    mode = a[0]
    spaces = bool(a[1])
    b = to_bytes(data)
    if not b:
        return ""
    sep = " " if spaces else ""
    out = []
    hex_run = []

    def _flush():
        if hex_run:
            out.append("|" + sep.join(hex_run) + "|")
            hex_run.clear()

    for x in b:
        is_special = (
            x < 32
            or x > 126
            or chr(x) in "|;:\"\\"
            or (mode == "Only special chars" and not (chr(x).isalnum() or x == 32))
            or (mode == "Only special chars including spaces" and not chr(x).isalnum())
            or mode == "All chars"
        )
        if is_special:
            hex_run.append(f"{x:02x}")
        else:
            _flush()
            out.append(chr(x))
    _flush()
    return "".join(out)


@register("From Hex Content")
def op_from_hex_content(data, args):
    s = str(data)

    def _repl(m):
        hx = re.sub(r"\s+", "", m.group(1))
        return bytes.fromhex(hx).decode("latin-1")

    decoded = re.sub(r"\|([0-9a-fA-F\s]+)\|", _repl, s)
    return bytes_to_str(decoded.encode("latin-1") if all(ord(c) < 256 for c in decoded) else to_bytes(decoded))


# ---------------------------------------------------------------------------
# 53-54. PEM <-> Hex
# ---------------------------------------------------------------------------

@register("PEM to Hex")
def op_pem_to_hex(data, args):
    lines = [
        ln.strip()
        for ln in str(data).splitlines()
        if ln.strip() and not ln.strip().startswith("-----")
    ]
    b64 = "".join(lines)
    if not b64:
        return ""
    pad = b64 + "=" * ((4 - len(b64) % 4) % 4)
    return base64.b64decode(pad).hex()


@register("Hex to PEM")
def op_hex_to_pem(data, args):
    a = normalize_args("Hex to PEM", args)
    hdr = str(a[0] or "CERTIFICATE").strip()
    b = hex_to_bytes(data)
    b64 = base64.b64encode(b).decode("ascii")
    wrapped = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    body = f"\n{wrapped}\n" if wrapped else "\n"
    return f"-----BEGIN {hdr}-----{body}-----END {hdr}-----"


# ---------------------------------------------------------------------------
# 55. Parse ASN.1 hex string
# ---------------------------------------------------------------------------

@register("Parse ASN.1 hex string")
def op_parse_asn1_hex(data, args):
    a = normalize_args("Parse ASN.1 hex string", args)
    start_idx = max(0, int(a[0] or 0))
    trunc = max(1, int(a[1] or 32))
    b = hex_to_bytes(data)
    if not b or start_idx >= len(b):
        return ""
    node, _ = asn1_parse(b, start_idx)
    return asn1_format_tree(node, trunc_len=trunc)


# ---------------------------------------------------------------------------
# 56. Change IP format
# ---------------------------------------------------------------------------

def _parse_ip_int(token, fmt):
    token = token.strip()
    if fmt == "Dotted Decimal":
        if ":" in token:
            return int(ipaddress.IPv6Address(token)), 6
        parts = token.split(".")
        if len(parts) == 4:
            return int(ipaddress.IPv4Address(token)), 4
        # Support 2- or 3-part BSD inet_aton shorthand
        vals = [int(p, 0) for p in parts]
        if len(vals) == 1:
            return vals[0], 4
        if len(vals) == 2:
            return (vals[0] << 24) | (vals[1] & 0xFFFFFF), 4
        if len(vals) == 3:
            return (vals[0] << 24) | (vals[1] << 16) | (vals[2] & 0xFFFF), 4
    elif fmt == "Decimal":
        v = int(token, 10)
        return v, (6 if v > 0xFFFFFFFF else 4)
    elif fmt == "Octal":
        if "." in token:
            octs = [int(p, 8) for p in token.split(".")]
            val = 0
            for o in octs:
                val = (val << 8) | (o & 0xFF)
            return val, 4
        v = int(token, 8)
        return v, (6 if v > 0xFFFFFFFF else 4)
    elif fmt == "Hex":
        cleaned = token.lower().replace("0x", "").replace(".", "").replace(":", "")
        v = int(cleaned, 16)
        return v, (6 if len(cleaned) > 8 or v > 0xFFFFFFFF else 4)
    raise ValueError(f"Invalid IP {token!r} for format {fmt}")


def _format_ip_int(val, ver, fmt):
    if fmt == "Dotted Decimal":
        return str(ipaddress.IPv6Address(val) if ver == 6 else ipaddress.IPv4Address(val & 0xFFFFFFFF))
    if fmt == "Decimal":
        return str(val)
    if fmt == "Octal":
        if ver == 4:
            b = (val & 0xFFFFFFFF).to_bytes(4, "big")
            return ".".join(f"0{x:03o}" for x in b)
        return oct(val)
    if fmt == "Hex":
        width = 32 if ver == 6 else 8
        return f"{val:0{width}x}"
    return str(val)


@register("Change IP format")
def op_change_ip_format(data, args):
    a = normalize_args("Change IP format", args)
    in_fmt, out_fmt = a[0], a[1]
    lines = str(data).splitlines()
    out = []
    for ln in lines:
        s = ln.strip()
        if not s:
            out.append("")
            continue
        val, ver = _parse_ip_int(s, in_fmt)
        out.append(_format_ip_int(val, ver, out_fmt))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# 57-59. Encode text / Decode text / Text Encoding Brute Force
# ---------------------------------------------------------------------------

_CP_TO_CODEC = {
    37: "cp037", 437: "cp437", 500: "cp500", 720: "cp720", 737: "cp737",
    775: "cp775", 850: "cp850", 852: "cp852", 855: "cp855", 857: "cp857",
    858: "cp858", 860: "cp860", 861: "cp861", 862: "cp862", 863: "cp863",
    864: "cp864", 865: "cp865", 866: "cp866", 869: "cp869", 874: "cp874",
    875: "cp875", 932: "cp932", 936: "gbk", 949: "cp949", 950: "big5",
    1026: "cp1026", 1047: "cp1047" if hasattr(codecs, "cp1047") else "cp500",
    1140: "cp1140", 1141: "cp273", 1148: "cp500",
    1200: "utf-16-le", 1201: "utf-16-be", 12000: "utf-32-le", 12001: "utf-32-be",
    1250: "cp1250", 1251: "cp1251", 1252: "cp1252", 1253: "cp1253",
    1254: "cp1254", 1255: "cp1255", 1256: "cp1256", 1257: "cp1257", 1258: "cp1258",
    1361: "johab",
    10000: "mac_roman", 10001: "shift_jis", 10002: "big5", 10003: "cp949",
    10005: "cp1255", 10006: "mac_greek", 10007: "mac_cyrillic", 10008: "gb2312",
    10017: "mac_cyrillic", 10029: "mac_latin2", 10079: "mac_iceland", 10081: "mac_turkish",
    20127: "ascii", 20273: "cp273", 20277: "cp277", 20278: "cp278", 20280: "cp280",
    20284: "cp284", 20285: "cp285", 20297: "cp297", 20420: "cp420", 20423: "cp423",
    20424: "cp424", 20866: "koi8_r", 20871: "cp871", 20880: "cp880", 20905: "cp905",
    20932: "euc_jp", 20936: "gb2312", 20949: "euc_kr", 21025: "cp1025", 21866: "koi8_u",
    28591: "iso8859_1", 28592: "iso8859_2", 28593: "iso8859_3", 28594: "iso8859_4",
    28595: "iso8859_5", 28596: "iso8859_6", 28597: "iso8859_7", 28598: "iso8859_8",
    28599: "iso8859_9", 28600: "iso8859_10", 28601: "iso8859_11", 28603: "iso8859_13",
    28604: "iso8859_14", 28605: "iso8859_15", 28606: "iso8859_16",
    50220: "iso2022_jp", 50221: "iso2022_jp_1", 50222: "iso2022_jp", 50225: "iso2022_kr",
    51932: "euc_jp", 51936: "gbk", 51949: "euc_kr", 52936: "hz", 54936: "gb18030",
    65000: "utf_7", 65001: "utf_8",
}


def _resolve_codec(label):
    s = str(label or "utf-8").strip()
    m = re.search(r"\((\d+)\)\s*$", s)
    if m:
        cp = int(m.group(1))
        codec = _CP_TO_CODEC.get(cp)
        if codec:
            try:
                codecs.lookup(codec)
                return codec
            except LookupError:
                pass
        try:
            codecs.lookup(f"cp{cp}")
            return f"cp{cp}"
        except LookupError:
            pass
    try:
        codecs.lookup(s)
        return s
    except LookupError:
        return "utf-8"


@register("Encode text")
def op_encode_text(data, args):
    a = normalize_args("Encode text", args)
    codec = _resolve_codec(a[0])
    return str(data).encode(codec, "replace").decode("latin-1")


@register("Decode text")
def op_decode_text(data, args):
    a = normalize_args("Decode text", args)
    codec = _resolve_codec(a[0])
    return latin1_bytes(data).decode(codec, "replace")


_BRUTE_ENCODINGS = [
    ("UTF-8", "utf-8"),
    ("UTF-16LE", "utf-16-le"),
    ("UTF-16BE", "utf-16-be"),
    ("ISO-8859-1 (Latin-1)", "iso8859_1"),
    ("Windows-1252 (Latin)", "cp1252"),
    ("Windows-1251 (Cyrillic)", "cp1251"),
    ("Windows-1250 (Central European)", "cp1250"),
    ("Windows-1253 (Greek)", "cp1253"),
    ("Windows-1254 (Turkish)", "cp1254"),
    ("Windows-1255 (Hebrew)", "cp1255"),
    ("Windows-1256 (Arabic)", "cp1256"),
    ("KOI8-R", "koi8_r"),
    ("KOI8-U", "koi8_u"),
    ("OEM 437 (US-DOS)", "cp437"),
    ("OEM 850 (Western-DOS)", "cp850"),
    ("OEM 866 (Cyrillic-DOS)", "cp866"),
    ("IBM EBCDIC (037)", "cp037"),
    ("IBM EBCDIC (500)", "cp500"),
    ("Shift-JIS", "shift_jis"),
    ("EUC-JP", "euc_jp"),
    ("GBK / CP936", "gbk"),
    ("GB18030", "gb18030"),
    ("Big5", "big5"),
    ("EUC-KR / CP949", "cp949"),
    ("Mac Roman", "mac_roman"),
    ("UTF-7", "utf_7"),
]


@register("Text Encoding Brute Force")
def op_text_encoding_brute_force(data, args):
    a = normalize_args("Text Encoding Brute Force", args)
    mode = a[0]
    b = latin1_bytes(data)
    s = str(data)
    lines = []
    for label, codec in _BRUTE_ENCODINGS:
        try:
            if mode == "Decode":
                res = b.decode(codec, "replace").replace("\r", "\\r").replace("\n", "\\n")
            else:
                res = s.encode(codec, "replace").hex()
            lines.append(f"{label.ljust(32)} {res}")
        except Exception as exc:
            lines.append(f"{label.ljust(32)} <Error: {exc}>")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 60. Swap endianness
# ---------------------------------------------------------------------------

@register("Swap endianness")
def op_swap_endianness(data, args):
    a = normalize_args("Swap endianness", args)
    fmt = a[0]
    word_len = max(1, int(a[1] or 4))
    pad = bool(a[2])
    if fmt == "Hex":
        out_lines = []
        for line in str(data).splitlines():
            b = hex_to_bytes(line)
            if not b:
                if not line.strip():
                    out_lines.append("")
                continue
            has_space = " " in line.strip()
            swapped = _swap_bytes(b, word_len, pad)
            out_lines.append(" ".join(f"{x:02x}" for x in swapped) if has_space else swapped.hex())
        return "\n".join(out_lines)
    return _swap_bytes(latin1_bytes(data), word_len, pad).decode("latin-1")


def _swap_bytes(b, word_len, pad):
    out = bytearray()
    for i in range(0, len(b), word_len):
        chunk = b[i:i + word_len]
        if len(chunk) < word_len and pad:
            chunk = chunk + b"\x00" * (word_len - len(chunk))
        if len(chunk) == word_len:
            out.extend(reversed(chunk))
        else:
            out.extend(chunk)
    return bytes(out)


# ---------------------------------------------------------------------------
# 61-62. MessagePack
# ---------------------------------------------------------------------------

def _msgpack_pack(obj):
    if obj is None:
        return b"\xc0"
    if obj is False:
        return b"\xc2"
    if obj is True:
        return b"\xc3"
    if isinstance(obj, int):
        if 0 <= obj <= 0x7F:
            return bytes([obj])
        if -32 <= obj < 0:
            return struct.pack("b", obj)
        if 0 <= obj <= 0xFF:
            return b"\xcc" + struct.pack(">B", obj)
        if 0 <= obj <= 0xFFFF:
            return b"\xcd" + struct.pack(">H", obj)
        if 0 <= obj <= 0xFFFFFFFF:
            return b"\xce" + struct.pack(">I", obj)
        if 0 <= obj <= 0xFFFFFFFFFFFFFFFF:
            return b"\xcf" + struct.pack(">Q", obj)
        if -128 <= obj < 0:
            return b"\xd0" + struct.pack(">b", obj)
        if -32768 <= obj < 0:
            return b"\xd1" + struct.pack(">h", obj)
        if -2147483648 <= obj < 0:
            return b"\xd2" + struct.pack(">i", obj)
        return b"\xd3" + struct.pack(">q", obj)
    if isinstance(obj, float):
        return b"\xcb" + struct.pack(">d", obj)
    if isinstance(obj, (bytes, bytearray)):
        n = len(obj)
        if n <= 0xFF:
            return b"\xc4" + struct.pack(">B", n) + bytes(obj)
        if n <= 0xFFFF:
            return b"\xc5" + struct.pack(">H", n) + bytes(obj)
        return b"\xc6" + struct.pack(">I", n) + bytes(obj)
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        n = len(b)
        if n <= 31:
            return bytes([0xA0 | n]) + b
        if n <= 0xFF:
            return b"\xd9" + struct.pack(">B", n) + b
        if n <= 0xFFFF:
            return b"\xda" + struct.pack(">H", n) + b
        return b"\xdb" + struct.pack(">I", n) + b
    if isinstance(obj, list):
        n = len(obj)
        body = b"".join(_msgpack_pack(x) for x in obj)
        if n <= 15:
            return bytes([0x90 | n]) + body
        if n <= 0xFFFF:
            return b"\xdc" + struct.pack(">H", n) + body
        return b"\xdd" + struct.pack(">I", n) + body
    if isinstance(obj, dict):
        n = len(obj)
        body = b"".join(_msgpack_pack(str(k)) + _msgpack_pack(v) for k, v in obj.items())
        if n <= 15:
            return bytes([0x80 | n]) + body
        if n <= 0xFFFF:
            return b"\xde" + struct.pack(">H", n) + body
        return b"\xdf" + struct.pack(">I", n) + body
    return _msgpack_pack(str(obj))


_MSGPACK_RAW = {
    0xC4: ("B", 1, False), 0xC5: (">H", 2, False), 0xC6: (">I", 4, False),
    0xD9: ("B", 1, True), 0xDA: (">H", 2, True), 0xDB: (">I", 4, True),
}
_MSGPACK_SCALARS = {
    0xCA: (">f", 4), 0xCB: (">d", 8), 0xCC: ("B", 1),
    0xCD: (">H", 2), 0xCE: (">I", 4), 0xCF: (">Q", 8),
    0xD0: (">b", 1), 0xD1: (">h", 2), 0xD2: (">i", 4), 0xD3: (">q", 8),
}


def _msgpack_unpack(buf, pos=0):
    b = buf[pos]
    pos += 1
    if b <= 0x7F:
        return b, pos
    if b >= 0xE0:
        return b - 256, pos
    if 0x80 <= b <= 0x8F:
        return _msgpack_read_map(buf, pos, b & 0x0F)
    if 0x90 <= b <= 0x9F:
        return _msgpack_read_arr(buf, pos, b & 0x0F)
    if 0xA0 <= b <= 0xBF:
        ln = b & 0x1F
        return buf[pos:pos + ln].decode("utf-8", "replace"), pos + ln
    if b in (0xC0, 0xC2, 0xC3):
        return {0xC0: None, 0xC2: False, 0xC3: True}[b], pos
    if b in _MSGPACK_RAW:
        fmt, sz, is_str = _MSGPACK_RAW[b]
        ln = struct.unpack_from(fmt, buf, pos)[0]
        pos += sz
        raw = buf[pos:pos + ln]
        return (raw.decode("utf-8", "replace") if is_str else list(raw)), pos + ln
    if b in _MSGPACK_SCALARS:
        fmt, sz = _MSGPACK_SCALARS[b]
        return struct.unpack_from(fmt, buf, pos)[0], pos + sz
    if b in (0xDC, 0xDD):
        sz = 2 if b == 0xDC else 4
        ln = struct.unpack_from(">H" if sz == 2 else ">I", buf, pos)[0]
        return _msgpack_read_arr(buf, pos + sz, ln)
    if b in (0xDE, 0xDF):
        sz = 2 if b == 0xDE else 4
        ln = struct.unpack_from(">H" if sz == 2 else ">I", buf, pos)[0]
        return _msgpack_read_map(buf, pos + sz, ln)
    raise ValueError(f"Unsupported MessagePack byte: 0x{b:02x}")


def _msgpack_read_arr(buf, pos, n):
    arr = []
    for _ in range(n):
        v, pos = _msgpack_unpack(buf, pos)
        arr.append(v)
    return arr, pos


def _msgpack_read_map(buf, pos, n):
    obj = {}
    for _ in range(n):
        k, pos = _msgpack_unpack(buf, pos)
        v, pos = _msgpack_unpack(buf, pos)
        obj[str(k)] = v
    return obj, pos


@register("To MessagePack")
def op_to_msgpack(data, args):
    val = _json_loads_lenient(str(data))
    return _msgpack_pack(val).decode("latin-1")


@register("From MessagePack")
def op_from_msgpack(data, args):
    b = _binary_or_hex_input(data)
    if not b:
        return ""
    val, _ = _msgpack_unpack(b, 0)
    return json.dumps(val)


# ---------------------------------------------------------------------------
# 63-64. Braille (6-dot Unicode Braille Grade 1 / North American ASCII Braille)
# ---------------------------------------------------------------------------

# Standard 64-character North American Braille ASCII (' ' = U+2800 .. '_' = U+283F)
_BRAILLE_ASCII = " A1B'K2L@CIF/MSP\"E3H9O6R^DJG>NTQ,*5<-U8V.%[$+X!&;:4\\0Z7(_?W]#Y)="
_ASCII_TO_BRAILLE_CELL = {ch: chr(0x2800 + idx) for idx, ch in enumerate(_BRAILLE_ASCII)}
_BRAILLE_LETTERS = {
    "a": "⠁", "b": "⠃", "c": "⠉", "d": "⠙", "e": "⠑", "f": "⠋", "g": "⠛", "h": "⠓",
    "i": "⠊", "j": "⠚", "k": "⠅", "l": "⠇", "m": "⠍", "n": "⠝", "o": "⠕", "p": "⠏",
    "q": "⠟", "r": "⠗", "s": "⠎", "t": "⠞", "u": "⠥", "v": "⠧", "w": "⠺", "x": "⠭",
    "y": "⠽", "z": "⠵",
}
_BRAILLE_DIGITS = {
    "1": "⠁", "2": "⠃", "3": "⠉", "4": "⠙", "5": "⠑",
    "6": "⠋", "7": "⠛", "8": "⠓", "9": "⠊", "0": "⠚",
}
_BRAILLE_PUNCT = {
    " ": "⠀", ",": "⠂", ";": "⠆", ":": "⠒", ".": "⠲", "!": "⠖",
    "(": "⠶", ")": "⠶", "?": "⠦", '"': "⠦", "'": "⠄", "-": "⠤", "/": "⠌",
}
_REV_LETTERS = {v: k for k, v in _BRAILLE_LETTERS.items()}
_REV_DIGITS = {v: k for k, v in _BRAILLE_DIGITS.items()}
_REV_PUNCT = {"⠀": " ", "⠂": ",", "⠆": ";", "⠒": ":", "⠲": ".", "⠖": "!", "⠦": "?", "⠄": "'", "⠤": "-", "⠌": "/"}


@register("To Braille")
def op_to_braille(data, args):
    out = []
    in_num = False
    for ch in str(data):
        if ch.isdigit():
            if not in_num:
                out.append("⠼")
                in_num = True
            out.append(_BRAILLE_DIGITS[ch])
        else:
            in_num = False
            if ch.isupper() and ch.lower() in _BRAILLE_LETTERS:
                out.append("⠠" + _BRAILLE_LETTERS[ch.lower()])
            elif ch.lower() in _BRAILLE_LETTERS:
                out.append(_BRAILLE_LETTERS[ch.lower()])
            elif ch in _BRAILLE_PUNCT:
                out.append(_BRAILLE_PUNCT[ch])
            elif ch in _ASCII_TO_BRAILLE_CELL:
                out.append(_ASCII_TO_BRAILLE_CELL[ch])
            else:
                out.append(ch)
    return "".join(out)


@register("From Braille")
def op_from_braille(data, args):
    s = str(data)
    out = []
    cap = False
    num = False
    for ch in s:
        if ch == "⠠":
            cap = True
            continue
        if ch == "⠼":
            num = True
            continue
        if ch == "⠀" or ch.isspace():
            num = False
            cap = False
            out.append(" " if ch == "⠀" else ch)
            continue
        if num and ch in _REV_DIGITS:
            out.append(_REV_DIGITS[ch])
            continue
        num = False
        if ch in _REV_LETTERS:
            c = _REV_LETTERS[ch]
            out.append(c.upper() if cap else c)
            cap = False
        elif ch in _REV_PUNCT:
            out.append(_REV_PUNCT[ch])
            cap = False
        elif 0x2800 <= ord(ch) <= 0x283F:
            out.append(_BRAILLE_ASCII[ord(ch) - 0x2800].lower())
            cap = False
        else:
            out.append(ch)
            cap = False
    return "".join(out)


# ---------------------------------------------------------------------------
# 65. Parse TLV
# ---------------------------------------------------------------------------

@register("Parse TLV")
def op_parse_tlv(data, args):
    a = normalize_args("Parse TLV", args)
    key_sz = max(0, int(a[0] if a[0] is not None else 1))
    len_sz = max(1, int(a[1] or 1))
    use_ber = bool(a[2])
    b = _binary_or_hex_input(data)
    items = []
    pos = 0
    n = len(b)
    while pos < n:
        if use_ber:
            t0 = b[pos]
            pos += 1
            key = t0
            if (t0 & 0x1F) == 0x1F:
                while pos < n:
                    bn = b[pos]
                    pos += 1
                    key = (key << 8) | bn
                    if not (bn & 0x80):
                        break
            if pos >= n:
                break
            l0 = b[pos]
            pos += 1
            if l0 & 0x80:
                nl = l0 & 0x7F
                length = int.from_bytes(b[pos:pos + nl], "big")
                pos += nl
            else:
                length = l0
        else:
            if pos + key_sz + len_sz > n:
                break
            key = int.from_bytes(b[pos:pos + key_sz], "big") if key_sz > 0 else None
            pos += key_sz
            length = int.from_bytes(b[pos:pos + len_sz], "big")
            pos += len_sz
        val = b[pos:pos + length]
        pos += length
        entry = {"length": length, "value": list(val), "hex": val.hex()}
        if key is not None:
            entry = {"key": key, **entry}
        items.append(entry)
    return json.dumps(items, indent=2)


# ---------------------------------------------------------------------------
# 66-67. CSV <-> JSON
# ---------------------------------------------------------------------------

@register("CSV to JSON")
def op_csv_to_json(data, args):
    a = normalize_args("CSV to JSON", args)
    cell_d = (unescape_c(a[0]) or ",")[0]
    row_d = unescape_c(a[1]) or "\n"
    fmt = a[2]
    s = str(data)
    if not s.strip():
        return "[]"
    if row_d not in ("\n", "\r\n") and row_d in s:
        s = "\n".join(s.split(row_d))
    reader = csv.reader(io.StringIO(s), delimiter=cell_d)
    rows = [r for r in reader if r]
    if not rows:
        return "[]"
    if fmt == "Array of arrays":
        return json.dumps(rows, indent=2)
    headers = rows[0]
    objs = []
    for r in rows[1:]:
        obj = {}
        for idx, h in enumerate(headers):
            obj[h] = r[idx] if idx < len(r) else ""
        objs.append(obj)
    return json.dumps(objs, indent=2)


@register("JSON to CSV")
def op_json_to_csv(data, args):
    a = normalize_args("JSON to CSV", args)
    cell_d = (unescape_c(a[0]) or ",")[0]
    row_d = unescape_c(a[1]) or "\r\n"
    s = str(data).strip()
    if not s:
        return ""
    parsed = json.loads(s)
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not parsed:
        return ""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=cell_d, lineterminator=row_d)
    if isinstance(parsed[0], dict):
        headers = []
        for item in parsed:
            if isinstance(item, dict):
                for k in item.keys():
                    if k not in headers:
                        headers.append(k)
        writer.writerow(headers)
        for item in parsed:
            writer.writerow([item.get(h, "") if isinstance(item, dict) else "" for h in headers])
    else:
        for row in parsed:
            writer.writerow(row if isinstance(row, (list, tuple)) else [row])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 68. Avro to JSON (Apache Avro Object Container File parser)
# ---------------------------------------------------------------------------

def _avro_read_varlong(buf, pos):
    shift = 0
    val = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return (val >> 1) ^ -(val & 1), pos


def _avro_read_bytes(buf, pos):
    ln, pos = _avro_read_varlong(buf, pos)
    return buf[pos:pos + ln], pos + ln


def _avro_read_datum(buf, pos, schema, named):
    if isinstance(schema, str):
        t = schema
        if t in named:
            return _avro_read_datum(buf, pos, named[t], named)
        if t == "null":
            return None, pos
        if t == "boolean":
            return bool(buf[pos]), pos + 1
        if t in ("int", "long"):
            return _avro_read_varlong(buf, pos)
        if t == "float":
            return struct.unpack_from("<f", buf, pos)[0], pos + 4
        if t == "double":
            return struct.unpack_from("<d", buf, pos)[0], pos + 8
        if t == "bytes":
            raw, pos = _avro_read_bytes(buf, pos)
            return raw.decode("latin-1"), pos
        if t == "string":
            raw, pos = _avro_read_bytes(buf, pos)
            return raw.decode("utf-8", "replace"), pos
    if isinstance(schema, list):
        idx, pos = _avro_read_varlong(buf, pos)
        return _avro_read_datum(buf, pos, schema[idx], named)
    if isinstance(schema, dict):
        t = schema.get("type")
        name = schema.get("name")
        ns = schema.get("namespace")
        full = f"{ns}.{name}" if ns and name and "." not in name else name
        if t == "record":
            if full:
                named[full] = schema
                named[name] = schema
            rec = {}
            for fld in schema.get("fields", []):
                val, pos = _avro_read_datum(buf, pos, fld["type"], named)
                rec[fld["name"]] = val
            return rec, pos
        if t == "enum":
            if full:
                named[full] = schema
                named[name] = schema
            idx, pos = _avro_read_varlong(buf, pos)
            syms = schema.get("symbols", [])
            return syms[idx] if 0 <= idx < len(syms) else idx, pos
        if t == "array":
            items = []
            while True:
                cnt, pos = _avro_read_varlong(buf, pos)
                if cnt == 0:
                    break
                if cnt < 0:
                    cnt = -cnt
                    _, pos = _avro_read_varlong(buf, pos)
                for _ in range(cnt):
                    v, pos = _avro_read_datum(buf, pos, schema["items"], named)
                    items.append(v)
            return items, pos
        if t == "map":
            mp = {}
            while True:
                cnt, pos = _avro_read_varlong(buf, pos)
                if cnt == 0:
                    break
                if cnt < 0:
                    cnt = -cnt
                    _, pos = _avro_read_varlong(buf, pos)
                for _ in range(cnt):
                    kb, pos = _avro_read_bytes(buf, pos)
                    v, pos = _avro_read_datum(buf, pos, schema["values"], named)
                    mp[kb.decode("utf-8", "replace")] = v
            return mp, pos
        if t == "fixed":
            if full:
                named[full] = schema
                named[name] = schema
            sz = int(schema["size"])
            return buf[pos:pos + sz].hex(), pos + sz
        if isinstance(t, (str, list, dict)):
            return _avro_read_datum(buf, pos, t, named)
    raise ValueError(f"Unsupported Avro schema: {schema!r}")


@register("Avro to JSON")
def op_avro_to_json(data, args):
    a = normalize_args("Avro to JSON", args)
    force_valid = bool(a[0])
    b = _binary_or_hex_input(data, b"Obj\x01")
    if not b:
        return "[]" if force_valid else ""
    if not b.startswith(b"Obj\x01"):
        # Fallback if JSON text was supplied
        try:
            return json.dumps(json.loads(str(data)), indent=2)
        except Exception:
            raise ValueError("Invalid Avro header (expected 'Obj\\x01')")
    pos = 4
    meta = {}
    while True:
        cnt, pos = _avro_read_varlong(b, pos)
        if cnt == 0:
            break
        if cnt < 0:
            cnt = -cnt
            _, pos = _avro_read_varlong(b, pos)
        for _ in range(cnt):
            kb, pos = _avro_read_bytes(b, pos)
            vb, pos = _avro_read_bytes(b, pos)
            meta[kb.decode("utf-8", "replace")] = vb
    schema = json.loads(meta.get("avro.schema", b'"bytes"').decode("utf-8"))
    codec = meta.get("avro.codec", b"null").decode("utf-8", "replace")
    pos += 16  # 16-byte sync marker
    records = []
    named = {}
    while pos < len(b):
        obj_cnt, pos = _avro_read_varlong(b, pos)
        blk_len, pos = _avro_read_varlong(b, pos)
        blk = b[pos:pos + blk_len]
        pos += blk_len + 16  # skip block + sync marker
        if codec == "deflate":
            blk = zlib.decompress(blk, -15)
        bpos = 0
        for _ in range(obj_cnt):
            rec, bpos = _avro_read_datum(blk, bpos, schema, named)
            records.append(rec)
    if force_valid:
        return json.dumps(records, indent=2)
    return "\n".join(json.dumps(r) for r in records)


# ---------------------------------------------------------------------------
# 69-70. CBOR Encode / Decode (RFC 8949)
# ---------------------------------------------------------------------------

def _cbor_head(major, val):
    mt = major << 5
    if val < 24:
        return bytes([mt | val])
    if val <= 0xFF:
        return bytes([mt | 24, val])
    if val <= 0xFFFF:
        return bytes([mt | 25]) + struct.pack(">H", val)
    if val <= 0xFFFFFFFF:
        return bytes([mt | 26]) + struct.pack(">I", val)
    return bytes([mt | 27]) + struct.pack(">Q", val)


def _cbor_encode(obj):
    if obj is None:
        return b"\xf6"
    if obj is False:
        return b"\xf4"
    if obj is True:
        return b"\xf5"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, float):
        return b"\xfb" + struct.pack(">d", obj)
    if isinstance(obj, (bytes, bytearray)):
        return _cbor_head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return _cbor_head(3, len(b)) + b
    if isinstance(obj, list):
        return _cbor_head(4, len(obj)) + b"".join(_cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        return _cbor_head(5, len(obj)) + b"".join(
            _cbor_encode(str(k)) + _cbor_encode(v) for k, v in obj.items()
        )
    return _cbor_encode(str(obj))


def _cbor_read_arg(buf, pos, info):
    if info < 24:
        return info, pos
    if info == 24:
        return buf[pos], pos + 1
    if info == 25:
        return struct.unpack_from(">H", buf, pos)[0], pos + 2
    if info == 26:
        return struct.unpack_from(">I", buf, pos)[0], pos + 4
    if info == 27:
        return struct.unpack_from(">Q", buf, pos)[0], pos + 8
    if info == 31:
        return None, pos
    raise ValueError(f"Unsupported CBOR additional info: {info}")


def _cbor_read_indef(buf, pos):
    items = []
    while buf[pos] != 0xFF:
        val, pos = _cbor_decode(buf, pos)
        items.append(val)
    return items, pos + 1


def _cbor_decode(buf, pos=0):
    ib = buf[pos]
    pos += 1
    major = ib >> 5
    info = ib & 0x1F
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info in (22, 23):
            return None, pos
        if info == 25:
            return struct.unpack_from(">e", buf, pos)[0], pos + 2
        if info == 26:
            return struct.unpack_from(">f", buf, pos)[0], pos + 4
        if info == 27:
            return struct.unpack_from(">d", buf, pos)[0], pos + 8
        return _cbor_read_arg(buf, pos, info)
    arg, pos = _cbor_read_arg(buf, pos, info)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major == 2:
        if arg is None:
            parts, pos = _cbor_read_indef(buf, pos)
            return [x for part in parts for x in part], pos
        return list(buf[pos:pos + arg]), pos + arg
    if major == 3:
        if arg is None:
            parts, pos = _cbor_read_indef(buf, pos)
            return "".join(parts), pos
        return buf[pos:pos + arg].decode("utf-8", "replace"), pos + arg
    if major == 4:
        if arg is None:
            return _cbor_read_indef(buf, pos)
        arr = []
        for _ in range(arg):
            v, pos = _cbor_decode(buf, pos)
            arr.append(v)
        return arr, pos
    if major == 5:
        mp = {}
        if arg is None:
            while buf[pos] != 0xFF:
                k, pos = _cbor_decode(buf, pos)
                v, pos = _cbor_decode(buf, pos)
                mp[str(k)] = v
            return mp, pos + 1
        for _ in range(arg):
            k, pos = _cbor_decode(buf, pos)
            v, pos = _cbor_decode(buf, pos)
            mp[str(k)] = v
        return mp, pos
    if major == 6:
        return _cbor_decode(buf, pos)
    raise ValueError(f"Unsupported CBOR major type: {major}")


@register("CBOR Encode")
def op_cbor_encode(data, args):
    val = _json_loads_lenient(str(data))
    return _cbor_encode(val).decode("latin-1")


@register("CBOR Decode")
def op_cbor_decode(data, args):
    b = _binary_or_hex_input(data)
    if not b:
        return ""
    val, _ = _cbor_decode(b, 0)
    return json.dumps(val)


# ---------------------------------------------------------------------------
# 71-72. YAML <-> JSON (Pure-Python YAML Parser & Emitter)
# ---------------------------------------------------------------------------

def _yaml_strip_comment(line):
    in_q = None
    i = 0
    while i < len(line):
        c = line[i]
        if in_q:
            if c == "\\" and in_q == '"' and i + 1 < len(line):
                i += 2
                continue
            if c == in_q:
                in_q = None
        else:
            if c in ("'", '"'):
                in_q = c
            elif c == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _yaml_split_flow(inner):
    items = []
    depth = 0
    in_q = None
    cur = []
    i = 0
    while i < len(inner):
        c = inner[i]
        if in_q:
            cur.append(c)
            if c == "\\" and in_q == '"' and i + 1 < len(inner):
                cur.append(inner[i + 1])
                i += 2
                continue
            if c == in_q:
                in_q = None
        else:
            if c in ("'", '"'):
                in_q = c
                cur.append(c)
            elif c in "[{":
                depth += 1
                cur.append(c)
            elif c in "]}":
                depth -= 1
                cur.append(c)
            elif c == "," and depth == 0:
                items.append("".join(cur).strip())
                cur = []
            else:
                cur.append(c)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _yaml_find_colon(s):
    in_q = None
    depth = 0
    for i, c in enumerate(s):
        if in_q:
            if c == in_q and (i == 0 or s[i - 1] != "\\"):
                in_q = None
        else:
            if c in ("'", '"'):
                in_q = c
            elif c in "[{":
                depth += 1
            elif c in "]}":
                depth -= 1
            elif c == ":" and depth == 0 and (i + 1 == len(s) or s[i + 1].isspace()):
                return i
    return -1


def _yaml_parse_scalar(val):
    s = val.strip()
    if s == "" or s.lower() in ("null", "~"):
        return None
    if s.lower() in ("true", "yes", "on"):
        return True
    if s.lower() in ("false", "no", "off"):
        return False
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return json.loads(s)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if s.startswith("[") and s.endswith("]"):
        return [_yaml_parse_scalar(x) for x in _yaml_split_flow(s[1:-1])]
    if s.startswith("{") and s.endswith("}"):
        obj = {}
        for part in _yaml_split_flow(s[1:-1]):
            ci = _yaml_find_colon(part)
            if ci != -1:
                k = _yaml_parse_scalar(part[:ci])
                v = _yaml_parse_scalar(part[ci + 1:])
                obj[str(k)] = v
        return obj
    if re.fullmatch(r"-?(?:0|[1-9]\d*)", s):
        return int(s, 10)
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return int(s, 16)
    if re.fullmatch(r"-?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|-?\d+[eE][+-]?\d+", s):
        return float(s)
    return s


def _yaml_parse_lines(lines, idx, min_indent):
    if idx >= len(lines):
        return None, idx
    ind0, text0 = lines[idx]
    if ind0 < min_indent:
        return None, idx
    if text0 == "-" or text0.startswith("- "):
        arr = []
        while idx < len(lines):
            ind, text = lines[idx]
            if ind != ind0 or not (text == "-" or text.startswith("- ")):
                break
            rest = text[1:].lstrip()
            idx += 1
            if not rest:
                val, idx = _yaml_parse_lines(lines, idx, ind0 + 1)
                arr.append(val)
            elif rest in ("|", ">"):
                val, idx = _yaml_read_block_str(lines, idx, ind0 + 1, rest == ">")
                arr.append(val)
            else:
                ci = _yaml_find_colon(rest)
                if ci != -1:
                    synthetic_indent = ind + 2
                    k = str(_yaml_parse_scalar(rest[:ci]))
                    after = rest[ci + 1:].strip()
                    item_dict = {}
                    if after in ("|", ">"):
                        item_dict[k], idx = _yaml_read_block_str(lines, idx, synthetic_indent + 1, after == ">")
                    elif after:
                        item_dict[k] = _yaml_parse_scalar(after)
                    else:
                        item_dict[k], idx = _yaml_parse_lines(lines, idx, synthetic_indent + 1)
                    if idx < len(lines) and lines[idx][0] >= synthetic_indent and not lines[idx][1].startswith("- "):
                        more, idx = _yaml_parse_lines(lines, idx, synthetic_indent)
                        if isinstance(more, dict):
                            item_dict.update(more)
                    arr.append(item_dict)
                else:
                    arr.append(_yaml_parse_scalar(rest))
        return arr, idx

    ci0 = _yaml_find_colon(text0)
    if ci0 != -1:
        obj = {}
        while idx < len(lines):
            ind, text = lines[idx]
            if ind != ind0 or text == "-" or text.startswith("- "):
                break
            ci = _yaml_find_colon(text)
            if ci == -1:
                break
            k = str(_yaml_parse_scalar(text[:ci]))
            after = text[ci + 1:].strip()
            idx += 1
            if after in ("|", ">"):
                obj[k], idx = _yaml_read_block_str(lines, idx, ind0 + 1, after == ">")
            elif after:
                obj[k] = _yaml_parse_scalar(after)
            else:
                val, idx = _yaml_parse_lines(lines, idx, ind0 + 1)
                obj[k] = val
        return obj, idx

    idx += 1
    return _yaml_parse_scalar(text0), idx


def _yaml_read_block_str(lines, idx, min_indent, folded):
    block = []
    base = None
    while idx < len(lines):
        ind, text = lines[idx]
        if ind < min_indent:
            break
        if base is None:
            base = ind
        pad = " " * max(0, ind - base)
        block.append(pad + text)
        idx += 1
    sep = " " if folded else "\n"
    return sep.join(block) + ("\n" if block and not folded else ""), idx


def _yaml_load(text):
    prepped = []
    for raw in str(text).splitlines():
        if raw.strip() in ("---", "..."):
            continue
        cleaned = _yaml_strip_comment(raw)
        if not cleaned.strip():
            continue
        ind = len(cleaned) - len(cleaned.lstrip(" "))
        prepped.append((ind, cleaned.lstrip(" ")))
    if not prepped:
        return None
    val, _ = _yaml_parse_lines(prepped, 0, 0)
    return val


def _yaml_format_scalar(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if (
        not s
        or s != s.strip()
        or any(ch in s for ch in ":#{}[]&*!|>'\"%@`,\n\r")
        or s.lower() in ("null", "true", "false", "yes", "no", "on", "off", "~")
        or re.fullmatch(r"-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s)
    ):
        return json.dumps(s, ensure_ascii=False)
    return s


def _yaml_dump(val, indent=0):
    pad = "  " * indent
    if isinstance(val, dict):
        if not val:
            return "{}"
        lines = []
        for k, v in val.items():
            ks = _yaml_format_scalar(str(k))
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{ks}:\n{_yaml_dump(v, indent + 1)}")
            else:
                vs = "{}" if isinstance(v, dict) else ("[]" if isinstance(v, list) else _yaml_format_scalar(v))
                lines.append(f"{pad}{ks}: {vs}")
        return "\n".join(lines)
    if isinstance(val, list):
        if not val:
            return "[]"
        lines = []
        for item in val:
            if isinstance(item, dict) and item:
                sub = _yaml_dump(item, indent + 1).splitlines()
                lines.append(f"{pad}- {sub[0].lstrip()}")
                lines.extend(sub[1:])
            elif isinstance(item, list) and item:
                lines.append(f"{pad}-\n{_yaml_dump(item, indent + 1)}")
            else:
                vs = "{}" if isinstance(item, dict) else ("[]" if isinstance(item, list) else _yaml_format_scalar(item))
                lines.append(f"{pad}- {vs}")
        return "\n".join(lines)
    return f"{pad}{_yaml_format_scalar(val)}"


@register("YAML to JSON")
def op_yaml_to_json(data, args):
    if not str(data).strip():
        return ""
    return json.dumps(_yaml_load(data), indent=2, ensure_ascii=False)


@register("JSON to YAML")
def op_json_to_yaml(data, args):
    s = str(data).strip()
    if not s:
        return ""
    return _yaml_dump(json.loads(s)) + "\n"


# ---------------------------------------------------------------------------
# 73. Caret/M-decode
# ---------------------------------------------------------------------------

@register("Caret/M-decode")
def op_caret_m_decode(data, args):
    s = str(data)
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        meta = 0
        if s[i:i + 2] == "M-" and i + 2 < n:
            meta = 0x80
            i += 2
        if s[i] == "^" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "?":
                out.append(meta | 0x7F)
                i += 2
                continue
            if "@" <= nxt <= "_":
                code = ord(nxt) - 64
                if meta == 0 and nxt == "M":
                    out.append(0x0A)
                else:
                    out.append(meta | code)
                i += 2
                continue
        if meta:
            out.append(meta | (ord(s[i]) & 0x7F))
            i += 1
        else:
            out.extend(s[i].encode("utf-8"))
            i += 1
    return bytes_to_str(bytes(out))


# ---------------------------------------------------------------------------
# 74-75. Rison Encode / Decode
# ---------------------------------------------------------------------------

_RISON_ID_RE = re.compile(r"^[a-zA-Z_\-\./~][a-zA-Z0-9_\-\./~]*$")


def _rison_encode_str(s):
    if s and _RISON_ID_RE.match(s) and s not in ("true", "false", "null"):
        return s
    escaped = s.replace("!", "!!").replace("'", "!'")
    return f"'{escaped}'"


def _rison_encode_val(v):
    if v is None:
        return "!n"
    if v is True:
        return "!t"
    if v is False:
        return "!f"
    if isinstance(v, (int, float)):
        s = repr(v) if isinstance(v, float) else str(v)
        return s.lower().replace("+", "")
    if isinstance(v, str):
        return _rison_encode_str(v)
    if isinstance(v, list):
        return "!(" + ",".join(_rison_encode_val(x) for x in v) + ")"
    if isinstance(v, dict):
        parts = [f"{_rison_encode_str(str(k))}:{_rison_encode_val(v[k])}" for k in sorted(v.keys())]
        return "(" + ",".join(parts) + ")"
    return _rison_encode_str(str(v))


class _RisonParser:
    def __init__(self, s):
        self.s = s
        self.i = 0
        self.n = len(s)

    def skip_ws(self):
        while self.i < self.n and self.s[self.i].isspace():
            self.i += 1

    def parse(self):
        self.skip_ws()
        if self.i >= self.n:
            return None
        c = self.s[self.i]
        if c == "(":
            self.i += 1
            return self.parse_obj(")")
        if c == "!":
            self.i += 1
            t = self.s[self.i]
            self.i += 1
            if t == "t":
                return True
            if t == "f":
                return False
            if t == "n":
                return None
            if t == "(":
                return self.parse_arr(")")
            raise ValueError(f"Invalid Rison !{t}")
        if c == "'":
            self.i += 1
            out = []
            while self.i < self.n:
                ch = self.s[self.i]
                self.i += 1
                if ch == "'":
                    return "".join(out)
                if ch == "!":
                    out.append(self.s[self.i])
                    self.i += 1
                else:
                    out.append(ch)
            raise ValueError("Unterminated Rison string")
        if c == "-" or c.isdigit():
            m = re.match(r"-?\d+(?:\.\d+)?(?:e-?\d+)?", self.s[self.i:])
            if m:
                tok = m.group(0)
                self.i += len(tok)
                return float(tok) if ("." in tok or "e" in tok) else int(tok)
        m = re.match(r"[^,:\(\)'!\s]+", self.s[self.i:])
        if not m:
            raise ValueError(f"Unexpected Rison char at {self.i}: {c!r}")
        tok = m.group(0)
        self.i += len(tok)
        return tok

    def parse_obj(self, end_ch):
        obj = {}
        while True:
            self.skip_ws()
            if self.i >= self.n:
                if end_ch is None:
                    return obj
                raise ValueError("Unterminated Rison object")
            if end_ch and self.s[self.i] == end_ch:
                self.i += 1
                return obj
            if obj:
                if self.s[self.i] == ",":
                    self.i += 1
            k = self.parse()
            self.skip_ws()
            if self.i >= self.n or self.s[self.i] != ":":
                raise ValueError("Expected ':' in Rison object")
            self.i += 1
            v = self.parse()
            obj[str(k)] = v

    def parse_arr(self, end_ch):
        arr = []
        while True:
            self.skip_ws()
            if self.i >= self.n:
                if end_ch is None:
                    return arr
                raise ValueError("Unterminated Rison array")
            if end_ch and self.s[self.i] == end_ch:
                self.i += 1
                return arr
            if arr and self.s[self.i] == ",":
                self.i += 1
            arr.append(self.parse())


@register("Rison Encode")
def op_rison_encode(data, args):
    a = normalize_args("Rison Encode", args)
    opt = a[0]
    s = str(data).strip()
    if not s:
        return ""
    val = _json_loads_lenient(s)
    res = _rison_encode_val(val)
    if opt == "Encode Object":
        if not isinstance(val, dict):
            raise ValueError("Encode Object requires a JSON object")
        return res[1:-1]
    if opt == "Encode Array":
        if not isinstance(val, list):
            raise ValueError("Encode Array requires a JSON array")
        return res[2:-1]
    if opt == "Encode URI":
        return urllib.parse.quote(res, safe="-_.!~*'(),:@$/")
    return res


@register("Rison Decode")
def op_rison_decode(data, args):
    a = normalize_args("Rison Decode", args)
    opt = a[0]
    s = urllib.parse.unquote(str(data).strip())
    if not s:
        return ""
    p = _RisonParser(s)
    if opt == "Decode Object":
        val = p.parse_obj(None)
    elif opt == "Decode Array":
        val = p.parse_arr(None)
    else:
        val = p.parse()
    return json.dumps(val)


# ---------------------------------------------------------------------------
# 76-77. Modhex
# ---------------------------------------------------------------------------

_MODHEX_TRANS_TO = str.maketrans("0123456789abcdef", "cbdefghijklnrtuv")
_MODHEX_TRANS_FROM = str.maketrans("cbdefghijklnrtuv", "0123456789abcdef")


@register("To Modhex")
def op_to_modhex(data, args):
    a = normalize_args("To Modhex", args)
    delim_name = a[0]
    bpl = int(a[1] or 0)
    b = to_bytes(data)
    items = (f"{x:02x}".translate(_MODHEX_TRANS_TO) for x in b)
    return _format_delimited_hex(items, delim_name, bpl)


@register("From Modhex")
def op_from_modhex(data, args):
    s = str(data).lower()
    cleaned = "".join(c for c in s if c in "cbdefghijklnrtuv")
    if not cleaned:
        return ""
    hx = cleaned.translate(_MODHEX_TRANS_FROM)
    if len(hx) % 2 == 1:
        hx = "0" + hx
    return bytes_to_str(bytes.fromhex(hx))


# ---------------------------------------------------------------------------
# 78. MIME Decoding
# ---------------------------------------------------------------------------

def _decode_mime_header(val):
    if not val:
        return ""
    parts = email.header.decode_header(str(val))
    out = []
    for chunk, enc in parts:
        if isinstance(chunk, bytes):
            out.append(chunk.decode(enc or "utf-8", "replace"))
        else:
            out.append(str(chunk))
    return "".join(out)


@register("MIME Decoding")
def op_mime_decoding(data, args):
    b = to_bytes(data)
    if not b.strip():
        return ""
    msg = email.message_from_bytes(b)
    lines = []
    for k, v in msg.items():
        lines.append(f"{k}: {_decode_mime_header(v)}")
    if lines:
        lines.append("")
    if msg.is_multipart():
        for idx, part in enumerate(msg.walk()):
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            fname = _decode_mime_header(part.get_filename() or "")
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            hdr = f"--- Part {idx} ({ctype}" + (f", filename={fname!r}" if fname else "") + ") ---"
            lines.append(hdr)
            if ctype.startswith("text/"):
                lines.append(payload.decode(charset, "replace"))
            else:
                lines.append(base64.b64encode(payload).decode("ascii"))
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            lines.append(payload.decode(charset, "replace"))
        else:
            lines.append(str(msg.get_payload()))
    return "\n".join(lines).strip()


# ---------------------------------------------------------------------------
# 79-80. COBS (Consistent Overhead Byte Stuffing)
# ---------------------------------------------------------------------------

@register("To COBS")
def op_to_cobs(data, args):
    b = latin1_bytes(data)
    if not b:
        return ""
    out = bytearray()
    buf = bytearray()
    for byte in b:
        if byte == 0:
            out.append(len(buf) + 1)
            out.extend(buf)
            buf.clear()
        else:
            buf.append(byte)
            if len(buf) == 254:
                out.append(0xFF)
                out.extend(buf)
                buf.clear()
    out.append(len(buf) + 1)
    out.extend(buf)
    return bytes(out).decode("latin-1")


@register("From COBS")
def op_from_cobs(data, args):
    b = _binary_or_hex_input(data)
    if not b:
        return ""
    out = bytearray()
    i = 0
    n = len(b)
    while i < n:
        code = b[i]
        if code == 0:
            break
        i += 1
        end = i + code - 1
        if end > n:
            raise ValueError("Truncated COBS frame")
        out.extend(b[i:end])
        i = end
        if code < 0xFF and i < n and b[i] != 0:
            out.append(0)
    return bytes_to_str(bytes(out))
