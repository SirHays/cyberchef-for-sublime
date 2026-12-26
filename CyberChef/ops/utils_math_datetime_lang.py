"""Arithmetic / Logic (26), Language (4), Utils (50), and Date / Time (9) operations for CyberChef Sublime plugin."""
import calendar
import collections
import colorsys
import datetime
import difflib
import html
import itertools
import json
import math
import random
import re
import statistics
import time
import unicodedata

from .core import (
    bytes_to_str,
    decode_toggle,
    hex_to_bytes,
    latin1_bytes,
    normalize_args,
    register,
    resolve_delim,
    to_bool as _to_bool,
    to_bytes,
    to_float as _to_float,
    to_int as _to_int,
    unescape_c,
)


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------


def _fmt_num(x):
    if isinstance(x, int):
        return str(x)
    if isinstance(x, float):
        if math.isnan(x) or math.isinf(x):
            return str(x)
        if x.is_integer() and abs(x) < 1e16:
            return str(int(x))
        s = f"{x:.12g}"
        return s
    return str(x)


def _extract_delim(arg, default="\n"):
    if isinstance(arg, dict):
        return unescape_c(str(arg.get("value", arg.get("string", default))))
    return resolve_delim(arg, default)


def _parse_num_list(data, delim):
    if not data or not str(data).strip():
        return []
    sep = _extract_delim(delim, "\n")
    tokens = str(data).split(sep) if sep else list(str(data))
    nums = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        try:
            if re.fullmatch(r"[+-]?0x[0-9a-fA-F]+", t):
                nums.append(int(t, 16))
            elif re.fullmatch(r"[+-]?\d+", t):
                nums.append(int(t))
            else:
                nums.append(float(t))
        except ValueError:
            for m in re.findall(r"[+-]?(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)", t):
                if "0x" in m.lower():
                    nums.append(int(m, 16))
                elif "." in m or "e" in m.lower():
                    nums.append(float(m))
                else:
                    nums.append(int(m))
    return nums


def _egcd(a, b):
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


# ===========================================================================
# 1. ARITHMETIC / LOGIC (26 operations)
# ===========================================================================

def _bytewise_key_op(op_name, data, args, fn):
    a = normalize_args(op_name, args)
    key = decode_toggle(a[0], "Hex")
    if not key:
        return data
    b = latin1_bytes(data)
    kl = len(key)
    return bytes(fn(b[i], key[i % kl]) & 0xFF for i in range(len(b))).decode("latin-1")


@register("ADD")
def op_add(data: str, args: list) -> str:
    return _bytewise_key_op("ADD", data, args, lambda x, k: x + k)


@register("SUB")
def op_sub(data: str, args: list) -> str:
    return _bytewise_key_op("SUB", data, args, lambda x, k: x - k)


@register("AND")
def op_and(data: str, args: list) -> str:
    return _bytewise_key_op("AND", data, args, lambda x, k: x & k)


@register("OR")
def op_or(data: str, args: list) -> str:
    return _bytewise_key_op("OR", data, args, lambda x, k: x | k)


@register("NOT")
def op_not(data: str, args: list) -> str:
    b = latin1_bytes(data)
    return bytes((~x) & 0xFF for x in b).decode("latin-1")


@register("Bit shift left")
def op_bit_shift_left(data: str, args: list) -> str:
    a = normalize_args("Bit shift left", args)
    amt = max(0, _to_int(a[0], 1))
    b = latin1_bytes(data)
    if amt >= 8:
        return (b"\x00" * len(b)).decode("latin-1")
    return bytes((x << amt) & 0xFF for x in b).decode("latin-1")


@register("Bit shift right")
def op_bit_shift_right(data: str, args: list) -> str:
    a = normalize_args("Bit shift right", args)
    amt = max(0, _to_int(a[0], 1))
    stype = str(a[1] or "Logical shift")
    b = latin1_bytes(data)
    arith = "arithmetic" in stype.lower()
    out = bytearray(len(b))
    for i, x in enumerate(b):
        if amt >= 8:
            out[i] = 0xFF if (arith and (x & 0x80)) else 0
        elif arith and (x & 0x80):
            mask = (0xFF << (8 - amt)) & 0xFF
            out[i] = ((x >> amt) | mask) & 0xFF
        else:
            out[i] = (x >> amt) & 0xFF
    return bytes(out).decode("latin-1")


@register("Rotate left")
def op_rotate_left(data: str, args: list) -> str:
    a = normalize_args("Rotate left", args)
    amt = _to_int(a[0], 1)
    carry = _to_bool(a[1], False)
    b = latin1_bytes(data)
    if not b:
        return ""
    if not carry:
        r = amt % 8
        if r == 0:
            return b.decode("latin-1")
        return bytes(((x << r) | (x >> (8 - r))) & 0xFF for x in b).decode("latin-1")
    total_bits = len(b) * 8
    r = amt % total_bits
    if r == 0:
        return b.decode("latin-1")
    val = int.from_bytes(b, "big")
    mask = (1 << total_bits) - 1
    rot = ((val << r) | (val >> (total_bits - r))) & mask
    return rot.to_bytes(len(b), "big").decode("latin-1")


@register("Rotate right")
def op_rotate_right(data: str, args: list) -> str:
    a = normalize_args("Rotate right", args)
    amt = _to_int(a[0], 1)
    carry = _to_bool(a[1], False)
    return op_rotate_left(data, [-amt, carry])


def _split_sets(data, sample_delim, item_delim):
    sd = unescape_c(sample_delim) if sample_delim is not None else "\n\n"
    id_ = unescape_c(item_delim) if item_delim is not None else ","
    if not str(data):
        return [], id_
    raw_samples = str(data).split(sd) if sd else [str(data)]
    sets = []
    for s in raw_samples:
        items = s.split(id_) if id_ else list(s)
        sets.append([it for it in items if it != ""])
    return sets, id_


@register("Set Union")
def op_set_union(data: str, args: list) -> str:
    a = normalize_args("Set Union", args)
    sets, id_ = _split_sets(data, a[0], a[1])
    seen = set()
    out = []
    for s in sets:
        for item in s:
            if item not in seen:
                seen.add(item)
                out.append(item)
    return id_.join(out)


@register("Set Intersection")
def op_set_intersection(data: str, args: list) -> str:
    a = normalize_args("Set Intersection", args)
    sets, id_ = _split_sets(data, a[0], a[1])
    if len(sets) < 2:
        return id_.join(dict.fromkeys(sets[0])) if sets else ""
    other_sets = [set(s) for s in sets[1:]]
    seen = set()
    out = []
    for item in sets[0]:
        if item not in seen and all(item in os_ for os_ in other_sets):
            seen.add(item)
            out.append(item)
    return id_.join(out)


@register("Set Difference")
def op_set_difference(data: str, args: list) -> str:
    a = normalize_args("Set Difference", args)
    sets, id_ = _split_sets(data, a[0], a[1])
    if not sets:
        return ""
    excluded = set()
    for s in sets[1:]:
        excluded.update(s)
    seen = set()
    out = []
    for item in sets[0]:
        if item not in excluded and item not in seen:
            seen.add(item)
            out.append(item)
    return id_.join(out)


@register("Symmetric Difference")
def op_symmetric_difference(data: str, args: list) -> str:
    a = normalize_args("Symmetric Difference", args)
    sets, id_ = _split_sets(data, a[0], a[1])
    if not sets:
        return ""
    cur = list(dict.fromkeys(sets[0]))
    for nxt in sets[1:]:
        nxt_u = list(dict.fromkeys(nxt))
        s_cur, s_nxt = set(cur), set(nxt_u)
        cur = [x for x in cur if x not in s_nxt] + [x for x in nxt_u if x not in s_cur]
    return id_.join(cur)


@register("Cartesian Product")
def op_cartesian_product(data: str, args: list) -> str:
    a = normalize_args("Cartesian Product", args)
    sets, id_ = _split_sets(data, a[0], a[1])
    if not sets or any(len(s) == 0 for s in sets):
        return ""
    combos = itertools.product(*sets)
    return "\n".join("(" + id_.join(c) + ")" for c in combos)


@register("Power Set")
def op_power_set(data: str, args: list) -> str:
    a = normalize_args("Power Set", args)
    id_ = unescape_c(a[0]) if a[0] is not None else ","
    if not str(data).strip():
        return ""
    items = list(dict.fromkeys(str(data).split(id_) if id_ else list(str(data))))
    if len(items) > 18:
        items = items[:18]
    lines = []
    for r in range(len(items) + 1):
        for comb in itertools.combinations(items, r):
            lines.append(id_.join(comb))
    return "\n".join(lines)


@register("Sum")
def op_sum(data: str, args: list) -> str:
    a = normalize_args("Sum", args)
    nums = _parse_num_list(data, a[0])
    return _fmt_num(sum(nums)) if nums else "0"


@register("Subtract")
def op_subtract(data: str, args: list) -> str:
    a = normalize_args("Subtract", args)
    nums = _parse_num_list(data, a[0])
    if not nums:
        return "0"
    res = nums[0]
    for n in nums[1:]:
        res -= n
    return _fmt_num(res)


@register("Multiply")
def op_multiply(data: str, args: list) -> str:
    a = normalize_args("Multiply", args)
    nums = _parse_num_list(data, a[0])
    if not nums:
        return "0"
    res = 1
    for n in nums:
        res *= n
    return _fmt_num(res)


@register("Divide")
def op_divide(data: str, args: list) -> str:
    a = normalize_args("Divide", args)
    nums = _parse_num_list(data, a[0])
    if not nums:
        return "0"
    res = float(nums[0])
    for n in nums[1:]:
        if n == 0:
            return "NaN"
        res /= n
    return _fmt_num(res)


@register("MOD")
def op_mod(data: str, args: list) -> str:
    a = normalize_args("MOD", args)
    mod = _to_float(a[0], 2)
    sep = _extract_delim(a[1], "\n")
    nums = _parse_num_list(data, a[1])
    if not nums:
        return ""
    if mod == 0:
        return "NaN"
    mod_val = int(mod) if mod.is_integer() else mod
    out = [_fmt_num(n % mod_val) for n in nums]
    return (sep or "\n").join(out)


@register("Mean")
def op_mean(data: str, args: list) -> str:
    a = normalize_args("Mean", args)
    nums = _parse_num_list(data, a[0])
    return _fmt_num(statistics.mean(nums)) if nums else "0"


@register("Median")
def op_median(data: str, args: list) -> str:
    a = normalize_args("Median", args)
    nums = _parse_num_list(data, a[0])
    return _fmt_num(statistics.median(nums)) if nums else "0"


@register("Standard Deviation")
def op_stdev(data: str, args: list) -> str:
    a = normalize_args("Standard Deviation", args)
    nums = _parse_num_list(data, a[0])
    if not nums:
        return "0"
    if len(nums) == 1:
        return "0"
    return _fmt_num(statistics.stdev(nums))


@register("Extended GCD")
def op_extended_gcd(data: str, args: list) -> str:
    a = normalize_args("Extended GCD", args)
    va_str = str(a[0]).strip()
    vb_str = str(a[1]).strip()
    nums = _parse_num_list(data, "\n")
    va = _to_int(va_str, int(nums[0]) if len(nums) >= 1 else 0)
    vb = _to_int(vb_str, int(nums[1]) if len(nums) >= 2 else 0)
    g, x, y = _egcd(va, vb)
    return f"GCD: {g}\nx: {x}, y: {y}\n{va} * {x} + {vb} * {y} = {g}"


@register("Modular Exponentiation")
def op_mod_exp(data: str, args: list) -> str:
    a = normalize_args("Modular Exponentiation", args)
    nums = _parse_num_list(data, "\n")
    base_s, mod_s, exp_s = str(a[0]).strip(), str(a[1]).strip(), str(a[2]).strip()
    idx = 0
    if base_s:
        base = _to_int(base_s, 0)
    else:
        base = int(nums[idx]) if idx < len(nums) else 0
        idx += 1
    if exp_s:
        exp = _to_int(exp_s, 0)
    else:
        exp = int(nums[idx]) if idx < len(nums) else 0
        idx += 1
    if mod_s and not (mod_s == "1" and idx < len(nums)):
        mod = _to_int(mod_s, 1)
    else:
        mod = int(nums[idx]) if idx < len(nums) else _to_int(mod_s, 1)
    if mod <= 0:
        return "Error: Modulus must be positive"
    if exp < 0:
        g, inv, _ = _egcd(base % mod, mod)
        if g != 1:
            return "Error: Base not invertible modulo m"
        return str(pow(inv % mod, -exp, mod))
    return str(pow(base, exp, mod))


@register("Modular Inverse")
def op_mod_inverse(data: str, args: list) -> str:
    a = normalize_args("Modular Inverse", args)
    nums = _parse_num_list(data, "\n")
    va_s, vm_s = str(a[0]).strip(), str(a[1]).strip()
    va = _to_int(va_s, int(nums[0]) if len(nums) >= 1 else 0)
    vm = _to_int(vm_s, int(nums[1]) if len(nums) >= 2 else 1)
    if vm <= 0:
        return "Error: Modulus must be positive"
    g, x, _ = _egcd(va % vm, vm)
    if g != 1:
        return f"Error: {va} has no modular inverse mod {vm} (gcd={g})"
    return str(x % vm)


# ===========================================================================
# 2. LANGUAGE (4 operations)
# ===========================================================================

_UNICODE_FONTS = {
    "serif bold": (0x1D400, 0x1D41A, 0x1D7CE, {}),
    "serif italic": (0x1D434, 0x1D44E, None, {"h": 0x210E}),
    "serif bold italic": (0x1D468, 0x1D482, None, {}),
    "sans-serif": (0x1D5A0, 0x1D5BA, 0x1D7E2, {}),
    "sans-serif bold": (0x1D5D4, 0x1D5EE, 0x1D7EC, {}),
    "sans-serif italic": (0x1D608, 0x1D622, None, {}),
    "sans-serif bold italic": (0x1D63C, 0x1D656, None, {}),
    "script": (
        0x1D49C, 0x1D4B6, None,
        {
            "B": 0x212C, "E": 0x2130, "F": 0x2131, "H": 0x210B,
            "I": 0x2110, "L": 0x2112, "M": 0x2133, "R": 0x211B,
            "e": 0x212F, "g": 0x210A, "o": 0x2134,
        },
    ),
    "bold script": (0x1D4D0, 0x1D4EA, None, {}),
    "fraktur": (
        0x1D504, 0x1D51E, None,
        {"C": 0x212D, "H": 0x210C, "I": 0x2111, "R": 0x211C, "Z": 0x2128},
    ),
    "bold fraktur": (0x1D56C, 0x1D586, None, {}),
    "monospace": (0x1D670, 0x1D68A, 0x1D7F6, {}),
    "double-struck": (
        0x1D538, 0x1D552, 0x1D7D8,
        {"C": 0x2102, "H": 0x210D, "N": 0x2115, "P": 0x2119, "Q": 0x211A, "R": 0x211D, "Z": 0x2124},
    ),
    "fullwidth": (0xFF21, 0xFF41, 0xFF10, {" ": 0x3000}),
    "circled": (0x24B6, 0x24D0, 0x2460, {"0": 0x24EA}),
}
_UNICODE_ALIASES = {"bold": "serif bold", "italic": "serif italic", "bold italic": "serif bold italic", "sans": "sans-serif"}


def _apply_unicode_style(text, style_key, underline=False, strikethrough=False):
    sk = style_key.lower().strip()
    if sk.startswith("mathematical "):
        sk = sk[13:]
    spec = _UNICODE_FONTS.get(_UNICODE_ALIASES.get(sk, sk), _UNICODE_FONTS["serif bold"])
    up_base, lo_base, dig_base, exc = spec
    out = []
    for ch in text:
        if ch in exc:
            mapped = chr(exc[ch])
        elif "A" <= ch <= "Z" and up_base is not None:
            mapped = chr(up_base + ord(ch) - ord("A"))
        elif "a" <= ch <= "z" and lo_base is not None:
            mapped = chr(lo_base + ord(ch) - ord("a"))
        elif "0" <= ch <= "9" and dig_base is not None:
            if dig_base == 0x2460 and ch != "0":
                mapped = chr(0x2460 + ord(ch) - ord("1"))
            else:
                mapped = chr(dig_base + ord(ch) - ord("0"))
        else:
            mapped = ch
        if ch not in ("\r", "\n"):
            if underline:
                mapped += "\u0332"
            if strikethrough:
                mapped += "\u0336"
        out.append(mapped)
    return "".join(out)


@register("Unicode Text Format")
def op_unicode_text_format(data: str, args: list) -> str:
    style = "serif bold"
    underline = False
    strikethrough = False
    if args:
        if isinstance(args[0], str) and args[0].strip().lower() not in ("true", "false", "0", "1"):
            style = args[0].strip()
            if len(args) > 1:
                underline = _to_bool(args[1], False)
            if len(args) > 2:
                strikethrough = _to_bool(args[2], False)
        else:
            underline = _to_bool(args[0], False)
            if len(args) > 1:
                strikethrough = _to_bool(args[1], False)
    if style.lower() == "all":
        showcase = [
            "serif bold", "serif italic", "monospace", "fullwidth",
            "fraktur", "script", "double-struck",
        ]
        return "\n".join(_apply_unicode_style(data, st, underline, strikethrough) for st in showcase)
    return _apply_unicode_style(data, style, underline, strikethrough)


_EXTRA_DIACRITIC_MAP = str.maketrans({
    "ß": "ss", "ẞ": "SS", "ø": "o", "Ø": "O", "æ": "ae", "Æ": "AE",
    "œ": "oe", "Œ": "OE", "ð": "d", "Ð": "D", "þ": "th", "Þ": "Th",
    "ł": "l", "Ł": "L", "đ": "d", "Đ": "D", "ħ": "h", "Ħ": "H",
    "ı": "i", "ŋ": "ng", "Ŋ": "NG",
})


@register("Remove Diacritics")
def op_remove_diacritics(data: str, args: list) -> str:
    decomposed = unicodedata.normalize("NFD", str(data).translate(_EXTRA_DIACRITIC_MAP))
    stripped = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
    return unicodedata.normalize("NFC", stripped)


_NATO_MAP = {
    "A": "Alfa", "B": "Bravo", "C": "Charlie", "D": "Delta", "E": "Echo",
    "F": "Foxtrot", "G": "Golf", "H": "Hotel", "I": "India", "J": "Juliett",
    "K": "Kilo", "L": "Lima", "M": "Mike", "N": "November", "O": "Oscar",
    "P": "Papa", "Q": "Quebec", "R": "Romeo", "S": "Sierra", "T": "Tango",
    "U": "Uniform", "V": "Victor", "W": "Whiskey", "X": "X-ray", "Y": "Yankee",
    "Z": "Zulu",
    "0": "Zero", "1": "One", "2": "Two", "3": "Three", "4": "Four",
    "5": "Five", "6": "Six", "7": "Seven", "8": "Eight", "9": "Nine",
    ".": "Stop", "-": "Dash",
}


@register("Convert to NATO alphabet")
def op_to_nato(data: str, args: list) -> str:
    out_lines = []
    for line in str(data).splitlines():
        tokens = []
        for ch in line:
            up = ch.upper()
            if up in _NATO_MAP:
                tokens.append(_NATO_MAP[up])
            elif ch == " ":
                tokens.append("/")
            else:
                tokens.append(ch)
        out_lines.append(" ".join(tokens))
    return "\n".join(out_lines)


_TO_LEET = str.maketrans({
    "a": "4", "A": "4", "e": "3", "E": "3", "i": "1", "I": "1",
    "o": "0", "O": "0", "s": "5", "S": "5", "t": "7", "T": "7",
    "b": "8", "B": "8", "g": "6", "G": "6", "z": "2", "Z": "2",
})
_FROM_LEET = str.maketrans({
    "4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t",
    "8": "b", "6": "g", "2": "z", "@": "a", "$": "s",
})


@register("Convert Leet Speak")
def op_leet_speak(data: str, args: list) -> str:
    a = normalize_args("Convert Leet Speak", args)
    direction = str(a[0] or "To Leet Speak").lower()
    if "from" in direction:
        s = str(data).replace("|<", "k").replace("|)", "d").replace("|-|", "h").replace("\\/\\/", "w")
        return s.translate(_FROM_LEET)
    return str(data).translate(_TO_LEET)


# ===========================================================================
# 3. UTILS (50 operations)
# ===========================================================================

@register("Add line numbers")
def op_add_line_numbers(data: str, args: list) -> str:
    a = normalize_args("Add line numbers", args)
    offset = _to_int(a[0], 0)
    if data == "":
        return ""
    lines = str(data).splitlines()
    start = (1 if offset == 0 else offset)
    width = len(str(start + len(lines) - 1))
    return "\n".join(f"{str(start + i).rjust(width)} {line}" for i, line in enumerate(lines))


@register("Remove line numbers")
def op_remove_line_numbers(data: str, args: list) -> str:
    lines = str(data).splitlines()
    return "\n".join(re.sub(r"^[ \t]*\d+(?:[.:|\-\t ] ?| )", "", line) for line in lines)


@register("Alternating Caps")
def op_alternating_caps(data: str, args: list) -> str:
    out = []
    upper = False
    for ch in str(data):
        if ch.isalpha():
            out.append(ch.upper() if upper else ch.lower())
            upper = not upper
        else:
            out.append(ch)
    return "".join(out)


@register("To Upper case")
def op_to_upper(data: str, args: list) -> str:
    a = normalize_args("To Upper case", args)
    scope = str(a[0] or "All").lower()
    s = str(data)
    if scope == "word":
        return re.sub(r"\b([a-zA-Z])", lambda m: m.group(1).upper(), s)
    if scope == "sentence":
        return re.sub(r"(^\s*|[.!?]\s+)([a-zA-Z])", lambda m: m.group(1) + m.group(2).upper(), s, flags=re.M)
    if scope == "paragraph":
        return re.sub(r"(^\s*|\n\s*\n\s*)([a-zA-Z])", lambda m: m.group(1) + m.group(2).upper(), s)
    return s.upper()


@register("To Lower case")
def op_to_lower(data: str, args: list) -> str:
    return str(data).lower()


@register("Swap case")
def op_swap_case(data: str, args: list) -> str:
    return str(data).swapcase()


@register("Get All Casings")
def op_get_all_casings(data: str, args: list) -> str:
    s = str(data)
    alpha_indices = [i for i, ch in enumerate(s) if ch.lower() != ch.upper()]
    if not alpha_indices:
        return s
    # Cap combinatorics at 2^14 = 16384 lines to keep editor responsive
    capped = alpha_indices[:14]
    chars = list(s)
    results = []
    for bits in itertools.product((False, True), repeat=len(capped)):
        cur = list(chars)
        for idx, is_up in zip(capped, bits):
            cur[idx] = cur[idx].upper() if is_up else cur[idx].lower()
        results.append("".join(cur))
    return "\n".join(results)


@register("To Case Insensitive Regex")
def op_to_ci_regex(data: str, args: list) -> str:
    out = []
    for ch in str(data):
        lo, up = ch.lower(), ch.upper()
        if lo != up and len(lo) == 1 and len(up) == 1:
            out.append(f"[{up}{lo}]" if ch.isupper() else f"[{lo}{up}]")
        else:
            out.append(ch)
    return "".join(out)


@register("From Case Insensitive Regex")
def op_from_ci_regex(data: str, args: list) -> str:
    def _repl(m):
        c1, c2 = m.group(1), m.group(2)
        if c1.lower() == c2.lower() and c1 != c2:
            return c1
        return m.group(0)
    return re.sub(r"\[([A-Za-z])([A-Za-z])\]", _repl, str(data))


@register("Remove whitespace")
def op_remove_whitespace(data: str, args: list) -> str:
    a = normalize_args("Remove whitespace", args)
    rm = set()
    if _to_bool(a[0], True):
        rm.add(" ")
    if _to_bool(a[1], True):
        rm.add("\r")
    if _to_bool(a[2], True):
        rm.add("\n")
    if _to_bool(a[3], True):
        rm.add("\t")
    if _to_bool(a[4], True):
        rm.add("\f")
    if _to_bool(a[5], False):
        rm.add(".")
    return "".join(c for c in str(data) if c not in rm)


@register("Remove null bytes")
def op_remove_null_bytes(data: str, args: list) -> str:
    return str(data).replace("\x00", "")


_ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")


@register("Remove ANSI Escape Codes")
def op_remove_ansi(data: str, args: list) -> str:
    return _ANSI_RE.sub("", str(data))


@register("Diff")
def op_diff(data: str, args: list) -> str:
    a = normalize_args("Diff", args)
    sample_delim = unescape_c(a[0]) if a[0] is not None else "\n\n"
    diff_by = str(a[1] or "Line").lower()
    show_added = _to_bool(a[2], True)
    show_removed = _to_bool(a[3], True)
    show_sub = _to_bool(a[4], False)
    ignore_ws = _to_bool(a[5], False)

    parts = str(data).split(sample_delim) if sample_delim else [str(data)]
    if len(parts) < 2:
        return str(data)
    s1, s2 = parts[0], parts[1]
    if ignore_ws:
        s1 = re.sub(r"[ \t]+", " ", s1).strip()
        s2 = re.sub(r"[ \t]+", " ", s2).strip()

    if diff_by == "line":
        l1 = s1.splitlines(keepends=True)
        l2 = s2.splitlines(keepends=True)
        ud = list(difflib.unified_diff(l1, l2, fromfile="Sample 1", tofile="Sample 2", lineterm=""))
        if not ud:
            return ""
        filtered = []
        for line in ud:
            if line.startswith("+") and not line.startswith("+++") and not show_added:
                continue
            if line.startswith("-") and not line.startswith("---") and not show_removed:
                continue
            filtered.append(line.rstrip("\r\n"))
        return "\n".join(filtered)

    if diff_by == "word":
        t1 = re.findall(r"\S+|\s+", s1)
        t2 = re.findall(r"\S+|\s+", s2)
    elif diff_by == "sentence":
        t1 = re.split(r"(?<=[.!?])\s+", s1)
        t2 = re.split(r"(?<=[.!?])\s+", s2)
    elif diff_by == "css":
        t1 = [x.strip() for x in re.split(r"([{};])", s1) if x.strip()]
        t2 = [x.strip() for x in re.split(r"([{};])", s2) if x.strip()]
    else:  # Character
        t1 = list(s1)
        t2 = list(s2)

    sm = difflib.SequenceMatcher(None, t1, t2)
    out = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            if not show_sub:
                out.append("".join(t1[i1:i2]))
        elif tag == "delete":
            if show_removed:
                out.append("[-" + "".join(t1[i1:i2]) + "-]")
        elif tag == "insert":
            if show_added:
                out.append("[+" + "".join(t2[j1:j2]) + "+]")
        elif tag == "replace":
            if show_removed:
                out.append("[-" + "".join(t1[i1:i2]) + "-]")
            if show_added:
                out.append("[+" + "".join(t2[j1:j2]) + "+]")
    return "".join(out)


@register("To Table")
def op_to_table(data: str, args: list) -> str:
    a = normalize_args("To Table", args)
    cell_delim = unescape_c(a[0]) if a[0] else ","
    row_delim = unescape_c(a[1]) if a[1] else "\r\n"
    has_header = _to_bool(a[2], False)
    fmt = str(a[3] or "ASCII").upper()

    s = str(data)
    if not s.strip():
        return ""
    if row_delim == "\r\n" and "\r\n" not in s and "\n" in s:
        row_delim = "\n"
    raw_rows = [r for r in s.split(row_delim) if r != ""]
    rows = [r.split(cell_delim) if cell_delim else list(r) for r in raw_rows]
    if not rows:
        return ""
    ncols = max(len(r) for r in rows)
    norm_rows = [r + [""] * (ncols - len(r)) for r in rows]

    if fmt == "HTML":
        lines = ["<table>"]
        for i, r in enumerate(norm_rows):
            tag = "th" if (i == 0 and has_header) else "td"
            cells = "".join(f"<{tag}>{html.escape(c.strip())}</{tag}>" for c in r)
            lines.append(f"  <tr>{cells}</tr>")
        lines.append("</table>")
        return "\n".join(lines)

    widths = [max(len(r[c].strip()) for r in norm_rows) for c in range(ncols)]
    widths = [max(1, w) for w in widths]

    if fmt == "MARKDOWN":
        lines = []
        for i, r in enumerate(norm_rows):
            lines.append("| " + " | ".join(r[c].strip().ljust(widths[c]) for c in range(ncols)) + " |")
            if i == 0:
                lines.append("| " + " | ".join("-" * max(3, widths[c]) for c in range(ncols)) + " |")
        return "\n".join(lines)

    # ASCII box table
    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    lines = [border]
    for i, r in enumerate(norm_rows):
        lines.append("| " + " | ".join(r[c].strip().ljust(widths[c]) for c in range(ncols)) + " |")
        if i == 0 and has_header:
            lines.append(border)
    lines.append(border)
    return "\n".join(lines)


@register("Reverse")
def op_reverse(data: str, args: list) -> str:
    a = normalize_args("Reverse", args)
    by = str(a[0] or "Character").lower()
    if by == "byte":
        b = latin1_bytes(data)
        return b[::-1].decode("latin-1")
    if by == "line":
        return "\n".join(reversed(str(data).splitlines()))
    return str(data)[::-1]


def _ip_sort_key(item):
    s = item.strip()
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", s)
    if m:
        return (0, tuple(int(g) for g in m.groups()), s)
    return (1, (), s)


def _num_sort_key(item, base=10):
    s = item.strip()
    pat = r"[+-]?(?:0x)?[0-9a-fA-F]+" if base == 16 else r"[+-]?\d+(?:\.\d+)?"
    m = re.search(pat, s)
    if m:
        try:
            val = int(m.group(0), 16) if base == 16 else float(m.group(0))
            return (0, val, s)
        except ValueError:
            pass
    return (1, 0, s)


@register("Sort")
def op_sort(data: str, args: list) -> str:
    a = normalize_args("Sort", args)
    delim = _extract_delim(a[0], "\n")
    rev = _to_bool(a[1], False)
    order = str(a[2] or "Alphabetical (case sensitive)").lower()
    items = str(data).split(delim) if delim else list(str(data))
    if "insensitive" in order:
        key_fn = lambda x: (x.lower(), x)
    elif "ip" in order:
        key_fn = _ip_sort_key
    elif "hex" in order:
        key_fn = lambda x: _num_sort_key(x, 16)
    elif "numeric" in order:
        key_fn = lambda x: _num_sort_key(x, 10)
    else:
        key_fn = None
    items.sort(key=key_fn, reverse=rev)
    return delim.join(items)


@register("Shuffle")
def op_shuffle(data: str, args: list) -> str:
    a = normalize_args("Shuffle", args)
    delim = _extract_delim(a[0], "\n")
    items = str(data).split(delim) if delim else list(str(data))
    shuffled = list(items)
    random.shuffle(shuffled)
    return delim.join(shuffled)


@register("Unique")
def op_unique(data: str, args: list) -> str:
    a = normalize_args("Unique", args)
    delim = _extract_delim(a[0], "\n")
    show_count = _to_bool(a[1], False)
    items = str(data).split(delim) if delim else list(str(data))
    counts = collections.OrderedDict()
    for it in items:
        counts[it] = counts.get(it, 0) + 1
    if show_count:
        return delim.join(f"{cnt} {it}" for it, cnt in counts.items())
    return delim.join(counts.keys())


@register("Split")
def op_split(data: str, args: list) -> str:
    a = normalize_args("Split", args)
    s_delim = _extract_delim(a[0], ",")
    j_delim = _extract_delim(a[1], "\n")
    if s_delim == "":
        parts = list(str(data))
    else:
        parts = str(data).split(s_delim)
    return j_delim.join(parts)


@register("Filter")
def op_filter(data: str, args: list) -> str:
    a = normalize_args("Filter", args)
    delim = _extract_delim(a[0], "\n")
    pattern = str(a[1] or "")
    invert = _to_bool(a[2], False)
    items = str(data).split(delim) if delim else list(str(data))
    rx = re.compile(pattern)
    out = [it for it in items if bool(rx.search(it)) ^ invert]
    return delim.join(out)


@register("Head")
def op_head(data: str, args: list) -> str:
    a = normalize_args("Head", args)
    delim = _extract_delim(a[0], "\n")
    n = _to_int(a[1], 10)
    items = str(data).split(delim) if delim else list(str(data))
    if n < 0:
        selected = items[:max(0, len(items) + n)]
    else:
        selected = items[:n]
    return delim.join(selected)


@register("Tail")
def op_tail(data: str, args: list) -> str:
    a = normalize_args("Tail", args)
    delim = _extract_delim(a[0], "\n")
    n = _to_int(a[1], 10)
    items = str(data).split(delim) if delim else list(str(data))
    if n == 0:
        selected = []
    elif n < 0:
        selected = items[min(len(items), -n):]
    else:
        selected = items[-n:]
    return delim.join(selected)


@register("Count occurrences")
def op_count_occurrences(data: str, args: list) -> str:
    a = normalize_args("Count occurrences", args)
    arg = a[0]
    if isinstance(arg, dict):
        opt = str(arg.get("option", "Regex")).lower()
        s = str(arg.get("string", ""))
    else:
        opt = "utf8"
        s = "" if arg is None else str(arg)
    if not s:
        return "0"
    if "regex" in opt:
        return str(len(re.findall(s, str(data))))
    needle = decode_toggle(arg, "UTF8")
    hay = to_bytes(data)
    return str(hay.count(needle)) if needle else "0"


@register("Expand alphabet range")
def op_expand_alphabet_range(data: str, args: list) -> str:
    a = normalize_args("Expand alphabet range", args)
    delim = unescape_c(a[0]) if a[0] is not None else ""

    def _expand(m):
        c1, c2 = ord(m.group(1)), ord(m.group(2))
        step = 1 if c2 >= c1 else -1
        chars = [chr(c) for c in range(c1, c2 + step, step)]
        return delim.join(chars)

    return re.sub(r"([A-Za-z0-9])-([A-Za-z0-9])", _expand, str(data))


def _apply_byte_op(data, per_line, fn):
    if per_line:
        lines = str(data).splitlines()
        return "\n".join(bytes_to_str(fn(latin1_bytes(ln))) for ln in lines)
    return bytes_to_str(fn(latin1_bytes(data)))


@register("Drop bytes")
def op_drop_bytes(data: str, args: list) -> str:
    a = normalize_args("Drop bytes", args)
    start = _to_int(a[0], 0)
    length = _to_int(a[1], 5)
    per_line = _to_bool(a[2], False)

    def _drop(b):
        n = len(b)
        st = max(0, n + start) if start < 0 else min(n, start)
        ln = max(0, length)
        return b[:st] + b[min(n, st + ln):]

    return _apply_byte_op(data, per_line, _drop)


@register("Take bytes")
def op_take_bytes(data: str, args: list) -> str:
    a = normalize_args("Take bytes", args)
    start = _to_int(a[0], 0)
    length = _to_int(a[1], 5)
    per_line = _to_bool(a[2], False)

    def _take(b):
        n = len(b)
        st = max(0, n + start) if start < 0 else min(n, start)
        if length < 0:
            return b[st:max(st, n + length)]
        return b[st:min(n, st + length)]

    return _apply_byte_op(data, per_line, _take)


@register("Drop nth bytes")
def op_drop_nth_bytes(data: str, args: list) -> str:
    a = normalize_args("Drop nth bytes", args)
    every = max(1, _to_int(a[0], 4))
    start = max(0, _to_int(a[1], 0))
    per_line = _to_bool(a[2], False)

    def _fn(b):
        return bytes(x for i, x in enumerate(b) if not (i >= start and (i - start) % every == 0))

    return _apply_byte_op(data, per_line, _fn)


@register("Take nth bytes")
def op_take_nth_bytes(data: str, args: list) -> str:
    a = normalize_args("Take nth bytes", args)
    every = max(1, _to_int(a[0], 4))
    start = max(0, _to_int(a[1], 0))
    per_line = _to_bool(a[2], False)

    def _fn(b):
        return bytes(x for i, x in enumerate(b) if i >= start and (i - start) % every == 0)

    return _apply_byte_op(data, per_line, _fn)


@register("Pad lines")
def op_pad_lines(data: str, args: list) -> str:
    a = normalize_args("Pad lines", args)
    pos = str(a[0] or "Start").lower()
    length = max(0, _to_int(a[1], 5))
    ch = unescape_c(a[2]) if a[2] is not None else " "
    if ch == "":
        ch = " "
    pad = ch * length
    lines = str(data).splitlines()
    if not lines and data == "":
        return ""
    if pos == "end":
        return "\n".join(ln + pad for ln in lines)
    return "\n".join(pad + ln for ln in lines)


@register("Wrap")
def op_wrap(data: str, args: list) -> str:
    a = normalize_args("Wrap", args)
    width = max(1, _to_int(a[0], 64))
    out = []
    for line in str(data).splitlines():
        if not line:
            out.append("")
        else:
            for i in range(0, len(line), width):
                out.append(line[i:i + width])
    return "\n".join(out)


@register("Find / Replace")
def op_find_replace(data: str, args: list) -> str:
    a = normalize_args("Find / Replace", args)
    find_arg = a[0]
    repl_raw = unescape_c(a[1]) if a[1] is not None else ""
    global_match = _to_bool(a[2], True)
    ci = _to_bool(a[3], False)
    ml = _to_bool(a[4], True)
    dotall = _to_bool(a[5], False)

    if isinstance(find_arg, dict):
        mode = str(find_arg.get("option", "Regex")).lower()
        pattern = str(find_arg.get("string", ""))
    else:
        mode = "regex"
        pattern = "" if find_arg is None else str(find_arg)

    if pattern == "":
        return str(data)

    flags = 0
    if ci:
        flags |= re.IGNORECASE
    if ml:
        flags |= re.MULTILINE
    if dotall:
        flags |= re.DOTALL

    count = 0 if global_match else 1
    if "simple" in mode:
        rx = re.compile(re.escape(pattern), flags)
        return rx.sub(lambda _: repl_raw, str(data), count=count)
    if "extended" in mode:
        rx = re.compile(re.escape(unescape_c(pattern)), flags)
        return rx.sub(lambda _: repl_raw, str(data), count=count)

    # Regex mode: translate JS $1..$9 / $& to Python \g<1> / \g<0>
    py_repl = re.sub(r"\$(\d+)", r"\\g<\1>", repl_raw.replace("$&", r"\g<0>"))
    return re.sub(pattern, py_repl, str(data), count=count, flags=flags)


@register("Regular expression")
def op_regular_expression(data: str, args: list) -> str:
    a = normalize_args("Regular expression", args)
    builtin_pat = str(a[0] or "")
    user_pat = str(a[1] or "")
    pattern = user_pat if user_pat else builtin_pat
    if not pattern:
        return str(data)

    ci = _to_bool(a[2], True)
    ml = _to_bool(a[3], True)
    dotall = _to_bool(a[4], False)
    disp_total = _to_bool(a[7], False)
    out_fmt = str(a[8] or "Highlight matches").lower()

    flags = 0
    if ci:
        flags |= re.IGNORECASE
    if ml:
        flags |= re.MULTILINE
    if dotall:
        flags |= re.DOTALL

    rx = re.compile(pattern, flags)
    s = str(data)
    matches = list(rx.finditer(s))

    if "highlight" in out_fmt:
        highlighted = rx.sub(lambda m: f"[{m.group(0)}]", s)
        return (f"Total found: {len(matches)}\n\n" + highlighted) if disp_total else highlighted

    lines = []
    for m in matches:
        if out_fmt == "list matches":
            lines.append(m.group(0))
        elif out_fmt == "list capture groups":
            lines.extend(g for g in m.groups() if g is not None)
        else:  # List matches with capture groups
            lines.append(m.group(0))
            for idx, g in enumerate(m.groups(), 1):
                if g is not None:
                    lines.append(f"  Group {idx}: {g}")
    body = "\n".join(lines)
    if disp_total:
        return f"Total found: {len(matches)}\n\n{body}" if body else f"Total found: {len(matches)}"
    return body


def _fuzzy_score_line(pattern, text, seq_bonus, sep_bonus, camel_bonus, first_bonus, lead_pen, max_lead_pen, unmatch_pen):
    if not pattern:
        return True, 0, text
    p_low = pattern.lower()
    t_low = text.lower()
    pi = 0
    indices = []
    for ti, ch in enumerate(t_low):
        if pi < len(p_low) and ch == p_low[pi]:
            indices.append(ti)
            pi += 1
    if pi < len(p_low):
        return False, 0, text

    score = 100
    lead = max(lead_pen * indices[0], max_lead_pen)
    score += lead
    unmatched = len(text) - len(indices)
    score += unmatch_pen * unmatched

    for k, idx in enumerate(indices):
        if k > 0 and indices[k - 1] + 1 == idx:
            score += seq_bonus
        if idx == 0:
            score += first_bonus
        else:
            prev = text[idx - 1]
            cur = text[idx]
            if prev.islower() and cur.isupper():
                score += camel_bonus
            if prev in ("_", "-", " ", "/", ".", "\\"):
                score += sep_bonus

    # Highlight matched chars in brackets
    idx_set = set(indices)
    hl = []
    in_b = False
    for i, ch in enumerate(text):
        if i in idx_set and not in_b:
            hl.append("[")
            in_b = True
        elif i not in idx_set and in_b:
            hl.append("]")
            in_b = False
        hl.append(ch)
    if in_b:
        hl.append("]")
    return True, score, "".join(hl)


@register("Fuzzy Match")
def op_fuzzy_match(data: str, args: list) -> str:
    a = normalize_args("Fuzzy Match", args)
    search = unescape_c(a[0]) if a[0] else ""
    if not search:
        return str(data)
    seq_b = _to_int(a[1], 15)
    sep_b = _to_int(a[2], 30)
    cam_b = _to_int(a[3], 30)
    fst_b = _to_int(a[4], 15)
    lead_p = _to_int(a[5], -5)
    mlead_p = _to_int(a[6], -15)
    unm_p = _to_int(a[7], -1)

    hits = []
    for line in str(data).splitlines():
        ok, sc, hl = _fuzzy_score_line(search, line, seq_b, sep_b, cam_b, fst_b, lead_p, mlead_p, unm_p)
        if ok:
            hits.append((sc, hl))
    hits.sort(key=lambda x: x[0], reverse=True)
    return "\n".join(f"{sc}: {hl}" for sc, hl in hits)


@register("Offset checker")
def op_offset_checker(data: str, args: list) -> str:
    a = normalize_args("Offset checker", args)
    delim = unescape_c(a[0]) if a[0] is not None else "\n\n"
    samples = str(data).split(delim) if delim else [str(data)]
    if len(samples) < 2:
        return "Need at least 2 samples separated by delimiter."
    min_len = min(len(s) for s in samples)
    matches = []
    for i in range(min_len):
        ch = samples[0][i]
        if all(s[i] == ch for s in samples[1:]):
            disp = repr(ch) if ord(ch) < 32 else ch
            matches.append(f"Offset {i} (0x{i:04x}): {disp}")
    if not matches:
        return "No matching characters at identical offsets."
    return f"Matches across {len(samples)} samples ({len(matches)} offsets):\n" + "\n".join(matches)


@register("Hamming Distance")
def op_hamming_distance(data: str, args: list) -> str:
    a = normalize_args("Hamming Distance", args)
    delim = unescape_c(a[0]) if a[0] is not None else "\n\n"
    unit = str(a[1] or "Byte").lower()
    in_type = str(a[2] or "Raw string").lower()

    parts = str(data).split(delim) if delim else [str(data)]
    if len(parts) < 2:
        return "Error: Two samples required (separated by delimiter)"
    if "hex" in in_type:
        b1, b2 = hex_to_bytes(parts[0]), hex_to_bytes(parts[1])
    else:
        b1, b2 = to_bytes(parts[0]), to_bytes(parts[1])

    min_l, max_l = min(len(b1), len(b2)), max(len(b1), len(b2))
    if unit == "bit":
        dist = sum(bin(b1[i] ^ b2[i]).count("1") for i in range(min_l)) + (max_l - min_l) * 8
    else:
        dist = sum(1 for i in range(min_l) if b1[i] != b2[i]) + (max_l - min_l)
    return str(dist)


@register("Levenshtein Distance")
def op_levenshtein_distance(data: str, args: list) -> str:
    a = normalize_args("Levenshtein Distance", args)
    delim = unescape_c(a[0]) if a[0] is not None else "\n"
    ins_c = _to_int(a[1], 1)
    del_c = _to_int(a[2], 1)
    sub_c = _to_int(a[3], 1)

    parts = str(data).split(delim) if delim else [str(data)]
    if len(parts) < 2:
        return "0"
    s1, s2 = parts[0], parts[1]
    if len(s1) < len(s2):
        s1, s2 = s2, s1
        ins_c, del_c = del_c, ins_c
    prev = [j * ins_c for j in range(len(s2) + 1)]
    for i, c1 in enumerate(s1, 1):
        cur = [i * del_c]
        for j, c2 in enumerate(s2, 1):
            cost = 0 if c1 == c2 else sub_c
            cur.append(min(cur[j - 1] + ins_c, prev[j] + del_c, prev[j - 1] + cost))
        prev = cur
    return str(prev[-1])


# --- Unit Conversions ---
_DISTANCE_TO_M = {
    "metric": 1.0,
    "imperial": 0.3048,
    "maritime": 1852.0,
    "comparisons": 4.0,
    "astronomical": 149597870700.0,
    "nanometres (nm)": 1e-9, "nm": 1e-9,
    "micrometres (µm)": 1e-6, "micrometres (μm)": 1e-6, "um": 1e-6,
    "millimetres (mm)": 1e-3, "mm": 1e-3,
    "centimetres (cm)": 1e-2, "cm": 1e-2,
    "metres (m)": 1.0, "m": 1.0,
    "kilometers (km)": 1e3, "kilometres (km)": 1e3, "km": 1e3,
    "thou (th)": 0.0000254,
    "inches (in)": 0.0254, "in": 0.0254,
    "feet (ft)": 0.3048, "ft": 0.3048,
    "yards (yd)": 0.9144, "yd": 0.9144,
    "chains (ch)": 20.1168,
    "furlongs (fur)": 201.168,
    "miles (mi)": 1609.344, "mi": 1609.344,
    "leagues (lea)": 4828.032,
    "fathoms (ftm)": 1.853184,
    "cables": 185.2,
    "nautical miles": 1852.0,
    "cars (4m)": 4.0,
    "buses (8.4m)": 8.4,
    "american football fields (91m)": 91.0,
    "football pitches (105m)": 105.0,
    "earth-to-moons": 384400000.0,
    "earth's equators": 40075016.686,
    "astronomical units (au)": 149597870700.0,
    "light-years (ly)": 9460730472580800.0,
    "parsecs (pc)": 30856775814913673.0,
}

_AREA_TO_SQM = {
    "metric": 1.0,
    "imperial": 0.09290304,
    "us customary units": 4046.87261,
    "nuclear physics": 1e-28,
    "comparisons": 177e6,
    "square metre (sq m)": 1.0, "sq m": 1.0, "m2": 1.0,
    "square kilometre (sq km)": 1e6, "sq km": 1e6, "km2": 1e6,
    "centiare (ca)": 1.0,
    "deciare (da)": 10.0,
    "are (a)": 100.0,
    "decare (daa)": 1000.0,
    "hectare (ha)": 1e4, "ha": 1e4,
    "square inch (sq in)": 0.00064516,
    "square foot (sq ft)": 0.09290304,
    "square yard (sq yd)": 0.83612736,
    "square mile (sq mi)": 2589988.110336,
    "perch (sq per)": 25.29285264,
    "rood (ro)": 1011.7141056,
    "international acre (ac)": 4046.8564224,
    "us survey acre (ac)": 4046.872609874252,
    "us survey square mile (sq mi)": 2589998.4703195216,
    "us survey township": 93239944.93150277,
    "yoctobarn (yb)": 1e-52,
    "zeptobarn (zb)": 1e-49,
    "attobarn (ab)": 1e-46,
    "femtobarn (fb)": 1e-43,
    "picobarn (pb)": 1e-40,
    "nanobarn (nb)": 1e-37,
    "microbarn (μb)": 1e-34, "microbarn (µb)": 1e-34,
    "millibarn (mb)": 1e-31,
    "barn (b)": 1e-28,
    "kilobarn (kb)": 1e-25,
    "megabarn (mb)": 1e-22,
    "outhouse": 1e-34,
    "shed": 1e-52,
    "planck area": 2.6121e-70,
    "washington d.c.": 176.1e6,
    "isle of wight": 380e6,
    "wales": 20779e6,
    "texas": 696241e6,
}

_MASS_TO_G = {
    "metric": 1.0,
    "imperial avoirdupois": 453.59237,
    "imperial troy": 31.1034768,
    "archaic": 114305.27724,
    "comparisons": 14e6,
    "astronomical": 5.9722e27,
    "yoctogram (yg)": 1e-24, "zeptogram (zg)": 1e-21, "attogram (ag)": 1e-18,
    "femtogram (fg)": 1e-15, "picogram (pg)": 1e-12, "nanogram (ng)": 1e-9,
    "microgram (μg)": 1e-6, "microgram (µg)": 1e-6,
    "milligram (mg)": 1e-3, "mg": 1e-3,
    "centigram (cg)": 1e-2, "decigram (dg)": 1e-1,
    "gram (g)": 1.0, "g": 1.0,
    "decagram (dag)": 10.0, "hectogram (hg)": 100.0,
    "kilogram (kg)": 1e3, "kg": 1e3,
    "megagram (mg)": 1e6, "tonne (t)": 1e6,
    "gigagram (gg)": 1e9, "teragram (tg)": 1e12, "petagram (pg)": 1e15,
    "exagram (eg)": 1e18, "zettagram (zg)": 1e21, "yottagram (yg)": 1e24,
    "grain (gr)": 0.06479891,
    "dram (dr)": 1.7718451953125,
    "ounce (oz)": 28.349523125, "oz": 28.349523125,
    "pound (lb)": 453.59237, "lb": 453.59237,
    "nail": 3175.14659,
    "stone (st)": 6350.29318,
    "quarter (gr)": 12700.58636,
    "tod": 12700.58636,
    "us hundredweight (cwt)": 45359.237,
    "imperial hundredweight (cwt)": 50802.34544,
    "us ton (t)": 907184.74,
    "imperial ton (t)": 1016046.9088,
    "pennyweight (dwt)": 1.55517384,
    "troy dram (dr t)": 3.8879346,
    "troy ounce (oz t)": 31.1034768,
    "troy pound (lb t)": 373.2417216,
    "mark": 248.8278144,
    "wey": 114305.27724, "wool wey": 101604.69088, "suffolk wey": 161551.4585,
    "wool sack": 165107.62268, "coal sack": 50802.34544, "load": 918555.0,
    "last": 1814369.48, "flax or feather last": 771107.029, "gunpowder last": 1088621.688,
    "picul": 60478.982, "rice last": 1814369.48,
    "big ben (14 tonnes)": 14e6,
    "blue whale (180 tonnes)": 180e6,
    "international space station (417 tonnes)": 417e6,
    "space shuttle (2,041 tonnes)": 2041e6,
    "rms titanic (52,000 tonnes)": 52000e6,
    "great pyramid of giza (6,000,000 tonnes)": 6e12,
    "earth's oceans (1.4 yottagrams)": 1.4e24,
    "a teaspoon of neutron star (5,500 million tonnes)": 5.5e15,
    "lunar mass (ml)": 7.342e25,
    "earth mass (m⊕)": 5.9722e27,
    "jupiter mass (mj)": 1.89813e30,
    "solar mass (m☉)": 1.98847e33,
    "sagittarius a* (7.5 x 10^36 kgs-ish)": 7.5e39,
    "milky way galaxy (1.2 x 10^42 kgs)": 1.2e45,
    "the observable universe (1.45 x 10^53 kgs)": 1.45e56,
}

_SPEED_TO_MPS = {
    "metric": 1.0,
    "imperial": 0.44704,
    "comparisons": 10.44,
    "scientific": 340.29,
    "metres per second (m/s)": 1.0, "m/s": 1.0,
    "kilometres per hour (km/h)": 1.0 / 3.6, "km/h": 1.0 / 3.6,
    "miles per hour (mph)": 0.44704, "mph": 0.44704,
    "knots (kn)": 1852.0 / 3600.0, "kn": 1852.0 / 3600.0,
    "human hair growth rate": 4.8e-9,
    "bamboo growth rate": 1.4e-5,
    "world's fastest snail": 0.00275,
    "usain bolt's top speed": 12.42,
    "jet airliner cruising speed": 250.0,
    "concorde": 603.0,
    "sr-71 blackbird": 981.0,
    "space shuttle": 7777.0,
    "international space station": 7660.0,
    "sound in standard atmosphere": 340.29,
    "sound in water": 1484.0,
    "lunar escape velocity": 2375.0,
    "earth escape velocity": 11186.0,
    "earth's solar orbit": 29780.0,
    "solar system's milky way orbit": 200000.0,
    "milky way relative to the cosmic microwave background": 552000.0,
    "solar escape velocity": 617700.0,
    "neutron star escape velocity (0.3c)": 0.3 * 299792458.0,
    "light in a diamond (0.4136c)": 0.4136 * 299792458.0,
    "signal in an optical fibre (0.667c)": 0.667 * 299792458.0,
    "light (c)": 299792458.0,
}

_DATA_TO_BITS = {
    "bits (b)": 1, "b": 1,
    "nibbles": 4,
    "octets": 8,
    "bytes (B)": 8, "bytes (b)": 8, "B": 8,
    "binary bits (2^n)": 1024,
    "kibibits (kib)": 1 << 10, "mebibits (mib)": 1 << 20, "gibibits (gib)": 1 << 30,
    "tebibits (tib)": 1 << 40, "pebibits (pib)": 1 << 50, "exbibits (eib)": 1 << 60,
    "zebibits (zib)": 1 << 70, "yobibits (yib)": 1 << 80,
    "decimal bits (10^n)": 1000,
    "decabits": 10, "hectobits": 100,
    "kilobits (kb)": 10**3, "megabits (mb)": 10**6, "gigabits (gb)": 10**9,
    "terabits (tb)": 10**12, "petabits (pb)": 10**15, "exabits (eb)": 10**18,
    "zettabits (zb)": 10**21, "yottabits (yb)": 10**24,
    "binary bytes (8 x 2^n)": 8 * 1024,
    "kibibytes (kib)": 8 * (1 << 10), "kib": 8 * (1 << 10),
    "mebibytes (mib)": 8 * (1 << 20), "mib": 8 * (1 << 20),
    "gibibytes (gib)": 8 * (1 << 30), "gib": 8 * (1 << 30),
    "tebibytes (tib)": 8 * (1 << 40), "pebibytes (pib)": 8 * (1 << 50),
    "exbibytes (eib)": 8 * (1 << 60), "zebibytes (zib)": 8 * (1 << 70),
    "yobibytes (yib)": 8 * (1 << 80),
    "decimal bytes (8 x 10^n)": 8 * 1000,
    "kilobytes (kb)": 8 * 10**3, "KB": 8 * 10**3,
    "megabytes (mb)": 8 * 10**6, "MB": 8 * 10**6,
    "gigabytes (gb)": 8 * 10**9, "GB": 8 * 10**9,
    "terabytes (tb)": 8 * 10**12, "TB": 8 * 10**12,
    "petabytes (pb)": 8 * 10**15, "exabytes (eb)": 8 * 10**18,
    "zettabytes (zb)": 8 * 10**21, "yottabytes (yb)": 8 * 10**24,
}


def _lookup_unit(table, name, case_sensitive_first=False):
    s = str(name or "").strip().lstrip("[").rstrip("]")
    if case_sensitive_first and s in table:
        return table[s]
    return table.get(s.lower(), 1.0)


def _convert_units(data, in_unit, out_unit, table, case_first=False):
    s = str(data).strip()
    if not s:
        return ""
    f_in = _lookup_unit(table, in_unit, case_first)
    f_out = _lookup_unit(table, out_unit, case_first)
    out_lines = []
    for line in s.splitlines():
        m = re.search(r"[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", line)
        if not m:
            out_lines.append(line)
            continue
        val = float(m.group(0))
        res = (val * f_in) / f_out
        out_lines.append(_fmt_num(res))
    return "\n".join(out_lines)


@register("Convert distance")
def op_convert_distance(data: str, args: list) -> str:
    a = normalize_args("Convert distance", args)
    return _convert_units(data, a[0], a[1], _DISTANCE_TO_M)


@register("Convert area")
def op_convert_area(data: str, args: list) -> str:
    a = normalize_args("Convert area", args)
    return _convert_units(data, a[0], a[1], _AREA_TO_SQM)


@register("Convert mass")
def op_convert_mass(data: str, args: list) -> str:
    a = normalize_args("Convert mass", args)
    return _convert_units(data, a[0], a[1], _MASS_TO_G)


@register("Convert speed")
def op_convert_speed(data: str, args: list) -> str:
    a = normalize_args("Convert speed", args)
    return _convert_units(data, a[0], a[1], _SPEED_TO_MPS)


@register("Convert data units")
def op_convert_data_units(data: str, args: list) -> str:
    a = normalize_args("Convert data units", args)
    return _convert_units(data, a[0], a[1], _DATA_TO_BITS, case_first=True)


# --- Coordinate Parsing & Conversion (DD, DMS, DDM, Geohash, UTM) ---
_GEOHASH_ALPHA = "0123456789bcdefghjkmnpqrstuvwxyz"


def _geohash_encode(lat, lon, precision=9):
    lat_int = [-90.0, 90.0]
    lon_int = [-180.0, 180.0]
    is_even = True
    bit = 0
    ch = 0
    res = []
    bits = [16, 8, 4, 2, 1]
    precision = max(1, min(12, int(precision)))
    while len(res) < precision:
        if is_even:
            mid = (lon_int[0] + lon_int[1]) / 2.0
            if lon >= mid:
                ch |= bits[bit]
                lon_int[0] = mid
            else:
                lon_int[1] = mid
        else:
            mid = (lat_int[0] + lat_int[1]) / 2.0
            if lat >= mid:
                ch |= bits[bit]
                lat_int[0] = mid
            else:
                lat_int[1] = mid
        is_even = not is_even
        if bit < 4:
            bit += 1
        else:
            res.append(_GEOHASH_ALPHA[ch])
            bit = 0
            ch = 0
    return "".join(res)


def _geohash_decode(gh):
    lat_int = [-90.0, 90.0]
    lon_int = [-180.0, 180.0]
    is_even = True
    for c in gh.strip().lower():
        if c not in _GEOHASH_ALPHA:
            raise ValueError("Invalid geohash character")
        cd = _GEOHASH_ALPHA.index(c)
        for mask in (16, 8, 4, 2, 1):
            if is_even:
                mid = (lon_int[0] + lon_int[1]) / 2.0
                if cd & mask:
                    lon_int[0] = mid
                else:
                    lon_int[1] = mid
            else:
                mid = (lat_int[0] + lat_int[1]) / 2.0
                if cd & mask:
                    lat_int[0] = mid
                else:
                    lat_int[1] = mid
            is_even = not is_even
    return (lat_int[0] + lat_int[1]) / 2.0, (lon_int[0] + lon_int[1]) / 2.0


def _latlon_to_utm(lat, lon):
    a = 6378137.0
    f = 1.0 / 298.257223563
    k0 = 0.9996
    e2 = f * (2 - f)
    ep2 = e2 / (1 - e2)
    zone = int((lon + 180.0) // 6) + 1
    lon0 = math.radians((zone - 1) * 6 - 180 + 3)
    phi = math.radians(lat)
    lam = math.radians(lon)
    N = a / math.sqrt(1 - e2 * math.sin(phi) ** 2)
    T = math.tan(phi) ** 2
    C = ep2 * math.cos(phi) ** 2
    A = math.cos(phi) * (lam - lon0)
    M = a * (
        (1 - e2 / 4 - 3 * e2**2 / 64 - 5 * e2**3 / 256) * phi
        - (3 * e2 / 8 + 3 * e2**2 / 32 + 45 * e2**3 / 1024) * math.sin(2 * phi)
        + (15 * e2**2 / 256 + 45 * e2**3 / 1024) * math.sin(4 * phi)
        - (35 * e2**3 / 3072) * math.sin(6 * phi)
    )
    easting = k0 * N * (
        A + (1 - T + C) * A**3 / 6
        + (5 - 18 * T + T**2 + 72 * C - 58 * ep2) * A**5 / 120
    ) + 500000.0
    northing = k0 * (
        M + N * math.tan(phi) * (
            A**2 / 2 + (5 - T + 9 * C + 4 * C**2) * A**4 / 24
            + (61 - 58 * T + T**2 + 600 * C - 330 * ep2) * A**6 / 720
        )
    )
    if lat < 0:
        northing += 10000000.0
    bands = "CDEFGHJKLMNPQRSTUVWXX"
    b_idx = max(0, min(len(bands) - 1, int((lat + 80) // 8)))
    return zone, bands[b_idx], easting, northing


def _parse_coords(text, in_fmt="Auto"):
    s = str(text).strip()
    if not s:
        raise ValueError("Empty coordinate")
    fmt_l = str(in_fmt or "Auto").lower()

    if "geohash" in fmt_l or (fmt_l == "auto" and re.fullmatch(r"[0-9bcdefghjkmnpqrstuvwxyz]{4,12}", s.lower())):
        return _geohash_decode(s)

    # DMS or DDM check
    dms_matches = re.findall(
        r"([NSEWnsew])?\s*([+-]?\d+(?:\.\d+)?)\s*[°d:]\s*(\d+(?:\.\d+)?)?\s*['′m:]?\s*(\d+(?:\.\d+)?)?\s*[\"″s]?\s*([NSEWnsew])?",
        s,
    )
    if len(dms_matches) >= 2:
        vals = []
        for d1, deg, mins, secs, d2 in dms_matches[:2]:
            dd = abs(float(deg)) + (float(mins) / 60.0 if mins else 0.0) + (float(secs) / 3600.0 if secs else 0.0)
            hemi = (d1 or d2 or "").upper()
            if hemi in ("S", "W") or str(deg).strip().startswith("-"):
                dd = -dd
            vals.append(dd)
        return vals[0], vals[1]

    # Simple Decimal Degrees
    nums = re.findall(r"([NSEWnsew])?\s*([+-]?\d+(?:\.\d+)?)\s*°?\s*([NSEWnsew])?", s)
    if len(nums) >= 2:
        coords = []
        for d1, num, d2 in nums[:2]:
            v = float(num)
            hemi = (d1 or d2 or "").upper()
            if hemi in ("S", "W") and v > 0:
                v = -v
            coords.append(v)
        return coords[0], coords[1]
    raise ValueError(f"Could not parse coordinates from: {s}")


def _format_dd_part(val, is_lat, fmt_name, compass_pos, prec):
    hemi = ("N" if val >= 0 else "S") if is_lat else ("E" if val >= 0 else "W")
    av = abs(val)
    fn = fmt_name.lower()
    if "minutes seconds" in fn:
        deg = int(av)
        rem = (av - deg) * 60.0
        mins = int(rem)
        secs = round((rem - mins) * 60.0, prec)
        core = f"{deg}° {mins}' {secs:.{prec}f}\""
    elif "decimal minutes" in fn:
        deg = int(av)
        mins = round((av - deg) * 60.0, prec)
        core = f"{deg}° {mins:.{prec}f}'"
    else:
        signed = val if compass_pos == "none" else av
        core = f"{signed:.{prec}f}°" if compass_pos != "none" else f"{signed:.{prec}f}"

    if compass_pos == "before":
        return f"{hemi} {core}"
    if compass_pos == "after":
        return f"{core} {hemi}"
    if ("minutes" in fn) and val < 0:
        return "-" + core
    return core


@register("Convert co-ordinate format")
def op_convert_coordinate(data: str, args: list) -> str:
    a = normalize_args("Convert co-ordinate format", args)
    in_fmt = str(a[0] or "Auto")
    out_fmt = str(a[2] or "Degrees Minutes Seconds")
    out_delim = _extract_delim(a[3], " ")
    compass = str(a[4] or "None").lower()
    prec = max(0, _to_int(a[5], 3))

    if not str(data).strip():
        return ""
    try:
        lat, lon = _parse_coords(data, in_fmt)
    except ValueError as e:
        return str(e)

    of = out_fmt.lower()
    if "geohash" in of:
        return _geohash_encode(lat, lon, max(1, prec if prec >= 4 else 9))
    if "universal transverse mercator" in of or "utm" in of:
        zone, band, east, north = _latlon_to_utm(lat, lon)
        return f"{zone}{band} {east:.{prec}f} {north:.{prec}f}"
    if "military grid" in of:
        zone, band, east, north = _latlon_to_utm(lat, lon)
        e5 = int(round(east)) % 100000
        n5 = int(round(north)) % 100000
        return f"{zone}{band} {e5:05d} {n5:05d}"
    if "ordnance survey" in of:
        zone, _, east, north = _latlon_to_utm(lat, lon)
        return f"E {int(round(east))} N {int(round(north))} (UTM Zone {zone})"

    p1 = _format_dd_part(lat, True, out_fmt, compass, prec)
    p2 = _format_dd_part(lon, False, out_fmt, compass, prec)
    return f"{p1}{out_delim}{p2}"


@register("Show on map")
def op_show_on_map(data: str, args: list) -> str:
    a = normalize_args("Show on map", args)
    zoom = max(1, min(19, _to_int(a[0], 13)))
    in_fmt = str(a[1] or "Auto")
    if not str(data).strip():
        return ""
    try:
        lat, lon = _parse_coords(data, in_fmt)
    except ValueError as e:
        return str(e)
    osm = f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map={zoom}/{lat:.6f}/{lon:.6f}"
    geojson = json.dumps({
        "type": "Feature",
        "geometry": {"type": "Point", "coordinates": [round(lon, 6), round(lat, 6)]},
        "properties": {"zoom": zoom},
    })
    return f"Latitude: {lat:.6f}, Longitude: {lon:.6f}\nOpenStreetMap: {osm}\nGeoJSON: {geojson}"


@register("Parse UNIX file permissions")
def op_parse_unix_perms(data: str, args: list) -> str:
    s = str(data).strip()
    if not s:
        return ""
    ftype = "Regular file (-)"
    special = 0
    mode = 0

    type_map = {
        "-": "Regular file (-)", "d": "Directory (d)", "l": "Symbolic link (l)",
        "c": "Character device (c)", "b": "Block device (b)", "p": "Named pipe / FIFO (p)",
        "s": "Socket (s)",
    }

    if re.fullmatch(r"[0-7]{3,4}", s):
        val = int(s, 8)
        special = (val >> 9) & 0o7
        mode = val & 0o777
    elif re.fullmatch(r"[-dlcbps]?[r-][w-][xsStT-][r-][w-][xsStT-][r-][w-][xtT-]", s):
        if len(s) == 10:
            ftype = type_map.get(s[0], ftype)
            triads = s[1:]
        else:
            triads = s
        for idx, off in enumerate((6, 3, 0)):
            t = triads[idx * 3:idx * 3 + 3]
            if t[0] == "r":
                mode |= 4 << off
            if t[1] == "w":
                mode |= 2 << off
            if t[2] in ("x", "s", "t"):
                mode |= 1 << off
            if idx == 0 and t[2] in ("s", "S"):
                special |= 4
            if idx == 1 and t[2] in ("s", "S"):
                special |= 2
            if idx == 2 and t[2] in ("t", "T"):
                special |= 1
    else:
        return f"Invalid UNIX permission string: {s}"

    def _sym_triad(bits, sp_bit, sp_ch):
        r = "r" if (bits & 4) else "-"
        w = "w" if (bits & 2) else "-"
        if sp_bit:
            x = sp_ch.lower() if (bits & 1) else sp_ch.upper()
        else:
            x = "x" if (bits & 1) else "-"
        return r + w + x

    u, g, o = (mode >> 6) & 7, (mode >> 3) & 7, mode & 7
    sym = "-" + _sym_triad(u, special & 4, "s") + _sym_triad(g, special & 2, "s") + _sym_triad(o, special & 1, "t")
    if ftype.endswith("(d)"):
        sym = "d" + sym[1:]
    elif ftype.endswith("(l)"):
        sym = "l" + sym[1:]

    def _desc(bits):
        p = []
        if bits & 4: p.append("Read")
        if bits & 2: p.append("Write")
        if bits & 1: p.append("Execute")
        return ", ".join(p) if p else "None"

    flags = []
    if special & 4: flags.append("SetUID")
    if special & 2: flags.append("SetGID")
    if special & 1: flags.append("Sticky bit")

    return (
        f"File type: {ftype}\n"
        f"Symbolic:  {sym}\n"
        f"Octal:     {special}{u}{g}{o}\n"
        f"Owner:     {_desc(u)}\n"
        f"Group:     {_desc(g)}\n"
        f"Other:     {_desc(o)}\n"
        f"Special:   {', '.join(flags) if flags else 'None'}"
    )


@register("Parse ObjectID timestamp")
def op_parse_objectid(data: str, args: list) -> str:
    s = re.sub(r"[^0-9a-fA-F]", "", str(data).strip())
    if not s:
        return ""
    if len(s) < 8:
        return "Invalid ObjectID (requires at least 8 hex characters / 4-byte timestamp)"
    ts = int(s[:8], 16)
    dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
    lines = [
        f"ISO-8601:  {dt.strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"Timestamp: {ts}",
    ]
    if len(s) >= 24:
        lines.append(f"Random/Machine: 0x{s[8:18]}")
        lines.append(f"Counter:        {int(s[18:24], 16)} (0x{s[18:24]})")
    return "\n".join(lines)


def _rgb_to_hsl(r, g, b):
    h, l, s = colorsys.rgb_to_hls(r / 255.0, g / 255.0, b / 255.0)
    return (h * 360.0) % 360.0, s * 100.0, l * 100.0


def _hsl_to_rgb(h, s, l):
    r, g, b = colorsys.hls_to_rgb((h % 360.0) / 360.0, max(0.0, min(1.0, l / 100.0)), max(0.0, min(1.0, s / 100.0)))
    return int(round(r * 255)), int(round(g * 255)), int(round(b * 255))


def _rgb_to_cmyk(r, g, b):
    if r == 0 and g == 0 and b == 0:
        return 0.0, 0.0, 0.0, 100.0
    rf, gf, bf = r / 255.0, g / 255.0, b / 255.0
    k = 1.0 - max(rf, gf, bf)
    c = (1.0 - rf - k) / (1.0 - k)
    m = (1.0 - gf - k) / (1.0 - k)
    y = (1.0 - bf - k) / (1.0 - k)
    return c * 100.0, m * 100.0, y * 100.0, k * 100.0


@register("Parse colour code")
def op_parse_colour_code(data: str, args: list) -> str:
    s = str(data).strip()
    if not s:
        return ""
    r = g = b = 0
    a = 1.0
    m_hex = re.fullmatch(r"#?([0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})", s)
    if m_hex:
        hx = m_hex.group(1)
        if len(hx) in (3, 4):
            hx = "".join(c * 2 for c in hx)
        r, g, b = int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16)
        if len(hx) == 8:
            a = round(int(hx[6:8], 16) / 255.0, 3)
    elif s.lower().startswith("rgb"):
        nums = [float(x) for x in re.findall(r"[+-]?\d+(?:\.\d+)?", s)]
        if len(nums) >= 3:
            r, g, b = int(nums[0]) & 255, int(nums[1]) & 255, int(nums[2]) & 255
            if len(nums) >= 4:
                a = max(0.0, min(1.0, nums[3]))
    elif s.lower().startswith("hsl"):
        nums = [float(x) for x in re.findall(r"[+-]?\d+(?:\.\d+)?", s)]
        if len(nums) >= 3:
            r, g, b = _hsl_to_rgb(nums[0], nums[1], nums[2])
            if len(nums) >= 4:
                a = max(0.0, min(1.0, nums[3]))
    elif s.lower().startswith("cmyk"):
        nums = [float(x) for x in re.findall(r"[+-]?\d+(?:\.\d+)?", s)]
        if len(nums) >= 4:
            c, m_, y, k = [ (v / 100.0 if v > 1.0 else v) for v in nums[:4] ]
            r = int(round(255 * (1 - c) * (1 - k)))
            g = int(round(255 * (1 - m_) * (1 - k)))
            b = int(round(255 * (1 - y) * (1 - k)))
    else:
        return f"Unrecognised colour code: {s}"

    h, sl, l = _rgb_to_hsl(r, g, b)
    c, m_, y, k = _rgb_to_cmyk(r, g, b)
    hex6 = f"#{r:02x}{g:02x}{b:02x}"
    hex8 = f"#{r:02x}{g:02x}{b:02x}{int(round(a * 255)):02x}"
    return (
        f"Hex:  {hex6} ({hex8})\n"
        f"RGB:  rgb({r}, {g}, {b})\n"
        f"RGBA: rgba({r}, {g}, {b}, {a:g})\n"
        f"HSL:  hsl({h:.1f}, {sl:.1f}%, {l:.1f}%)\n"
        f"CMYK: cmyk({c:.1f}%, {m_:.1f}%, {y:.1f}%, {k:.1f}%)"
    )


@register("Escape string")
def op_escape_string(data: str, args: list) -> str:
    a = normalize_args("Escape string", args)
    level = str(a[0] or "Special chars").lower()
    quote_opt = str(a[1] or "Single").lower()
    json_compat = _to_bool(a[2], False)
    es6_compat = _to_bool(a[3], True)
    upper_hex = _to_bool(a[4], False)

    q_ch = "'" if "single" in quote_opt else ('"' if "double" in quote_opt else "`")
    if json_compat:
        q_ch = '"'
    hx2 = "{:02X}" if upper_hex else "{:02x}"
    hx4 = "{:04X}" if upper_hex else "{:04x}"

    special = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f", "\\": "\\\\"}
    if not json_compat:
        special["\v"] = "\\v"
        special["\0"] = "\\0"

    out = []
    for ch in str(data):
        cp = ord(ch)
        if level == "everything":
            if cp <= 0xFF and not json_compat:
                out.append("\\x" + hx2.format(cp))
            elif cp <= 0xFFFF:
                out.append("\\u" + hx4.format(cp))
            elif es6_compat and not json_compat:
                out.append("\\u{" + (f"{cp:X}" if upper_hex else f"{cp:x}") + "}")
            else:
                cp2 = cp - 0x10000
                hi = 0xD800 + (cp2 >> 10)
                lo = 0xDC00 + (cp2 & 0x3FF)
                out.append("\\u" + hx4.format(hi) + "\\u" + hx4.format(lo))
        elif ch == q_ch:
            out.append("\\" + q_ch)
        elif ch in special:
            out.append(special[ch])
        elif level == "special chars" and (cp < 32 or cp >= 127):
            if cp <= 0xFF and not json_compat:
                out.append("\\x" + hx2.format(cp))
            elif cp <= 0xFFFF:
                out.append("\\u" + hx4.format(cp))
            elif es6_compat and not json_compat:
                out.append("\\u{" + (f"{cp:X}" if upper_hex else f"{cp:x}") + "}")
            else:
                cp2 = cp - 0x10000
                out.append("\\u" + hx4.format(0xD800 + (cp2 >> 10)) + "\\u" + hx4.format(0xDC00 + (cp2 & 0x3FF)))
        else:
            out.append(ch)
    return "".join(out)


@register("Unescape string")
def op_unescape_string(data: str, args: list) -> str:
    s = str(data)
    # Handle ES6 \u{XXXXX} first
    s = re.sub(r"\\u\{([0-9a-fA-F]{1,6})\}", lambda m: chr(int(m.group(1), 16)), s)
    out = []
    i = 0
    n = len(s)
    esc_map = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\\": "\\", "'": "'", '"': '"', "`": "`"}
    while i < n:
        if s[i] == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt in esc_map:
                out.append(esc_map[nxt]); i += 2; continue
            if nxt == "x" and i + 3 < n and re.fullmatch(r"[0-9a-fA-F]{2}", s[i + 2:i + 4]):
                out.append(chr(int(s[i + 2:i + 4], 16))); i += 4; continue
            if nxt == "u" and i + 5 < n and re.fullmatch(r"[0-9a-fA-F]{4}", s[i + 2:i + 6]):
                cp = int(s[i + 2:i + 6], 16)
                # Surrogate pair join
                if 0xD800 <= cp <= 0xDBFF and i + 11 < n and s[i + 6:i + 8] == "\\u" and re.fullmatch(r"[0-9a-fA-F]{4}", s[i + 8:i + 12]):
                    lo = int(s[i + 8:i + 12], 16)
                    if 0xDC00 <= lo <= 0xDFFF:
                        out.append(chr(0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)))
                        i += 12
                        continue
                out.append(chr(cp)); i += 6; continue
        out.append(s[i])
        i += 1
    return "".join(out)


@register("Sleep")
def op_sleep(data: str, args: list) -> str:
    # Cap sleep closely so Sublime UI / batch tests never freeze (>5s hard cap; default 1000ms -> 0.02s if unpassed)
    if not args:
        time.sleep(0.01)
        return data
    a = normalize_args("Sleep", args)
    ms = _to_float(a[0], 1000.0)
    sec = max(0.0, min(ms / 1000.0, 5.0))
    time.sleep(sec)
    return data


@register("File Tree")
def op_file_tree(data: str, args: list) -> str:
    a = normalize_args("File Tree", args)
    path_sep = unescape_c(a[0]) if a[0] else "/"
    line_delim = _extract_delim(a[1], "\n")
    raw_paths = [p.strip() for p in (str(data).split(line_delim) if line_delim else [str(data)]) if p.strip()]
    if not raw_paths:
        return ""

    tree = {}
    for p in raw_paths:
        segs = [seg for seg in p.split(path_sep) if seg != ""]
        cur = tree
        for seg in segs:
            cur = cur.setdefault(seg, {})

    out = []

    def _render(node, prefix=""):
        keys = list(node.keys())
        for idx, k in enumerate(keys):
            last = idx == len(keys) - 1
            branch = "└── " if last else "├── "
            out.append(prefix + branch + k)
            if node[k]:
                _render(node[k], prefix + ("    " if last else "│   "))

    _render(tree)
    return "\n".join(out)


# ===========================================================================
# 4. DATE / TIME (9 operations)
# ===========================================================================

_TZ_OFFSETS_MINUTES = {
    "UTC": 0, "GMT": 0, "Z": 0, "ZULU": 0, "UNIVERSAL": 0, "ETC/UTC": 0, "ETC/GMT": 0,
    "EST": -300, "EDT": -240, "CST": -360, "CDT": -300, "MST": -420, "MDT": -360,
    "PST": -480, "PDT": -420, "HST": -600, "CET": 60, "CEST": 120, "EET": 120, "WET": 0,
    "AMERICA/NEW_YORK": -300, "US/EASTERN": -300, "EST5EDT": -300,
    "AMERICA/CHICAGO": -360, "US/CENTRAL": -360, "CST6CDT": -360,
    "AMERICA/DENVER": -420, "US/MOUNTAIN": -420, "MST7MDT": -420,
    "AMERICA/LOS_ANGELES": -480, "US/PACIFIC": -480, "PST8PDT": -480,
    "EUROPE/LONDON": 0, "GB": 0, "EUROPE/PARIS": 60, "EUROPE/BERLIN": 60,
    "EUROPE/MADRID": 60, "EUROPE/ROME": 60, "EUROPE/AMSTERDAM": 60,
    "EUROPE/JERUSALEM": 120, "ASIA/JERUSALEM": 120, "ISRAEL": 120, "ASIA/TEL_AVIV": 120,
    "EUROPE/ATHENS": 120, "EUROPE/MOSCOW": 180,
    "ASIA/DUBAI": 240, "ASIA/KOLKATA": 330, "ASIA/CALCUTTA": 330,
    "ASIA/BANGKOK": 420, "ASIA/SHANGHAI": 480, "ASIA/SINGAPORE": 480,
    "ASIA/HONG_KONG": 480, "PRC": 480, "ASIA/TOKYO": 540, "JAPAN": 540,
    "ASIA/SEOUL": 540, "AUSTRALIA/SYDNEY": 600, "PACIFIC/AUCKLAND": 720, "NZ": 720,
}


def _resolve_tz(tz_name):
    if not tz_name:
        return datetime.timezone.utc
    s = str(tz_name).strip()
    up = s.upper()
    if up in _TZ_OFFSETS_MINUTES:
        return datetime.timezone(datetime.timedelta(minutes=_TZ_OFFSETS_MINUTES[up]), name=s)
    m = re.match(r"^ETC/GMT([+-]\d{1,2})$", up)
    if m:
        # POSIX Etc/GMT+5 means UTC-5
        hrs = -int(m.group(1))
        return datetime.timezone(datetime.timedelta(hours=hrs), name=s)
    m2 = re.match(r"^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?$", up)
    if m2:
        sign = 1 if m2.group(1) == "+" else -1
        hrs = int(m2.group(2))
        mins = int(m2.group(3) or 0)
        return datetime.timezone(datetime.timedelta(minutes=sign * (hrs * 60 + mins)), name=s)
    return datetime.timezone.utc


_MOMENT_TO_STRFTIME = [
    ("YYYY", "%Y"),
    ("YY", "%y"),
    ("MMMM", "%B"),
    ("MMM", "%b"),
    ("MM", "%m"),
    ("dddd", "%A"),
    ("ddd", "%a"),
    ("Do", "%d"),
    ("DD", "%d"),
    ("HH", "%H"),
    ("hh", "%I"),
    ("mm", "%M"),
    ("ss", "%S"),
    ("SSS", "%f"),
    ("ZZ", "%z"),
    ("Z", "%z"),
    ("A", "%p"),
]


def _moment_to_strftime(fmt):
    # Replace Moment tokens carefully in single pass so %B / %A letters don't get re-matched!
    token_re = re.compile(r"\[[^\]]*\]|YYYY|YY|MMMM|MMM|MM|M|dddd|ddd|Do|DD|D|HH|H|hh|h|mm|m|ss|s|SSS|ZZ|Z|A|a|X|x|z")
    map_dict = dict(_MOMENT_TO_STRFTIME)
    map_dict.update({"M": "%m", "D": "%d", "H": "%H", "h": "%I", "m": "%M", "s": "%S", "a": "%p", "z": "%Z"})

    def _sub(m):
        tok = m.group(0)
        if tok.startswith("[") and tok.endswith("]"):
            return tok[1:-1]
        return map_dict.get(tok, tok)

    return token_re.sub(_sub, fmt)


def _ordinal(n):
    if 11 <= (n % 100) <= 13:
        return f"{n}th"
    return f"{n}" + {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")


_MOMENT_STRFTIME = {
    "YY": "%y", "MMMM": "%B", "MMM": "%b", "MM": "%m",
    "dddd": "%A", "ddd": "%a", "DD": "%d", "HH": "%H",
    "hh": "%I", "mm": "%M", "ss": "%S",
}


def _format_moment(dt, fmt):
    if fmt == "X":
        return str(int(dt.timestamp()))
    if fmt == "x":
        return str(int(round(dt.timestamp() * 1000)))

    token_re = re.compile(r"\[[^\]]*\]|YYYY|YY|MMMM|MMM|MM|M|dddd|ddd|Do|DD|D|HH|H|hh|h|mm|m|ss|s|SSS|ZZ|Z|A|a|X|x|z")

    def _rep(m):
        t = m.group(0)
        if t.startswith("[") and t.endswith("]"):
            return t[1:-1]
        if t in _MOMENT_STRFTIME:
            return dt.strftime(_MOMENT_STRFTIME[t])
        if t == "YYYY": return f"{dt.year:04d}"
        if t == "M": return str(dt.month)
        if t == "Do": return _ordinal(dt.day)
        if t == "D": return str(dt.day)
        if t == "H": return str(dt.hour)
        if t == "h": return str(int(dt.strftime("%I")))
        if t == "m": return str(dt.minute)
        if t == "s": return str(dt.second)
        if t == "SSS": return f"{dt.microsecond // 1000:03d}"
        if t in ("Z", "ZZ"):
            off = dt.utcoffset() or datetime.timedelta(0)
            tot = int(off.total_seconds() // 60)
            sgn = "+" if tot >= 0 else "-"
            tot = abs(tot)
            return f"{sgn}{tot // 60:02d}{':' if t == 'Z' else ''}{tot % 60:02d}"
        if t in ("A", "a"):
            return dt.strftime("%p").upper() if t == "A" else dt.strftime("%p").lower()
        if t == "X": return str(int(dt.timestamp()))
        if t == "x": return str(int(round(dt.timestamp() * 1000)))
        if t == "z": return dt.tzname() or "UTC"
        return t

    return token_re.sub(_rep, fmt)


def _parse_datetime_smart(text, fmt="", tz_name="UTC"):
    s = str(text).strip()
    tz = _resolve_tz(tz_name)
    if not s:
        raise ValueError("Empty date/time string")

    if fmt == "X":
        return datetime.datetime.fromtimestamp(float(s), tz=tz)
    if fmt == "x":
        return datetime.datetime.fromtimestamp(float(s) / 1000.0, tz=tz)

    # Clean ordinal suffixes like 26th -> 26
    s_clean = re.sub(r"(\d)(?:st|nd|rd|th)\b", r"\1", s)

    candidates = []
    if fmt:
        sf = _moment_to_strftime(fmt)
        candidates.append(sf)
        # Also allow without trailing timezone tokens if input omitted them
        candidates.append(re.sub(r"\s*%z\s*%Z$|\s*%z$", "", sf))

    candidates.extend([
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y",
        "%a, %d %b %Y %H:%M:%S %Z",
        "%a, %d %b %Y %H:%M:%S %z",
        "%A %d %B %Y %H:%M:%S",
    ])

    # Normalize ISO +00:00 colon in timezone offset for Python 3.7 strptime compatibility
    s_norm = re.sub(r"([+-]\d{2}):(\d{2})$", r"\1\2", s_clean)
    for cand in candidates:
        for target in (s_norm, s_clean):
            try:
                dt = datetime.datetime.strptime(target, cand)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=tz)
                return dt
            except ValueError:
                continue

    # Pure UNIX timestamp fallback
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", s):
        val = float(s)
        if abs(val) > 1e11:
            val /= 1000.0
        return datetime.datetime.fromtimestamp(val, tz=tz)

    raise ValueError(f"Unable to parse datetime '{s}'")


def _unit_divisor(units_str):
    u = str(units_str or "Seconds (s)").lower()
    if "nano" in u or "(ns)" in u:
        return 1e9
    if "micro" in u or "μs" in u or "µs" in u or "(us)" in u:
        return 1e6
    if "milli" in u or "(ms)" in u:
        return 1e3
    return 1.0


@register("From UNIX Timestamp")
def op_from_unix_timestamp(data: str, args: list) -> str:
    a = normalize_args("From UNIX Timestamp", args)
    div = _unit_divisor(a[0])
    s = str(data).strip()
    if not s:
        return ""
    try:
        val = float(s) / div
    except ValueError:
        return f"Invalid timestamp: {s}"
    dt = datetime.datetime.fromtimestamp(val, tz=datetime.timezone.utc)
    if div > 1 and dt.microsecond:
        return dt.strftime("%a %d %B %Y %H:%M:%S") + f".{dt.microsecond // 1000:03d} UTC"
    return dt.strftime("%a %d %B %Y %H:%M:%S UTC")


@register("To UNIX Timestamp")
def op_to_unix_timestamp(data: str, args: list) -> str:
    a = normalize_args("To UNIX Timestamp", args)
    mult = _unit_divisor(a[0])
    as_utc = _to_bool(a[1], True)
    show_parsed = _to_bool(a[2], True)
    s = str(data).strip()
    if not s:
        return ""
    try:
        dt = _parse_datetime_smart(s, "", "UTC" if as_utc else "")
    except ValueError as e:
        return str(e)
    ts = int(round(dt.timestamp() * mult))
    if show_parsed:
        return f"{ts} ({dt.strftime('%a %d %B %Y %H:%M:%S UTC')})"
    return str(ts)


@register("Parse DateTime")
def op_parse_datetime(data: str, args: list) -> str:
    a = normalize_args("Parse DateTime", args)
    fmt = unescape_c(a[1]) if a[1] else str(a[0] or "")
    tz_name = str(a[2] or "UTC")
    s = str(data).strip()
    if not s:
        return ""
    try:
        dt = _parse_datetime_smart(s, fmt, tz_name)
    except ValueError as e:
        return str(e)
    year, month = dt.year, dt.month
    leap = calendar.isleap(year)
    days_in_month = calendar.monthrange(year, month)[1]
    day_of_year = dt.timetuple().tm_yday
    iso_week = dt.isocalendar()[1]
    quarter = (month - 1) // 3 + 1
    return (
        f"Date: {dt.strftime('%A %d %B %Y')}\n"
        f"Time: {dt.strftime('%H:%M:%S')}\n"
        f"Period: {dt.strftime('%p')}\n"
        f"Timezone: {dt.tzname() or tz_name}\n"
        f"Leap year: {leap}\n"
        f"Days in month: {days_in_month}\n"
        f"\n"
        f"Day of year: {day_of_year}\n"
        f"Week number: {iso_week}\n"
        f"Quarter: {quarter}"
    )


@register("Translate DateTime Format")
def op_translate_datetime(data: str, args: list) -> str:
    a = normalize_args("Translate DateTime Format", args)
    in_fmt = unescape_c(a[1]) if a[1] else str(a[0] or "")
    in_tz = str(a[2] or "UTC")
    out_fmt = unescape_c(a[3]) if a[3] else "YYYY-MM-DD HH:mm:ss"
    out_tz = _resolve_tz(a[4] or "UTC")
    s = str(data).strip()
    if not s:
        return ""
    try:
        dt = _parse_datetime_smart(s, in_fmt, in_tz)
    except ValueError as e:
        return str(e)
    dt_out = dt.astimezone(out_tz)
    return _format_moment(dt_out, out_fmt)


@register("DateTime Delta")
def op_datetime_delta(data: str, args: list) -> str:
    a = normalize_args("DateTime Delta", args)
    in_fmt = unescape_c(a[1]) if a[1] else str(a[0] or "DD/MM/YYYY HH:mm:ss")
    op_dir = str(a[2] or "Add").lower()
    days = _to_float(a[3], 0)
    hours = _to_float(a[4], 0)
    minutes = _to_float(a[5], 0)
    seconds = _to_float(a[6], 0)

    s = str(data).strip()
    if not s:
        return ""
    # If two dates separated by newline/blank line and delta args are all 0, also support diffing two dates!
    parts = [p.strip() for p in re.split(r"\n\s*\n|\n", s) if p.strip()]
    if len(parts) >= 2 and days == 0 and hours == 0 and minutes == 0 and seconds == 0:
        try:
            d1 = _parse_datetime_smart(parts[0], in_fmt, "UTC")
            d2 = _parse_datetime_smart(parts[1], in_fmt, "UTC")
            diff_sec = int((d2 - d1).total_seconds())
            sgn = "-" if diff_sec < 0 else ""
            ab = abs(diff_sec)
            dd, rem = divmod(ab, 86400)
            hh, rem = divmod(rem, 3600)
            mm, ss = divmod(rem, 60)
            return f"{sgn}{dd} days, {hh} hours, {mm} minutes, {ss} seconds ({diff_sec}s)"
        except ValueError:
            pass

    try:
        dt = _parse_datetime_smart(s, in_fmt, "UTC")
    except ValueError as e:
        return str(e)
    delta = datetime.timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)
    res = (dt - delta) if "sub" in op_dir else (dt + delta)
    return _format_moment(res, in_fmt if in_fmt else "YYYY-MM-DD HH:mm:ss")


_FILETIME_EPOCH_DIFF_100NS = 116444736000000000  # 1601-01-01 to 1970-01-01 in 100ns ticks


@register("Windows Filetime to UNIX Timestamp")
def op_filetime_to_unix(data: str, args: list) -> str:
    a = normalize_args("Windows Filetime to UNIX Timestamp", args)
    out_units = str(a[0] or "Seconds (s)")
    in_fmt = str(a[1] or "Decimal").lower()
    s = str(data).strip()
    if not s:
        return ""
    try:
        if "little" in in_fmt:
            b = hex_to_bytes(s).ljust(8, b"\x00")[:8]
            ft = int.from_bytes(b, "little")
        elif "hex" in in_fmt:
            ft = int(re.sub(r"^0x|[^0-9a-fA-F]", "", s), 16)
        else:
            ft = int(s)
    except ValueError:
        return f"Invalid Windows Filetime: {s}"

    unix_ns = (ft - _FILETIME_EPOCH_DIFF_100NS) * 100
    return str(unix_ns // (1000000000 // int(_unit_divisor(out_units))))


@register("UNIX Timestamp to Windows Filetime")
def op_unix_to_filetime(data: str, args: list) -> str:
    a = normalize_args("UNIX Timestamp to Windows Filetime", args)
    in_units = str(a[0] or "Seconds (s)").lower()
    out_fmt = str(a[1] or "Decimal").lower()
    s = str(data).strip()
    if not s:
        return ""
    try:
        val = float(s)
    except ValueError:
        return f"Invalid UNIX timestamp: {s}"

    ticks_100ns = int(round(val * 10000000.0 / _unit_divisor(in_units)))

    ft = ticks_100ns + _FILETIME_EPOCH_DIFF_100NS
    if "little" in out_fmt:
        return ft.to_bytes(8, "little", signed=False).hex()
    if "hex" in out_fmt:
        return f"{ft:016x}"
    return str(ft)


_DATE_REGEX = re.compile(
    r"\b(?:"
    r"(?:19|20)\d\d[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])"
    r"(?:[T ](?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"|(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:19|20)\d\d"
    r"(?:[T ](?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?)?"
    r"|(?:0?[1-9]|[12]\d|3[01])\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(?:19|20)\d\d"
    r"|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(?:0?[1-9]|[12]\d|3[01]),?\s+(?:19|20)\d\d"
    r")\b",
    re.IGNORECASE,
)


@register("Extract dates")
def op_extract_dates(data: str, args: list) -> str:
    a = normalize_args("Extract dates", args)
    disp_total = _to_bool(a[0], False)
    found = [m.group(0) for m in _DATE_REGEX.finditer(str(data))]
    body = "\n".join(found)
    if disp_total:
        return f"Total found: {len(found)}\n\n{body}" if body else "Total found: 0"
    return body


@register("Get Time")
def op_get_time(data: str, args: list) -> str:
    a = normalize_args("Get Time", args)
    mult = _unit_divisor(a[0])
    now = time.time()
    return str(int(round(now * mult)))
