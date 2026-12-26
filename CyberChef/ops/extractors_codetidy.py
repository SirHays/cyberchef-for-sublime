"""Extractors (18) and Code tidy (24) operations for CyberChef Sublime plugin."""
import base64
import collections
import datetime
import hashlib
import html
import html.parser
import ipaddress
import json
import re
import struct
import xml.dom.minidom
import xml.etree.ElementTree as ET

from .core import (
    hex_to_bytes,
    latin1_bytes,
    normalize_args,
    register,
    to_bool as _to_bool,
    to_bytes,
    to_int as _to_int,
    unescape_c,
)


def _dedup_seq(seq):
    seen, unhashable, out = set(), [], []
    for x in seq:
        try:
            if x not in seen:
                seen.add(x)
                out.append(x)
        except TypeError:
            if x not in unhashable:
                unhashable.append(x)
                out.append(x)
    return out


def _parse_query_lit(s):
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        return True, s[1:-1]
    if s in ("true", "false"):
        return True, s == "true"
    if s == "null":
        return True, None
    if re.fullmatch(r"[+-]?\d+", s):
        return True, int(s)
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", s):
        return True, float(s)
    try:
        return True, float(s)
    except ValueError:
        return False, s


def _cmp_values(lhs, op, rhs):
    try:
        if op in ("==", "="): return lhs == rhs
        if op == "!=": return lhs != rhs
        if op == "<": return lhs < rhs
        if op == "<=": return lhs <= rhs
        if op == ">": return lhs > rhs
        if op == ">=": return lhs >= rhs
    except TypeError:
        return False
    return False


def _finalize_extracted(items, disp_total=False, sort_items=False, unique_items=False, sort_key=None):
    res = list(items)
    if unique_items:
        res = list(dict.fromkeys(res))
    if sort_items:
        res.sort(key=sort_key)
    body = "\n".join(res)
    if disp_total:
        return f"Total found: {len(res)}\n\n{body}" if body else "Total found: 0"
    return body


# ===========================================================================
# 1. EXTRACTORS (18 operations)
# ===========================================================================

@register("Strings")
def op_strings(data: str, args: list) -> str:
    a = normalize_args("Strings", args)
    enc = str(a[0] or "Single byte").lower()
    min_len = max(1, _to_int(a[1], 4))
    match_opt = str(a[2] or "Alphanumeric + punctuation (A)").lower()
    disp_total = _to_bool(a[3], False)
    do_sort = _to_bool(a[4], False)
    do_unique = _to_bool(a[5], False)

    b = to_bytes(data)
    null_term = "null-terminated" in match_opt
    all_print = "all printable" in match_opt

    if all_print:
        valid_byte = lambda x: (32 <= x <= 126) or x in (9, 10, 13)
    else:
        # Alphanumeric + standard punctuation/space
        valid_byte = lambda x: 32 <= x <= 126

    found = []

    def _scan_single(buf):
        cur = []
        for idx, x in enumerate(buf):
            if valid_byte(x):
                cur.append(chr(x))
            else:
                if len(cur) >= min_len and (not null_term or x == 0):
                    found.append("".join(cur))
                cur = []
        if len(cur) >= min_len and not null_term:
            found.append("".join(cur))

    def _scan_utf16(buf, little=True):
        for offset in (0, 1):
            cur = []
            i = offset
            while i + 1 < len(buf):
                lo, hi = (buf[i], buf[i + 1]) if little else (buf[i + 1], buf[i])
                if hi == 0 and valid_byte(lo):
                    cur.append(chr(lo))
                else:
                    if len(cur) >= min_len and (not null_term or (lo == 0 and hi == 0)):
                        found.append("".join(cur))
                    cur = []
                i += 2
            if len(cur) >= min_len and not null_term:
                found.append("".join(cur))

    if "single" in enc or enc == "all":
        _scan_single(b)
    if "little" in enc or enc == "all":
        _scan_utf16(b, little=True)
    if "big" in enc or enc == "all":
        _scan_utf16(b, little=False)

    return _finalize_extracted(found, disp_total, do_sort, do_unique)


_IPV4_CAND_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")
_IPV6_CAND_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
    r"|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){1,7}:(?![0-9a-fA-F])"
    r"|(?<![0-9a-fA-F])::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
    r"|(?<![0-9a-fA-F:])[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5}::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5}(?![0-9a-fA-F:])"
)


@register("Extract IP addresses")
def op_extract_ips(data: str, args: list) -> str:
    a = normalize_args("Extract IP addresses", args)
    want_v4 = _to_bool(a[0], True)
    want_v6 = _to_bool(a[1], False)
    rm_local = _to_bool(a[2], False)
    disp_total = _to_bool(a[3], False)
    do_sort = _to_bool(a[4], False)
    do_unique = _to_bool(a[5], False)

    s = str(data)
    found = []
    if want_v4:
        for m in _IPV4_CAND_RE.finditer(s):
            cand = m.group(0)
            try:
                ip = ipaddress.IPv4Address(cand)
                if rm_local and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified):
                    continue
                found.append(cand)
            except ValueError:
                pass
    if want_v6:
        for m in _IPV6_CAND_RE.finditer(s):
            cand = m.group(0)
            try:
                ipaddress.IPv6Address(cand)
                found.append(cand)
            except ValueError:
                pass

    def _key(ip_s):
        try:
            obj = ipaddress.ip_address(ip_s)
            return (obj.version, int(obj))
        except ValueError:
            return (9, ip_s)

    return _finalize_extracted(found, disp_total, do_sort, do_unique, sort_key=_key)


_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}")


@register("Extract email addresses")
def op_extract_emails(data: str, args: list) -> str:
    a = normalize_args("Extract email addresses", args)
    found = [m.group(0) for m in _EMAIL_RE.finditer(str(data))]
    return _finalize_extracted(found, _to_bool(a[0], False), _to_bool(a[1], False), _to_bool(a[2], False))


_MAC_RE = re.compile(
    r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b"
    r"|\b(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}\b"
    r"|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b"
)


@register("Extract MAC addresses")
def op_extract_macs(data: str, args: list) -> str:
    a = normalize_args("Extract MAC addresses", args)
    found = [m.group(0) for m in _MAC_RE.finditer(str(data))]
    return _finalize_extracted(found, _to_bool(a[0], False), _to_bool(a[1], False), _to_bool(a[2], False))


_URL_RE = re.compile(r"\b(?:https?|ftp|ws|wss|file)://[^\s<>\"'`)\]]+")


@register("Extract URLs")
def op_extract_urls(data: str, args: list) -> str:
    a = normalize_args("Extract URLs", args)
    found = [m.group(0).rstrip(".,;!?") for m in _URL_RE.finditer(str(data))]
    return _finalize_extracted(found, _to_bool(a[0], False), _to_bool(a[1], False), _to_bool(a[2], False))


@register("Extract domains")
def op_extract_domains(data: str, args: list) -> str:
    a = normalize_args("Extract domains", args)
    disp_total = _to_bool(a[0], False)
    do_sort = _to_bool(a[1], False)
    do_unique = _to_bool(a[2], False)
    allow_under = _to_bool(a[3], False)
    label = r"[a-zA-Z0-9_](?:[a-zA-Z0-9_\-]{0,61}[a-zA-Z0-9_])?" if allow_under else r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
    rx = re.compile(rf"\b(?:{label}\.)+[a-zA-Z]{{2,24}}\b")
    found = [m.group(0) for m in rx.finditer(str(data))]
    return _finalize_extracted(found, disp_total, do_sort, do_unique)


_WIN_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9_.\-]+\\)(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n\s]+")
_UNIX_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])/(?:[A-Za-z0-9._\-]+/)*[A-Za-z0-9._\-]+")


@register("Extract file paths")
def op_extract_file_paths(data: str, args: list) -> str:
    a = normalize_args("Extract file paths", args)
    want_win = _to_bool(a[0], True)
    want_unix = _to_bool(a[1], True)
    disp_total = _to_bool(a[2], False)
    do_sort = _to_bool(a[3], False)
    do_unique = _to_bool(a[4], False)

    s = str(data)
    found = []
    if want_win:
        found.extend(m.group(0) for m in _WIN_PATH_RE.finditer(s))
    if want_unix:
        # Exclude URL protocol `://domain/path` host fragments
        s_no_url = re.sub(r"[A-Za-z]+://[^\s/]+", "", s)
        found.extend(m.group(0) for m in _UNIX_PATH_RE.finditer(s_no_url))
    return _finalize_extracted(found, disp_total, do_sort, do_unique)


_CRYPT_HASH_PATTERNS = [
    ("bcrypt", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")),
    ("sha512crypt", re.compile(r"\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}")),
    ("sha256crypt", re.compile(r"\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}")),
    ("md5crypt", re.compile(r"\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}")),
    ("argon2", re.compile(r"\$argon2(?:i|d|id)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+")),
]
_HEX_HASH_PATTERNS = [
    (label, re.compile(rf"(?<![0-9a-fA-F])[0-9a-fA-F]{{{hlen}}}(?![0-9a-fA-F])"))
    for hlen, label in sorted({
        32: "MD5 / NTLM",
        40: "SHA-1 / RIPEMD-160",
        56: "SHA-224",
        64: "SHA-256",
        96: "SHA-384",
        128: "SHA-512",
    }.items(), reverse=True)
]


@register("Extract hashes")
def op_extract_hashes(data: str, args: list) -> str:
    a = normalize_args("Extract hashes", args)
    target_len = max(4, _to_int(a[0], 40))
    all_hashes = _to_bool(a[1], False)
    disp_total = _to_bool(a[2], False)

    s = str(data)
    if not all_hashes:
        rx = re.compile(rf"(?<![0-9a-fA-F])[0-9a-fA-F]{{{target_len}}}(?![0-9a-fA-F])")
        return _finalize_extracted([m.group(0) for m in rx.finditer(s)], disp_total)

    results = [f"[{name}] {m.group(0)}" for name, rx in _CRYPT_HASH_PATTERNS + _HEX_HASH_PATTERNS for m in rx.finditer(s)]
    return _finalize_extracted(results, disp_total)


@register("XPath expression")
def op_xpath(data: str, args: list) -> str:
    a = normalize_args("XPath expression", args)
    xpath = str(a[0] or "").strip()
    delim = unescape_c(a[1]) if a[1] is not None else "\n"
    s = str(data).strip()
    if not s:
        return ""
    try:
        root = ET.fromstring(s)
    except ET.ParseError as e:
        return f"Invalid XML: {e}"
    if not xpath:
        return ET.tostring(root, encoding="unicode")

    want_text = False
    want_attr = None
    xp = xpath
    if xp.endswith("/text()"):
        want_text = True
        xp = xp[:-7] or "."
    else:
        m_attr = re.search(r"/@([A-Za-z0-9_:\-.]+)$", xp)
        if m_attr:
            want_attr = m_attr.group(1)
            xp = xp[:m_attr.start()] or "."

    # Translate leading absolute `/root/...` or `//...` for ElementTree compatibility
    nodes = []
    if xp in ("/", "."):
        nodes = [root]
    elif xp.startswith("//"):
        sub = "." + xp
        nodes = ([root] if xp[2:] == root.tag else []) + root.findall(sub)
    elif xp.startswith("/"):
        rest = xp[1:]
        parts = rest.split("/", 1)
        if parts[0] in (root.tag, "*"):
            if len(parts) == 1:
                nodes = [root]
            else:
                nodes = root.findall("./" + parts[1])
        else:
            nodes = []
    else:
        nodes = root.findall(xp)

    out = []
    for nd in nodes:
        if want_attr is not None:
            if want_attr in nd.attrib:
                out.append(nd.attrib[want_attr])
        elif want_text:
            out.append("".join(nd.itertext()))
        else:
            out.append(ET.tostring(nd, encoding="unicode").strip())
    return delim.join(out)


# --- Pure-Python JSONPath Evaluator ---
def _jpath_eval(root, query):
    q = query.strip()
    if not q or q == "$":
        return [root]
    if q.startswith("$"):
        q = q[1:]

    # Tokenize JSONPath into operations: ('child', key), ('wildcard',), ('descend', key), ('slice', spec), ('filter', expr)
    tokens = []
    i = 0
    n = len(q)
    while i < n:
        if q.startswith("..", i):
            i += 2
            if i < n and q[i] == "*":
                tokens.append(("descend", "*")); i += 1
            elif i < n and q[i] == "[":
                end = q.find("]", i)
                inner = q[i + 1:end].strip("'\"")
                tokens.append(("descend", inner)); i = end + 1
            else:
                m = re.match(r"[A-Za-z0-9_\-]+", q[i:])
                key = m.group(0) if m else "*"
                tokens.append(("descend", key))
                i += len(m.group(0)) if m else 0
        elif q[i] == ".":
            i += 1
            if i < n and q[i] == "*":
                tokens.append(("wildcard",)); i += 1
            else:
                m = re.match(r"[A-Za-z0-9_\-]+", q[i:])
                if m:
                    tokens.append(("child", m.group(0)))
                    i += len(m.group(0))
        elif q[i] == "[":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if q[j] == "[": depth += 1
                elif q[j] == "]": depth -= 1
                j += 1
            inner = q[i + 1:j - 1].strip()
            i = j
            if inner == "*":
                tokens.append(("wildcard",))
            elif inner.startswith("?(") and inner.endswith(")"):
                tokens.append(("filter", inner[2:-1].strip()))
            elif (inner.startswith("'") and inner.endswith("'")) or (inner.startswith('"') and inner.endswith('"')):
                tokens.append(("child", inner[1:-1]))
            elif ":" in inner:
                tokens.append(("slice", inner))
            elif "," in inner:
                tokens.append(("multi", [p.strip().strip("'\"") for p in inner.split(",")]))
            else:
                tokens.append(("index", inner))
        else:
            m = re.match(r"[A-Za-z0-9_\-]+", q[i:])
            if m:
                tokens.append(("child", m.group(0)))
                i += len(m.group(0))
            else:
                i += 1

    def _all_descendants(node):
        res = [node]
        if isinstance(node, dict):
            for v in node.values():
                res.extend(_all_descendants(v))
        elif isinstance(node, list):
            for v in node:
                res.extend(_all_descendants(v))
        return res

    def _eval_filter(item, expr):
        # Support @.field op val or @.field (truthiness)
        m = re.match(r"^@\.([A-Za-z0-9_.\-]+)\s*(==|!=|<=|>=|<|>)\s*(.+)$", expr)
        if not m:
            m_tr = re.match(r"^@\.([A-Za-z0-9_.\-]+)$", expr)
            if m_tr and isinstance(item, dict):
                cur = item
                for k in m_tr.group(1).split("."):
                    if isinstance(cur, dict) and k in cur:
                        cur = cur[k]
                    else:
                        return False
                return bool(cur)
            return False
        path, op, rhs_s = m.group(1), m.group(2), m.group(3).strip()
        cur = item
        for k in path.split("."):
            if isinstance(cur, dict) and k in cur:
                cur = cur[k]
            else:
                return False
        _, rhs = _parse_query_lit(rhs_s)
        return _cmp_values(cur, op, rhs)

    current = [root]
    for kind, *rest in tokens:
        nxt = []
        for node in current:
            if kind == "child":
                k = rest[0]
                if isinstance(node, dict) and k in node:
                    nxt.append(node[k])
                elif isinstance(node, list) and re.fullmatch(r"-?\d+", k):
                    idx = int(k)
                    if -len(node) <= idx < len(node):
                        nxt.append(node[idx])
            elif kind == "index":
                k = rest[0]
                if isinstance(node, list) and re.fullmatch(r"-?\d+", k):
                    idx = int(k)
                    if -len(node) <= idx < len(node):
                        nxt.append(node[idx])
                elif isinstance(node, dict) and k in node:
                    nxt.append(node[k])
            elif kind == "wildcard":
                if isinstance(node, dict):
                    nxt.extend(node.values())
                elif isinstance(node, list):
                    nxt.extend(node)
            elif kind == "slice":
                if isinstance(node, list):
                    parts = [int(p) if p.strip() != "" else None for p in rest[0].split(":")]
                    sl = slice(*parts[:3])
                    nxt.extend(node[sl])
            elif kind == "multi":
                for k in rest[0]:
                    if isinstance(node, dict) and k in node:
                        nxt.append(node[k])
                    elif isinstance(node, list) and re.fullmatch(r"-?\d+", k):
                        idx = int(k)
                        if -len(node) <= idx < len(node):
                            nxt.append(node[idx])
            elif kind == "descend":
                k = rest[0]
                for d in _all_descendants(node):
                    if k == "*":
                        if isinstance(d, dict): nxt.extend(d.values())
                        elif isinstance(d, list): nxt.extend(d)
                    elif isinstance(d, dict) and k in d:
                        nxt.append(d[k])
            elif kind == "filter":
                items = node if isinstance(node, list) else (list(node.values()) if isinstance(node, dict) else [])
                for it in items:
                    if _eval_filter(it, rest[0]):
                        nxt.append(it)
        current = nxt
    return current


def _json_scalar_or_dump(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


@register("JPath expression")
def op_jpath(data: str, args: list) -> str:
    a = normalize_args("JPath expression", args)
    query = str(a[0] or "").strip()
    delim = unescape_c(a[1]) if a[1] is not None else "\n"
    s = str(data).strip()
    if not s:
        return ""
    try:
        obj = json.loads(s)
    except Exception as e:
        return f"Invalid JSON: {e}"
    matches = _jpath_eval(obj, query)
    return delim.join(_json_scalar_or_dump(m) for m in matches)


# --- Pure-Python JSONata Query Evaluator ---
def _jsonata_eval(ctx, expr):
    q = expr.strip()
    if not q or q == "$":
        return ctx

    # Built-in functions $sum(...), $count(...), $average(...), $min(...), $max(...), $uppercase(...), $lowercase(...), $keys(...), $distinct(...), $string(...), $number(...)
    m_fn = re.fullmatch(r"\$([a-zA-Z]+)\((.*)\)", q)
    if m_fn:
        fname, inner = m_fn.group(1).lower(), m_fn.group(2).strip()
        val = _jsonata_eval(ctx, inner) if inner else ctx
        seq = val if isinstance(val, list) else ([val] if val is not None else [])
        if fname == "sum":
            return sum(x for x in seq if isinstance(x, (int, float)))
        if fname == "count":
            return len(seq)
        if fname == "average":
            nums = [x for x in seq if isinstance(x, (int, float))]
            return (sum(nums) / len(nums)) if nums else 0
        if fname == "min":
            nums = [x for x in seq if isinstance(x, (int, float))]
            return min(nums) if nums else None
        if fname == "max":
            nums = [x for x in seq if isinstance(x, (int, float))]
            return max(nums) if nums else None
        if fname == "uppercase":
            return str(val).upper()
        if fname == "lowercase":
            return str(val).lower()
        if fname == "string":
            return json.dumps(val) if isinstance(val, (dict, list)) else str(val)
        if fname == "number":
            return float(val) if "." in str(val) else int(val)
        if fname == "keys":
            if isinstance(val, dict):
                return list(val.keys())
            keys = []
            for d in seq:
                if isinstance(d, dict):
                    for k in d.keys():
                        if k not in keys:
                            keys.append(k)
            return keys
        if fname == "distinct":
            return _dedup_seq(seq)

    # Split path steps at top-level '.' outside [...] and (...)
    steps = []
    depth = 0
    start = 0
    for i, ch in enumerate(q):
        if ch in "[(":
            depth += 1
        elif ch in "])":
            depth = max(0, depth - 1)
        elif ch == "." and depth == 0:
            steps.append(q[start:i])
            start = i + 1
    steps.append(q[start:])

    def _check_pred(item, pred):
        pred = pred.strip()
        if re.fullmatch(r"-?\d+", pred):
            return ("index", int(pred))
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(=|!=|<=|>=|<|>)\s*(.+)$", pred)
        if not m:
            v = _jsonata_eval(item, pred)
            return ("bool", bool(v))
        lhs = _jsonata_eval(item, m.group(1))
        op, rhs_s = m.group(2), m.group(3).strip()
        _, rhs = _parse_query_lit(rhs_s)
        return ("bool", _cmp_values(lhs, op, rhs))

    cur = ctx
    is_seq = False
    for st in steps:
        st = st.strip()
        if not st:
            continue
        # Extract trailing predicates [ ... ]
        preds = []
        while st.endswith("]") and "[" in st:
            idx_open = st.rfind("[")
            preds.insert(0, st[idx_open + 1:-1])
            st = st[:idx_open].strip()

        if st == "*":
            if isinstance(cur, dict):
                cur = list(cur.values())
                is_seq = True
            elif isinstance(cur, list):
                nxt = []
                for x in cur:
                    if isinstance(x, dict): nxt.extend(x.values())
                    elif isinstance(x, list): nxt.extend(x)
                cur = nxt
                is_seq = True
        elif st and st != "$":
            key = st.strip("`\"'")
            if isinstance(cur, dict):
                cur = cur.get(key)
            elif isinstance(cur, list):
                # JSONata automatic array projection & flattening
                projected = []
                for elem in cur:
                    if isinstance(elem, dict) and key in elem:
                        v = elem[key]
                        if isinstance(v, list):
                            projected.extend(v)
                        else:
                            projected.append(v)
                cur = projected
                is_seq = True
            else:
                cur = None

        for p in preds:
            seq = cur if isinstance(cur, list) else ([cur] if cur is not None else [])
            if seq and re.fullmatch(r"-?\d+", p.strip()):
                idx = int(p.strip())
                cur = seq[idx] if -len(seq) <= idx < len(seq) else None
                is_seq = False
            else:
                cur = [it for it in seq if _check_pred(it, p)[1]]
                is_seq = True

    if is_seq and isinstance(cur, list) and len(cur) == 1:
        return cur[0]
    return cur


@register("Jsonata Query")
def op_jsonata_query(data: str, args: list) -> str:
    a = normalize_args("Jsonata Query", args)
    query = str(a[0] or "").strip()
    s = str(data).strip()
    if not s:
        return ""
    try:
        obj = json.loads(s)
    except Exception as e:
        return f"Invalid JSON: {e}"
    # Default placeholder in metadata is 'string'; if 'string' is not an actual key in obj, treat default as identity '$'
    if query == "" or (query == "string" and not (isinstance(obj, dict) and "string" in obj)):
        return json.dumps(obj, indent=2)
    res = _jsonata_eval(obj, query)
    if res is None:
        return ""
    return json.dumps(res, indent=2) if isinstance(res, (dict, list)) else str(res)


# --- Pure-Python HTML DOM + CSS Selector Engine ---
class _DOMNode:
    def __init__(self, tag, attrs=None, parent=None):
        self.tag = tag.lower() if tag else ""
        self.attrs = dict(attrs or [])
        self.parent = parent
        self.children = []  # list of _DOMNode or str

    def element_children(self):
        return [c for c in self.children if isinstance(c, _DOMNode)]

    def outer_html(self):
        void_tags = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
        attr_s = "".join(f' {k}="{html.escape(str(v), quote=True)}"' if v is not None else f" {k}" for k, v in self.attrs.items())
        if self.tag in void_tags:
            return f"<{self.tag}{attr_s}>"
        inner = "".join(c.outer_html() if isinstance(c, _DOMNode) else html.escape(c, quote=False) for c in self.children)
        return f"<{self.tag}{attr_s}>{inner}</{self.tag}>"


class _DOMBuilder(html.parser.HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = _DOMNode("__root__")
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        node = _DOMNode(tag, attrs, parent=self.stack[-1])
        self.stack[-1].children.append(node)
        if tag.lower() not in self.VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        node = _DOMNode(tag, attrs, parent=self.stack[-1])
        self.stack[-1].children.append(node)

    def handle_endtag(self, tag):
        t = tag.lower()
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == t:
                del self.stack[i:]
                break

    def handle_data(self, d):
        self.stack[-1].children.append(d)


_CSS_PSEUDO_RE = re.compile(r":(first-child|last-child|nth-child\(\d+\))")
_CSS_ATTR_RE = re.compile(r"\[\s*([A-Za-z0-9_:\-]+)\s*(?:([~|^$*]?=)\s*(['\"]?)(.*?)\3\s*)?\]")
_CSS_TAG_RE = re.compile(r"^([A-Za-z0-9_\-]+|\*)")
_CSS_ID_RE = re.compile(r"#([A-Za-z0-9_\-]+)")
_CSS_CLS_RE = re.compile(r"\.([A-Za-z0-9_\-]+)")


def _compile_simple_selector(sel):
    s = sel.strip()
    if not s or s == "*":
        return None
    pseudos = [m.group(1) for m in _CSS_PSEUDO_RE.finditer(s)]
    s = _CSS_PSEUDO_RE.sub("", s)
    attrs = [(m.group(1).lower(), m.group(2), m.group(4)) for m in _CSS_ATTR_RE.finditer(s)]
    s = _CSS_ATTR_RE.sub("", s)
    m_tag = _CSS_TAG_RE.match(s)
    tag = None
    if m_tag:
        t = m_tag.group(1).lower()
        if t != "*":
            tag = t
        s = s[m_tag.end():]
    ids = _CSS_ID_RE.findall(s)
    classes = _CSS_CLS_RE.findall(s)
    return (tag, ids, classes, attrs, pseudos)


def _match_compiled_selector(node, compiled, sib_cache):
    if not isinstance(node, _DOMNode) or node.tag == "__root__":
        return False
    if compiled is None:
        return True
    tag, ids, classes, attrs, pseudos = compiled
    if tag is not None and node.tag != tag:
        return False
    for id_v in ids:
        if node.attrs.get("id") != id_v:
            return False
    if classes:
        node_classes = set((node.attrs.get("class") or "").split())
        if any(c not in node_classes for c in classes):
            return False
    if attrs:
        node_attrs = {k.lower(): ("" if v is None else str(v)) for k, v in node.attrs.items()}
        for aname, op, aval in attrs:
            if aname not in node_attrs:
                return False
            nv = node_attrs[aname]
            if op == "=" and nv != aval: return False
            if op == "^=" and not nv.startswith(aval): return False
            if op == "$=" and not nv.endswith(aval): return False
            if op == "*=" and aval not in nv: return False
            if op == "~=" and aval not in nv.split(): return False
            if op == "|=" and not (nv == aval or nv.startswith(aval + "-")): return False
    if pseudos:
        siblings, idx_map = sib_cache.get(id(node.parent), ([node], {id(node): 0}))
        idx = idx_map[id(node)]
        for ps in pseudos:
            if ps == "first-child" and idx != 0:
                return False
            if ps == "last-child" and idx != len(siblings) - 1:
                return False
            if ps.startswith("nth-child(") and idx + 1 != int(ps[10:-1]):
                return False
    return True


def _query_css(root, selector_str):
    all_nodes = []
    sib_cache = {}

    def _walk(nd):
        ec = nd.element_children()
        sib_cache[id(nd)] = (ec, {id(c): i for i, c in enumerate(ec)})
        for c in ec:
            all_nodes.append(c)
            _walk(c)

    _walk(root)

    # Split comma-separated selector groups outside brackets
    groups = []
    depth = 0
    st = 0
    for i, ch in enumerate(selector_str):
        if ch == "[": depth += 1
        elif ch == "]": depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            groups.append(selector_str[st:i].strip())
            st = i + 1
    groups.append(selector_str[st:].strip())

    def _tokenize_combinators(grp):
        parts = []
        buf = []
        d = 0
        i = 0
        while i < len(grp):
            c = grp[i]
            if c == "[":
                d += 1; buf.append(c); i += 1
            elif c == "]":
                d = max(0, d - 1); buf.append(c); i += 1
            elif d == 0 and c in (">", "+", "~"):
                if "".join(buf).strip():
                    parts.append(("sel", _compile_simple_selector("".join(buf))))
                buf = []
                parts.append(("comb", c))
                i += 1
            elif d == 0 and c.isspace():
                j = i
                while j < len(grp) and grp[j].isspace():
                    j += 1
                if j < len(grp) and grp[j] in (">", "+", "~"):
                    i = j
                    continue
                if "".join(buf).strip():
                    parts.append(("sel", _compile_simple_selector("".join(buf))))
                    buf = []
                    if j < len(grp):
                        parts.append(("comb", " "))
                i = j
            else:
                buf.append(c); i += 1
        if "".join(buf).strip():
            parts.append(("sel", _compile_simple_selector("".join(buf))))
        return parts

    def _matches_chain(node, chain, pos):
        if not _match_compiled_selector(node, chain[pos][1], sib_cache):
            return False
        if pos == 0:
            return True
        comb = chain[pos - 1][1]
        if comb == ">":
            return node.parent is not None and _matches_chain(node.parent, chain, pos - 2)
        if comb == " ":
            p = node.parent
            while p is not None and p.tag != "__root__":
                if _matches_chain(p, chain, pos - 2):
                    return True
                p = p.parent
            return False
        if not node.parent:
            return False
        sibs, idx_map = sib_cache[id(node.parent)]
        idx = idx_map[id(node)]
        if comb == "+":
            return idx > 0 and _matches_chain(sibs[idx - 1], chain, pos - 2)
        if comb == "~":
            return any(_matches_chain(sibs[k], chain, pos - 2) for k in range(idx))
        return False

    matched = []
    seen = set()
    for grp in groups:
        if not grp:
            continue
        chain = _tokenize_combinators(grp)
        if not chain or chain[-1][0] != "sel":
            continue
        for nd in all_nodes:
            if id(nd) not in seen and _matches_chain(nd, chain, len(chain) - 1):
                seen.add(id(nd))
                matched.append(nd)
    return matched


@register("CSS selector")
def op_css_selector(data: str, args: list) -> str:
    a = normalize_args("CSS selector", args)
    sel = str(a[0] or "").strip()
    delim = unescape_c(a[1]) if a[1] is not None else "\n"
    if not str(data).strip() or not sel:
        return ""
    builder = _DOMBuilder()
    builder.feed(str(data))
    nodes = _query_css(builder.root, sel)
    return delim.join(nd.outer_html() for nd in nodes)


# --- Real JPEG APP1 / TIFF IFD EXIF Parser ---
_EXIF_TAGS = {
    0x0100: "ImageWidth", 0x0101: "ImageLength", 0x0102: "BitsPerSample",
    0x0103: "Compression", 0x0106: "PhotometricInterpretation",
    0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model",
    0x0112: "Orientation", 0x011A: "XResolution", 0x011B: "YResolution",
    0x0128: "ResolutionUnit", 0x0131: "Software", 0x0132: "DateTime",
    0x013B: "Artist", 0x0213: "YCbCrPositioning", 0x8298: "Copyright",
    0x8769: "ExifIFDPointer", 0x8825: "GPSInfoIFDPointer",
    0x829A: "ExposureTime", 0x829D: "FNumber", 0x8822: "ExposureProgram",
    0x8827: "ISOSpeedRatings", 0x9000: "ExifVersion",
    0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized",
    0x9201: "ShutterSpeedValue", 0x9202: "ApertureValue",
    0x9204: "ExposureBiasValue", 0x9207: "MeteringMode", 0x9209: "Flash",
    0x920A: "FocalLength", 0x9286: "UserComment", 0xA001: "ColorSpace",
    0xA002: "PixelXDimension", 0xA003: "PixelYDimension",
    0xA405: "FocalLengthIn35mmFilm", 0xA433: "LensMake", 0xA434: "LensModel",
    0x0000: "GPSVersionID", 0x0001: "GPSLatitudeRef", 0x0002: "GPSLatitude",
    0x0003: "GPSLongitudeRef", 0x0004: "GPSLongitude", 0x0005: "GPSAltitudeRef",
    0x0006: "GPSAltitude", 0x001D: "GPSDateStamp",
}
_TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}


def _parse_tiff_exif(tiff_bytes):
    if len(tiff_bytes) < 8:
        return []
    endian = "<" if tiff_bytes[:2] == b"II" else (">" if tiff_bytes[:2] == b"MM" else None)
    if not endian:
        return []
    magic, ifd0_off = struct.unpack_from(endian + "HI", tiff_bytes, 2)
    if magic != 42:
        return []

    results = []
    visited = set()

    def _read_ifd(off, prefix=""):
        if off in visited or off + 2 > len(tiff_bytes):
            return
        visited.add(off)
        num_entries = struct.unpack_from(endian + "H", tiff_bytes, off)[0]
        pos = off + 2
        sub_ifds = []
        for _ in range(min(num_entries, 256)):
            if pos + 12 > len(tiff_bytes):
                break
            tag, ftype, count, val_off_raw = struct.unpack_from(endian + "HHII", tiff_bytes, pos)
            raw_val_bytes = tiff_bytes[pos + 8:pos + 12]
            pos += 12

            unit_sz = _TIFF_TYPE_SIZES.get(ftype, 1)
            total_sz = unit_sz * count
            if total_sz <= 4:
                vbuf = raw_val_bytes[:total_sz]
            else:
                if val_off_raw + total_sz > len(tiff_bytes):
                    continue
                vbuf = tiff_bytes[val_off_raw:val_off_raw + total_sz]

            tname = _EXIF_TAGS.get(tag, f"Tag_0x{tag:04X}")
            if tag == 0x8769 and ftype in (3, 4):
                sub_ifds.append((val_off_raw, "Exif."))
                continue
            if tag == 0x8825 and ftype in (3, 4):
                sub_ifds.append((val_off_raw, "GPS."))
                continue

            if ftype == 2:  # ASCII
                val_s = vbuf.rstrip(b"\x00").decode("utf-8", "replace")
            elif ftype in (1, 6, 7):
                vals = list(vbuf[:16])
                val_s = str(vals[0]) if len(vals) == 1 else (vbuf.decode("ascii", "ignore") if tag in (0x9000, 0x9286) else str(vals))
            elif ftype == 3:  # SHORT
                vals = struct.unpack_from(endian + f"{count}H", vbuf)
                val_s = str(vals[0]) if count == 1 else ", ".join(str(x) for x in vals)
            elif ftype == 4:  # LONG
                vals = struct.unpack_from(endian + f"{count}I", vbuf)
                val_s = str(vals[0]) if count == 1 else ", ".join(str(x) for x in vals)
            elif ftype in (5, 10):  # RATIONAL / SRATIONAL
                fmt_pair = "II" if ftype == 5 else "ii"
                rats = []
                for k in range(min(count, 8)):
                    num, den = struct.unpack_from(endian + fmt_pair, vbuf, k * 8)
                    rats.append(f"{num}/{den} ({num / den:.4g})" if den and num % den != 0 else (str(num // den) if den else "0"))
                val_s = ", ".join(rats)
            else:
                val_s = vbuf[:24].hex()
            results.append(f"{prefix}{tname}: {val_s}")

        if pos + 4 <= len(tiff_bytes):
            next_ifd = struct.unpack_from(endian + "I", tiff_bytes, pos)[0]
            if next_ifd:
                _read_ifd(next_ifd, prefix)
        for sub_off, sub_p in sub_ifds:
            _read_ifd(sub_off, sub_p)

    _read_ifd(ifd0_off)
    return results


@register("Extract EXIF")
def op_extract_exif(data: str, args: list) -> str:
    b = to_bytes(data)
    if b.startswith(b"II*\x00") or b.startswith(b"MM\x00*"):
        tags = _parse_tiff_exif(b)
        return "\n".join(tags) if tags else "No EXIF tags found in TIFF stream."

    if b.startswith(b"\xff\xd8"):
        pos = 2
        while pos + 4 <= len(b):
            if b[pos] != 0xFF:
                pos += 1
                continue
            marker = b[pos + 1]
            if marker in (0xD8, 0xD9):
                pos += 2
                continue
            if marker == 0xDA:  # SOS
                break
            seg_len = struct.unpack_from(">H", b, pos + 2)[0]
            seg = b[pos + 4:pos + 2 + seg_len]
            if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
                tags = _parse_tiff_exif(seg[6:])
                return "\n".join(tags) if tags else "Empty EXIF segment."
            pos += 2 + seg_len
        return "No EXIF APP1 segment found in JPEG."

    # Also check PNG eXIf chunk
    if b.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 8 <= len(b):
            ln, ctype = struct.unpack_from(">I4s", b, pos)
            if ctype == b"eXIf":
                tags = _parse_tiff_exif(b[pos + 8:pos + 8 + ln])
                return "\n".join(tags) if tags else "Empty PNG eXIf chunk."
            pos += 12 + ln
    return "No EXIF data found."


# --- Real ID3v1 + ID3v2 Frame Parser ---
_ID3_GENRES = {
    0: "Blues", 1: "Classic Rock", 2: "Country", 3: "Dance", 4: "Disco", 5: "Funk",
    6: "Grunge", 7: "Hip-Hop", 8: "Jazz", 9: "Metal", 10: "New Age", 11: "Oldies",
    12: "Other", 13: "Pop", 14: "R&B", 15: "Rap", 16: "Reggae", 17: "Rock",
    18: "Techno", 24: "Soundtrack", 32: "Classical", 37: "Sound Clip", 52: "Electronic",
}
_ID3_FRAME_NAMES = {
    "TIT2": "Title", "TT2": "Title",
    "TPE1": "Artist", "TP1": "Artist",
    "TPE2": "Album Artist", "TALB": "Album", "TAL": "Album",
    "TYER": "Year", "TYE": "Year", "TDRC": "Recording Time",
    "TRCK": "Track", "TRK": "Track",
    "TCON": "Genre", "TCO": "Genre",
    "COMM": "Comment", "COM": "Comment",
    "TCOM": "Composer", "TPUB": "Publisher", "TSSE": "Encoder",
    "TBPM": "BPM", "TLEN": "Length (ms)", "USLT": "Lyrics",
}


def _decode_id3_text(payload):
    if not payload:
        return ""
    enc = payload[0]
    body = payload[1:]
    if enc == 0:
        return body.rstrip(b"\x00").decode("latin-1", "replace")
    if enc == 1:
        return body.decode("utf-16", "replace").rstrip("\x00")
    if enc == 2:
        return body.decode("utf-16-be", "replace").rstrip("\x00")
    return body.rstrip(b"\x00").decode("utf-8", "replace")


@register("Extract ID3")
def op_extract_id3(data: str, args: list) -> str:
    b = to_bytes(data)
    lines = []

    if b.startswith(b"ID3") and len(b) >= 10:
        ver_maj, ver_min, flags = b[3], b[4], b[5]
        # Synchsafe 28-bit size
        tag_sz = ((b[6] & 0x7F) << 21) | ((b[7] & 0x7F) << 14) | ((b[8] & 0x7F) << 7) | (b[9] & 0x7F)
        lines.append(f"ID3v2.{ver_maj}.{ver_min} ({tag_sz} bytes)")
        pos = 10
        end = min(len(b), 10 + tag_sz)
        if flags & 0x40 and pos + 4 <= end:  # Extended header
            ext_sz = struct.unpack_from(">I", b, pos)[0]
            pos += ext_sz if ext_sz >= 6 else (4 + ext_sz)

        while pos + (6 if ver_maj == 2 else 10) <= end:
            if ver_maj == 2:
                fid = b[pos:pos + 3].decode("ascii", "ignore")
                fsz = (b[pos + 3] << 16) | (b[pos + 4] << 8) | b[pos + 5]
                hdr_len = 6
            else:
                fid = b[pos:pos + 4].decode("ascii", "ignore")
                if ver_maj == 4:
                    fsz = ((b[pos + 4] & 0x7F) << 21) | ((b[pos + 5] & 0x7F) << 14) | ((b[pos + 6] & 0x7F) << 7) | (b[pos + 7] & 0x7F)
                else:
                    fsz = struct.unpack_from(">I", b, pos + 4)[0]
                hdr_len = 10

            if not fid.strip("\x00") or not re.fullmatch(r"[A-Z0-9]{3,4}", fid) or fsz <= 0:
                break
            fbody = b[pos + hdr_len:min(end, pos + hdr_len + fsz)]
            pos += hdr_len + fsz
            label = _ID3_FRAME_NAMES.get(fid, fid)

            if fid.startswith("T") and fid not in ("TXXX", "TXX"):
                val = _decode_id3_text(fbody)
            elif fid in ("TXXX", "TXX"):
                val = _decode_id3_text(fbody).replace("\x00", ": ", 1)
            elif fid in ("COMM", "COM", "USLT"):
                lang = fbody[1:4].decode("ascii", "replace") if len(fbody) >= 4 else ""
                txt = _decode_id3_text(fbody[:1] + fbody[4:]) if len(fbody) > 4 else ""
                val = f"[{lang}] {txt.lstrip(chr(0))}"
            elif fid in ("APIC", "PIC"):
                val = f"<Attached Picture, {len(fbody)} bytes>"
            else:
                val = f"<{len(fbody)} bytes>"
            lines.append(f"  {label} ({fid}): {val}")

    if len(b) >= 128 and b[-128:-125] == b"TAG":
        v1 = b[-128:]
        title = v1[3:33].rstrip(b"\x00 ").decode("latin-1", "replace")
        artist = v1[33:63].rstrip(b"\x00 ").decode("latin-1", "replace")
        album = v1[63:93].rstrip(b"\x00 ").decode("latin-1", "replace")
        year = v1[93:97].rstrip(b"\x00 ").decode("latin-1", "replace")
        if v1[125] == 0 and v1[126] != 0:
            comment = v1[97:125].rstrip(b"\x00 ").decode("latin-1", "replace")
            track = str(v1[126])
            ver_s = "ID3v1.1"
        else:
            comment = v1[97:127].rstrip(b"\x00 ").decode("latin-1", "replace")
            track = ""
            ver_s = "ID3v1.0"
        genre = _ID3_GENRES.get(v1[127], f"Genre #{v1[127]}")
        lines.append(ver_s)
        for k, v in (("Title", title), ("Artist", artist), ("Album", album), ("Year", year), ("Track", track), ("Comment", comment), ("Genre", genre)):
            if v:
                lines.append(f"  {k}: {v}")

    return "\n".join(lines) if lines else "No ID3 metadata found."


# --- Real Audio Container Metadata Parser (WAV/RIFF, FLAC, OGG, MP3) ---
def _parse_wav(b, max_txt=524288):
    riff_sz = struct.unpack_from("<I", b, 4)[0]
    pos = 12
    fmt_info = None
    data_sz = 0
    extra = []
    while pos + 8 <= len(b):
        cid = b[pos:pos + 4].decode("latin-1")
        csz = struct.unpack_from("<I", b, pos + 4)[0]
        cbody = b[pos + 8:min(len(b), pos + 8 + csz)]
        pos += 8 + csz + (csz & 1)
        if cid == "fmt " and len(cbody) >= 16:
            fmt_info = struct.unpack_from("<HHIIHH", cbody, 0)
        elif cid == "data":
            data_sz = csz
        elif cid == "LIST" and len(cbody) >= 4 and cbody[:4] == b"INFO":
            sp = 4
            while sp + 8 <= len(cbody):
                ik = cbody[sp:sp + 4].decode("latin-1")
                isz = struct.unpack_from("<I", cbody, sp + 4)[0]
                iv = cbody[sp + 8:sp + 8 + isz].rstrip(b"\x00").decode("utf-8", "replace")
                extra.append(f"INFO.{ik}: {iv}")
                sp += 8 + isz + (isz & 1)
        elif cid in ("iXML", "axml", "bext"):
            txt = cbody[:max_txt].rstrip(b"\x00").decode("utf-8", "replace")
            extra.append(f"{cid}: {txt[:500]}")
    return riff_sz, fmt_info, data_sz, extra


def _parse_flac(b):
    pos = 4
    sr = ch = bps = tot_samples = 0
    tags = []
    while pos + 4 <= len(b):
        hdr = b[pos]
        is_last = bool(hdr & 0x80)
        btype = hdr & 0x7F
        blen = (b[pos + 1] << 16) | (b[pos + 2] << 8) | b[pos + 3]
        blk = b[pos + 4:pos + 4 + blen]
        pos += 4 + blen
        if btype == 0 and len(blk) >= 18:
            val64 = int.from_bytes(blk[10:18], "big")
            sr = (val64 >> 44) & 0xFFFFF
            ch = ((val64 >> 41) & 0x7) + 1
            bps = ((val64 >> 36) & 0x1F) + 1
            tot_samples = val64 & 0xFFFFFFFFF
        elif btype == 4 and len(blk) >= 8:
            vlen = struct.unpack_from("<I", blk, 0)[0]
            tags.append(f"Encoder: {blk[4:4 + vlen].decode('utf-8', 'replace')}")
            cp = 4 + vlen
            if cp + 4 <= len(blk):
                cnt = struct.unpack_from("<I", blk, cp)[0]
                cp += 4
                for _ in range(min(cnt, 100)):
                    if cp + 4 > len(blk): break
                    cl = struct.unpack_from("<I", blk, cp)[0]
                    cp += 4
                    tags.append("Tag: " + blk[cp:cp + cl].decode("utf-8", "replace"))
                    cp += cl
        if is_last:
            break
    return sr, ch, bps, tot_samples, tags


@register("Extract Audio Metadata")
def op_extract_audio_metadata(data: str, args: list) -> str:
    a = normalize_args("Extract Audio Metadata", args)
    fname = str(a[0] or "").strip()
    max_txt = max(64, _to_int(a[1], 524288))
    b = to_bytes(data)
    if not b:
        return ""

    lines = []
    if fname:
        lines.append(f"Filename: {fname}")
    lines.append(f"Size: {len(b)} bytes")

    # 1. RIFF / WAVE
    if b.startswith(b"RIFF") and len(b) >= 12 and b[8:12] == b"WAVE":
        riff_sz, fmt_info, data_sz, extra = _parse_wav(b, max_txt)
        lines.append(f"Format: RIFF WAVE (declared chunk size: {riff_sz})")
        byte_rate = 0
        if fmt_info:
            afmt, ch, sr, byte_rate, _, bps = fmt_info
            fmt_names = {1: "PCM", 3: "IEEE Float", 6: "A-Law", 7: "mu-Law", 0xFFFE: "Extensible"}
            lines.extend([
                f"Codec: {fmt_names.get(afmt, f'0x{afmt:04X}')}",
                f"Channels: {ch}",
                f"Sample Rate: {sr} Hz",
                f"Bits Per Sample: {bps}",
            ])
        lines.extend(extra)
        if byte_rate > 0 and data_sz > 0:
            lines.append(f"Duration: {data_sz / byte_rate:.3f} s")
        return "\n".join(lines)

    # 2. FLAC
    if b.startswith(b"fLaC"):
        sr, ch, bps, tot_samples, tags = _parse_flac(b)
        lines.append("Format: FLAC")
        if sr or ch or bps:
            lines.extend([f"Sample Rate: {sr} Hz", f"Channels: {ch}", f"Bits Per Sample: {bps}"])
        if sr > 0 and tot_samples > 0:
            lines.append(f"Duration: {tot_samples / sr:.3f} s")
        lines.extend(tags)
        return "\n".join(lines)

    # 3. OGG (Vorbis / Opus)
    if b.startswith(b"OggS") and len(b) >= 28:
        lines.append("Format: Ogg Container")
        if b"OpusHead" in b[:256]:
            idx = b.index(b"OpusHead")
            if idx + 19 <= len(b):
                ch = b[idx + 9]
                sr = struct.unpack_from("<I", b, idx + 12)[0]
                lines.append(f"Codec: Opus ({ch} ch, original rate {sr} Hz)")
        elif b"\x01vorbis" in b[:256]:
            idx = b.index(b"\x01vorbis")
            if idx + 23 <= len(b):
                ch = b[idx + 11]
                sr = struct.unpack_from("<I", b, idx + 12)[0]
                br = struct.unpack_from("<i", b, idx + 20)[0]
                lines.append(f"Codec: Vorbis ({ch} ch, {sr} Hz, nominal {br // 1000} kbps)")
        return "\n".join(lines)

    # 4. MP3 / ID3
    id3_info = op_extract_id3(data, [])
    if not id3_info.startswith("No ID3"):
        lines.append("Format: MPEG Audio (with ID3)")
        lines.append(id3_info)
    # Scan for first MPEG audio frame sync (11 set bits 0xFFE0)
    start_scan = 0
    if b.startswith(b"ID3") and len(b) >= 10:
        start_scan = 10 + (((b[6] & 0x7F) << 21) | ((b[7] & 0x7F) << 14) | ((b[8] & 0x7F) << 7) | (b[9] & 0x7F))
    for i in range(start_scan, min(len(b) - 4, start_scan + 8192)):
        if b[i] == 0xFF and (b[i + 1] & 0xE0) == 0xE0:
            ver_id = (b[i + 1] >> 3) & 3
            layer_id = (b[i + 1] >> 1) & 3
            br_idx = (b[i + 2] >> 4) & 0xF
            sr_idx = (b[i + 2] >> 2) & 3
            ch_mode = (b[i + 3] >> 6) & 3
            if ver_id != 1 and layer_id != 0 and 0 < br_idx < 15 and sr_idx < 3:
                vers = {3: "MPEG-1", 2: "MPEG-2", 0: "MPEG-2.5"}[ver_id]
                lay = {3: "Layer I", 2: "Layer II", 1: "Layer III"}[layer_id]
                srs = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}[ver_id]
                br_l3_v1 = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]
                modes = ["Stereo", "Joint Stereo", "Dual Channel", "Mono"]
                lines.append(f"MPEG Frame: {vers} {lay}, {srs[sr_idx]} Hz, {br_l3_v1[br_idx]} kbps, {modes[ch_mode]}")
                break

    if len(lines) <= (2 if fname else 1):
        lines.append("Unrecognised audio container.")
    return "\n".join(lines)


# --- Real Embedded File Carver ---
@register("Extract Files")
def op_extract_files(data: str, args: list) -> str:
    from .forensics_multimedia_other_flow import _enabled_cats, _scan_embedded

    a = normalize_args("Extract Files", args)
    enabled = _enabled_cats(a)
    min_sz = max(1, _to_int(a[8], 100))
    b = to_bytes(data)
    if not b:
        return "No files extracted."

    mv = memoryview(b)
    carved = []
    for off, nm, ext, _, _, est_sz in _scan_embedded(b, enabled):
        end = min(len(b), off + est_sz) if est_sz is not None else len(b)
        blen = end - off
        if blen >= min_sz:
            sha = hashlib.sha256(mv[off:end]).hexdigest()[:16]
            b64_preview = base64.b64encode(b[off:min(end, off + 96)]).decode("ascii")
            carved.append((off, ext, nm, blen, sha, b64_preview))

    if not carved:
        return f"No embedded files found (minimum size: {min_sz} bytes)."

    lines = [f"Extracted {len(carved)} file(s):"]
    for i, (off, ext, desc, blen, sha, b64_preview) in enumerate(carved, 1):
        lines.append(
            f"  [{i}] Offset 0x{off:06x} ({off}): {desc} (.{ext}) - {blen} bytes, sha256={sha}... | b64={b64_preview}{'...' if blen > 96 else ''}"
        )
    return "\n".join(lines)


# --- RAKE (Rapid Automatic Keyword Extraction) ---
@register("RAKE")
def op_rake(data: str, args: list) -> str:
    a = normalize_args("RAKE", args)
    word_delim = str(a[0] or r"\s")
    sent_delim = str(a[1] or r"\.\s|\n")
    stop_raw = str(a[2] or "")
    stopwords = {w.strip().lower() for w in stop_raw.split(",") if w.strip()}

    s = str(data).strip()
    if not s:
        return ""

    sentences = re.split(sent_delim, s)
    phrases = []
    for sent in sentences:
        clean = re.sub(r"[^\w\s'\-]", " ", sent)
        words = [w.strip().lower() for w in re.split(word_delim, clean) if w.strip()]
        cur = []
        for w in words:
            if w in stopwords or re.fullmatch(r"\d+", w):
                if cur:
                    phrases.append(cur)
                    cur = []
            else:
                cur.append(w)
        if cur:
            phrases.append(cur)

    if not phrases:
        return ""

    freq = collections.Counter()
    deg = collections.Counter()
    for ph in phrases:
        L = len(ph)
        for w in ph:
            freq[w] += 1
            deg[w] += L

    word_score = {w: deg[w] / float(freq[w]) for w in freq}
    phrase_scores = {}
    for ph in phrases:
        key = " ".join(ph)
        if key not in phrase_scores:
            phrase_scores[key] = sum(word_score[w] for w in ph)

    ranked = sorted(phrase_scores.items(), key=lambda kv: (-kv[1], kv[0]))
    return "\n".join(pk for pk, _ in ranked)


# --- Mustache / Handlebars Template Engine ---
def _lookup_ctx(path, stack):
    p = path.strip()
    if p in (".", "this"):
        return stack[-1] if stack else ""
    for ctx in reversed(stack):
        if isinstance(ctx, dict):
            cur = ctx
            ok = True
            for seg in p.split("."):
                if isinstance(cur, dict) and seg in cur:
                    cur = cur[seg]
                elif isinstance(cur, list) and re.fullmatch(r"\d+", seg) and int(seg) < len(cur):
                    cur = cur[int(seg)]
                else:
                    ok = False
                    break
            if ok:
                return cur
    return ""


def _render_hbs(tpl, stack):
    # Handle block sections {{#each x}}...{{/each}}, {{#if x}}...{{else}}...{{/if}}, {{#x}}...{{/x}}, {{^x}}...{{/x}}
    block_re = re.compile(r"\{\{([#^])(each\s+|if\s+|unless\s+)?([A-Za-z0-9_.\-@]+)\}\}([\s\S]*?)\{\{/\s*(?:each|if|unless|\3)\s*\}\}")

    while True:
        m = block_re.search(tpl)
        if not m:
            break
        sigil, helper, key, body = m.group(1), (m.group(2) or "").strip(), m.group(3), m.group(4)
        val = _lookup_ctx(key, stack)

        else_split = re.split(r"\{\{\s*else\s*\}\}", body, maxsplit=1)
        main_body = else_split[0]
        else_body = else_split[1] if len(else_split) > 1 else ""

        rep = ""
        if sigil == "^" or helper == "unless":
            if not val:
                rep = _render_hbs(main_body, stack)
            elif else_body:
                rep = _render_hbs(else_body, stack)
        elif helper == "each":
            if isinstance(val, list):
                chunks = []
                for idx, item in enumerate(val):
                    sub = {"@index": idx, "@first": idx == 0, "@last": idx == len(val) - 1, "this": item}
                    if isinstance(item, dict):
                        sub.update(item)
                    chunks.append(_render_hbs(main_body, stack + [sub, item]))
                rep = "".join(chunks)
            elif isinstance(val, dict):
                chunks = []
                for k, v in val.items():
                    chunks.append(_render_hbs(main_body, stack + [{"@key": k, "this": v}, v]))
                rep = "".join(chunks)
            elif else_body:
                rep = _render_hbs(else_body, stack)
        elif helper == "if":
            rep = _render_hbs(main_body if val else else_body, stack)
        else:
            if isinstance(val, list):
                rep = "".join(_render_hbs(main_body, stack + [it]) for it in val)
            elif isinstance(val, dict):
                rep = _render_hbs(main_body, stack + [val])
            elif val:
                rep = _render_hbs(main_body, stack)
            elif else_body:
                rep = _render_hbs(else_body, stack)

        tpl = tpl[:m.start()] + rep + tpl[m.end():]

    # Comments {{! ... }}
    tpl = re.sub(r"\{\{![\s\S]*?\}\}", "", tpl)
    # Triple-stash {{{raw}}}
    tpl = re.sub(r"\{\{\{\s*([A-Za-z0-9_.\-@]+)\s*\}\}\}", lambda m: str(_lookup_ctx(m.group(1), stack)), tpl)
    # Escaped {{var}}
    tpl = re.sub(r"\{\{\s*([A-Za-z0-9_.\-@]+)\s*\}\}", lambda m: html.escape(str(_lookup_ctx(m.group(1), stack))), tpl)
    return tpl


@register("Template")
def op_template(data: str, args: list) -> str:
    a = normalize_args("Template", args)
    tpl = str(a[0] or "")
    s = str(data).strip()
    if not tpl:
        return str(data)
    if not s:
        ctx = {}
    else:
        try:
            ctx = json.loads(s)
        except Exception:
            # Also accept key=value lines as context
            ctx = {}
            for ln in s.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    ctx[k.strip()] = v.strip()
                elif ":" in ln:
                    k, v = ln.split(":", 1)
                    ctx[k.strip()] = v.strip()
    return _render_hbs(tpl, [ctx])


# ===========================================================================
# 2. CODE TIDY (24 operations)
# ===========================================================================

_COMMON_KEYWORDS = {
    "function", "return", "var", "let", "const", "if", "else", "for", "while", "do",
    "switch", "case", "break", "continue", "class", "extends", "import", "from", "export",
    "default", "try", "catch", "finally", "throw", "new", "typeof", "instanceof", "in",
    "def", "lambda", "yield", "async", "await", "True", "False", "None", "true", "false",
    "null", "undefined", "public", "private", "protected", "static", "void", "int", "float",
    "double", "char", "bool", "struct", "enum", "SELECT", "FROM", "WHERE", "INSERT", "UPDATE",
    "DELETE", "JOIN", "GROUP", "BY", "ORDER", "LIMIT", "CREATE", "TABLE",
}


@register("Syntax highlighter")
def op_syntax_highlighter(data: str, args: list) -> str:
    a = normalize_args("Syntax highlighter", args)
    lang = str(a[0] or "auto detect").strip()
    s = str(data)
    if not s:
        return ""
    if lang.lower() == "auto detect":
        st = s.lstrip()
        if st.startswith("{") or st.startswith("["):
            lang = "json"
        elif st.startswith("<"):
            lang = "xml"
        elif re.search(r"\b(?:def|import)\b.*:", s):
            lang = "python"
        elif re.search(r"\bSELECT\b.*\bFROM\b", s, re.I):
            lang = "sql"
        else:
            lang = "javascript"

    tok_re = re.compile(
        r"(//[^\n]*|/\*[\s\S]*?\*/|#[^\n]*|<!--[\s\S]*?-->)"
        r"|(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"
        r"|(\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?\b)"
        r"|(\b[A-Za-z_][A-Za-z0-9_]*\b)"
    )

    out = [f'<pre><code class="language-{html.escape(lang)}">']
    pos = 0
    for m in tok_re.finditer(s):
        if m.start() > pos:
            out.append(html.escape(s[pos:m.start()]))
        pos = m.end()
        cmt, str_lit, num, ident = m.groups()
        if cmt is not None:
            out.append(f'<span class="hljs-comment">{html.escape(cmt)}</span>')
        elif str_lit is not None:
            out.append(f'<span class="hljs-string">{html.escape(str_lit)}</span>')
        elif num is not None:
            out.append(f'<span class="hljs-number">{html.escape(num)}</span>')
        elif ident is not None:
            if ident in _COMMON_KEYWORDS or ident.upper() in _COMMON_KEYWORDS:
                out.append(f'<span class="hljs-keyword">{html.escape(ident)}</span>')
            else:
                out.append(html.escape(ident))
    if pos < len(s):
        out.append(html.escape(s[pos:]))
    out.append("</code></pre>")
    return "".join(out)


def _beautify_c_family(code, indent_str="\t", quotes="Auto", semi_before_close=False, keep_comments=True):
    s = str(code)
    if not s.strip():
        return ""
    out = []
    depth = 0
    i = 0
    n = len(s)
    at_line_start = True
    paren_depth = 0

    def _emit_indent():
        nonlocal at_line_start
        if at_line_start:
            out.append(indent_str * max(0, depth))
            at_line_start = False

    def _newline():
        nonlocal at_line_start
        while out and out[-1] in (" ", "\t"):
            out.pop()
        if not out or not out[-1].endswith("\n"):
            out.append("\n")
        at_line_start = True

    while i < n:
        ch = s[i]
        # Line comment
        if s.startswith("//", i):
            end = s.find("\n", i)
            if end < 0:
                end = n
            if keep_comments:
                _emit_indent()
                out.append(s[i:end].rstrip())
                _newline()
            i = end + 1
            continue
        # Block comment
        if s.startswith("/*", i):
            end = s.find("*/", i + 2)
            end = (end + 2) if end >= 0 else n
            if keep_comments:
                _emit_indent()
                out.append(s[i:end])
                if "\n" in s[i:end]:
                    _newline()
            i = end
            continue
        # String literals
        if ch in ('"', "'", "`"):
            j = i + 1
            while j < n:
                if s[j] == "\\":
                    j += 2
                    continue
                if s[j] == ch:
                    j += 1
                    break
                j += 1
            lit = s[i:j]
            if quotes.lower() == "single" and ch == '"' and "'" not in lit[1:-1]:
                lit = "'" + lit[1:-1] + "'"
            elif quotes.lower() == "double" and ch == "'" and '"' not in lit[1:-1]:
                lit = '"' + lit[1:-1] + '"'
            _emit_indent()
            out.append(lit)
            i = j
            continue

        if ch in (" ", "\t", "\r", "\n"):
            if not at_line_start and out and not out[-1].endswith((" ", "\n", "(")):
                out.append(" ")
            i += 1
            continue

        if ch == "(":
            paren_depth += 1
            _emit_indent()
            out.append("(")
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            while out and out[-1] == " ":
                out.pop()
            _emit_indent()
            out.append(")")
            i += 1
            continue
        if ch == "{":
            _emit_indent()
            if out and not out[-1].endswith((" ", "\n", "(", "[")):
                out.append(" ")
            out.append("{")
            depth += 1
            _newline()
            i += 1
            continue
        if ch == "}":
            while out and out[-1] == " ":
                out.pop()
            if semi_before_close and out and not out[-1].endswith((";", "{", "}", "\n")):
                out.append(";")
            depth = max(0, depth - 1)
            if not at_line_start:
                _newline()
            _emit_indent()
            out.append("}")
            # Peek next non-space: keep `,` or `;` or `)` or `else` nicely
            k = i + 1
            while k < n and s[k] in " \t\r\n":
                k += 1
            if k < n and s[k] not in (";", ",", ")"):
                _newline()
            i += 1
            continue
        if ch == ";":
            while out and out[-1] == " ":
                out.pop()
            _emit_indent()
            out.append(";")
            if paren_depth == 0:
                _newline()
            else:
                out.append(" ")
            i += 1
            continue

        _emit_indent()
        out.append(ch)
        i += 1

    return "".join(out).strip()


@register("Generic Code Beautify")
def op_generic_beautify(data: str, args: list) -> str:
    return _beautify_c_family(data, indent_str="    ")


@register("JavaScript Beautify")
def op_js_beautify(data: str, args: list) -> str:
    a = normalize_args("JavaScript Beautify", args)
    ind = unescape_c(a[0]) if a[0] else "\t"
    quotes = str(a[1] or "Auto")
    semi = _to_bool(a[2], True)
    comments = _to_bool(a[3], True)
    return _beautify_c_family(data, indent_str=ind, quotes=quotes, semi_before_close=semi, keep_comments=comments)


@register("JavaScript Minify")
def op_js_minify(data: str, args: list) -> str:
    s = str(data)
    out = []
    i = 0
    n = len(s)
    pending_ws = False
    pending_nl = False

    def _is_id(c):
        return c.isalnum() or c in ("_", "$")

    while i < n:
        ch = s[i]
        if s.startswith("//", i):
            end = s.find("\n", i)
            i = (end if end >= 0 else n)
            pending_nl = True
            continue
        if s.startswith("/*", i):
            end = s.find("*/", i + 2)
            i = (end + 2) if end >= 0 else n
            pending_ws = True
            continue
        if ch in ('"', "'", "`"):
            if pending_ws and out and _is_id(out[-1][-1]):
                out.append(" ")
            pending_ws = pending_nl = False
            j = i + 1
            while j < n:
                if s[j] == "\\": j += 2; continue
                if s[j] == ch: j += 1; break
                j += 1
            out.append(s[i:j])
            i = j
            continue
        if ch in " \t\r\n":
            if ch in "\r\n":
                pending_nl = True
            pending_ws = True
            i += 1
            continue

        if out:
            prev = out[-1][-1]
            if pending_nl and prev not in "{};,([:!&|?+-*/=" and ch not in "{};,.)]:?&|":
                out.append("\n")
            elif pending_ws and ((_is_id(prev) and _is_id(ch)) or (prev in "+-" and ch == prev)):
                out.append(" ")
        pending_ws = pending_nl = False
        out.append(ch)
        i += 1
    return "".join(out).strip()


# --- Pure-Python ESTree JavaScript Parser ---
_JS_KEYWORDS = {
    "var", "let", "const", "function", "return", "if", "else", "for", "while", "do",
    "switch", "case", "break", "continue", "new", "try", "catch", "finally", "throw",
    "class", "extends", "import", "export", "default", "typeof", "void", "delete", "in",
    "instanceof", "async", "await", "yield", "this",
}


def _js_tokenize(src):
    tok_spec = re.compile(
        r"(?P<WS>[ \t\r\n]+)"
        r"|(?P<LC>//[^\n]*)"
        r"|(?P<BC>/\*[\s\S]*?\*/)"
        r"|(?P<STR>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"
        r"|(?P<NUM>0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"
        r"|(?P<ID>[A-Za-z_$][A-Za-z0-9_$]*)"
        r"|(?P<PUNC>===|!==|=>|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|[{}()\[\];,.:?+\-*/%&|^!~<>=])"
    )
    tokens = []
    comments = []
    line = 1
    line_start = 0
    pos = 0
    while pos < len(src):
        m = tok_spec.match(src, pos)
        if not m:
            pos += 1
            continue
        kind = m.lastgroup
        val = m.group(0)
        st, en = m.start(), m.end()
        st_loc = {"line": line, "column": st - line_start}
        nls = val.count("\n")
        if nls:
            line += nls
            line_start = st + val.rfind("\n") + 1
        en_loc = {"line": line, "column": en - line_start}
        pos = en
        if kind == "WS":
            continue
        if kind in ("LC", "BC"):
            comments.append({
                "type": "Line" if kind == "LC" else "Block",
                "value": val[2:] if kind == "LC" else val[2:-2],
                "range": [st, en],
                "loc": {"start": st_loc, "end": en_loc},
            })
            continue
        if kind == "ID":
            if val in ("true", "false"):
                tk_type = "Boolean"
            elif val == "null":
                tk_type = "Null"
            elif val in _JS_KEYWORDS:
                tk_type = "Keyword"
            else:
                tk_type = "Identifier"
        elif kind == "NUM":
            tk_type = "Numeric"
        elif kind == "STR":
            tk_type = "String"
        else:
            tk_type = "Punctuator"
        tokens.append({"type": tk_type, "value": val, "range": [st, en], "loc": {"start": st_loc, "end": en_loc}})
    return tokens, comments


@register("JavaScript Parser")
def op_js_parser(data: str, args: list) -> str:
    a = normalize_args("JavaScript Parser", args)
    inc_loc = _to_bool(a[0], False)
    inc_range = _to_bool(a[1], False)
    inc_tokens = _to_bool(a[2], False)
    inc_comments = _to_bool(a[3], False)
    tolerant = _to_bool(a[4], False)

    s = str(data)
    tokens, comments = _js_tokenize(s)
    idx = 0

    def _decorate(node, st_tok, en_tok):
        if inc_range and st_tok and en_tok:
            node["range"] = [st_tok["range"][0], en_tok["range"][1]]
        if inc_loc and st_tok and en_tok:
            node["loc"] = {"start": st_tok["loc"]["start"], "end": en_tok["loc"]["end"]}
        return node

    def _peek(off=0):
        return tokens[idx + off] if idx + off < len(tokens) else None

    def _consume(val=None):
        nonlocal idx
        t = _peek()
        if t is None:
            if tolerant: return None
            raise SyntaxError("Unexpected end of input")
        if val is not None and t["value"] != val:
            if tolerant: return t
            raise SyntaxError(f"Expected '{val}', got '{t['value']}'")
        idx += 1
        return t

    def _parse_primary():
        t = _peek()
        if not t:
            return {"type": "Identifier", "name": "undefined"}
        if t["type"] == "Numeric":
            _consume()
            v = int(t["value"], 16) if t["value"].lower().startswith("0x") else (float(t["value"]) if "." in t["value"] else int(t["value"]))
            return _decorate({"type": "Literal", "value": v, "raw": t["value"]}, t, t)
        if t["type"] == "String":
            _consume()
            return _decorate({"type": "Literal", "value": t["value"][1:-1], "raw": t["value"]}, t, t)
        if t["type"] == "Boolean":
            _consume()
            return _decorate({"type": "Literal", "value": t["value"] == "true", "raw": t["value"]}, t, t)
        if t["type"] == "Null":
            _consume()
            return _decorate({"type": "Literal", "value": None, "raw": "null"}, t, t)
        if t["value"] == "[":
            st = _consume("[")
            elems = []
            while _peek() and _peek()["value"] != "]":
                elems.append(_parse_expr())
                if _peek() and _peek()["value"] == ",":
                    _consume(",")
            en = _consume("]") or st
            return _decorate({"type": "ArrayExpression", "elements": elems}, st, en)
        if t["value"] == "{":
            st = _consume("{")
            props = []
            while _peek() and _peek()["value"] != "}":
                kt = _consume()
                key_node = {"type": "Identifier", "name": kt["value"]} if kt["type"] == "Identifier" else {"type": "Literal", "value": kt["value"].strip("\"'")}
                val_node = key_node
                if _peek() and _peek()["value"] == ":":
                    _consume(":")
                    val_node = _parse_expr()
                props.append({"type": "Property", "key": key_node, "value": val_node, "kind": "init"})
                if _peek() and _peek()["value"] == ",":
                    _consume(",")
            en = _consume("}") or st
            return _decorate({"type": "ObjectExpression", "properties": props}, st, en)
        if t["value"] == "(":
            _consume("(")
            e = _parse_expr()
            _consume(")")
            return e
        if t["value"] == "function":
            return _parse_func(is_expr=True)
        _consume()
        return _decorate({"type": "Identifier", "name": t["value"]}, t, t)

    def _parse_postfix():
        node = _parse_primary()
        while _peek():
            v = _peek()["value"]
            if v == ".":
                _consume(".")
                prop = _consume()
                node = {"type": "MemberExpression", "computed": False, "object": node, "property": {"type": "Identifier", "name": prop["value"] if prop else ""}}
            elif v == "[":
                _consume("[")
                prop = _parse_expr()
                _consume("]")
                node = {"type": "MemberExpression", "computed": True, "object": node, "property": prop}
            elif v == "(":
                _consume("(")
                cargs = []
                while _peek() and _peek()["value"] != ")":
                    cargs.append(_parse_expr())
                    if _peek() and _peek()["value"] == ",":
                        _consume(",")
                _consume(")")
                node = {"type": "CallExpression", "callee": node, "arguments": cargs}
            else:
                break
        return node

    def _parse_expr():
        left = _parse_postfix()
        bin_ops = {"=", "+=", "-=", "*=", "/=", "==", "===", "!=", "!==", "<", "<=", ">", ">=", "+", "-", "*", "/", "%", "&&", "||"}
        while _peek() and _peek()["value"] in bin_ops:
            op_tok = _consume()
            right = _parse_postfix()
            ntype = "AssignmentExpression" if op_tok["value"].endswith("=") and op_tok["value"] not in ("==", "===", "!=", "!==", "<=", ">=") else "BinaryExpression"
            left = {"type": ntype, "operator": op_tok["value"], "left": left, "right": right}
        return left

    def _parse_block():
        st = _consume("{")
        body = []
        while _peek() and _peek()["value"] != "}":
            body.append(_parse_stmt())
        en = _consume("}") or st
        return _decorate({"type": "BlockStatement", "body": body}, st, en)

    def _parse_func(is_expr=False):
        st = _consume("function")
        id_node = None
        if _peek() and _peek()["type"] == "Identifier":
            it = _consume()
            id_node = _decorate({"type": "Identifier", "name": it["value"]}, it, it)
        _consume("(")
        params = []
        while _peek() and _peek()["value"] != ")":
            pt = _consume()
            params.append(_decorate({"type": "Identifier", "name": pt["value"]}, pt, pt))
            if _peek() and _peek()["value"] == ",":
                _consume(",")
        _consume(")")
        blk = _parse_block()
        return _decorate({
            "type": "FunctionExpression" if is_expr else "FunctionDeclaration",
            "id": id_node,
            "params": params,
            "body": blk,
        }, st, tokens[idx - 1] if idx > 0 else st)

    def _parse_stmt():
        t = _peek()
        if not t:
            return {"type": "EmptyStatement"}
        v = t["value"]
        if v == ";":
            _consume(";")
            return _decorate({"type": "EmptyStatement"}, t, t)
        if v == "{":
            return _parse_block()
        if v in ("var", "let", "const"):
            st = _consume()
            decls = []
            while _peek() and _peek()["value"] != ";":
                it = _consume()
                init = None
                if _peek() and _peek()["value"] == "=":
                    _consume("=")
                    init = _parse_expr()
                decls.append({"type": "VariableDeclarator", "id": {"type": "Identifier", "name": it["value"] if it else ""}, "init": init})
                if _peek() and _peek()["value"] == ",":
                    _consume(",")
                else:
                    break
            if _peek() and _peek()["value"] == ";":
                _consume(";")
            return _decorate({"type": "VariableDeclaration", "declarations": decls, "kind": v}, st, tokens[idx - 1])
        if v == "function":
            return _parse_func(is_expr=False)
        if v == "return":
            st = _consume("return")
            arg = None
            if _peek() and _peek()["value"] not in (";", "}"):
                arg = _parse_expr()
            if _peek() and _peek()["value"] == ";":
                _consume(";")
            return _decorate({"type": "ReturnStatement", "argument": arg}, st, tokens[idx - 1])
        if v == "if":
            st = _consume("if")
            _consume("(")
            test = _parse_expr()
            _consume(")")
            cons = _parse_stmt()
            alt = None
            if _peek() and _peek()["value"] == "else":
                _consume("else")
                alt = _parse_stmt()
            return _decorate({"type": "IfStatement", "test": test, "consequent": cons, "alternate": alt}, st, tokens[idx - 1])

        st = t
        expr = _parse_expr()
        if _peek() and _peek()["value"] == ";":
            _consume(";")
        return _decorate({"type": "ExpressionStatement", "expression": expr}, st, tokens[idx - 1] if idx > 0 else st)

    body = []
    errors = []
    while idx < len(tokens):
        try:
            prev_idx = idx
            body.append(_parse_stmt())
            if idx == prev_idx:
                idx += 1
        except SyntaxError as e:
            if not tolerant:
                return f"SyntaxError: {e}"
            errors.append({"message": str(e)})
            idx += 1

    ast = {"type": "Program", "body": body, "sourceType": "script"}
    if inc_range:
        ast["range"] = [0, len(s)]
    if inc_comments:
        ast["comments"] = [
            {k: v for k, v in c.items() if (k != "loc" or inc_loc) and (k != "range" or inc_range)}
            for c in comments
        ]
    if inc_tokens:
        ast["tokens"] = [
            {k: v for k, v in t.items() if (k != "loc" or inc_loc) and (k != "range" or inc_range)}
            for t in tokens
        ]
    if errors:
        ast["errors"] = errors
    return json.dumps(ast, indent=2)


@register("JSON Beautify")
def op_json_beautify(data: str, args: list) -> str:
    a = normalize_args("JSON Beautify", args)
    ind = unescape_c(a[0]) if a[0] is not None else "    "
    sort_keys = _to_bool(a[1], False)
    formatted = _to_bool(a[2], True)
    s = str(data).strip()
    if not s:
        return ""
    try:
        obj = json.loads(s)
    except Exception as e:
        return f"Invalid JSON: {e}"
    if not formatted:
        return json.dumps(obj, sort_keys=sort_keys, separators=(",", ":"), ensure_ascii=False)
    return json.dumps(obj, indent=ind, sort_keys=sort_keys, ensure_ascii=False)


@register("JSON Minify")
def op_json_minify(data: str, args: list) -> str:
    s = str(data).strip()
    if not s:
        return ""
    try:
        obj = json.loads(s)
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    except Exception as e:
        return f"Invalid JSON: {e}"


@register("CSS Beautify")
def op_css_beautify(data: str, args: list) -> str:
    a = normalize_args("CSS Beautify", args)
    ind = unescape_c(a[0]) if a[0] is not None else "\t"
    return _beautify_c_family(data, indent_str=ind)


@register("CSS Minify")
def op_css_minify(data: str, args: list) -> str:
    a = normalize_args("CSS Minify", args)
    keep_comments = _to_bool(a[0], False)
    s = str(data)
    if not keep_comments:
        s = re.sub(r"/\*[\s\S]*?\*/", "", s)
    s = re.sub(r"\s+", " ", s)
    s = re.sub(r"\s*([{}:;,>~+])\s*", r"\1", s)
    s = s.replace(";}", "}")
    return s.strip()


_SQL_MAJOR_CLAUSES = [
    "LEFT OUTER JOIN", "RIGHT OUTER JOIN", "FULL OUTER JOIN", "INNER JOIN",
    "LEFT JOIN", "RIGHT JOIN", "CROSS JOIN", "JOIN",
    "SELECT", "FROM", "WHERE", "GROUP BY", "HAVING", "ORDER BY", "LIMIT", "OFFSET",
    "INSERT INTO", "VALUES", "UPDATE", "SET", "DELETE FROM", "UNION ALL", "UNION",
]


@register("SQL Beautify")
def op_sql_beautify(data: str, args: list) -> str:
    a = normalize_args("SQL Beautify", args)
    ind = unescape_c(a[0]) if a[0] is not None else "\t"
    s = re.sub(r"\s+", " ", str(data).strip())
    if not s:
        return ""
    for kw in _SQL_MAJOR_CLAUSES:
        pat = re.compile(r"\b" + r"\s+".join(kw.split()) + r"\b", re.IGNORECASE)
        s = pat.sub("\n" + kw, s)
    lines = []
    for ln in s.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        # Indent comma-separated SELECT / SET items or AND/OR conditions
        parts = re.split(r",\s*(?![^()]*\))", ln)
        if len(parts) > 1 and parts[0].upper().startswith(("SELECT ", "SET ")):
            head_kw, first_col = parts[0].split(" ", 1)
            lines.append(head_kw)
            for idx, col in enumerate([first_col] + parts[1:]):
                comma = "," if idx < len(parts) - 1 else ""
                lines.append(f"{ind}{col.strip()}{comma}")
        else:
            ln = re.sub(r"\b(AND|OR)\b", lambda m: f"\n{ind}{m.group(1).upper()}", ln, flags=re.I)
            lines.extend(ln.splitlines())
    return "\n".join(lines)


@register("SQL Minify")
def op_sql_minify(data: str, args: list) -> str:
    s = str(data)
    s = re.sub(r"--[^\n]*", "", s)
    s = re.sub(r"/\*[\s\S]*?\*/", "", s)
    s = re.sub(r"\s+", " ", s)
    s = re.sub(r"\s*([(),;=<>])\s*", r"\1", s)
    return s.strip()


@register("XML Beautify")
def op_xml_beautify(data: str, args: list) -> str:
    a = normalize_args("XML Beautify", args)
    ind = unescape_c(a[0]) if a[0] is not None else "\t"
    s = str(data).strip()
    if not s:
        return ""
    try:
        cleaned = re.sub(r">\s+<", "><", s)
        dom = xml.dom.minidom.parseString(cleaned.encode("utf-8"))
        pretty = dom.toprettyxml(indent=ind)
        if not s.lstrip().startswith("<?xml"):
            pretty = re.sub(r"^<\?xml[^>]*\?>\s*", "", pretty)
        return "\n".join(ln for ln in pretty.splitlines() if ln.strip())
    except Exception as e:
        return f"Invalid XML: {e}"


@register("XML Minify")
def op_xml_minify(data: str, args: list) -> str:
    a = normalize_args("XML Minify", args)
    keep_comments = _to_bool(a[0], False)
    s = str(data)
    if not keep_comments:
        s = re.sub(r"<!--[\s\S]*?-->", "", s)
    s = re.sub(r">\s+<", "><", s)
    return s.strip()


# --- Pure-Python Jq Filter Evaluator ---
def _split_top_level(expr, sep):
    parts = []
    d = 0
    in_q = None
    st = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if in_q:
            if c == "\\": i += 2; continue
            if c == in_q: in_q = None
        else:
            if c in ('"', "'"): in_q = c
            elif c in "([{": d += 1
            elif c in ")]}": d = max(0, d - 1)
            elif expr.startswith(sep, i) and d == 0:
                parts.append(expr[st:i].strip())
                st = i + len(sep)
                i += len(sep)
                continue
        i += 1
    parts.append(expr[st:].strip())
    return parts


def _jq_eval(items, query):
    q = query.strip()
    if not q or q == ".":
        return items

    # 1. Pipes a | b
    pipes = _split_top_level(q, "|")
    if len(pipes) > 1:
        cur = items
        for stage in pipes:
            cur = _jq_eval(cur, stage)
        return cur

    # 2. Array constructor [ expr ]
    if q.startswith("[") and q.endswith("]") and not q.startswith(".["):
        inner = q[1:-1].strip()
        out = []
        for it in items:
            out.append(_jq_eval([it], inner) if inner else [])
        return out

    # 3. Object constructor { k: expr, ... }
    if q.startswith("{") and q.endswith("}"):
        inner = q[1:-1].strip()
        pairs = [p for p in _split_top_level(inner, ",") if p]
        out = []
        for it in items:
            obj = {}
            for pr in pairs:
                if ":" in pr:
                    k_raw, v_expr = pr.split(":", 1)
                    k = k_raw.strip().strip('"\'')
                    vals = _jq_eval([it], v_expr.strip())
                    obj[k] = vals[0] if vals else None
                else:
                    k = pr.strip().strip('"\'')
                    vals = _jq_eval([it], "." + k)
                    obj[k] = vals[0] if vals else None
            out.append(obj)
        return out

    # 4. Comma generator a, b
    commas = _split_top_level(q, ",")
    if len(commas) > 1:
        out = []
        for it in items:
            for sub in commas:
                out.extend(_jq_eval([it], sub))
        return out

    # 5. Comparisons & boolean conditions (used inside select(...) or top-level)
    for op in ("==", "!=", "<=", ">=", "<", ">"):
        cmp_parts = _split_top_level(q, op)
        if len(cmp_parts) == 2 and cmp_parts[0] and cmp_parts[1]:
            out = []
            for it in items:
                lv = _jq_eval([it], cmp_parts[0])
                rv = _jq_eval([it], cmp_parts[1])
                out.append(_cmp_values(lv[0] if lv else None, op, rv[0] if rv else None))
            return out

    # 6. Literals
    is_lit, lit_val = _parse_query_lit(q)
    if is_lit:
        return [lit_val for _ in items]

    # 7. Built-in functions
    if q == "keys":
        return [sorted(it.keys()) if isinstance(it, dict) else list(range(len(it))) for it in items if isinstance(it, (dict, list))]
    if q == "keys_unsorted":
        return [list(it.keys()) if isinstance(it, dict) else list(range(len(it))) for it in items if isinstance(it, (dict, list))]
    if q == "values":
        return [list(it.values()) if isinstance(it, dict) else it for it in items]
    if q == "length":
        return [0 if it is None else (len(it) if isinstance(it, (dict, list, str)) else abs(it)) for it in items]
    if q == "type":
        def _t(v):
            if v is None: return "null"
            if isinstance(v, bool): return "boolean"
            if isinstance(v, (int, float)): return "number"
            if isinstance(v, str): return "string"
            if isinstance(v, list): return "array"
            return "object"
        return [_t(it) for it in items]
    if q == "reverse":
        return [list(reversed(it)) if isinstance(it, list) else (it[::-1] if isinstance(it, str) else it) for it in items]
    if q == "sort":
        return [sorted(it) if isinstance(it, list) else it for it in items]
    if q == "unique":
        return [_dedup_seq(it) for it in items if isinstance(it, list)]
    if q == "add":
        out = []
        for it in items:
            if isinstance(it, list) and it:
                acc = dict(it[0]) if isinstance(it[0], dict) else it[0]
                for x in it[1:]:
                    if isinstance(acc, dict) and isinstance(x, dict):
                        acc.update(x)
                    else:
                        acc = acc + x
                out.append(acc)
            else:
                out.append(None)
        return out
    if q == "min":
        return [min(it) if isinstance(it, list) and it else None for it in items]
    if q == "max":
        return [max(it) if isinstance(it, list) and it else None for it in items]
    if q == "tonumber":
        return [int(it) if re.fullmatch(r"[+-]?\d+", str(it)) else float(it) for it in items]
    if q == "tostring":
        return [it if isinstance(it, str) else json.dumps(it) for it in items]
    if q == "not":
        return [not bool(it) for it in items]

    if q.startswith("map(") and q.endswith(")"):
        inner = q[4:-1]
        return [_jq_eval(it, inner) if isinstance(it, list) else [] for it in items]
    if q.startswith("select(") and q.endswith(")"):
        cond = q[7:-1]
        return [it for it in items if any(bool(x) for x in _jq_eval([it], cond))]
    if q.startswith("has(") and q.endswith(")"):
        k_vals = _jq_eval([None], q[4:-1])
        k = k_vals[0] if k_vals else None
        return [(k in it) if isinstance(it, dict) else (isinstance(it, list) and isinstance(k, int) and 0 <= k < len(it)) for it in items]

    # 8. Path traversal .foo.bar[0][]
    if q.startswith("."):
        path_re = re.compile(r"\.([A-Za-z_][A-Za-z0-9_]*)|\[\"([^\"]*)\"\]|\['([^']*)'\]|\[\s*\](?:\?)?|\[\s*(-?\d+)\s*\]|\[\s*(-?\d*)\s*:\s*(-?\d*)\s*\]")
        cur = items
        for m in path_re.finditer(q):
            ident, dq, sq, idx_s, sl_a, sl_b = m.groups()
            key = ident or dq or sq
            nxt = []
            for it in cur:
                if key is not None:
                    nxt.append(it.get(key) if isinstance(it, dict) else None)
                elif idx_s is not None:
                    i_v = int(idx_s)
                    nxt.append(it[i_v] if isinstance(it, list) and -len(it) <= i_v < len(it) else None)
                elif sl_a is not None or sl_b is not None:
                    a_i = int(sl_a) if sl_a else None
                    b_i = int(sl_b) if sl_b else None
                    if isinstance(it, (list, str)):
                        nxt.append(it[a_i:b_i])
                else:  # []
                    if isinstance(it, list):
                        nxt.extend(it)
                    elif isinstance(it, dict):
                        nxt.extend(it.values())
            cur = nxt
        return cur

    return items


@register("Jq")
def op_jq(data: str, args: list) -> str:
    a = normalize_args("Jq", args)
    query = str(a[0] or ".").strip() or "."
    raw_out = _to_bool(a[1], False)
    s = str(data).strip()
    if not s:
        return ""
    try:
        obj = json.loads(s)
    except Exception as e:
        return f"Invalid JSON: {e}"
    results = _jq_eval([obj], query)
    formatted = []
    for r in results:
        if raw_out and isinstance(r, str):
            formatted.append(r)
        else:
            formatted.append(json.dumps(r, indent=2, ensure_ascii=False))
    return "\n".join(formatted)


# --- PHP Serialize & Deserialize ---
def _php_serialize_val(val):
    if val is None:
        return "N;"
    if isinstance(val, bool):
        return f"b:{1 if val else 0};"
    if isinstance(val, int):
        return f"i:{val};"
    if isinstance(val, float):
        return f"d:{val:g};"
    if isinstance(val, str):
        b_len = len(val.encode("utf-8"))
        return f's:{b_len}:"{val}";'
    if isinstance(val, list):
        body = "".join(_php_serialize_val(i) + _php_serialize_val(v) for i, v in enumerate(val))
        return f"a:{len(val)}:{{{body}}}"
    if isinstance(val, dict):
        parts = []
        for k, v in val.items():
            key_v = int(k) if isinstance(k, str) and re.fullmatch(r"0|[1-9]\d*", k) else str(k)
            parts.append(_php_serialize_val(key_v) + _php_serialize_val(v))
        return f"a:{len(val)}:{{{''.join(parts)}}}"
    return _php_serialize_val(str(val))


@register("PHP Serialize")
def op_php_serialize(data: str, args: list) -> str:
    s = str(data)
    if not s.strip():
        return _php_serialize_val("")
    try:
        obj = json.loads(s)
    except Exception:
        obj = s
    return _php_serialize_val(obj)


def _php_deserialize_buf(b, pos=0):
    if pos >= len(b):
        raise ValueError("Unexpected end of serialized PHP stream")
    tag = chr(b[pos])
    if tag == "N" and b[pos:pos + 2] == b"N;":
        return None, pos + 2
    if b[pos + 1:pos + 2] != b":":
        raise ValueError(f"Expected ':' after type '{tag}' at byte {pos}")
    pos += 2
    if tag == "b":
        semi = b.index(b";", pos)
        return (b[pos:semi] != b"0"), semi + 1
    if tag == "i":
        semi = b.index(b";", pos)
        return int(b[pos:semi].decode("ascii")), semi + 1
    if tag == "d":
        semi = b.index(b";", pos)
        raw = b[pos:semi].decode("ascii")
        return float(raw), semi + 1
    if tag == "s":
        colon = b.index(b":", pos)
        slen = int(b[pos:colon].decode("ascii"))
        st = colon + 2  # skip :"
        if slen < 0 or st + slen + 2 > len(b):
            raise ValueError(f"Invalid PHP string length {slen}")
        sval = b[st:st + slen].decode("utf-8", "replace")
        return sval, st + slen + 2  # skip ";
    if tag == "a":
        colon = b.index(b":", pos)
        count = int(b[pos:colon].decode("ascii"))
        cur = colon + 2  # skip :{
        if count < 0 or count > (len(b) - cur) // 4:
            raise ValueError(f"Invalid PHP array count {count}")
        pairs = []
        for _ in range(count):
            k, cur = _php_deserialize_buf(b, cur)
            v, cur = _php_deserialize_buf(b, cur)
            pairs.append((k, v))
        if cur < len(b) and b[cur:cur + 1] == b"}":
            cur += 1
        if all(isinstance(k, int) and k == idx for idx, (k, _) in enumerate(pairs)):
            return [v for _, v in pairs], cur
        return {str(k): v for k, v in pairs}, cur
    if tag == "O":
        colon = b.index(b":", pos)
        clen = int(b[pos:colon].decode("ascii"))
        cst = colon + 2
        if clen < 0 or cst + clen + 2 > len(b):
            raise ValueError(f"Invalid PHP class name length {clen}")
        cname = b[cst:cst + clen].decode("utf-8", "replace")
        p2 = cst + clen + 2  # skip ":
        colon2 = b.index(b":", p2)
        count = int(b[p2:colon2].decode("ascii"))
        cur = colon2 + 2  # skip :{
        if count < 0 or count > (len(b) - cur) // 4:
            raise ValueError(f"Invalid PHP object property count {count}")
        obj = {"__php_class__": cname}
        for _ in range(count):
            k, cur = _php_deserialize_buf(b, cur)
            v, cur = _php_deserialize_buf(b, cur)
            clean_k = str(k).lstrip("\x00").split("\x00")[-1]
            obj[clean_k] = v
        if cur < len(b) and b[cur:cur + 1] == b"}":
            cur += 1
        return obj, cur
    raise ValueError(f"Unsupported PHP serialization tag '{tag}' at byte {pos - 2}")


@register("PHP Deserialize")
def op_php_deserialize(data: str, args: list) -> str:
    a = normalize_args("PHP Deserialize", args)
    as_json = _to_bool(a[0], True)
    s = str(data).strip()
    if not s:
        return ""
    try:
        val, _ = _php_deserialize_buf(s.encode("utf-8"), 0)
    except Exception as e:
        return f"Invalid PHP serialized data: {e}"
    if as_json:
        return json.dumps(val, indent=2, ensure_ascii=False)
    return repr(val)


# --- Real Microsoft Script Decoder (screnc.exe #@~^...^#~@) ---
_SCRENC_RAW = [
    0x64, 0x37, 0x69, 0x50, 0x7E, 0x2C, 0x22, 0x5A, 0x65, 0x4A, 0x45, 0x72,
    0x61, 0x3A, 0x5B, 0x5E, 0x79, 0x66, 0x5D, 0x59, 0x75, 0x5B, 0x27, 0x4C,
    0x42, 0x76, 0x45, 0x60, 0x63, 0x76, 0x23, 0x62, 0x2A, 0x65, 0x4D, 0x43,
    0x5F, 0x51, 0x33, 0x7E, 0x53, 0x42, 0x4F, 0x52, 0x20, 0x52, 0x20, 0x63,
    0x7A, 0x26, 0x4A, 0x21, 0x54, 0x5A, 0x46, 0x71, 0x38, 0x20, 0x2B, 0x79,
    0x26, 0x66, 0x32, 0x63, 0x2A, 0x57, 0x2A, 0x58, 0x6C, 0x76, 0x7F, 0x2B,
    0x47, 0x7B, 0x46, 0x25, 0x30, 0x52, 0x2C, 0x31, 0x4F, 0x29, 0x6C, 0x3D,
    0x69, 0x49, 0x70, 0x3F, 0x3F, 0x3F, 0x27, 0x78, 0x7B, 0x3F, 0x3F, 0x3F,
    0x67, 0x5F, 0x51, 0x3F, 0x3F, 0x3F, 0x62, 0x29, 0x7A, 0x41, 0x24, 0x7E,
    0x5A, 0x2F, 0x3B, 0x66, 0x39, 0x47, 0x32, 0x33, 0x41, 0x73, 0x6F, 0x77,
    0x4D, 0x21, 0x56, 0x43, 0x75, 0x5F, 0x71, 0x28, 0x26, 0x39, 0x42, 0x78,
    0x7C, 0x46, 0x6E, 0x53, 0x4A, 0x64, 0x48, 0x5C, 0x74, 0x31, 0x48, 0x67,
    0x72, 0x36, 0x7D, 0x6E, 0x4B, 0x68, 0x70, 0x7D, 0x35, 0x49, 0x5D, 0x22,
    0x3F, 0x6A, 0x55, 0x4B, 0x50, 0x3A, 0x6A, 0x69, 0x60, 0x2E, 0x23, 0x6A,
    0x7F, 0x09, 0x71, 0x28, 0x70, 0x6F, 0x35, 0x65, 0x49, 0x7D, 0x74, 0x5C,
    0x24, 0x2C, 0x5D, 0x2D, 0x77, 0x27, 0x54, 0x44, 0x59, 0x37, 0x3F, 0x25,
    0x7B, 0x6D, 0x7C, 0x3D, 0x7C, 0x23, 0x6C, 0x43, 0x6D, 0x34, 0x38, 0x28,
    0x6D, 0x5E, 0x31, 0x4E, 0x5B, 0x39, 0x2B, 0x6E, 0x7F, 0x30, 0x57, 0x36,
    0x6F, 0x4C, 0x54, 0x74, 0x34, 0x34, 0x6B, 0x72, 0x62, 0x4C, 0x25, 0x4E,
    0x33, 0x56, 0x30, 0x56, 0x73, 0x5E, 0x3A, 0x68, 0x73, 0x78, 0x55, 0x09,
    0x57, 0x47, 0x4B, 0x77, 0x32, 0x61, 0x3B, 0x35, 0x24, 0x44, 0x2E, 0x4D,
    0x2F, 0x64, 0x6B, 0x59, 0x4F, 0x44, 0x45, 0x3B, 0x21, 0x5C, 0x2D, 0x37,
    0x68, 0x41, 0x53, 0x36, 0x61, 0x58, 0x58, 0x7A, 0x48, 0x79, 0x22, 0x2E,
    0x09, 0x60, 0x50, 0x75, 0x6B, 0x2D, 0x38, 0x4E, 0x29, 0x55, 0x3D, 0x3F,
    0x51, 0x67, 0x2F,
]

_SCRENC_PICK = [
    1, 2, 0, 1, 2, 0, 2, 0, 0, 2, 0, 2, 1, 0, 2, 0,
    1, 0, 2, 0, 1, 1, 2, 0, 0, 2, 1, 0, 2, 0, 0, 2,
    1, 1, 0, 2, 0, 2, 0, 1, 0, 1, 1, 2, 0, 1, 0, 2,
    1, 0, 2, 0, 1, 1, 2, 0, 0, 1, 1, 2, 0, 1, 0, 2,
]

_SCRENC_INV = [dict(), dict(), dict()]
for _k in range(97):
    _pt = 9 if _k == 0 else (_k + 31)
    if _pt not in (0x3C, 0x3E, 0x40):
        for _j in range(3):
            _SCRENC_INV[_j][_SCRENC_RAW[_k * 3 + _j]] = _pt

_SCRENC_ESCAPES = {"#": "\r", "&": "\n", "!": "<", "*": ">", "$": "@"}


def _decode_screnc_block(payload):
    out = []
    pos = 0
    i = 0
    n = len(payload)
    while i < n:
        ch = payload[i]
        code = ord(ch)
        if ch == "@" and i + 1 < n and payload[i + 1] in _SCRENC_ESCAPES:
            out.append(_SCRENC_ESCAPES[payload[i + 1]])
            pos += 1
            i += 2
            continue
        if code < 128:
            tbl = _SCRENC_INV[_SCRENC_PICK[pos % 64]]
            out.append(chr(tbl.get(code, code)))
            pos += 1
        else:
            out.append(ch)
        i += 1
    return "".join(out)


@register("Microsoft Script Decoder")
def op_ms_script_decoder(data: str, args: list) -> str:
    s = str(data)
    if "#@~^" not in s:
        return s

    def _repl(m):
        len_b64, body = m.group(1), m.group(2)
        try:
            expected_len = struct.unpack("<I", base64.b64decode(len_b64 + "=="))[0]
        except Exception:
            expected_len = None
        decoded = _decode_screnc_block(body)
        if expected_len is not None and len(decoded) > expected_len:
            decoded = decoded[:expected_len]
        return decoded

    # Match `#@~^LLLLLL==...CCCCCC==^#~@` blocks across HTML/ASP/VBE/JSE files
    return re.sub(r"#@~\^([A-Za-z0-9+/]{6})==([\s\S]*?)[A-Za-z0-9+/]{6}==\^#~@", _repl, s)


class _HTMLTextParser(html.parser.HTMLParser):
    def __init__(self, rich_blocks=False):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip_depth = 0
        self.rich_blocks = rich_blocks

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in ("script", "style"):
            self.skip_depth += 1
        elif self.skip_depth == 0:
            if t in ("br", "p", "div", "tr", "h1", "h2", "h3", "h4", "h5", "h6") or (self.rich_blocks and t == "blockquote") or (not self.rich_blocks and t == "li"):
                self.parts.append("\n")
            elif self.rich_blocks and t == "li":
                self.parts.append("\n- ")
            elif self.rich_blocks and t in ("td", "th"):
                self.parts.append("\t")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in ("script", "style") and self.skip_depth > 0:
            self.skip_depth -= 1
        elif self.rich_blocks and self.skip_depth == 0 and t in ("p", "div", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol"):
            self.parts.append("\n")

    def handle_data(self, d):
        if self.skip_depth == 0:
            self.parts.append(d)


@register("Strip HTML tags")
def op_strip_html_tags(data: str, args: list) -> str:
    a = normalize_args("Strip HTML tags", args)
    rm_indent = _to_bool(a[0], True)
    rm_breaks = _to_bool(a[1], True)
    p = _HTMLTextParser(rich_blocks=False)
    p.feed(str(data))
    txt = "".join(p.parts)
    if rm_indent:
        txt = "\n".join(ln.lstrip(" \t") for ln in txt.splitlines())
    if rm_breaks:
        txt = re.sub(r"\n{3,}", "\n\n", txt).strip()
    return txt


def _split_words_identifier(token):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", token)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [w for w in re.split(r"[_\-\s./]+", s) if w]


def _transform_case(data, context_aware, joiner_fn):
    s = str(data)
    if context_aware:
        return re.sub(r"\b[A-Za-z][A-Za-z0-9_\-]*[A-Za-z0-9]\b", lambda m: joiner_fn(_split_words_identifier(m.group(0))), s)
    lines = []
    for ln in s.splitlines():
        words = _split_words_identifier(ln)
        lines.append(joiner_fn(words) if words else ln)
    return "\n".join(lines)


@register("To Snake case")
def op_to_snake_case(data: str, args: list) -> str:
    a = normalize_args("To Snake case", args)
    return _transform_case(data, _to_bool(a[0], False), lambda ws: "_".join(w.lower() for w in ws))


@register("To Kebab case")
def op_to_kebab_case(data: str, args: list) -> str:
    a = normalize_args("To Kebab case", args)
    return _transform_case(data, _to_bool(a[0], False), lambda ws: "-".join(w.lower() for w in ws))


@register("To Camel case")
def op_to_camel_case(data: str, args: list) -> str:
    a = normalize_args("To Camel case", args)
    return _transform_case(
        data,
        _to_bool(a[0], False),
        lambda ws: ws[0].lower() + "".join(w[:1].upper() + w[1:].lower() for w in ws[1:]) if ws else "",
    )


# --- Real MongoDB BSON 1.1 Binary Serialiser & Deserialiser ---
def _bson_encode_elem(key, val):
    kb = str(key).encode("utf-8") + b"\x00"
    if val is None:
        return b"\x0a" + kb
    if isinstance(val, bool):
        return b"\x08" + kb + (b"\x01" if val else b"\x00")
    if isinstance(val, int):
        if -2147483648 <= val <= 2147483647:
            return b"\x10" + kb + struct.pack("<i", val)
        return b"\x12" + kb + struct.pack("<q", val)
    if isinstance(val, float):
        return b"\x01" + kb + struct.pack("<d", val)
    if isinstance(val, str):
        sb = val.encode("utf-8") + b"\x00"
        return b"\x02" + kb + struct.pack("<i", len(sb)) + sb
    if isinstance(val, list):
        sub = _bson_encode_doc({str(i): v for i, v in enumerate(val)})
        return b"\x04" + kb + sub
    if isinstance(val, dict):
        if list(val.keys()) == ["$oid"] and re.fullmatch(r"[0-9a-fA-F]{24}", str(val["$oid"])):
            return b"\x07" + kb + bytes.fromhex(val["$oid"])
        return b"\x03" + kb + _bson_encode_doc(val)
    sb = str(val).encode("utf-8") + b"\x00"
    return b"\x02" + kb + struct.pack("<i", len(sb)) + sb


def _bson_encode_doc(doc):
    if not isinstance(doc, dict):
        raise ValueError("BSON root must be a JSON object/document")
    body = b"".join(_bson_encode_elem(k, v) for k, v in doc.items())
    total_len = 4 + len(body) + 1
    return struct.pack("<i", total_len) + body + b"\x00"


def _bson_read_cstring(buf, pos):
    end = buf.index(b"\x00", pos)
    return buf[pos:end].decode("utf-8", "replace"), end + 1


def _bson_decode_doc(buf, pos=0, as_array=False):
    if pos + 5 > len(buf):
        raise ValueError("Truncated BSON document header")
    doc_len = struct.unpack_from("<i", buf, pos)[0]
    if doc_len < 5 or pos + doc_len > len(buf):
        raise ValueError(f"Invalid BSON document length {doc_len}")
    end = pos + doc_len - 1
    cur = pos + 4
    obj = {}
    while cur < end:
        etype = buf[cur]
        cur += 1
        if etype == 0:
            break
        key, cur = _bson_read_cstring(buf, cur)
        if etype == 0x01:  # double
            val = struct.unpack_from("<d", buf, cur)[0]; cur += 8
        elif etype == 0x02:  # UTF-8 string
            slen = struct.unpack_from("<i", buf, cur)[0]; cur += 4
            if slen < 1 or cur + slen > end + 1:
                raise ValueError(f"Invalid BSON string length {slen}")
            val = buf[cur:cur + slen - 1].decode("utf-8", "replace"); cur += slen
        elif etype == 0x03:  # embedded document
            val, cur = _bson_decode_doc(buf, cur, as_array=False)
        elif etype == 0x04:  # array
            val, cur = _bson_decode_doc(buf, cur, as_array=True)
        elif etype == 0x05:  # binary
            blen = struct.unpack_from("<i", buf, cur)[0]
            if blen < 0 or cur + 5 + blen > end + 1:
                raise ValueError(f"Invalid BSON binary length {blen}")
            bsub = buf[cur + 4]
            bdata = buf[cur + 5:cur + 5 + blen]
            cur += 5 + blen
            val = {"$binary": base64.b64encode(bdata).decode("ascii"), "$type": f"{bsub:02x}"}
        elif etype in (0x06, 0x0A):  # undefined / null
            val = None
        elif etype == 0x07:  # ObjectId
            val = {"$oid": buf[cur:cur + 12].hex()}; cur += 12
        elif etype == 0x08:  # boolean
            val = (buf[cur] != 0); cur += 1
        elif etype == 0x09:  # UTC datetime ms
            ms = struct.unpack_from("<q", buf, cur)[0]; cur += 8
            dt = datetime.datetime.fromtimestamp(ms / 1000.0, tz=datetime.timezone.utc)
            val = dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"
        elif etype == 0x0B:  # Regex
            pat, cur = _bson_read_cstring(buf, cur)
            opts, cur = _bson_read_cstring(buf, cur)
            val = {"$regex": pat, "$options": opts}
        elif etype in (0x0D, 0x0E):  # JS code / symbol
            slen = struct.unpack_from("<i", buf, cur)[0]; cur += 4
            if slen < 1 or cur + slen > end + 1:
                raise ValueError(f"Invalid BSON string length {slen}")
            val = buf[cur:cur + slen - 1].decode("utf-8", "replace"); cur += slen
        elif etype == 0x10:  # int32
            val = struct.unpack_from("<i", buf, cur)[0]; cur += 4
        elif etype in (0x11, 0x12):  # timestamp / int64
            val = struct.unpack_from("<q", buf, cur)[0]; cur += 8
        else:
            raise ValueError(f"Unsupported BSON element type 0x{etype:02x}")
        obj[key] = val

    if as_array:
        return [obj[str(i)] for i in range(len(obj)) if str(i) in obj], pos + doc_len
    return obj, pos + doc_len


@register("BSON serialise")
def op_bson_serialise(data: str, args: list) -> str:
    s = str(data).strip()
    if not s:
        return _bson_encode_doc({}).decode("latin-1")
    try:
        obj = json.loads(s)
    except Exception as e:
        return f"Invalid JSON: {e}"
    if not isinstance(obj, dict):
        obj = {"data": obj}
    return _bson_encode_doc(obj).decode("latin-1")


@register("BSON deserialise")
def op_bson_deserialise(data: str, args: list) -> str:
    if not data:
        return ""
    b = latin1_bytes(data)
    # Also gracefully accept hex-encoded BSON if passed as hex string
    s_strip = str(data).strip()
    if len(s_strip) >= 10 and re.fullmatch(r"[0-9a-fA-F\s]+", s_strip):
        cand = hex_to_bytes(s_strip)
        if len(cand) >= 5 and struct.unpack_from("<i", cand, 0)[0] == len(cand):
            b = cand
    try:
        doc, _ = _bson_decode_doc(b, 0)
        return json.dumps(doc, indent=2, ensure_ascii=False)
    except Exception as e:
        return f"Invalid BSON: {e}"


# --- Pure-Python Markdown -> HTML Renderer ---
def _md_inline(text, auto_url=False, new_tab=False):
    # Protect inline code spans first
    code_spans = []

    def _stash_code(m):
        code_spans.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00CODE{len(code_spans) - 1}\x00"

    s = re.sub(r"`([^`]+)`", _stash_code, text)
    s = html.escape(s, quote=False)

    target_attr = ' target="_blank" rel="noopener noreferrer"' if new_tab else ""
    # Images ![alt](url)
    s = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"([^\"]*)\")?\)", lambda m: f'<img src="{html.escape(m.group(2), True)}" alt="{m.group(1)}">', s)
    # Links [text](url)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: f'<a href="{html.escape(m.group(2), True)}"{target_attr}>{m.group(1)}</a>', s)
    if auto_url:
        s = re.sub(r"(?<!href=\")(?<!src=\")\b(https?://[^\s<]+)", rf'<a href="\1"{target_attr}>\1</a>', s)

    # Bold / Italic / Strikethrough
    s = re.sub(r"\*\*(.+?)\*\*|__(.+?)__", lambda m: f"<strong>{m.group(1) or m.group(2)}</strong>", s)
    s = re.sub(r"~~(.+?)~~", r"<del>\1</del>", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)|(?<!_)_([^_]+)_(?!_)", lambda m: f"<em>{m.group(1) or m.group(2)}</em>", s)

    for idx, cs in enumerate(code_spans):
        s = s.replace(f"\x00CODE{idx}\x00", cs)
    return s


@register("Render Markdown")
def op_render_markdown(data: str, args: list) -> str:
    a = normalize_args("Render Markdown", args)
    auto_url = _to_bool(a[0], False)
    hl_code = _to_bool(a[1], True)
    new_tab = _to_bool(a[2], False)

    lines = str(data).splitlines()
    out = []
    i = 0
    n = len(lines)

    while i < n:
        ln = lines[i]
        # Fenced code block
        m_fence = re.match(r"^```([A-Za-z0-9_+\-]*)\s*$", ln.strip())
        if m_fence:
            lang = m_fence.group(1)
            code_lines = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            raw_code = "\n".join(code_lines)
            if hl_code and lang:
                out.append(op_syntax_highlighter(raw_code, [lang]))
            else:
                cls = f' class="language-{html.escape(lang)}"' if lang else ""
                out.append(f"<pre><code{cls}>{html.escape(raw_code)}</code></pre>")
            continue

        if not ln.strip():
            i += 1
            continue

        # Horizontal rule
        if re.match(r"^(?:-\s*){3,}$|^(?:\*\s*){3,}$|^(?:_\s*){3,}$", ln.strip()):
            out.append("<hr>")
            i += 1
            continue

        # ATX Heading
        m_h = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", ln)
        if m_h:
            lvl = len(m_h.group(1))
            out.append(f"<h{lvl}>{_md_inline(m_h.group(2), auto_url, new_tab)}</h{lvl}>")
            i += 1
            continue

        # Blockquote
        if ln.lstrip().startswith(">"):
            bq = []
            while i < n and lines[i].lstrip().startswith(">"):
                bq.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            out.append(f"<blockquote>{op_render_markdown(chr(10).join(bq), [auto_url, hl_code, new_tab])}</blockquote>")
            continue

        # GFM Table
        if "|" in ln and i + 1 < n and re.match(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$", lines[i + 1]):
            headers = [c.strip() for c in ln.strip().strip("|").split("|")]
            i += 2
            t_rows = []
            while i < n and "|" in lines[i] and lines[i].strip():
                t_rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            th_html = "".join(f"<th>{_md_inline(h, auto_url, new_tab)}</th>" for h in headers)
            tb_html = "".join("<tr>" + "".join(f"<td>{_md_inline(c, auto_url, new_tab)}</td>" for c in r) + "</tr>" for r in t_rows)
            out.append(f"<table><thead><tr>{th_html}</tr></thead><tbody>{tb_html}</tbody></table>")
            continue

        # Unordered list
        if re.match(r"^\s*[-*+]\s+", ln):
            items = []
            while i < n and re.match(r"^\s*[-*+]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*+]\s+", "", lines[i]))
                i += 1
            out.append("<ul>" + "".join(f"<li>{_md_inline(it, auto_url, new_tab)}</li>" for it in items) + "</ul>")
            continue

        # Ordered list
        if re.match(r"^\s*\d+\.\s+", ln):
            items = []
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+\.\s+", "", lines[i]))
                i += 1
            out.append("<ol>" + "".join(f"<li>{_md_inline(it, auto_url, new_tab)}</li>" for it in items) + "</ol>")
            continue

        # Paragraph
        para = []
        while i < n and lines[i].strip() and not re.match(r"^(?:#{1,6}\s|```|>\s?|[-*+]\s|\d+\.\s)", lines[i].lstrip()):
            para.append(lines[i].strip())
            i += 1
        out.append(f"<p>{_md_inline(' '.join(para), auto_url, new_tab)}</p>")

    return "\n".join(out)
