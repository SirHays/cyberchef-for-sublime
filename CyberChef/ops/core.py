"""Core registry, argument normalizer, and shared pure-Python primitives for CyberChef Sublime plugin."""
import base64
import binascii
import json
import os
import re
import struct
import zlib

REGISTRY = {}

_META_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ops_meta.json")
with open(_META_PATH, "r", encoding="utf-8") as _f:
    META = json.load(_f)


def register(*names):
    """Decorator registering a pure-Python function `fn(data: str, args: list) -> str` for one or more CyberChef op names."""
    def _wrap(fn):
        for name in names:
            REGISTRY[name] = fn
        return fn
    return _wrap


_UNESCAPE_MAP = {"n": "\n", "r": "\r", "t": "\t", "0": "\x00", "\\": "\\", "'": "'", '"': '"'}
_UNESCAPE_RE = re.compile(r'\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[nrt0\\\'"])')


def unescape_c(s):
    if not isinstance(s, str):
        return "" if s is None else str(s)
    return _UNESCAPE_RE.sub(
        lambda m: chr(int(m.group(1)[1:], 16)) if m.group(1)[0] in ("x", "u") else _UNESCAPE_MAP[m.group(1)],
        s,
    )


def default_arg_value(arg_spec):
    t = arg_spec.get("type", "string")
    val = arg_spec.get("value")
    idx = arg_spec.get("defaultIndex") or 0
    if t in ("option", "argSelector", "editableOption", "editableOptionShort", "populateOption", "populateMultiOption"):
        if isinstance(val, list) and val:
            item = val[idx if 0 <= idx < len(val) else 0]
            if isinstance(item, dict):
                return item.get("value", item.get("name", ""))
            return str(item).lstrip("[").rstrip("]") if isinstance(item, str) else item
        return "" if val is None else val
    if t == "toggleString":
        toggles = arg_spec.get("toggleValues") or ["UTF8"]
        opt = toggles[idx if 0 <= idx < len(toggles) else 0]
        return {"string": "" if val is None else str(val), "option": opt}
    if t in ("binaryString", "binaryShortString"):
        return unescape_c("" if val is None else str(val))
    if t == "boolean":
        return bool(val)
    if t == "number":
        return 0 if val is None else val
    if t == "label":
        return ""
    return "" if val is None else str(val)


def default_args(op_name):
    info = META.get(op_name)
    if not info:
        return []
    return [default_arg_value(a) for a in info.get("args", [])]


def normalize_args(op_name, args=None):
    defs = default_args(op_name)
    if not args:
        return defs
    merged = list(defs)
    for i, v in enumerate(args):
        if i < len(merged):
            if v is not None:
                merged[i] = v
        else:
            merged.append(v)
    return merged


def to_bytes(data):
    """Convert text buffer to raw bytes, preserving Latin-1 single-byte values if non-UTF8 or raw binary."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    s = str(data)
    try:
        return (
            s.encode("latin-1")
            if "\ufffd" not in s and any(0x80 <= ord(ch) <= 0xFF for ch in s[:64]) and _looks_latin1_binary(s)
            else s.encode("utf-8")
        )
    except UnicodeEncodeError:
        return s.encode("utf-8", "surrogateescape")


def _looks_latin1_binary(s):
    return any(ord(c) < 9 or (13 < ord(c) < 32) or (0x7F <= ord(c) <= 0x9F) for c in s[:256])


def latin1_bytes(data):
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    try:
        return str(data).encode("latin-1")
    except UnicodeEncodeError:
        return str(data).encode("utf-8")


def bytes_to_str(b):
    if isinstance(b, str):
        return b
    b = bytes(b)
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def b64u_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64u_decode(s):
    cleaned = re.sub(r"\s+", "", str(s)).replace("-", "+").replace("_", "/")
    return base64.b64decode(cleaned + "=" * ((4 - len(cleaned) % 4) % 4))


def to_int(v, default=0):
    if v is None or v == "":
        return default
    if isinstance(v, bool):
        return int(v)
    try:
        s = str(v).strip()
        if s.lower().startswith(("0x", "-0x")):
            return int(s, 16)
        return int(float(s))
    except Exception:
        return default


def to_float(v, default=0.0):
    if v is None or v == "":
        return default
    try:
        return float(str(v).strip())
    except Exception:
        return default


def to_bool(v, default=False):
    if isinstance(v, bool):
        return v
    if v is None:
        return default
    if isinstance(v, str):
        low = v.strip().lower()
        if low in ("false", "0", "no", "off", ""):
            return False
        if low in ("true", "1", "yes", "on"):
            return True
    return bool(v)


def bytes_to_hex(b, sep=""):
    b = to_bytes(b)
    if not sep:
        return b.hex()
    return sep.join(f"{x:02x}" for x in b)


def hex_to_bytes(s):
    if isinstance(s, (bytes, bytearray)):
        s = bytes(s).decode("ascii", "ignore")
    cleaned = re.sub(r"0x|\\x|[^0-9a-fA-F]", "", str(s))
    if len(cleaned) % 2 == 1:
        cleaned = "0" + cleaned
    return bytes.fromhex(cleaned)


DELIM_MAP = {
    "Space": " ",
    "Percent": "%",
    "Comma": ",",
    "Semi-colon": ";",
    "Colon": ":",
    "Line feed": "\n",
    "CRLF": "\r\n",
    "0x": "0x",
    "0x with comma": ",0x",
    "\\x": "\\x",
    "None": "",
    "Nothing (separate chars)": "",
    "Forward slash": "/",
    "Backslash": "\\",
    "Full stop": ".",
    "Hyphen": "-",
    "Underscore": "_",
    "Tab": "\t",
}


def resolve_delim(name, default=" "):
    if name is None:
        return default
    if isinstance(name, str):
        if name in DELIM_MAP:
            return DELIM_MAP[name]
        return unescape_c(name)
    return default


def decode_toggle(val, default_opt="UTF8"):
    """Decode CyberChef toggleString ({'string': ..., 'option': ...} or 'hex:...' or plain str) to bytes."""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    opt = default_opt
    s = ""
    if isinstance(val, dict):
        s = str(val.get("string", ""))
        opt = str(val.get("option", default_opt))
    elif isinstance(val, str):
        m = re.match(r"^(hex|utf8|utf-8|latin1|base64|binary|decimal):(.*)$", val, re.I | re.S)
        if m:
            opt = m.group(1)
            s = m.group(2)
        else:
            s = val
    else:
        s = "" if val is None else str(val)

    if not s:
        return b""
    opt_u = opt.upper().replace("-", "")
    if opt_u == "HEX":
        return hex_to_bytes(s)
    if opt_u == "BASE64":
        pad = s.strip() + "=" * ((4 - len(s.strip()) % 4) % 4)
        return base64.b64decode(pad)
    if opt_u == "BINARY":
        bits = re.sub(r"[^01]", "", s)
        if not bits:
            return b""
        bits = bits.zfill(((len(bits) + 7) // 8) * 8)
        return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    if opt_u == "DECIMAL":
        nums = [int(x) & 0xFF for x in re.findall(r"-?\d+", s)]
        return bytes(nums)
    if opt_u == "LATIN1":
        return unescape_c(s).encode("latin-1", "replace")
    return unescape_c(s).encode("utf-8")


def make_hexdump(
    data,
    width=16,
    upper=False,
    include_ascii=True,
    include_offset=True,
    unix_fmt=False,
    include_final_len=False,
):
    b = to_bytes(data)
    if not b:
        return ""
    width = max(1, int(width or 16))
    lines = []
    fmt = "{:02X}" if upper else "{:02x}"
    off_fmt = "{:08X}  " if upper else "{:08x}  "
    sep = " " if unix_fmt else "  "
    for i in range(0, len(b), width):
        chunk = b[i:i + width]
        if unix_fmt and width == 16:
            p1 = " ".join(fmt.format(x) for x in chunk[:8])
            p2 = " ".join(fmt.format(x) for x in chunk[8:])
            hex_part = p1 + ("  " + p2 if p2 else "")
            pad_width = width * 3
        else:
            hex_part = " ".join(fmt.format(x) for x in chunk)
            pad_width = width * 3 - 1
        prefix = off_fmt.format(i) if include_offset else ""
        if include_ascii:
            asc = "".join(chr(x) if 32 <= x <= 126 else "." for x in chunk)
            lines.append(f"{prefix}{hex_part.ljust(pad_width)}{sep}|{asc}|")
        else:
            lines.append(f"{prefix}{hex_part}")
    if include_final_len:
        lines.append(("{:08X}" if upper else "{:08x}").format(len(b)))
    return "\n".join(lines)


def parse_hexdump(text):
    out = bytearray()
    for line in str(text).splitlines():
        line = line.strip()
        if not line:
            continue
        # Strip pipe ASCII tail |...|
        if "|" in line:
            line = line.split("|")[0]
        # Strip leading offset like 00000000: or 00000000  
        line = re.sub(r"^[0-9a-fA-F]{4,16}:?\s{1,3}", "", line)
        tokens = line.split()
        for tok in tokens:
            if re.fullmatch(r"[0-9a-fA-F]{2}", tok):
                out.append(int(tok, 16))
            elif re.fullmatch(r"([0-9a-fA-F]{2}){2,8}", tok):
                out.extend(bytes.fromhex(tok))
            else:
                break
    return bytes(out)


# --- ASN.1 DER Parser & Encoder ---
ASN1_UNIVERSAL_TAGS = {
    0x01: "BOOLEAN",
    0x02: "INTEGER",
    0x03: "BIT STRING",
    0x04: "OCTET STRING",
    0x05: "NULL",
    0x06: "OBJECT IDENTIFIER",
    0x07: "ObjectDescriptor",
    0x0A: "ENUMERATED",
    0x0C: "UTF8String",
    0x10: "SEQUENCE",
    0x11: "SET",
    0x13: "PrintableString",
    0x14: "T61String",
    0x16: "IA5String",
    0x17: "UTCTime",
    0x18: "GeneralizedTime",
    0x1A: "VisibleString",
    0x1E: "BMPString",
}

COMMON_OIDS = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.3.1.7": "prime256v1 (secp256r1)",
    "1.3.132.0.10": "secp256k1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.156.10197.1.301": "SM2",
    "2.5.4.3": "commonName (CN)",
    "2.5.4.6": "countryName (C)",
    "2.5.4.7": "localityName (L)",
    "2.5.4.8": "stateOrProvinceName (ST)",
    "2.5.4.10": "organizationName (O)",
    "2.5.4.11": "organizationalUnitName (OU)",
    "2.5.29.14": "subjectKeyIdentifier",
    "2.5.29.15": "keyUsage",
    "2.5.29.17": "subjectAltName",
    "2.5.29.19": "basicConstraints",
    "2.5.29.35": "authorityKeyIdentifier",
    "2.5.29.37": "extKeyUsage",
}


def decode_oid_bytes(b):
    if not b:
        return ""
    first = b[0]
    arcs = [min(2, first // 40), first - min(2, first // 40) * 40]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def encode_oid_str(oid):
    parts = [int(x) for x in oid.strip().split(".") if x.strip() != ""]
    if len(parts) < 2:
        raise ValueError("OID requires at least 2 arcs")
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
        else:
            chunks = []
            while arc > 0:
                chunks.append(arc & 0x7F)
                arc >>= 7
            chunks.reverse()
            for j, c in enumerate(chunks):
                out.append(c | (0x80 if j < len(chunks) - 1 else 0))
    return bytes(out)


def asn1_parse(data, offset=0):
    """Parse one ASN.1 DER node at offset; returns (node_dict, next_offset)."""
    n = len(data)
    if offset >= n:
        raise ValueError("Unexpected EOF in ASN.1")
    start = offset
    tag_byte = data[offset]
    offset += 1
    tag_class = (tag_byte >> 6) & 0x03
    constructed = bool(tag_byte & 0x20)
    tag_num = tag_byte & 0x1F
    if tag_num == 0x1F:
        tag_num = 0
        while offset < n:
            b = data[offset]
            offset += 1
            tag_num = (tag_num << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
    if offset >= n:
        raise ValueError("Truncated ASN.1 length")
    len_byte = data[offset]
    offset += 1
    if len_byte & 0x80:
        num_len = len_byte & 0x7F
        if num_len == 0 or offset + num_len > n:
            raise ValueError("Invalid ASN.1 length")
        length = int.from_bytes(data[offset:offset + num_len], "big")
        offset += num_len
    else:
        length = len_byte
    end = min(n, offset + length)
    val = data[offset:end]
    children = []
    if constructed:
        sub = offset
        while sub < end:
            try:
                child, sub = asn1_parse(data, sub)
                children.append(child)
            except Exception:
                break
    name = ASN1_UNIVERSAL_TAGS.get(tag_byte & ~0x20, f"TAG_0x{tag_byte:02X}") if tag_class == 0 else f"[{tag_num}]"
    return {
        "offset": start,
        "header_len": offset - start,
        "length": length,
        "tag": tag_byte,
        "tag_class": tag_class,
        "tag_num": tag_num,
        "constructed": constructed,
        "name": name,
        "value": val,
        "raw": data[start:end],
        "children": children,
    }, end


def asn1_format_tree(node, indent=0, trunc_len=24):
    pad = "  " * indent
    v = node["value"]
    desc = ""
    if not node["constructed"]:
        nm = node["name"]
        if nm == "OBJECT IDENTIFIER":
            oid = decode_oid_bytes(v)
            label = COMMON_OIDS.get(oid)
            desc = f" {oid}" + (f" ({label})" if label else "")
        elif nm == "INTEGER":
            val_int = int.from_bytes(v, "big", signed=True) if v else 0
            desc = f" {val_int}" if len(v) <= 8 else f" 0x{v.hex()}"
        elif nm == "BOOLEAN":
            desc = f" {bool(v and v[0])}"
        elif nm in ("UTF8String", "PrintableString", "IA5String", "UTCTime", "GeneralizedTime", "VisibleString", "T61String"):
            desc = f" '{v.decode('utf-8', 'replace')}'"
        elif nm == "NULL":
            desc = ""
        else:
            shown = v if trunc_len is None else v[:trunc_len]
            suffix = "..." if trunc_len is not None and len(v) > trunc_len else ""
            desc = f" ({len(v)} bytes) {shown.hex()}{suffix}"
    lines = [f"{pad}[{node['offset']}:{node['length']}] {node['name']}{desc}"]
    for c in node["children"]:
        lines.append(asn1_format_tree(c, indent + 1, trunc_len=trunc_len))
    return "\n".join(lines)


def asn1_encode_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def asn1_seq(*items):
    body = b"".join(items)
    return b"\x30" + asn1_encode_len(len(body)) + body


def asn1_int(val):
    if val == 0:
        b = b"\x00"
    else:
        length = (val.bit_length() + 8) // 8
        b = val.to_bytes(length, "big", signed=True)
    return b"\x02" + asn1_encode_len(len(b)) + b


def asn1_octets(b):
    return b"\x04" + asn1_encode_len(len(b)) + b


def asn1_bitstring(b):
    body = b"\x00" + b
    return b"\x03" + asn1_encode_len(len(body)) + body


def asn1_oid(oid_str):
    b = encode_oid_str(oid_str)
    return b"\x06" + asn1_encode_len(len(b)) + b


def asn1_null():
    return b"\x05\x00"


# --- Minimal Pure-Python PNG RGBA Reader/Writer (stdlib zlib + struct only) ---
def png_encode_rgba(width, height, pixels_rgba):
    """Encode width x height flat RGBA bytes (len == width*height*4) into a valid PNG byte string."""
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # Filter type 0 (None)
        row = pixels_rgba[y * stride:(y + 1) * stride]
        if len(row) < stride:
            row = row + b"\x00" * (stride - len(row))
        raw.extend(row)

    def _chunk(ctype, cdata):
        crc = binascii.crc32(ctype + cdata) & 0xFFFFFFFF
        return struct.pack(">I", len(cdata)) + ctype + cdata + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw), 6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", compressed) + _chunk(b"IEND", b"")


def png_decode_rgba(data):
    """Decode a PNG (8-bit RGB/RGBA/Grayscale) or BMP or raw bytes into (width, height, bytearray_rgba)."""
    b = to_bytes(data)
    # Also accept data:image/...;base64,... or hex/base64 text
    if b.startswith(b"data:image/") and b";base64," in b:
        b = base64.b64decode(b.split(b";base64,", 1)[1])
    elif not b.startswith(b"\x89PNG") and not b.startswith(b"BM"):
        s = b.strip()
        try:
            cand = base64.b64decode(s, validate=False)
            if cand.startswith(b"\x89PNG") or cand.startswith(b"BM"):
                b = cand
        except Exception:
            pass

    if b.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        width = height = bit_depth = color_type = 0
        idat = bytearray()
        plte = b""
        while pos + 8 <= len(b):
            length, ctype = struct.unpack(">I4s", b[pos:pos + 8])
            cdata = b[pos + 8:pos + 8 + length]
            pos += 12 + length
            if ctype == b"IHDR":
                width, height, bit_depth, color_type, _, _, _ = struct.unpack(">IIBBBBB", cdata[:13])
            elif ctype == b"PLTE":
                plte = cdata
            elif ctype == b"IDAT":
                idat.extend(cdata)
            elif ctype == b"IEND":
                break
        if width > 0 and height > 0 and idat:
            raw = zlib.decompress(bytes(idat))
            channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type, 4)
            bpp = max(1, (channels * bit_depth) // 8)
            stride = width * bpp
            recon = bytearray(height * stride)
            src = 0
            for y in range(height):
                ftype = raw[src]
                src += 1
                if ftype == 0:
                    recon[y * stride:(y + 1) * stride] = raw[src:src + stride]
                    src += stride
                    continue
                row = bytearray(raw[src:src + stride])
                src += stride
                prev = recon[(y - 1) * stride:y * stride] if y > 0 else bytes(stride)
                for x in range(stride):
                    a = row[x - bpp] if x >= bpp else 0
                    up = prev[x]
                    c = prev[x - bpp] if x >= bpp else 0
                    if ftype == 1:
                        row[x] = (row[x] + a) & 0xFF
                    elif ftype == 2:
                        row[x] = (row[x] + up) & 0xFF
                    elif ftype == 3:
                        row[x] = (row[x] + ((a + up) >> 1)) & 0xFF
                    elif ftype == 4:
                        p = a + up - c
                        pa, pb, pc = abs(p - a), abs(p - up), abs(p - c)
                        pr = a if (pa <= pb and pa <= pc) else (up if pb <= pc else c)
                        row[x] = (row[x] + pr) & 0xFF
                recon[y * stride:(y + 1) * stride] = row
            if color_type == 6:
                return width, height, recon[:width * height * 4]
            out = bytearray(width * height * 4)
            for i in range(width * height):
                if color_type == 2:
                    r, g, bl = recon[i * 3:i * 3 + 3]
                    out[i * 4:i * 4 + 4] = bytes((r, g, bl, 255))
                elif color_type == 0:
                    g = recon[i]
                    out[i * 4:i * 4 + 4] = bytes((g, g, g, 255))
                elif color_type == 4:
                    g, al = recon[i * 2:i * 2 + 2]
                    out[i * 4:i * 4 + 4] = bytes((g, g, g, al))
                elif color_type == 3:
                    idx = recon[i] * 3
                    r, g, bl = plte[idx:idx + 3] if idx + 3 <= len(plte) else (0, 0, 0)
                    out[i * 4:i * 4 + 4] = bytes((r, g, bl, 255))
            return width, height, out

    if b.startswith(b"BM") and len(b) >= 54:
        pixel_off = struct.unpack_from("<I", b, 10)[0]
        w, h = struct.unpack_from("<ii", b, 18)
        bpp = struct.unpack_from("<H", b, 28)[0]
        flip = h > 0
        h = abs(h)
        w = max(1, abs(w))
        out = bytearray(w * h * 4)
        bytes_pp = max(3, bpp // 8)
        row_pad = ((w * bytes_pp + 3) // 4) * 4
        for y in range(h):
            sy = (h - 1 - y) if flip else y
            for x in range(w):
                off = pixel_off + sy * row_pad + x * bytes_pp
                if off + 3 <= len(b):
                    bl, g, r = b[off], b[off + 1], b[off + 2]
                    al = b[off + 3] if bytes_pp >= 4 and off + 4 <= len(b) else 255
                    di = (y * w + x) * 4
                    out[di:di + 4] = bytes((r, g, bl, al))
        return w, h, out

    # Fallback: synthesize deterministic RGBA grid from raw byte stream so pixel ops always work cleanly
    raw_b = b or b"\x00" * 16
    n_px = max(1, (len(raw_b) + 2) // 3)
    w = max(1, int(n_px ** 0.5))
    h = max(1, (n_px + w - 1) // w)
    out = bytearray(w * h * 4)
    for i in range(w * h):
        r = raw_b[(i * 3) % len(raw_b)]
        g = raw_b[(i * 3 + 1) % len(raw_b)]
        bl = raw_b[(i * 3 + 2) % len(raw_b)]
        out[i * 4:i * 4 + 4] = bytes((r, g, bl, 255))
    return w, h, out


def png_to_data_uri(width, height, pixels_rgba):
    png_bytes = png_encode_rgba(width, height, pixels_rgba)
    b64 = base64.b64encode(png_bytes).decode("ascii")
    return f"data:image/png;base64,{b64}"
