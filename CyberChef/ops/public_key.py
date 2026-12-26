"""Pure-Python implementations of all 30 CyberChef 'Public Key' operations."""
import base64
import hashlib
import json
import math
import re
import secrets
import struct
import time
import zlib

from .core import (
    COMMON_OIDS,
    asn1_bitstring,
    asn1_encode_len,
    asn1_int,
    asn1_null,
    asn1_octets,
    asn1_oid,
    asn1_parse,
    asn1_seq,
    b64u_decode as _b64u_decode,
    b64u_encode as _b64u_encode,
    bytes_to_str,
    decode_oid_bytes,
    encode_oid_str,
    hex_to_bytes,
    latin1_bytes,
    normalize_args,
    register,
    to_bytes,
)
from .crypto_ciphers import _aes_cipher_pair, _rfc3394_unwrap, _rfc3394_wrap, _xor_bytes
from .hashing import _sm3_raw


# ---------------------------------------------------------------------------
# Extended OID dictionary & Base64URL / PEM / ASN.1 helpers
# ---------------------------------------------------------------------------

OID_NAMES = dict(COMMON_OIDS)
OID_NAMES.update({
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.113549.1.9.1": "emailAddress",
    "1.2.840.113549.1.9.14": "extensionRequest",
    "1.2.840.10040.4.1": "dsa",
    "1.2.840.10040.4.3": "dsaWithSHA1",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "2.5.4.5": "serialNumber",
    "2.5.4.9": "streetAddress",
    "2.5.4.12": "title",
    "2.5.4.15": "businessCategory",
    "2.5.4.17": "postalCode",
    "2.5.29.20": "cRLNumber",
    "2.5.29.21": "cRLReason",
    "2.5.29.24": "invalidityDate",
    "2.5.29.31": "cRLDistributionPoints",
    "2.5.29.32": "certificatePolicies",
    "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
})

SHORT_RDN = {
    "2.5.4.3": "CN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "STREET",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}


def _int_to_b64u(n, length=None):
    if length is None:
        length = max(1, (n.bit_length() + 7) // 8)
    return _b64u_encode(n.to_bytes(length, "big"))


def _b64u_to_int(s):
    b = _b64u_decode(s)
    return int.from_bytes(b, "big") if b else 0


def _pem_wrap(label, der):
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----"


def _pem_extract_blocks(text):
    """Return list of (label, der_bytes) from PEM text."""
    blocks = []
    for m in re.finditer(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", str(text), re.S):
        label = m.group(1).strip()
        body = re.sub(r"\s+", "", m.group(2))
        try:
            blocks.append((label, base64.b64decode(body)))
        except Exception:
            pass
    return blocks


def _decode_input_der(data, fmt):
    """Decode PEM, DER Hex, Base64, Auto, or Raw to DER bytes."""
    s = data if isinstance(data, str) else bytes_to_str(data)
    fmt_u = (fmt or "PEM").upper()
    if fmt_u == "AUTO":
        if "-----BEGIN" in s:
            fmt_u = "PEM"
        elif re.fullmatch(r"[0-9a-fA-F\s]+", s.strip()):
            fmt_u = "DER HEX"
        else:
            fmt_u = "BASE64"
    if fmt_u == "PEM":
        blocks = _pem_extract_blocks(s)
        if blocks:
            return blocks[0][1]
        return base64.b64decode(re.sub(r"\s+", "", s))
    if fmt_u in ("DER HEX", "HEX"):
        return hex_to_bytes(s)
    if fmt_u == "BASE64":
        return base64.b64decode(re.sub(r"\s+", "", s))
    return latin1_bytes(data) if isinstance(data, str) else bytes(data)


def _asn1_tlv(tag, body):
    return bytes([tag]) + asn1_encode_len(len(body)) + body


def _asn1_uint(node):
    return int.from_bytes(node["value"], "big", signed=False) if node["value"] else 0


def _asn1_bitstring_bytes(node):
    v = node["value"]
    return v[1:] if v else b""


def _asn1_time_str(node):
    raw = node["value"].decode("ascii", "replace")
    if node["tag"] == 0x17 and len(raw) >= 12:  # UTCTime YYMMDDHHMMSSZ
        yy = int(raw[:2])
        year = (1900 + yy) if yy >= 50 else (2000 + yy)
        return f"{year:04d}-{raw[2:4]}-{raw[4:6]} {raw[6:8]}:{raw[8:10]}:{raw[10:12]} UTC"
    if node["tag"] == 0x18 and len(raw) >= 14:  # GeneralizedTime
        return f"{raw[:4]}-{raw[4:6]}-{raw[6:8]} {raw[8:10]}:{raw[10:12]}:{raw[12:14]} UTC"
    return raw


def _parse_name(node):
    parts = []
    for rdn in node["children"]:
        for atv in rdn["children"]:
            if len(atv["children"]) >= 2:
                oid = decode_oid_bytes(atv["children"][0]["value"])
                key = SHORT_RDN.get(oid, OID_NAMES.get(oid, oid))
                val = atv["children"][1]["value"].decode("utf-8", "replace")
                parts.append(f"{key}={val}")
    return ", ".join(parts)


def _parse_alg_id(node):
    if not node["children"]:
        return ("", None)
    oid = decode_oid_bytes(node["children"][0]["value"])
    param = node["children"][1] if len(node["children"]) > 1 else None
    return oid, param


def _format_hex_colon(b):
    return ":".join(f"{x:02x}" for x in b)


def _describe_spki(spki_node):
    """Return human-readable lines describing a SubjectPublicKeyInfo node."""
    lines = []
    alg_oid, alg_param = _parse_alg_id(spki_node["children"][0])
    alg_name = OID_NAMES.get(alg_oid, alg_oid)
    pk_bits = _asn1_bitstring_bytes(spki_node["children"][1])
    lines.append(f"Public Key Algorithm: {alg_name} ({alg_oid})")
    if alg_oid == "1.2.840.113549.1.1.1":  # RSA
        try:
            rsa_seq, _ = asn1_parse(pk_bits, 0)
            mod = _asn1_uint(rsa_seq["children"][0])
            exp = _asn1_uint(rsa_seq["children"][1])
            lines.append(f"  RSA Public-Key: ({mod.bit_length()} bit)")
            lines.append(f"  Modulus: {_format_hex_colon(rsa_seq['children'][0]['value'][:32])}...")
            lines.append(f"  Exponent: {exp} (0x{exp:x})")
        except Exception:
            lines.append(f"  Raw Key ({len(pk_bits)} bytes)")
    elif alg_oid == "1.2.840.10045.2.1":  # EC
        curve_oid = decode_oid_bytes(alg_param["value"]) if alg_param and alg_param["name"] == "OBJECT IDENTIFIER" else ""
        curve_name = OID_NAMES.get(curve_oid, curve_oid)
        lines.append(f"  Curve: {curve_name} ({curve_oid})")
        lines.append(f"  Public Point ({len(pk_bits)} bytes): {pk_bits[:32].hex()}{'...' if len(pk_bits) > 32 else ''}")
    else:
        lines.append(f"  Public Key ({len(pk_bits)} bytes): {pk_bits[:32].hex()}{'...' if len(pk_bits) > 32 else ''}")
    return lines


def _parse_extensions(ext_seq_node):
    lines = []
    for ext in ext_seq_node["children"]:
        if len(ext["children"]) < 2:
            continue
        oid = decode_oid_bytes(ext["children"][0]["value"])
        name = OID_NAMES.get(oid, oid)
        crit = False
        idx = 1
        if ext["children"][1]["name"] == "BOOLEAN":
            crit = bool(ext["children"][1]["value"] and ext["children"][1]["value"][0])
            idx = 2
        val_bytes = ext["children"][idx]["value"] if idx < len(ext["children"]) else b""
        crit_s = " (critical)" if crit else ""
        detail = val_bytes.hex()
        try:
            inner, _ = asn1_parse(val_bytes, 0)
            if oid == "2.5.29.19":  # Basic Constraints
                ca = bool(inner["children"] and inner["children"][0]["name"] == "BOOLEAN" and inner["children"][0]["value"][0])
                detail = f"CA:{'TRUE' if ca else 'FALSE'}"
                if len(inner["children"]) > 1 and inner["children"][1]["name"] == "INTEGER":
                    detail += f", pathlen:{_asn1_uint(inner['children'][1])}"
            elif oid == "2.5.29.17":  # SAN
                sans = []
                for gn in inner["children"]:
                    t = gn["tag_num"]
                    gv = gn["value"]
                    if t == 2:
                        sans.append(f"DNS:{gv.decode('utf-8', 'replace')}")
                    elif t == 1:
                        sans.append(f"email:{gv.decode('utf-8', 'replace')}")
                    elif t == 6:
                        sans.append(f"URI:{gv.decode('utf-8', 'replace')}")
                    elif t == 7 and len(gv) == 4:
                        sans.append("IP:" + ".".join(str(b) for b in gv))
                    elif t == 7 and len(gv) == 16:
                        sans.append("IP:" + ":".join(gv[i:i+2].hex() for i in range(0, 16, 2)))
                    else:
                        sans.append(f"[{t}]:{gv.hex()}")
                detail = ", ".join(sans)
            elif oid == "2.5.29.15":  # Key Usage
                ku_names = [
                    "Digital Signature", "Non Repudiation", "Key Encipherment",
                    "Data Encipherment", "Key Agreement", "Certificate Sign",
                    "CRL Sign", "Encipher Only", "Decipher Only",
                ]
                bits = inner["value"]
                unused = bits[0] if bits else 0
                raw_ku = bits[1:]
                used = []
                for bit_idx, label in enumerate(ku_names):
                    byte_i, bit_i = divmod(bit_idx, 8)
                    if byte_i < len(raw_ku) and (raw_ku[byte_i] & (0x80 >> bit_i)):
                        used.append(label)
                detail = ", ".join(used) or "None"
            elif oid == "2.5.29.37":  # Extended Key Usage
                ekus = [OID_NAMES.get(decode_oid_bytes(c["value"]), decode_oid_bytes(c["value"])) for c in inner["children"]]
                detail = ", ".join(ekus)
            elif oid == "2.5.29.14":  # SKI
                detail = _format_hex_colon(inner["value"])
            elif oid == "2.5.29.35":  # AKI
                parts = []
                for c in inner["children"]:
                    if c["tag_num"] == 0:
                        parts.append("keyid:" + _format_hex_colon(c["value"]))
                detail = ", ".join(parts) or val_bytes.hex()
            elif oid == "2.5.29.21":  # CRL Reason
                reasons = [
                    "unspecified", "keyCompromise", "cACompromise", "affiliationChanged",
                    "superseded", "cessationOfOperation", "certificateHold", "",
                    "removeFromCRL", "privilegeWithdrawn", "aACompromise",
                ]
                code = _asn1_uint(inner)
                detail = reasons[code] if 0 <= code < len(reasons) and reasons[code] else f"code {code}"
        except Exception:
            pass
        lines.append(f"  {name}{crit_s}: {detail}")
    return lines


def _format_x509_cert(der):
    root, _ = asn1_parse(der, 0)
    if len(root["children"]) < 3:
        raise ValueError("Invalid X.509 certificate structure")
    tbs = root["children"][0]
    sig_alg_oid, _ = _parse_alg_id(root["children"][1])
    sig_val = _asn1_bitstring_bytes(root["children"][2])

    idx = 0
    version = 1
    if tbs["children"][idx]["tag_class"] == 2 and tbs["children"][idx]["tag_num"] == 0:
        version = _asn1_uint(tbs["children"][idx]["children"][0]) + 1
        idx += 1
    serial = tbs["children"][idx]["value"]
    idx += 1
    tbs_sig_oid, _ = _parse_alg_id(tbs["children"][idx])
    idx += 1
    issuer = _parse_name(tbs["children"][idx])
    idx += 1
    val_node = tbs["children"][idx]
    not_before = _asn1_time_str(val_node["children"][0])
    not_after = _asn1_time_str(val_node["children"][1])
    idx += 1
    subject = _parse_name(tbs["children"][idx])
    idx += 1
    spki_node = tbs["children"][idx]
    idx += 1

    ext_lines = []
    while idx < len(tbs["children"]):
        node = tbs["children"][idx]
        if node["tag_class"] == 2 and node["tag_num"] == 3 and node["children"]:
            ext_lines = _parse_extensions(node["children"][0])
        idx += 1

    lines = [
        f"Version: {version} (0x{version - 1:x})",
        f"Serial Number: {_format_hex_colon(serial)} ({int.from_bytes(serial, 'big') if serial else 0})",
        f"Signature Algorithm: {OID_NAMES.get(tbs_sig_oid, tbs_sig_oid)}",
        f"Issuer: {issuer}",
        f"Validity:",
        f"  Not Before: {not_before}",
        f"  Not After : {not_after}",
        f"Subject: {subject}",
    ]
    lines.extend(_describe_spki(spki_node))
    if ext_lines:
        lines.append("X509v3 Extensions:")
        lines.extend(ext_lines)
    lines.append(f"Signature Algorithm: {OID_NAMES.get(sig_alg_oid, sig_alg_oid)}")
    lines.append(f"Signature Value ({len(sig_val)} bytes): {_format_hex_colon(sig_val[:32])}...")
    lines.append(f"SHA-1 Fingerprint: {_format_hex_colon(hashlib.sha1(der).digest())}")
    lines.append(f"SHA-256 Fingerprint: {_format_hex_colon(hashlib.sha256(der).digest())}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public Key Ops: OID, X.509, CRL, CSR, SSH Host Key
# ---------------------------------------------------------------------------

@register("Hex to Object Identifier")
def hex_to_oid(data, args):
    normalize_args("Hex to Object Identifier", args)
    b = hex_to_bytes(data)
    if not b:
        return ""
    return decode_oid_bytes(b)


@register("Object Identifier to Hex")
def oid_to_hex(data, args):
    normalize_args("Object Identifier to Hex", args)
    s = str(data).strip()
    if not s:
        return ""
    return encode_oid_str(s).hex()


@register("Parse X.509 certificate")
def parse_x509_cert(data, args):
    fmt = normalize_args("Parse X.509 certificate", args)[0]
    if not str(data).strip():
        return ""
    der = _decode_input_der(data, fmt)
    return _format_x509_cert(der)


@register("Parse X.509 certificate bundles")
def parse_x509_bundles(data, args):
    normalize_args("Parse X.509 certificate bundles", args)
    blocks = _pem_extract_blocks(data)
    if not blocks:
        return "No PEM certificate blocks found."
    out = []
    for i, (label, der) in enumerate(blocks, 1):
        out.append(f"=== Certificate {i} ({label}) ===")
        try:
            out.append(_format_x509_cert(der))
        except Exception as e:
            out.append(f"Error parsing certificate: {e}")
    return "\n\n".join(out)


@register("Parse X.509 CRL")
def parse_x509_crl(data, args):
    fmt = normalize_args("Parse X.509 CRL", args)[0]
    if not str(data).strip():
        return ""
    der = _decode_input_der(data, fmt)
    root, _ = asn1_parse(der, 0)
    tbs = root["children"][0]
    sig_alg_oid, _ = _parse_alg_id(root["children"][1])
    sig_val = _asn1_bitstring_bytes(root["children"][2])

    idx = 0
    version = 1
    if tbs["children"][idx]["name"] == "INTEGER":
        version = _asn1_uint(tbs["children"][idx]) + 1
        idx += 1
    tbs_sig_oid, _ = _parse_alg_id(tbs["children"][idx])
    idx += 1
    issuer = _parse_name(tbs["children"][idx])
    idx += 1
    this_update = _asn1_time_str(tbs["children"][idx])
    idx += 1
    next_update = None
    if idx < len(tbs["children"]) and tbs["children"][idx]["name"] in ("UTCTime", "GeneralizedTime"):
        next_update = _asn1_time_str(tbs["children"][idx])
        idx += 1

    revoked = []
    if idx < len(tbs["children"]) and tbs["children"][idx]["name"] == "SEQUENCE":
        for entry in tbs["children"][idx]["children"]:
            if len(entry["children"]) >= 2:
                ser = _format_hex_colon(entry["children"][0]["value"])
                rdate = _asn1_time_str(entry["children"][1])
                ext_info = ""
                if len(entry["children"]) > 2:
                    ext_info = " | " + "; ".join(s.strip() for s in _parse_extensions(entry["children"][2]))
                revoked.append(f"  Serial Number: {ser} | Revocation Date: {rdate}{ext_info}")
        idx += 1

    ext_lines = []
    if idx < len(tbs["children"]) and tbs["children"][idx]["tag_class"] == 2 and tbs["children"][idx]["tag_num"] == 0:
        if tbs["children"][idx]["children"]:
            ext_lines = _parse_extensions(tbs["children"][idx]["children"][0])

    lines = [
        f"Certificate Revocation List (CRL):",
        f"Version: {version} (0x{version - 1:x})",
        f"Signature Algorithm: {OID_NAMES.get(tbs_sig_oid, tbs_sig_oid)}",
        f"Issuer: {issuer}",
        f"Last Update: {this_update}",
    ]
    if next_update:
        lines.append(f"Next Update: {next_update}")
    lines.append(f"Revoked Certificates ({len(revoked)}):")
    lines.extend(revoked if revoked else ["  None"])
    if ext_lines:
        lines.append("CRL Extensions:")
        lines.extend(ext_lines)
    lines.append(f"Signature Algorithm: {OID_NAMES.get(sig_alg_oid, sig_alg_oid)}")
    lines.append(f"Signature Value ({len(sig_val)} bytes): {_format_hex_colon(sig_val[:32])}...")
    lines.append(f"SHA-256 Fingerprint: {_format_hex_colon(hashlib.sha256(der).digest())}")
    return "\n".join(lines)


@register("Parse CSR")
def parse_csr(data, args):
    fmt = normalize_args("Parse CSR", args)[0]
    if not str(data).strip():
        return ""
    der = _decode_input_der(data, fmt)
    root, _ = asn1_parse(der, 0)
    cri = root["children"][0]
    sig_alg_oid, _ = _parse_alg_id(root["children"][1])
    sig_val = _asn1_bitstring_bytes(root["children"][2])

    version = _asn1_uint(cri["children"][0])
    subject = _parse_name(cri["children"][1])
    spki_node = cri["children"][2]

    ext_lines = []
    if len(cri["children"]) > 3 and cri["children"][3]["tag_class"] == 2 and cri["children"][3]["tag_num"] == 0:
        for attr in cri["children"][3]["children"]:
            if len(attr["children"]) >= 2:
                a_oid = decode_oid_bytes(attr["children"][0]["value"])
                if a_oid == "1.2.840.113549.1.9.14" and attr["children"][1]["children"]:
                    ext_lines.extend(_parse_extensions(attr["children"][1]["children"][0]))

    lines = [
        f"Certificate Signing Request (CSR):",
        f"Version: {version} (0x{version:x})",
        f"Subject: {subject}",
    ]
    lines.extend(_describe_spki(spki_node))
    if ext_lines:
        lines.append("Requested Extensions:")
        lines.extend(ext_lines)
    lines.append(f"Signature Algorithm: {OID_NAMES.get(sig_alg_oid, sig_alg_oid)}")
    lines.append(f"Signature Value ({len(sig_val)} bytes): {_format_hex_colon(sig_val[:32])}...")
    return "\n".join(lines)


@register("Parse SSH Host Key")
def parse_ssh_host_key(data, args):
    fmt = normalize_args("Parse SSH Host Key", args)[0]
    s = str(data).strip()
    if not s:
        return ""
    comment = ""
    blob = b""
    fmt_u = fmt.upper()
    if fmt_u == "HEX":
        blob = hex_to_bytes(s)
    elif fmt_u == "BASE64":
        parts = s.split()
        b64_part = parts[1] if len(parts) >= 2 and parts[0].startswith(("ssh-", "ecdsa-", "sk-")) else parts[0]
        if len(parts) >= 3:
            comment = " ".join(parts[2:])
        blob = base64.b64decode(b64_part)
    else:  # Auto
        parts = s.split()
        if len(parts) >= 2 and parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
            if len(parts) >= 3:
                comment = " ".join(parts[2:])
            blob = base64.b64decode(parts[1])
        elif re.fullmatch(r"(?:0x)?[0-9a-fA-F\s:]+", s):
            blob = hex_to_bytes(s)
        else:
            blob = base64.b64decode(re.sub(r"\s+", "", s))

    def _read_str(buf, off):
        if off + 4 > len(buf):
            raise ValueError("Truncated SSH key field")
        ln = struct.unpack_from(">I", buf, off)[0]
        off += 4
        if off + ln > len(buf):
            raise ValueError("Truncated SSH key payload")
        return buf[off:off + ln], off + ln

    key_type_b, off = _read_str(blob, 0)
    key_type = key_type_b.decode("utf-8", "replace")
    md5_fp = _format_hex_colon(hashlib.md5(blob).digest())
    sha256_fp = base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode("ascii")

    lines = [
        f"Key Type: {key_type}",
        f"MD5 Fingerprint: {md5_fp}",
        f"SHA256 Fingerprint: SHA256:{sha256_fp}",
    ]
    if comment:
        lines.append(f"Comment: {comment}")
    if key_type == "ssh-rsa":
        e_b, off = _read_str(blob, off)
        n_b, off = _read_str(blob, off)
        e = int.from_bytes(e_b, "big")
        n = int.from_bytes(n_b, "big")
        lines.append(f"Bit Length: {n.bit_length()}")
        lines.append(f"Exponent (e): {e}")
        lines.append(f"Modulus (n): {n_b.hex()}")
    elif key_type == "ssh-ed25519":
        pk_b, off = _read_str(blob, off)
        lines.append(f"Bit Length: {len(pk_b) * 8}")
        lines.append(f"Public Key: {pk_b.hex()}")
    elif key_type.startswith("ecdsa-sha2-"):
        curve_b, off = _read_str(blob, off)
        q_b, off = _read_str(blob, off)
        curve = curve_b.decode("utf-8", "replace")
        bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(curve, len(q_b) * 4)
        lines.append(f"Curve: {curve}")
        lines.append(f"Bit Length: {bits}")
        lines.append(f"Public Point (Q): {q_b.hex()}")
    elif key_type == "ssh-dss":
        p_b, off = _read_str(blob, off)
        q_b, off = _read_str(blob, off)
        g_b, off = _read_str(blob, off)
        y_b, off = _read_str(blob, off)
        lines.append(f"Bit Length: {int.from_bytes(p_b, 'big').bit_length()}")
        lines.append(f"p: {p_b.hex()}")
        lines.append(f"q: {q_b.hex()}")
        lines.append(f"g: {g_b.hex()}")
        lines.append(f"y: {y_b.hex()}")
    else:
        lines.append(f"Raw Payload ({len(blob) - off} bytes): {blob[off:].hex()}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Pure-Python Elliptic Curve Math (Jacobian coordinates)
# ---------------------------------------------------------------------------

EC_CURVES = {
    "P-256": {
        "name": "P-256",
        "oid": "1.2.840.10045.3.1.7",
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "a": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "n": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "gx": 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        "gy": 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        "size": 32,
    },
    "P-384": {
        "name": "P-384",
        "oid": "1.3.132.0.34",
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        "a": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        "b": 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        "gx": 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        "gy": 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        "size": 48,
    },
    "P-521": {
        "name": "P-521",
        "oid": "1.3.132.0.35",
        "p": 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
        "a": 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC,
        "b": 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        "n": 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
        "gx": 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        "gy": 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        "size": 66,
    },
    "secp256k1": {
        "name": "secp256k1",
        "oid": "1.3.132.0.10",
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        "a": 0,
        "b": 7,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        "gx": 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        "gy": 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        "size": 32,
    },
    "sm2p256v1": {
        "name": "sm2p256v1",
        "oid": "1.2.156.10197.1.301",
        "p": 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF,
        "a": 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC,
        "b": 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93,
        "n": 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123,
        "gx": 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
        "gy": 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0,
        "size": 32,
    },
}

EC_ALIASES = {
    "P-256": "P-256", "secp256r1": "P-256", "prime256v1": "P-256", "1.2.840.10045.3.1.7": "P-256",
    "ECC-256": "P-256", "nistp256": "P-256",
    "P-384": "P-384", "secp384r1": "P-384", "1.3.132.0.34": "P-384", "ECC-384": "P-384", "nistp384": "P-384",
    "P-521": "P-521", "secp521r1": "P-521", "1.3.132.0.35": "P-521", "ECC-521": "P-521", "nistp521": "P-521",
    "secp256k1": "secp256k1", "1.3.132.0.10": "secp256k1",
    "sm2p256v1": "sm2p256v1", "SM2": "sm2p256v1", "1.2.156.10197.1.301": "sm2p256v1",
}


def _get_curve(name):
    key = EC_ALIASES.get(name, EC_ALIASES.get(str(name).strip()))
    if not key:
        raise ValueError(f"Unsupported elliptic curve: {name}")
    return EC_CURVES[key]


def _egcd_inv(a, m):
    old_r, r = a % m, m
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ZeroDivisionError("Modular inverse does not exist")
    return old_s % m


def _jac_double(P, a, p):
    X1, Y1, Z1 = P
    if Y1 == 0 or Z1 == 0:
        return (0, 1, 0)
    YSq = (Y1 * Y1) % p
    S = (4 * X1 * YSq) % p
    ZSq = (Z1 * Z1) % p
    M = (3 * X1 * X1 + a * ZSq * ZSq) % p
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * YSq * YSq) % p
    Z3 = (2 * Y1 * Z1) % p
    return (X3, Y3, Z3)


def _jac_add(P, Q, a, p):
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    if Z1 == 0:
        return Q
    if Z2 == 0:
        return P
    Z1Sq = (Z1 * Z1) % p
    Z2Sq = (Z2 * Z2) % p
    U1 = (X1 * Z2Sq) % p
    U2 = (X2 * Z1Sq) % p
    S1 = (Y1 * Z2Sq * Z2) % p
    S2 = (Y2 * Z1Sq * Z1) % p
    if U1 == U2:
        if S1 != S2:
            return (0, 1, 0)
        return _jac_double(P, a, p)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    HSq = (H * H) % p
    HCube = (H * HSq) % p
    U1HSq = (U1 * HSq) % p
    X3 = (R * R - HCube - 2 * U1HSq) % p
    Y3 = (R * (U1HSq - X3) - S1 * HCube) % p
    Z3 = (H * Z1 * Z2) % p
    return (X3, Y3, Z3)


def _ec_mul(curve, k, pt=None):
    p, a, n = curve["p"], curve["a"], curve["n"]
    k %= n
    if k == 0:
        return None
    if pt is None:
        pt = (curve["gx"], curve["gy"])
    Q = (pt[0], pt[1], 1)
    R = (0, 1, 0)
    while k:
        if k & 1:
            R = _jac_add(R, Q, a, p)
        Q = _jac_double(Q, a, p)
        k >>= 1
    if R[2] == 0:
        return None
    zinv = pow(R[2], p - 2, p)
    zinv2 = (zinv * zinv) % p
    x = (R[0] * zinv2) % p
    y = (R[1] * zinv2 * zinv) % p
    return (x, y)


def _ec_add(curve, P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    p, a = curve["p"], curve["a"]
    R = _jac_add((P[0], P[1], 1), (Q[0], Q[1], 1), a, p)
    if R[2] == 0:
        return None
    zinv = pow(R[2], p - 2, p)
    zinv2 = (zinv * zinv) % p
    return ((R[0] * zinv2) % p, (R[1] * zinv2 * zinv) % p)


def _ec_on_curve(curve, pt):
    if pt is None:
        return False
    x, y = pt
    p, a, b = curve["p"], curve["a"], curve["b"]
    return (0 <= x < p) and (0 <= y < p) and ((y * y - (x * x * x + a * x + b)) % p == 0)


def _ec_encode_point(curve, pt):
    sz = curve["size"]
    return b"\x04" + pt[0].to_bytes(sz, "big") + pt[1].to_bytes(sz, "big")


def _ec_decode_point(curve, b):
    sz = curve["size"]
    if len(b) == 1 + 2 * sz and b[0] == 0x04:
        x = int.from_bytes(b[1:1 + sz], "big")
        y = int.from_bytes(b[1 + sz:], "big")
        if not _ec_on_curve(curve, (x, y)):
            raise ValueError("EC point is not on curve")
        return (x, y)
    if len(b) == 2 * sz:
        x = int.from_bytes(b[:sz], "big")
        y = int.from_bytes(b[sz:], "big")
        if not _ec_on_curve(curve, (x, y)):
            raise ValueError("EC point is not on curve")
        return (x, y)
    if len(b) == 1 + sz and b[0] in (0x02, 0x03):
        x = int.from_bytes(b[1:], "big")
        p, a, b_coef = curve["p"], curve["a"], curve["b"]
        rhs = (pow(x, 3, p) + a * x + b_coef) % p
        # Tonelli-Shanks / p % 4 == 3 shortcut (true for P-256, P-384, P-521, secp256k1, sm2p256v1!)
        y = pow(rhs, (p + 1) // 4, p)
        if (y & 1) != (b[0] & 1):
            y = p - y
        if not _ec_on_curve(curve, (x, y)):
            raise ValueError("Compressed EC point is not on curve")
        return (x, y)
    raise ValueError("Unsupported EC point encoding")


# ---------------------------------------------------------------------------
# Pure-Python RSA Primitives & Key Parsing/Serialization
# ---------------------------------------------------------------------------

_SMALL_PRIMES = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
    241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331,
    337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509,
    521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613,
    617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709,
    719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 821,
    823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919,
    929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
]


def _is_probably_prime_fast(n, rounds=16):
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    for sp in _SMALL_PRIMES:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    for i in range(rounds):
        a = 2 if i == 0 else (secrets.randbelow(n - 3) + 2)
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


def _gen_prime(bits, e=65537):
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        while cand % e == 1 or any(cand % sp == 0 for sp in _SMALL_PRIMES):
            cand += 2
        if _is_probably_prime_fast(cand, 20):
            return cand


def _rsa_generate(bits):
    e = 65537
    half = bits // 2
    while True:
        p = _gen_prime(half, e)
        q = _gen_prime(bits - half, e)
        if p == q:
            continue
        if p < q:
            p, q = q, p
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        d = _egcd_inv(e, phi)
        return {
            "kty": "RSA",
            "n": n,
            "e": e,
            "d": d,
            "p": p,
            "q": q,
            "dp": d % (p - 1),
            "dq": d % (q - 1),
            "qi": _egcd_inv(q, p),
        }


def _rsa_pkcs1_priv_der(k):
    return asn1_seq(
        asn1_int(0),
        asn1_int(k["n"]),
        asn1_int(k["e"]),
        asn1_int(k["d"]),
        asn1_int(k["p"]),
        asn1_int(k["q"]),
        asn1_int(k["dp"]),
        asn1_int(k["dq"]),
        asn1_int(k["qi"]),
    )


def _rsa_pkcs8_priv_der(k):
    return asn1_seq(
        asn1_int(0),
        asn1_seq(asn1_oid("1.2.840.113549.1.1.1"), asn1_null()),
        asn1_octets(_rsa_pkcs1_priv_der(k)),
    )


def _rsa_pkcs1_pub_der(k):
    return asn1_seq(asn1_int(k["n"]), asn1_int(k["e"]))


def _rsa_spki_pub_der(k):
    return asn1_seq(
        asn1_seq(asn1_oid("1.2.840.113549.1.1.1"), asn1_null()),
        asn1_bitstring(_rsa_pkcs1_pub_der(k)),
    )


def _ec_sec1_priv_der(curve, d, pub_pt=None):
    if pub_pt is None:
        pub_pt = _ec_mul(curve, d)
    d_bytes = d.to_bytes(curve["size"], "big")
    pub_bytes = _ec_encode_point(curve, pub_pt)
    return asn1_seq(
        asn1_int(1),
        asn1_octets(d_bytes),
        _asn1_tlv(0xA0, asn1_oid(curve["oid"])),
        _asn1_tlv(0xA1, asn1_bitstring(pub_bytes)),
    )


def _ec_pkcs8_priv_der(curve, d, pub_pt=None):
    if pub_pt is None:
        pub_pt = _ec_mul(curve, d)
    d_bytes = d.to_bytes(curve["size"], "big")
    pub_bytes = _ec_encode_point(curve, pub_pt)
    sec1 = asn1_seq(
        asn1_int(1),
        asn1_octets(d_bytes),
        _asn1_tlv(0xA1, asn1_bitstring(pub_bytes)),
    )
    return asn1_seq(
        asn1_int(0),
        asn1_seq(asn1_oid("1.2.840.10045.2.1"), asn1_oid(curve["oid"])),
        asn1_octets(sec1),
    )


def _ec_spki_pub_der(curve, pub_pt):
    return asn1_seq(
        asn1_seq(asn1_oid("1.2.840.10045.2.1"), asn1_oid(curve["oid"])),
        asn1_bitstring(_ec_encode_point(curve, pub_pt)),
    )


def _rsa_priv_dict(c):
    return {
        "kty": "RSA", "is_private": True,
        "n": _asn1_uint(c[1]), "e": _asn1_uint(c[2]), "d": _asn1_uint(c[3]),
        "p": _asn1_uint(c[4]), "q": _asn1_uint(c[5]),
        "dp": _asn1_uint(c[6]), "dq": _asn1_uint(c[7]), "qi": _asn1_uint(c[8]),
    }


def _parse_pem_key(text, prefer_private=True):
    """Parse PEM/JWK key into normalized dict: kty='RSA' or 'EC'."""
    s = str(text).strip()
    if s.startswith("{"):
        return _jwk_to_keydict(json.loads(s))
    blocks = _pem_extract_blocks(s)
    if not blocks:
        raise ValueError("No valid PEM key block found")
    chosen = blocks[0]
    for lbl, der in blocks:
        is_priv = "PRIVATE" in lbl
        if prefer_private and is_priv:
            chosen = (lbl, der)
            break
        if not prefer_private and not is_priv:
            chosen = (lbl, der)
            break
    label, der = chosen
    root, _ = asn1_parse(der, 0)

    if label == "CERTIFICATE":
        tbs = root["children"][0]
        idx = 1 if tbs["children"][0]["tag_class"] == 2 else 0
        return _parse_spki_node(tbs["children"][idx + 5])

    if label == "RSA PRIVATE KEY":
        return _rsa_priv_dict(root["children"])

    if label == "RSA PUBLIC KEY":
        c = root["children"]
        return {"kty": "RSA", "is_private": False, "n": _asn1_uint(c[0]), "e": _asn1_uint(c[1])}

    if label == "EC PRIVATE KEY":
        return _parse_sec1_ec(root)

    if label == "PRIVATE KEY":
        alg_oid, alg_param = _parse_alg_id(root["children"][1])
        inner, _ = asn1_parse(root["children"][2]["value"], 0)
        if alg_oid == "1.2.840.113549.1.1.1":
            return _rsa_priv_dict(inner["children"])
        if alg_oid == "1.2.840.10045.2.1":
            curve_oid = decode_oid_bytes(alg_param["value"]) if alg_param else ""
            return _parse_sec1_ec(inner, fallback_curve_oid=curve_oid)
        raise ValueError(f"Unsupported PKCS#8 algorithm OID: {alg_oid}")

    if label == "PUBLIC KEY":
        return _parse_spki_node(root)

    raise ValueError(f"Unsupported PEM label: {label}")


def _parse_sec1_ec(node, fallback_curve_oid=None):
    c = node["children"]
    d = _asn1_uint(c[1])
    curve_oid = fallback_curve_oid
    pub_pt = None
    for child in c[2:]:
        if child["tag_class"] == 2 and child["tag_num"] == 0 and child["children"]:
            curve_oid = decode_oid_bytes(child["children"][0]["value"])
        elif child["tag_class"] == 2 and child["tag_num"] == 1 and child["children"]:
            pub_bytes = _asn1_bitstring_bytes(child["children"][0])
            if curve_oid:
                curve = _get_curve(curve_oid)
                pub_pt = _ec_decode_point(curve, pub_bytes)
    if not curve_oid:
        raise ValueError("Missing curve OID in EC private key")
    curve = _get_curve(curve_oid)
    if pub_pt is None:
        pub_pt = _ec_mul(curve, d)
    return {"kty": "EC", "is_private": True, "curve": curve, "d": d, "x": pub_pt[0], "y": pub_pt[1]}


def _parse_spki_node(spki):
    alg_oid, alg_param = _parse_alg_id(spki["children"][0])
    pk_bytes = _asn1_bitstring_bytes(spki["children"][1])
    if alg_oid == "1.2.840.113549.1.1.1":
        rsa_node, _ = asn1_parse(pk_bytes, 0)
        return {"kty": "RSA", "is_private": False, "n": _asn1_uint(rsa_node["children"][0]), "e": _asn1_uint(rsa_node["children"][1])}
    if alg_oid == "1.2.840.10045.2.1":
        curve_oid = decode_oid_bytes(alg_param["value"]) if alg_param else ""
        curve = _get_curve(curve_oid)
        pt = _ec_decode_point(curve, pk_bytes)
        return {"kty": "EC", "is_private": False, "curve": curve, "x": pt[0], "y": pt[1]}
    raise ValueError(f"Unsupported public key algorithm OID: {alg_oid}")


def _jwk_to_keydict(jwk):
    kty = jwk.get("kty")
    if kty == "RSA":
        n = _b64u_to_int(jwk["n"])
        e = _b64u_to_int(jwk["e"])
        if "d" in jwk:
            d = _b64u_to_int(jwk["d"])
            p = _b64u_to_int(jwk["p"]) if "p" in jwk else 0
            q = _b64u_to_int(jwk["q"]) if "q" in jwk else 0
            dp = _b64u_to_int(jwk["dp"]) if "dp" in jwk else (d % (p - 1) if p else 0)
            dq = _b64u_to_int(jwk["dq"]) if "dq" in jwk else (d % (q - 1) if q else 0)
            qi = _b64u_to_int(jwk["qi"]) if "qi" in jwk else (_egcd_inv(q, p) if p and q else 0)
            return {"kty": "RSA", "is_private": True, "n": n, "e": e, "d": d, "p": p, "q": q, "dp": dp, "dq": dq, "qi": qi}
        return {"kty": "RSA", "is_private": False, "n": n, "e": e}
    if kty == "EC":
        curve = _get_curve(jwk["crv"])
        if "d" in jwk:
            d = _b64u_to_int(jwk["d"])
            if "x" in jwk and "y" in jwk:
                x, y = _b64u_to_int(jwk["x"]), _b64u_to_int(jwk["y"])
            else:
                x, y = _ec_mul(curve, d)
            return {"kty": "EC", "is_private": True, "curve": curve, "d": d, "x": x, "y": y}
        return {"kty": "EC", "is_private": False, "curve": curve, "x": _b64u_to_int(jwk["x"]), "y": _b64u_to_int(jwk["y"])}
    raise ValueError(f"Unsupported JWK kty: {kty}")


def _keydict_to_jwk(kd, include_kid=False):
    if kd["kty"] == "RSA":
        jwk = {
            "kty": "RSA",
            "n": _int_to_b64u(kd["n"]),
            "e": _int_to_b64u(kd["e"]),
        }
        if kd.get("is_private"):
            for f in ("d", "p", "q", "dp", "dq", "qi"):
                if kd.get(f):
                    jwk[f] = _int_to_b64u(kd[f])
        if include_kid:
            canon = json.dumps({"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}, separators=(",", ":"))
            jwk["kid"] = _b64u_encode(hashlib.sha256(canon.encode("utf-8")).digest())
        return jwk
    if kd["kty"] == "EC":
        curve = kd["curve"]
        sz = curve["size"]
        jwk = {
            "kty": "EC",
            "crv": curve["name"],
            "x": _int_to_b64u(kd["x"], sz),
            "y": _int_to_b64u(kd["y"], sz),
        }
        if kd.get("is_private"):
            jwk["d"] = _int_to_b64u(kd["d"], sz)
        if include_kid:
            canon = json.dumps({"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}, separators=(",", ":"))
            jwk["kid"] = _b64u_encode(hashlib.sha256(canon.encode("utf-8")).digest())
        return jwk
    raise ValueError("Unsupported key type")


# ---------------------------------------------------------------------------
# Public Key Ops: Cert/Key Extraction & PEM <-> JWK
# ---------------------------------------------------------------------------

@register("Public Key from Certificate")
def pubkey_from_cert(data, args):
    normalize_args("Public Key from Certificate", args)
    if not str(data).strip():
        return ""
    der = _decode_input_der(data, "Auto")
    root, _ = asn1_parse(der, 0)
    tbs = root["children"][0]
    idx = 1 if tbs["children"][0]["tag_class"] == 2 else 0
    spki_node = tbs["children"][idx + 5]
    return _pem_wrap("PUBLIC KEY", spki_node["raw"])


@register("Public Key from Private Key")
def pubkey_from_privkey(data, args):
    normalize_args("Public Key from Private Key", args)
    if not str(data).strip():
        return ""
    kd = _parse_pem_key(data, prefer_private=True)
    if kd["kty"] == "RSA":
        return _pem_wrap("PUBLIC KEY", _rsa_spki_pub_der(kd))
    if kd["kty"] == "EC":
        return _pem_wrap("PUBLIC KEY", _ec_spki_pub_der(kd["curve"], (kd["x"], kd["y"])))
    raise ValueError("Unsupported key type")


@register("PEM to JWK")
def pem_to_jwk(data, args):
    set_kid = bool(normalize_args("PEM to JWK", args)[0])
    if not str(data).strip():
        return ""
    kd = _parse_pem_key(data, prefer_private=True)
    return json.dumps(_keydict_to_jwk(kd, include_kid=set_kid), indent=2)


@register("JWK to PEM")
def jwk_to_pem(data, args):
    normalize_args("JWK to PEM", args)
    s = str(data).strip()
    if not s:
        return ""
    obj = json.loads(s)
    keys = obj["keys"] if isinstance(obj, dict) and "keys" in obj else [obj]
    pems = []
    for jwk in keys:
        kd = _jwk_to_keydict(jwk)
        if kd["kty"] == "RSA":
            if kd.get("is_private"):
                pems.append(_pem_wrap("PRIVATE KEY", _rsa_pkcs8_priv_der(kd)))
            else:
                pems.append(_pem_wrap("PUBLIC KEY", _rsa_spki_pub_der(kd)))
        elif kd["kty"] == "EC":
            if kd.get("is_private"):
                pems.append(_pem_wrap("PRIVATE KEY", _ec_pkcs8_priv_der(kd["curve"], kd["d"], (kd["x"], kd["y"]))))
            else:
                pems.append(_pem_wrap("PUBLIC KEY", _ec_spki_pub_der(kd["curve"], (kd["x"], kd["y"]))))
    return "\n".join(pems)


# ---------------------------------------------------------------------------
# RSA Operations (RFC 8017)
# ---------------------------------------------------------------------------

_HASH_ALGOS = {
    "MD5": (hashlib.md5, "1.2.840.113549.2.5", bytes.fromhex("3020300c06082a864886f70d020505000410")),
    "SHA-1": (hashlib.sha1, "1.3.14.3.2.26", bytes.fromhex("3021300906052b0e03021a05000414")),
    "SHA-256": (hashlib.sha256, "2.16.840.1.101.3.4.2.1", bytes.fromhex("3031300d060960864801650304020105000420")),
    "SHA-384": (hashlib.sha384, "2.16.840.1.101.3.4.2.2", bytes.fromhex("3041300d060960864801650304020205000430")),
    "SHA-512": (hashlib.sha512, "2.16.840.1.101.3.4.2.3", bytes.fromhex("3051300d060960864801650304020305000440")),
}


def _get_hash_fn(name):
    key = str(name or "SHA-256").upper().replace("SHA1", "SHA-1").replace("SHA256", "SHA-256").replace("SHA384", "SHA-384").replace("SHA512", "SHA-512")
    if key not in _HASH_ALGOS:
        raise ValueError(f"Unsupported hash algorithm: {name}")
    return _HASH_ALGOS[key]


def _mgf1(seed, length, hash_fn):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hash_fn(seed + struct.pack(">I", counter)).digest())
        counter += 1
    return bytes(out[:length])


def _rsa_crt_pow(m, k):
    if k.get("p") and k.get("q") and k.get("dp") and k.get("dq") and k.get("qi"):
        p, q = k["p"], k["q"]
        m1 = pow(m, k["dp"], p)
        m2 = pow(m, k["dq"], q)
        h = (k["qi"] * (m1 - m2)) % p
        return m2 + h * q
    return pow(m, k["d"], k["n"])


def _decode_msg_fmt(msg_str, msg_fmt):
    fmt_u = str(msg_fmt).upper()
    if fmt_u == "HEX":
        return hex_to_bytes(msg_str)
    if fmt_u == "BASE64":
        return base64.b64decode(re.sub(r"\s+", "", str(msg_str)))
    return to_bytes(msg_str)


def _pkcs1_v15_pad(msg, k):
    ps = bytearray()
    while len(ps) < k - len(msg) - 3:
        b = secrets.randbits(8)
        if b != 0:
            ps.append(b)
    return b"\x00\x02" + bytes(ps) + b"\x00" + msg


def _pkcs1_v15_unpad(em, err_msg):
    if em[0] != 0 or em[1] != 2:
        raise ValueError(err_msg)
    sep_idx = em.find(b"\x00", 2)
    if sep_idx < 10:
        raise ValueError(err_msg)
    return em[sep_idx + 1:]


def _emsa_pkcs1_v15(prefix, digest, k):
    t = prefix + digest
    if k < len(t) + 11:
        return None
    return b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t


def _decode_rsa_input_blob(data, k_len):
    s = str(data).strip()
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if re.fullmatch(r"[0-9a-fA-F\s]+", s) and len(re.sub(r"\s+", "", s)) in (k_len * 2, k_len * 2 - 2):
        return hex_to_bytes(s)
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0 and len(s) >= 64:
        return bytes.fromhex(s)
    try:
        raw_b = latin1_bytes(data)
        if len(raw_b) == k_len:
            return raw_b
    except Exception:
        pass
    try:
        return base64.b64decode(re.sub(r"\s+", "", s))
    except Exception:
        return latin1_bytes(data)


@register("Generate RSA Key Pair")
def generate_rsa_key_pair(data, args):
    bits_s, out_fmt = normalize_args("Generate RSA Key Pair", args)
    bits = int(bits_s)
    kd = _rsa_generate(bits)
    priv_der = _rsa_pkcs1_priv_der(kd)
    pub_der = _rsa_spki_pub_der(kd)
    priv_pem = _pem_wrap("RSA PRIVATE KEY", priv_der)
    pub_pem = _pem_wrap("PUBLIC KEY", pub_der)
    fmt_u = str(out_fmt).upper()
    if fmt_u == "JSON":
        return json.dumps({"privateKey": priv_pem, "publicKey": pub_pem}, indent=2)
    if fmt_u == "DER":
        return priv_der.hex() + "\n" + pub_der.hex()
    return priv_pem + "\n" + pub_pem


@register("RSA Encrypt")
def rsa_encrypt(data, args):
    pub_pem, scheme, hash_alg = normalize_args("RSA Encrypt", args)
    kd = _parse_pem_key(pub_pem, prefer_private=False)
    if kd["kty"] != "RSA":
        raise ValueError("RSA public key required")
    n, e = kd["n"], kd["e"]
    k = (n.bit_length() + 7) // 8
    msg = to_bytes(data)
    scheme_u = str(scheme).upper()

    if scheme_u == "RSA-OAEP":
        hfn, _, _ = _get_hash_fn(hash_alg)
        hlen = hfn().digest_size
        if len(msg) > k - 2 * hlen - 2:
            raise ValueError("Message too long for RSA-OAEP")
        l_hash = hfn(b"").digest()
        ps = b"\x00" * (k - len(msg) - 2 * hlen - 2)
        db = l_hash + ps + b"\x01" + msg
        seed = secrets.token_bytes(hlen)
        db_mask = _mgf1(seed, k - hlen - 1, hfn)
        masked_db = _xor_bytes(db, db_mask)
        seed_mask = _mgf1(masked_db, hlen, hfn)
        masked_seed = _xor_bytes(seed, seed_mask)
        em = b"\x00" + masked_seed + masked_db
    elif scheme_u == "RSAES-PKCS1-V1_5":
        if len(msg) > k - 11:
            raise ValueError("Message too long for PKCS#1 v1.5")
        em = _pkcs1_v15_pad(msg, k)
    elif scheme_u == "RAW":
        if len(msg) > k:
            raise ValueError("Message too long for RAW RSA")
        em = msg.rjust(k, b"\x00")
    else:
        raise ValueError(f"Unsupported RSA encryption scheme: {scheme}")

    c = pow(int.from_bytes(em, "big"), e, n)
    return c.to_bytes(k, "big").hex()


@register("RSA Decrypt")
def rsa_decrypt(data, args):
    priv_pem, _pwd, scheme, hash_alg = normalize_args("RSA Decrypt", args)
    kd = _parse_pem_key(priv_pem, prefer_private=True)
    if kd["kty"] != "RSA" or not kd.get("is_private"):
        raise ValueError("RSA private key required")
    n = kd["n"]
    k = (n.bit_length() + 7) // 8
    ct = _decode_rsa_input_blob(data, k)
    c = int.from_bytes(ct, "big")
    if c >= n:
        raise ValueError("Ciphertext integer out of range")
    m = _rsa_crt_pow(c, kd)
    em = m.to_bytes(k, "big")
    scheme_u = str(scheme).upper()

    if scheme_u == "RSA-OAEP":
        hfn, _, _ = _get_hash_fn(hash_alg)
        hlen = hfn().digest_size
        if k < 2 * hlen + 2:
            raise ValueError("Decryption error")
        y = em[0]
        masked_seed = em[1:1 + hlen]
        masked_db = em[1 + hlen:]
        seed_mask = _mgf1(masked_db, hlen, hfn)
        seed = _xor_bytes(masked_seed, seed_mask)
        db_mask = _mgf1(seed, k - hlen - 1, hfn)
        db = _xor_bytes(masked_db, db_mask)
        l_hash = hfn(b"").digest()
        if y != 0 or db[:hlen] != l_hash:
            raise ValueError("OAEP padding verification failed")
        sep_idx = db.find(b"\x01", hlen)
        if sep_idx == -1 or any(x != 0 for x in db[hlen:sep_idx]):
            raise ValueError("OAEP padding verification failed")
        return bytes_to_str(db[sep_idx + 1:])

    if scheme_u == "RSAES-PKCS1-V1_5":
        return bytes_to_str(_pkcs1_v15_unpad(em, "PKCS#1 v1.5 decryption error"))

    if scheme_u == "RAW":
        return bytes_to_str(em.lstrip(b"\x00"))

    raise ValueError(f"Unsupported RSA encryption scheme: {scheme}")


@register("RSA Sign")
def rsa_sign(data, args):
    priv_pem, _pwd, hash_alg = normalize_args("RSA Sign", args)
    kd = _parse_pem_key(priv_pem, prefer_private=True)
    if kd["kty"] != "RSA" or not kd.get("is_private"):
        raise ValueError("RSA private key required")
    hfn, _, prefix = _get_hash_fn(hash_alg)
    k = (kd["n"].bit_length() + 7) // 8
    em = _emsa_pkcs1_v15(prefix, hfn(to_bytes(data)).digest(), k)
    if em is None:
        raise ValueError("RSA key too short for signature")
    s = _rsa_crt_pow(int.from_bytes(em, "big"), kd)
    return s.to_bytes(k, "big").hex()


@register("RSA Verify")
def rsa_verify(data, args):
    pub_pem, msg_str, msg_fmt, hash_alg = normalize_args("RSA Verify", args)
    kd = _parse_pem_key(pub_pem, prefer_private=False)
    if kd["kty"] != "RSA":
        raise ValueError("RSA public key required")
    k = (kd["n"].bit_length() + 7) // 8
    sig_bytes = _decode_rsa_input_blob(data, k)
    s_int = int.from_bytes(sig_bytes, "big")
    if s_int >= kd["n"]:
        return "Verification failed"

    msg_bytes = _decode_msg_fmt(msg_str, msg_fmt)
    hfn, _, prefix = _get_hash_fn(hash_alg)
    expected_em = _emsa_pkcs1_v15(prefix, hfn(msg_bytes).digest(), k)
    if expected_em is None:
        return "Verification failed"
    em = pow(s_int, kd["e"], kd["n"]).to_bytes(k, "big")
    return "Verified" if em == expected_em else "Verification failed"


# ---------------------------------------------------------------------------
# ECDSA & SM2 Operations
# ---------------------------------------------------------------------------

def _ec_coord_size_for_rs(r, s):
    mb = max(r.bit_length(), s.bit_length(), 1)
    nbytes = (mb + 7) // 8
    if nbytes <= 32:
        return 32
    if nbytes <= 48:
        return 48
    return 66


def _parse_ecdsa_sig(sig_str, fmt, coord_size=None):
    s = str(sig_str).strip()
    fmt_u = str(fmt).upper()
    if fmt_u == "AUTO":
        if s.startswith("{"):
            fmt_u = "RAW JSON"
        elif re.fullmatch(r"[0-9a-fA-F\s]+", s):
            b = hex_to_bytes(s)
            if b.startswith(b"\x30") and len(b) > 4:
                try:
                    node, end = asn1_parse(b, 0)
                    if end == len(b) and len(node["children"]) == 2:
                        fmt_u = "ASN.1 HEX"
                    else:
                        fmt_u = "P1363 HEX"
                except Exception:
                    fmt_u = "P1363 HEX"
            else:
                fmt_u = "P1363 HEX"
        else:
            fmt_u = "JSON WEB SIGNATURE"

    if fmt_u == "ASN.1 HEX":
        b = hex_to_bytes(s)
        node, _ = asn1_parse(b, 0)
        return _asn1_uint(node["children"][0]), _asn1_uint(node["children"][1])
    if fmt_u == "P1363 HEX":
        b = hex_to_bytes(s)
        half = coord_size or (len(b) // 2)
        return int.from_bytes(b[:half], "big"), int.from_bytes(b[half:], "big")
    if fmt_u == "JSON WEB SIGNATURE":
        b = _b64u_decode(s)
        half = coord_size or (len(b) // 2)
        return int.from_bytes(b[:half], "big"), int.from_bytes(b[half:], "big")
    if fmt_u == "RAW JSON":
        obj = json.loads(s)
        r = int(str(obj["r"]), 16) if isinstance(obj["r"], str) else int(obj["r"])
        sv = int(str(obj["s"]), 16) if isinstance(obj["s"], str) else int(obj["s"])
        return r, sv
    raise ValueError(f"Unsupported ECDSA signature format: {fmt}")


def _format_ecdsa_sig(r, s, fmt, coord_size=None):
    sz = coord_size or _ec_coord_size_for_rs(r, s)
    fmt_u = str(fmt).upper()
    if fmt_u == "ASN.1 HEX":
        return asn1_seq(asn1_int(r), asn1_int(s)).hex()
    if fmt_u == "P1363 HEX":
        return (r.to_bytes(sz, "big") + s.to_bytes(sz, "big")).hex()
    if fmt_u == "JSON WEB SIGNATURE":
        return _b64u_encode(r.to_bytes(sz, "big") + s.to_bytes(sz, "big"))
    if fmt_u == "RAW JSON":
        return json.dumps({"r": r.to_bytes(sz, "big").hex(), "s": s.to_bytes(sz, "big").hex()})
    raise ValueError(f"Unsupported ECDSA output format: {fmt}")


def _ecdsa_digest_to_int(digest, n_bits):
    z = int.from_bytes(digest, "big")
    d_bits = len(digest) * 8
    if d_bits > n_bits:
        z >>= (d_bits - n_bits)
    return z


def _ecdsa_sign_digest(curve, d, digest):
    n = curve["n"]
    z = _ecdsa_digest_to_int(digest, n.bit_length())
    while True:
        k = secrets.randbelow(n - 1) + 1
        r = _ec_mul(curve, k)[0] % n
        if r == 0:
            continue
        s = (_egcd_inv(k, n) * (z + r * d)) % n
        if s != 0:
            return r, s


def _ecdsa_verify_digest(curve, pub_pt, digest, r, s):
    n = curve["n"]
    if not (1 <= r < n and 1 <= s < n):
        return False
    z = _ecdsa_digest_to_int(digest, n.bit_length())
    w = _egcd_inv(s, n)
    P = _ec_add(curve, _ec_mul(curve, (z * w) % n), _ec_mul(curve, (r * w) % n, pub_pt))
    return P is not None and (P[0] % n) == r


def _ecdsa_sign_raw(curve, d, msg_bytes, hash_alg="SHA-256"):
    hfn, _, _ = _get_hash_fn(hash_alg)
    return _ecdsa_sign_digest(curve, d, hfn(msg_bytes).digest())


def _ecdsa_verify_raw(curve, pub_pt, msg_bytes, r, s, hash_alg="SHA-256"):
    hfn, _, _ = _get_hash_fn(hash_alg)
    return _ecdsa_verify_digest(curve, pub_pt, hfn(msg_bytes).digest(), r, s)


@register("Generate ECDSA Key Pair")
def generate_ecdsa_key_pair(data, args):
    curve_name, out_fmt = normalize_args("Generate ECDSA Key Pair", args)
    curve = _get_curve(curve_name)
    d = secrets.randbelow(curve["n"] - 1) + 1
    pt = _ec_mul(curve, d)
    fmt_u = str(out_fmt).upper()
    if fmt_u == "JWK":
        kd = {"kty": "EC", "is_private": True, "curve": curve, "d": d, "x": pt[0], "y": pt[1]}
        return json.dumps(_keydict_to_jwk(kd, include_kid=False), indent=2)
    priv_der = _ec_sec1_priv_der(curve, d, pt)
    pub_der = _ec_spki_pub_der(curve, pt)
    if fmt_u == "DER":
        return priv_der.hex() + "\n" + pub_der.hex()
    return _pem_wrap("EC PRIVATE KEY", priv_der) + "\n" + _pem_wrap("PUBLIC KEY", pub_der)


@register("ECDSA Sign")
def ecdsa_sign(data, args):
    priv_pem, hash_alg, out_fmt = normalize_args("ECDSA Sign", args)
    kd = _parse_pem_key(priv_pem, prefer_private=True)
    if kd["kty"] != "EC" or not kd.get("is_private"):
        raise ValueError("EC private key required")
    r, s = _ecdsa_sign_raw(kd["curve"], kd["d"], to_bytes(data), hash_alg)
    return _format_ecdsa_sig(r, s, out_fmt, kd["curve"]["size"])


@register("ECDSA Verify")
def ecdsa_verify(data, args):
    in_fmt, hash_alg, pub_pem, msg_str, msg_fmt = normalize_args("ECDSA Verify", args)
    kd = _parse_pem_key(pub_pem, prefer_private=False)
    if kd["kty"] != "EC":
        raise ValueError("EC public key required")
    curve = kd["curve"]
    r, s = _parse_ecdsa_sig(data, in_fmt, curve["size"])
    ok = _ecdsa_verify_raw(curve, (kd["x"], kd["y"]), _decode_msg_fmt(msg_str, msg_fmt), r, s, hash_alg)
    return "Verified" if ok else "Verification failed"


@register("ECDSA Signature Conversion")
def ecdsa_sig_conversion(data, args):
    in_fmt, out_fmt = normalize_args("ECDSA Signature Conversion", args)
    if not str(data).strip():
        return ""
    r, s = _parse_ecdsa_sig(data, in_fmt)
    return _format_ecdsa_sig(r, s, out_fmt)


def _sm2_kdf(z_bytes, klen):
    out = bytearray()
    ct = 1
    while len(out) < klen:
        out.extend(_sm3_raw(z_bytes + struct.pack(">I", ct)))
        ct += 1
    return bytes(out[:klen])


@register("SM2 Encrypt")
def sm2_encrypt(data, args):
    pk_x_s, pk_y_s, out_fmt, curve_name = normalize_args("SM2 Encrypt", args)
    curve = _get_curve(curve_name)
    px = int(re.sub(r"^0x|\s+", "", str(pk_x_s)), 16)
    py = int(re.sub(r"^0x|\s+", "", str(pk_y_s)), 16)
    if not _ec_on_curve(curve, (px, py)):
        raise ValueError("SM2 public key point is not on curve")
    msg = to_bytes(data)
    sz = curve["size"]
    while True:
        k = secrets.randbelow(curve["n"] - 1) + 1
        c1_pt = _ec_mul(curve, k)
        c1_bytes = b"\x04" + c1_pt[0].to_bytes(sz, "big") + c1_pt[1].to_bytes(sz, "big")
        p2 = _ec_mul(curve, k, (px, py))
        if p2 is None:
            continue
        x2 = p2[0].to_bytes(sz, "big")
        y2 = p2[1].to_bytes(sz, "big")
        t = _sm2_kdf(x2 + y2, len(msg))
        if msg and all(b == 0 for b in t):
            continue
        c2 = _xor_bytes(msg, t)
        c3 = _sm3_raw(x2 + msg + y2)
        break
    if str(out_fmt).upper() == "C1C2C3":
        return (c1_bytes + c2 + c3).hex()
    return (c1_bytes + c3 + c2).hex()


@register("SM2 Decrypt")
def sm2_decrypt(data, args):
    priv_s, in_fmt, curve_name = normalize_args("SM2 Decrypt", args)
    curve = _get_curve(curve_name)
    d = int(re.sub(r"^0x|\s+", "", str(priv_s)), 16)
    raw = hex_to_bytes(data)
    sz = curve["size"]
    if raw and raw[0] == 0x04 and len(raw) >= 1 + 2 * sz + 32:
        c1_bytes = raw[:1 + 2 * sz]
        rest = raw[1 + 2 * sz:]
    elif len(raw) >= 2 * sz + 32:
        c1_bytes = raw[:2 * sz]
        rest = raw[2 * sz:]
    else:
        raise ValueError("Invalid SM2 ciphertext length")
    c1_pt = _ec_decode_point(curve, c1_bytes)
    if str(in_fmt).upper() == "C1C2C3":
        c2, c3 = rest[:-32], rest[-32:]
    else:
        c3, c2 = rest[:32], rest[32:]
    p2 = _ec_mul(curve, d, c1_pt)
    if p2 is None:
        raise ValueError("SM2 decryption produced point at infinity")
    x2 = p2[0].to_bytes(sz, "big")
    y2 = p2[1].to_bytes(sz, "big")
    t = _sm2_kdf(x2 + y2, len(c2))
    if c2 and all(b == 0 for b in t):
        raise ValueError("SM2 KDF output is all zeros")
    msg = _xor_bytes(c2, t)
    u = _sm3_raw(x2 + msg + y2)
    if u != c3:
        raise ValueError("SM2 ciphertext integrity check (C3) failed")
    return bytes_to_str(msg)


# ---------------------------------------------------------------------------
# Pure-Python OpenPGP (RFC 4880 & RFC 6637)
# ---------------------------------------------------------------------------

PGP_PUB_ALGOS = {1: "RSA", 2: "RSA-E", 3: "RSA-S", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA"}
PGP_SYM_ALGOS = {0: "Plaintext", 1: "IDEA", 2: "3DES", 3: "CAST5", 4: "Blowfish", 7: "AES-128", 8: "AES-192", 9: "AES-256", 10: "Twofish"}
PGP_HASH_ALGOS = {1: "MD5", 2: "SHA-1", 3: "RIPEMD-160", 8: "SHA-256", 9: "SHA-384", 10: "SHA-512", 11: "SHA-224"}
PGP_PACKET_NAMES = {
    1: "PKESK", 2: "Signature", 3: "SKESK", 4: "One-Pass Signature",
    5: "Secret Key", 6: "Public Key", 7: "Secret Subkey", 8: "Compressed Data",
    9: "Symmetrically Encrypted Data", 10: "Marker", 11: "Literal Data",
    12: "Trust", 13: "User ID", 14: "Public Subkey", 17: "User Attribute",
    18: "Sym. Encrypted Integrity Protected Data (SEIPD)", 19: "MDC",
}

_PGP_HASH_MAP = {1: "MD5", 2: "SHA-1", 8: "SHA-256", 9: "SHA-384", 10: "SHA-512"}
_PGP_HASH_OID_BYTES = {hid: _HASH_ALGOS[name][2] for hid, name in _PGP_HASH_MAP.items() if hid != 1}
_PGP_HASH_FN = {hid: _HASH_ALGOS[name][0] for hid, name in _PGP_HASH_MAP.items()}
_PGP_HASH_FN[11] = hashlib.sha224


def _crc24(data):
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _pgp_armor(block_type, data, headers=None):
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    crc = _crc24(data).to_bytes(3, "big")
    crc_b64 = base64.b64encode(crc).decode("ascii")
    hdr_lines = [f"{k}: {v}" for k, v in (headers or [])]
    return "\n".join(
        [f"-----BEGIN {block_type}-----"]
        + hdr_lines
        + [""]
        + lines
        + [f"={crc_b64}", f"-----END {block_type}-----"]
    )


def _pgp_dearmor(text):
    """Return (block_type, raw_bytes) from ASCII-armored PGP block, or decode raw."""
    s = str(text)
    m = re.search(r"-----BEGIN (PGP [A-Z ]+)-----(.*?)-----END \1-----", s, re.S)
    if not m:
        return None, latin1_bytes(text)
    btype = m.group(1).strip()
    body = m.group(2)
    lines = body.splitlines()
    # Skip header lines up to first blank line
    start_idx = 0
    for i, ln in enumerate(lines):
        if ln.strip() == "":
            start_idx = i + 1
            break
    b64_lines = []
    for ln in lines[start_idx:]:
        st = ln.strip()
        if not st or st.startswith("="):
            continue
        b64_lines.append(st)
    return btype, base64.b64decode("".join(b64_lines))


def _pgp_pack_packet(tag, body):
    n = len(body)
    hdr = 0xC0 | (tag & 0x3F)
    if n < 192:
        lbytes = bytes([n])
    elif n < 8384:
        n2 = n - 192
        lbytes = bytes([(n2 >> 8) + 192, n2 & 0xFF])
    else:
        lbytes = b"\xff" + struct.pack(">I", n)
    return bytes([hdr]) + lbytes + body


def _pgp_parse_packets(buf):
    packets = []
    off = 0
    n = len(buf)
    while off < n:
        hdr = buf[off]
        off += 1
        if not (hdr & 0x80):
            raise ValueError("Invalid OpenPGP packet header")
        if hdr & 0x40:  # New format
            tag = hdr & 0x3F
            chunks = []
            while True:
                if off >= n:
                    raise ValueError("Truncated OpenPGP packet length")
                lb = buf[off]
                off += 1
                if lb < 192:
                    plen = lb
                    chunks.append(buf[off:off + plen])
                    off += plen
                    break
                elif lb < 224:
                    plen = ((lb - 192) << 8) + buf[off] + 192
                    off += 1
                    chunks.append(buf[off:off + plen])
                    off += plen
                    break
                elif lb == 255:
                    plen = struct.unpack_from(">I", buf, off)[0]
                    off += 4
                    chunks.append(buf[off:off + plen])
                    off += plen
                    break
                else:  # Partial body length
                    plen = 1 << (lb & 0x1F)
                    chunks.append(buf[off:off + plen])
                    off += plen
            body = b"".join(chunks)
        else:  # Old format
            tag = (hdr >> 2) & 0x0F
            ltype = hdr & 0x03
            if ltype == 0:
                plen = buf[off]; off += 1
            elif ltype == 1:
                plen = struct.unpack_from(">H", buf, off)[0]; off += 2
            elif ltype == 2:
                plen = struct.unpack_from(">I", buf, off)[0]; off += 4
            else:
                plen = n - off
            body = buf[off:off + plen]
            off += plen
        packets.append((tag, body))
    return packets


def _pgp_read_mpi(buf, off):
    bitlen = struct.unpack_from(">H", buf, off)[0]
    off += 2
    bytelen = (bitlen + 7) // 8
    val = int.from_bytes(buf[off:off + bytelen], "big") if bytelen else 0
    return val, buf[off:off + bytelen], off + bytelen


def _pgp_encode_mpi(val):
    if val == 0:
        return b"\x00\x00"
    bl = val.bit_length()
    b = val.to_bytes((bl + 7) // 8, "big")
    return struct.pack(">H", bl) + b


def _pgp_encode_mpi_bytes(b):
    if not b:
        return b"\x00\x00"
    val = int.from_bytes(b, "big")
    bl = val.bit_length() or (len(b) * 8)
    # Keep exact leading zero if 0x04 point? MPI strips leading zeros per RFC 4880 §3.2 unless 0x04 is first byte (non-zero!)
    return struct.pack(">H", bl) + b


def _pgp_key_fp(pub_body, version=4):
    if version == 6:
        fp = hashlib.sha256(b"\x9b" + struct.pack(">I", len(pub_body)) + pub_body).digest()
        return fp, fp[:8]
    fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(pub_body)) + pub_body).digest()
    return fp, fp[-8:]


def _pgp_s2k_iterated(password_bytes, salt, count_byte, hash_alg, key_len):
    count = (16 + (count_byte & 15)) << ((count_byte >> 4) + 6)
    hfn = _PGP_HASH_FN.get(hash_alg, hashlib.sha256)
    token = salt + password_bytes or b"\x00"
    chunk = token * max(1, 4096 // len(token))
    out = bytearray()
    ctx_idx = 0
    while len(out) < key_len:
        h = hfn()
        if ctx_idx:
            h.update(b"\x00" * ctx_idx)
        rem = count
        while rem >= len(chunk):
            h.update(chunk)
            rem -= len(chunk)
        if rem:
            h.update(chunk[:rem])
        out.extend(h.digest())
        ctx_idx += 1
    return bytes(out[:key_len])


def _pgp_cfb(sym_alg, key, iv, data, encrypt=True, resync=False):
    if sym_alg not in (7, 8, 9):
        raise ValueError(f"Unsupported PGP symmetric algorithm: {sym_alg}")
    enc, _ = _aes_cipher_pair(key)
    bs = 16
    fr = bytearray(iv)
    out = bytearray()
    off = 0
    if resync and len(data) >= bs + 2:
        fre = enc(bytes(fr))
        c0 = bytes(data[i] ^ fre[i] for i in range(bs)) if encrypt else data[:bs]
        out.extend(c0 if encrypt else bytes(c0[i] ^ fre[i] for i in range(bs)))
        fre2 = enc(c0)
        c2 = bytes(data[bs + i] ^ fre2[i] for i in range(2)) if encrypt else data[bs:bs + 2]
        out.extend(c2 if encrypt else bytes(c2[i] ^ fre2[i] for i in range(2)))
        fr = bytearray(c0[2:] + c2)
        off = bs + 2
    while off < len(data):
        fre = enc(bytes(fr))
        chunk = data[off:off + bs]
        res = bytes(chunk[i] ^ fre[i] for i in range(len(chunk)))
        out.extend(res)
        if len(chunk) == bs:
            fr = bytearray(res if encrypt else chunk)
        off += len(chunk)
    return bytes(out)


def _pgp_parse_key_packet(body, is_secret=False):
    ver = body[0]
    if ver == 4:
        ctime = struct.unpack_from(">I", body, 1)[0]
        alg = body[5]
        off = 6
    elif ver == 6:
        ctime = struct.unpack_from(">I", body, 1)[0]
        alg = body[5]
        pub_len = struct.unpack_from(">I", body, 6)[0]
        off = 10
    else:
        raise ValueError(f"Unsupported PGP key packet version: {ver}")

    info = {"version": ver, "created": ctime, "alg": alg, "alg_name": PGP_PUB_ALGOS.get(alg, f"Alg-{alg}")}
    if alg in (1, 2, 3):  # RSA
        n, _, off = _pgp_read_mpi(body, off)
        e, _, off = _pgp_read_mpi(body, off)
        pub_end = off
        info.update({"n": n, "e": e, "bits": n.bit_length()})
    elif alg == 19:  # ECDSA
        oid_len = body[off]; off += 1
        curve_oid = decode_oid_bytes(body[off:off + oid_len]); off += oid_len
        _, q_b, off = _pgp_read_mpi(body, off)
        pub_end = off
        curve = _get_curve(curve_oid)
        info.update({"curve": curve, "curve_oid": curve_oid, "q_bytes": q_b, "bits": curve["p"].bit_length()})
    elif alg == 18:  # ECDH
        oid_len = body[off]; off += 1
        curve_oid = decode_oid_bytes(body[off:off + oid_len]); off += oid_len
        _, q_b, off = _pgp_read_mpi(body, off)
        kdf_len = body[off]; off += 1
        kdf_params = body[off:off + kdf_len]; off += kdf_len
        pub_end = off
        curve = _get_curve(curve_oid)
        info.update({
            "curve": curve, "curve_oid": curve_oid, "q_bytes": q_b,
            "kdf_hash": kdf_params[2] if len(kdf_params) >= 4 else 8,
            "kdf_sym": kdf_params[3] if len(kdf_params) >= 4 else 7,
            "bits": curve["p"].bit_length(),
        })
    elif alg == 17:  # DSA
        p, _, off = _pgp_read_mpi(body, off)
        q, _, off = _pgp_read_mpi(body, off)
        g, _, off = _pgp_read_mpi(body, off)
        y, _, off = _pgp_read_mpi(body, off)
        pub_end = off
        info.update({"p": p, "q": q, "g": g, "y": y, "bits": p.bit_length()})
    else:
        pub_end = len(body)

    pub_body = body[:pub_end]
    fp, keyid = _pgp_key_fp(pub_body, ver)
    info["pub_body"] = pub_body
    info["fingerprint"] = fp
    info["key_id"] = keyid

    if is_secret and off < len(body):
        info["s2k_usage"] = body[off]
        info["secret_tail"] = body[off:]
    return info


def _pgp_decrypt_secret(key_info, passphrase=""):
    tail = key_info.get("secret_tail")
    if not tail:
        raise ValueError("Not a secret key")
    s2k_usage = tail[0]
    off = 1
    if s2k_usage == 0:
        plain_sec = tail[off:-2]
    elif s2k_usage in (254, 255):
        sym_alg = tail[off]; off += 1
        s2k_type = tail[off]; off += 1
        hash_alg = tail[off]; off += 1
        key_len = {7: 16, 8: 24, 9: 32}.get(sym_alg, 16)
        if s2k_type == 3:
            salt = tail[off:off + 8]; off += 8
            cnt = tail[off]; off += 1
            sym_key = _pgp_s2k_iterated(passphrase.encode("utf-8"), salt, cnt, hash_alg, key_len)
        elif s2k_type == 1:
            salt = tail[off:off + 8]; off += 8
            sym_key = _PGP_HASH_FN[hash_alg](salt + passphrase.encode("utf-8")).digest()[:key_len]
        elif s2k_type == 0:
            sym_key = _PGP_HASH_FN[hash_alg](passphrase.encode("utf-8")).digest()[:key_len]
        else:
            raise ValueError(f"Unsupported S2K type: {s2k_type}")
        iv = tail[off:off + 16]; off += 16
        enc_data = tail[off:]
        dec = _pgp_cfb(sym_alg, sym_key, iv, enc_data, encrypt=False, resync=False)
        if s2k_usage == 254:
            if hashlib.sha1(dec[:-20]).digest() != dec[-20:]:
                raise ValueError("Wrong PGP key passphrase (SHA-1 integrity check failed)")
            plain_sec = dec[:-20]
        else:
            plain_sec = dec[:-2]
    else:
        raise ValueError(f"Unsupported legacy S2K usage: {s2k_usage}")

    alg = key_info["alg"]
    sec = dict(key_info)
    poff = 0
    if alg in (1, 2, 3):
        d, _, poff = _pgp_read_mpi(plain_sec, poff)
        p, _, poff = _pgp_read_mpi(plain_sec, poff)
        q, _, poff = _pgp_read_mpi(plain_sec, poff)
        u, _, poff = _pgp_read_mpi(plain_sec, poff)
        sec.update({"d": d, "p": p, "q": q, "u": u})
    elif alg in (18, 19):
        d, _, poff = _pgp_read_mpi(plain_sec, poff)
        sec["d"] = d
    return sec


def _pgp_parse_subpackets(buf):
    out = []
    off = 0
    n = len(buf)
    while off < n:
        b0 = buf[off]; off += 1
        if b0 < 192:
            ln = b0
        elif b0 < 255:
            ln = ((b0 - 192) << 8) + buf[off] + 192; off += 1
        else:
            ln = struct.unpack_from(">I", buf, off)[0]; off += 4
        if ln == 0:
            continue
        stype = buf[off] & 0x7F
        out.append((stype, buf[off + 1:off + ln]))
        off += ln
    return out


def _pgp_parse_sig_packet(body):
    ver = body[0]
    if ver == 4:
        sig_type = body[1]
        pub_alg = body[2]
        hash_alg = body[3]
        h_len = struct.unpack_from(">H", body, 4)[0]
        hashed_raw = body[6:6 + h_len]
        off = 6 + h_len
        u_len = struct.unpack_from(">H", body, off)[0]
        unhashed_raw = body[off + 2:off + 2 + u_len]
        off += 2 + u_len
        hash16 = body[off:off + 2]
        off += 2
        mpis = []
        while off + 2 <= len(body):
            v, _, off = _pgp_read_mpi(body, off)
            mpis.append(v)
        hashed_subs = _pgp_parse_subpackets(hashed_raw)
        unhashed_subs = _pgp_parse_subpackets(unhashed_raw)
        issuer = None
        for st, sv in hashed_subs + unhashed_subs:
            if st == 16 and len(sv) == 8:
                issuer = sv
        return {
            "version": 4, "sig_type": sig_type, "pub_alg": pub_alg, "hash_alg": hash_alg,
            "hashed_subs": hashed_subs, "unhashed_subs": unhashed_subs,
            "header_for_hash": body[:6 + h_len], "hash16": hash16, "mpis": mpis, "issuer": issuer,
        }
    raise ValueError(f"Unsupported PGP signature version: {ver}")


def _pgp_load_keyring(armored_text, is_secret=False, passphrase=""):
    _, raw = _pgp_dearmor(armored_text)
    packets = _pgp_parse_packets(raw)
    keys = []
    for tag, body in packets:
        if tag in (5, 6, 7, 14):
            kd = _pgp_parse_key_packet(body, is_secret=(tag in (5, 7)))
            kd["packet_tag"] = tag
            if is_secret and tag in (5, 7):
                kd = _pgp_decrypt_secret(kd, passphrase)
            keys.append(kd)
    return keys


def _pgp_build_v4_sig(signer_key, sig_type, msg_digest_data, hash_alg=8, ctime=None, extra_hashed=None):
    if ctime is None:
        ctime = int(time.time())
    subpackets = bytearray()
    # Subpacket 2: Signature Creation Time (4B)
    subpackets.extend(bytes([5, 2]) + struct.pack(">I", ctime))
    # Subpacket 33: Issuer Fingerprint (v4 = 21 bytes)
    subpackets.extend(bytes([22, 33, 4]) + signer_key["fingerprint"])
    for st, sv in (extra_hashed or []):
        subpackets.extend(bytes([1 + len(sv), st]) + sv)
    hashed_bytes = bytes(subpackets)
    # Unhashed subpacket 16: Issuer Key ID (8B)
    unhashed_bytes = bytes([9, 16]) + signer_key["key_id"]

    pub_alg = signer_key["alg"]
    sig_head = bytes([4, sig_type, pub_alg, hash_alg]) + struct.pack(">H", len(hashed_bytes)) + hashed_bytes
    trailer = b"\x04\xff" + struct.pack(">I", len(sig_head))
    hfn = _PGP_HASH_FN[hash_alg]
    digest = hfn(msg_digest_data + sig_head + trailer).digest()
    hash16 = digest[:2]

    if pub_alg in (1, 2, 3):  # RSA
        k = (signer_key["n"].bit_length() + 7) // 8
        em = _emsa_pkcs1_v15(_PGP_HASH_OID_BYTES[hash_alg], digest, k)
        if em is None:
            raise ValueError("RSA key too short for PGP signature")
        sig_mpis = _pgp_encode_mpi(_rsa_crt_pow(int.from_bytes(em, "big"), signer_key))
    elif pub_alg == 19:  # ECDSA
        r, s = _ecdsa_sign_digest(signer_key["curve"], signer_key["d"], digest)
        sig_mpis = _pgp_encode_mpi(r) + _pgp_encode_mpi(s)
    else:
        raise ValueError(f"Signing not supported for PGP algorithm {pub_alg}")

    return sig_head + struct.pack(">H", len(unhashed_bytes)) + unhashed_bytes + hash16 + sig_mpis


def _pgp_verify_v4_sig(sig_info, pub_keys, msg_digest_data):
    hash_alg = sig_info["hash_alg"]
    hfn = _PGP_HASH_FN.get(hash_alg)
    if not hfn:
        raise ValueError(f"Unsupported PGP hash algorithm: {hash_alg}")
    sig_head = sig_info["header_for_hash"]
    trailer = b"\x04\xff" + struct.pack(">I", len(sig_head))
    digest = hfn(msg_digest_data + sig_head + trailer).digest()
    if digest[:2] != sig_info["hash16"]:
        return False

    cands = [k for k in pub_keys if not sig_info["issuer"] or k["key_id"] == sig_info["issuer"]] or pub_keys
    for k in cands:
        if k["alg"] in (1, 2, 3) and sig_info["mpis"]:
            klen = (k["n"].bit_length() + 7) // 8
            expected_em = _emsa_pkcs1_v15(_PGP_HASH_OID_BYTES[hash_alg], digest, klen)
            if expected_em is not None and pow(sig_info["mpis"][0], k["e"], k["n"]).to_bytes(klen, "big") == expected_em:
                return True
        elif k["alg"] == 19 and len(sig_info["mpis"]) >= 2:
            curve = k["curve"]
            pt = _ec_decode_point(curve, k["q_bytes"])
            if _ecdsa_verify_digest(curve, pt, digest, sig_info["mpis"][0], sig_info["mpis"][1]):
                return True
    return False


def _pgp_rsa_pkcs1_pad_encrypt(pub_key, payload):
    klen = (pub_key["n"].bit_length() + 7) // 8
    em = _pkcs1_v15_pad(payload, klen)
    return pow(int.from_bytes(em, "big"), pub_key["e"], pub_key["n"])


def _pgp_rsa_pkcs1_pad_decrypt(priv_key, c_int):
    klen = (priv_key["n"].bit_length() + 7) // 8
    em = _rsa_crt_pow(c_int, priv_key).to_bytes(klen, "big")
    return _pkcs1_v15_unpad(em, "RSA session key decryption failed")


def _pgp_ecdh_kdf(curve_oid_str, kdf_hash, kdf_sym, zb, fp, key_len):
    # RFC 6637 §8
    oid_b = encode_oid_str(curve_oid_str)
    param = (
        bytes([len(oid_b)]) + oid_b
        + bytes([18])  # ECDH alg id
        + bytes([3, 1, kdf_hash, kdf_sym])
        + b"Anonymous Sender    "
        + fp
    )
    hfn = _PGP_HASH_FN.get(kdf_hash, hashlib.sha256)
    return hfn(b"\x00\x00\x00\x01" + zb + param).digest()[:key_len]


def _pgp_build_pkesk_and_seipd(enc_key, inner_packets):
    # Use AES-128 (sym_alg=7) session key
    sym_alg = 7
    sess_key = secrets.token_bytes(16)
    csum = sum(sess_key) & 0xFFFF
    frame = bytes([sym_alg]) + sess_key + struct.pack(">H", csum)

    if enc_key["alg"] in (1, 2, 3):
        c_int = _pgp_rsa_pkcs1_pad_encrypt(enc_key, frame)
        pkesk_body = bytes([3]) + enc_key["key_id"] + bytes([enc_key["alg"]]) + _pgp_encode_mpi(c_int)
    elif enc_key["alg"] == 18:
        curve = enc_key["curve"]
        kdf_h = enc_key.get("kdf_hash", 8)
        kdf_s = enc_key.get("kdf_sym", 7)
        kek_len = {7: 16, 8: 24, 9: 32}.get(kdf_s, 16)
        v = secrets.randbelow(curve["n"] - 1) + 1
        V = _ec_mul(curve, v)
        Q = _ec_decode_point(curve, enc_key["q_bytes"])
        S = _ec_mul(curve, v, Q)
        zb = S[0].to_bytes(curve["size"], "big")
        kek = _pgp_ecdh_kdf(enc_key["curve_oid"], kdf_h, kdf_s, zb, enc_key["fingerprint"], kek_len)
        pad_len = 8 - (len(frame) % 8)
        padded_frame = frame + bytes([pad_len] * pad_len)
        wrapped = _rfc3394_wrap(kek, padded_frame)
        ephem_mpi = _pgp_encode_mpi_bytes(_ec_encode_point(curve, V))
        pkesk_body = bytes([3]) + enc_key["key_id"] + bytes([18]) + ephem_mpi + bytes([len(wrapped)]) + wrapped
    else:
        raise ValueError(f"Unsupported PGP encryption algorithm: {enc_key['alg']}")

    # Tag 18 SEIPD (version 1)
    prefix = secrets.token_bytes(16)
    prefix18 = prefix + prefix[-2:]
    plain_plus_mdc_hdr = prefix18 + inner_packets + b"\xd3\x14"
    mdc_hash = hashlib.sha1(plain_plus_mdc_hdr).digest()
    full_plain = plain_plus_mdc_hdr + mdc_hash
    ct = _pgp_cfb(sym_alg, sess_key, b"\x00" * 16, full_plain, encrypt=True, resync=False)
    seipd_body = b"\x01" + ct
    return _pgp_pack_packet(1, pkesk_body) + _pgp_pack_packet(18, seipd_body)


def _pgp_decrypt_message(raw_packets, priv_keys):
    pkesk_list = [b for t, b in raw_packets if t == 1]
    enc_pkts = [(t, b) for t, b in raw_packets if t in (9, 18)]
    if not pkesk_list or not enc_pkts:
        raise ValueError("Missing PKESK or encrypted data packet in PGP message")

    sess_key = None
    sym_alg = 7
    for pbody in pkesk_list:
        ver = pbody[0]
        if ver != 3:
            continue
        keyid = pbody[1:9]
        alg = pbody[9]
        cands = [k for k in priv_keys if k["key_id"] == keyid] or priv_keys
        for k in cands:
            try:
                if alg in (1, 2, 3) and k["alg"] in (1, 2, 3):
                    c_int, _, _ = _pgp_read_mpi(pbody, 10)
                    frame = _pgp_rsa_pkcs1_pad_decrypt(k, c_int)
                    sym_alg = frame[0]
                    skey = frame[1:-2]
                    csum = struct.unpack_from(">H", frame, len(frame) - 2)[0]
                    if (sum(skey) & 0xFFFF) == csum:
                        sess_key = skey
                        break
                elif alg == 18 and k["alg"] == 18:
                    _, ephem_b, off = _pgp_read_mpi(pbody, 10)
                    wlen = pbody[off]; off += 1
                    wrapped = pbody[off:off + wlen]
                    curve = k["curve"]
                    V = _ec_decode_point(curve, ephem_b)
                    S = _ec_mul(curve, k["d"], V)
                    zb = S[0].to_bytes(curve["size"], "big")
                    kdf_h = k.get("kdf_hash", 8)
                    kdf_s = k.get("kdf_sym", 7)
                    kek_len = {7: 16, 8: 24, 9: 32}.get(kdf_s, 16)
                    kek = _pgp_ecdh_kdf(k["curve_oid"], kdf_h, kdf_s, zb, k["fingerprint"], kek_len)
                    frame = _rfc3394_unwrap(kek, wrapped)
                    pad = frame[-1]
                    if 1 <= pad <= 8 and all(x == pad for x in frame[-pad:]):
                        frame = frame[:-pad]
                    sym_alg = frame[0]
                    skey = frame[1:-2]
                    csum = struct.unpack_from(">H", frame, len(frame) - 2)[0]
                    if (sum(skey) & 0xFFFF) == csum:
                        sess_key = skey
                        break
            except Exception:
                continue
        if sess_key:
            break

    if not sess_key:
        raise ValueError("Unable to decrypt PGP session key with provided private key")

    t_enc, ebody = enc_pkts[0]
    bs = 16
    if t_enc == 18:
        if ebody[0] != 1:
            raise ValueError("Unsupported SEIPD version")
        dec = _pgp_cfb(sym_alg, sess_key, b"\x00" * bs, ebody[1:], encrypt=False, resync=False)
        if dec[bs - 2:bs] != dec[bs:bs + 2]:
            raise ValueError("PGP session key quick-check failed")
        if dec[-22:-20] == b"\xd3\x14":
            if hashlib.sha1(dec[:-20]).digest() != dec[-20:]:
                raise ValueError("PGP MDC integrity check failed")
            inner_raw = dec[bs + 2:-22]
        else:
            inner_raw = dec[bs + 2:]
    else:  # Tag 9
        dec = _pgp_cfb(sym_alg, sess_key, b"\x00" * bs, ebody, encrypt=False, resync=True)
        inner_raw = dec[bs + 2:]

    return _pgp_unpack_inner(inner_raw)


def _pgp_unpack_inner(raw):
    pkts = _pgp_parse_packets(raw)
    out = []
    for tag, body in pkts:
        if tag == 8:
            comp_alg = body[0]
            cdata = body[1:]
            if comp_alg == 0:
                decomp = cdata
            elif comp_alg == 1:
                decomp = zlib.decompress(cdata, -zlib.MAX_WBITS)
            elif comp_alg == 2:
                decomp = zlib.decompress(cdata)
            else:
                raise ValueError(f"Unsupported PGP compression algorithm: {comp_alg}")
            out.extend(_pgp_unpack_inner(decomp))
        else:
            out.append((tag, body))
    return out


def _pgp_parse_literal(body):
    fmt = chr(body[0])
    flen = body[1]
    fname = body[2:2 + flen].decode("utf-8", "replace")
    ts = struct.unpack_from(">I", body, 2 + flen)[0]
    content = body[6 + flen:]
    return fmt, fname, ts, content


def _pgp_build_literal(data_bytes, fmt=b"u", filename=b""):
    ts = int(time.time())
    return fmt + bytes([len(filename)]) + filename + struct.pack(">I", ts) + data_bytes


@register("Parse PGP Key")
def parse_pgp_key(data, args):
    normalize_args("Parse PGP Key", args)
    if not str(data).strip():
        return ""
    btype, raw = _pgp_dearmor(data)
    packets = _pgp_parse_packets(raw)
    lines = []
    if btype:
        lines.append(f"Armor Type: {btype}")
    for idx, (tag, body) in enumerate(packets, 1):
        pname = PGP_PACKET_NAMES.get(tag, f"Tag {tag}")
        lines.append(f"\n[Packet {idx}] {pname} (Tag {tag}, {len(body)} bytes)")
        if tag in (5, 6, 7, 14):
            ki = _pgp_parse_key_packet(body, is_secret=(tag in (5, 7)))
            lines.append(f"  Version: v{ki['version']}")
            lines.append(f"  Algorithm: {ki['alg_name']} ({ki['alg']})")
            if "bits" in ki:
                lines.append(f"  Bit Strength: {ki['bits']}")
            lines.append(f"  Created: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(ki['created']))}")
            lines.append(f"  Key ID: {ki['key_id'].hex().upper()}")
            lines.append(f"  Fingerprint: {ki['fingerprint'].hex().upper()}")
            if "s2k_usage" in ki:
                lines.append(f"  Encrypted Secret Material: {'No' if ki['s2k_usage'] == 0 else 'Yes'}")
        elif tag == 13:
            lines.append(f"  User ID: {body.decode('utf-8', 'replace')}")
        elif tag == 2:
            try:
                si = _pgp_parse_sig_packet(body)
                lines.append(f"  Version: v{si['version']}, SigType: 0x{si['sig_type']:02x}")
                lines.append(f"  PubKey Alg: {PGP_PUB_ALGOS.get(si['pub_alg'], si['pub_alg'])}, Hash Alg: {PGP_HASH_ALGOS.get(si['hash_alg'], si['hash_alg'])}")
                if si["issuer"]:
                    lines.append(f"  Issuer Key ID: {si['issuer'].hex().upper()}")
            except Exception as e:
                lines.append(f"  Signature parse info: {e}")
    return "\n".join(lines).strip()


@register("Generate PGP Key Pair")
def generate_pgp_key_pair(data, args):
    key_type, password, name, email = normalize_args("Generate PGP Key Pair", args)
    ctime = int(time.time())
    kt = str(key_type).upper()

    if kt.startswith("RSA-"):
        bits = int(kt.split("-")[1])
        prim_rsa = _rsa_generate(bits)
        sub_rsa = _rsa_generate(bits)
        prim_pub_body = struct.pack(">BI", 4, ctime) + bytes([1]) + _pgp_encode_mpi(prim_rsa["n"]) + _pgp_encode_mpi(prim_rsa["e"])
        prim_sec_plain = _pgp_encode_mpi(prim_rsa["d"]) + _pgp_encode_mpi(prim_rsa["p"]) + _pgp_encode_mpi(prim_rsa["q"]) + _pgp_encode_mpi(_egcd_inv(prim_rsa["p"], prim_rsa["q"]))
        sub_pub_body = struct.pack(">BI", 4, ctime) + bytes([1]) + _pgp_encode_mpi(sub_rsa["n"]) + _pgp_encode_mpi(sub_rsa["e"])
        sub_sec_plain = _pgp_encode_mpi(sub_rsa["d"]) + _pgp_encode_mpi(sub_rsa["p"]) + _pgp_encode_mpi(sub_rsa["q"]) + _pgp_encode_mpi(_egcd_inv(sub_rsa["p"], sub_rsa["q"]))
        prim_info = {"alg": 1, "n": prim_rsa["n"], "e": prim_rsa["e"], "d": prim_rsa["d"]}
    elif kt.startswith("ECC-"):
        bits = int(kt.split("-")[1])
        curve = _get_curve(f"P-{bits}")
        oid_b = encode_oid_str(curve["oid"])
        d1 = secrets.randbelow(curve["n"] - 1) + 1
        q1 = _ec_mul(curve, d1)
        d2 = secrets.randbelow(curve["n"] - 1) + 1
        q2 = _ec_mul(curve, d2)
        prim_pub_body = struct.pack(">BI", 4, ctime) + bytes([19, len(oid_b)]) + oid_b + _pgp_encode_mpi_bytes(_ec_encode_point(curve, q1))
        prim_sec_plain = _pgp_encode_mpi(d1)
        # ECDH subkey: KDF params [3, 1, SHA-256(8), AES-128(7)]
        kdf = bytes([3, 1, 8, 7])
        sub_pub_body = struct.pack(">BI", 4, ctime) + bytes([18, len(oid_b)]) + oid_b + _pgp_encode_mpi_bytes(_ec_encode_point(curve, q2)) + kdf
        sub_sec_plain = _pgp_encode_mpi(d2)
        prim_info = {"alg": 19, "curve": curve, "d": d1}
    else:
        raise ValueError(f"Unsupported PGP key type: {key_type}")

    fp, kid = _pgp_key_fp(prim_pub_body, 4)
    prim_info["pub_body"] = prim_pub_body
    prim_info["fingerprint"] = fp
    prim_info["key_id"] = kid

    def _protect_secret(plain_sec):
        if password:
            salt = secrets.token_bytes(8)
            cnt_byte = 0x60  # 65536 iterations
            sym_key = _pgp_s2k_iterated(password.encode("utf-8"), salt, cnt_byte, 8, 16)
            iv = secrets.token_bytes(16)
            payload = plain_sec + hashlib.sha1(plain_sec).digest()
            enc = _pgp_cfb(7, sym_key, iv, payload, encrypt=True, resync=False)
            return bytes([254, 7, 3, 8]) + salt + bytes([cnt_byte]) + iv + enc
        csum = sum(plain_sec) & 0xFFFF
        return bytes([0]) + plain_sec + struct.pack(">H", csum)

    prim_sec_body = prim_pub_body + _protect_secret(prim_sec_plain)
    sub_sec_body = sub_pub_body + _protect_secret(sub_sec_plain)

    uid_str = f"{name} <{email}>".strip() if (name and email) else (name or f"<{email}>" if email else "CyberChef User <user@example.com>")
    uid_bytes = uid_str.encode("utf-8")

    # Self-certification signature (0x13) over primary pub + User ID
    cert_data = b"\x99" + struct.pack(">H", len(prim_pub_body)) + prim_pub_body + b"\xb4" + struct.pack(">I", len(uid_bytes)) + uid_bytes
    cert_sig = _pgp_build_v4_sig(prim_info, 0x13, cert_data, 8, ctime, extra_hashed=[(27, b"\x03"), (11, b"\x07\x08\x09"), (21, b"\x08\x09\x0a"), (22, b"\x02\x01\x00")])

    # Subkey binding signature (0x18) over primary pub + subkey pub
    bind_data = b"\x99" + struct.pack(">H", len(prim_pub_body)) + prim_pub_body + b"\x99" + struct.pack(">H", len(sub_pub_body)) + sub_pub_body
    bind_sig = _pgp_build_v4_sig(prim_info, 0x18, bind_data, 8, ctime, extra_hashed=[(27, b"\x0c")])

    pub_packets = (
        _pgp_pack_packet(6, prim_pub_body)
        + _pgp_pack_packet(13, uid_bytes)
        + _pgp_pack_packet(2, cert_sig)
        + _pgp_pack_packet(14, sub_pub_body)
        + _pgp_pack_packet(2, bind_sig)
    )
    priv_packets = (
        _pgp_pack_packet(5, prim_sec_body)
        + _pgp_pack_packet(13, uid_bytes)
        + _pgp_pack_packet(2, cert_sig)
        + _pgp_pack_packet(7, sub_sec_body)
        + _pgp_pack_packet(2, bind_sig)
    )
    return _pgp_armor("PGP PUBLIC KEY BLOCK", pub_packets) + "\n\n" + _pgp_armor("PGP PRIVATE KEY BLOCK", priv_packets)


def _pick_encrypt_key(keys):
    # Prefer subkey (tag 14) with RSA or ECDH (18), fallback to primary RSA
    for k in keys:
        if k["packet_tag"] == 14 and k["alg"] in (1, 2, 18):
            return k
    for k in keys:
        if k["alg"] in (1, 2, 18):
            return k
    raise ValueError("No suitable PGP encryption key found")


def _pick_sign_key(keys):
    for k in keys:
        if k["packet_tag"] == 5 and k["alg"] in (1, 3, 19):
            return k
    for k in keys:
        if k["alg"] in (1, 3, 19):
            return k
    raise ValueError("No suitable PGP signing key found")


@register("PGP Encrypt")
def pgp_encrypt(data, args):
    pub_armored = normalize_args("PGP Encrypt", args)[0]
    keys = _pgp_load_keyring(pub_armored, is_secret=False)
    enc_key = _pick_encrypt_key(keys)
    lit = _pgp_pack_packet(11, _pgp_build_literal(to_bytes(data)))
    msg_pkts = _pgp_build_pkesk_and_seipd(enc_key, lit)
    return _pgp_armor("PGP MESSAGE", msg_pkts)


@register("PGP Decrypt")
def pgp_decrypt(data, args):
    priv_armored, passphrase = normalize_args("PGP Decrypt", args)
    keys = _pgp_load_keyring(priv_armored, is_secret=True, passphrase=passphrase)
    _, raw = _pgp_dearmor(data)
    inner = _pgp_decrypt_message(_pgp_parse_packets(raw), keys)
    for tag, body in inner:
        if tag == 11:
            _, _, _, content = _pgp_parse_literal(body)
            return bytes_to_str(content)
    raise ValueError("No literal data packet found in decrypted PGP message")


@register("PGP Sign")
def pgp_sign(data, args):
    priv_armored, passphrase = normalize_args("PGP Sign", args)
    keys = _pgp_load_keyring(priv_armored, is_secret=True, passphrase=passphrase)
    skey = _pick_sign_key(keys)
    text = data if isinstance(data, str) else bytes_to_str(data)
    # RFC 4880 §7 Clearsigned message (canonical CRLF line endings for text hash)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    canonical = "\r\n".join(ln.rstrip(" \t") for ln in lines).encode("utf-8")
    sig_body = _pgp_build_v4_sig(skey, 0x01, canonical, hash_alg=8)
    escaped_lines = [("- " + ln if ln.startswith("-") else ln) for ln in lines]
    sig_armor = _pgp_armor("PGP SIGNATURE", _pgp_pack_packet(2, sig_body))
    return (
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA256\n\n"
        + "\n".join(escaped_lines) + "\n"
        + sig_armor
    )


@register("PGP Verify")
def pgp_verify(data, args):
    pub_armored = normalize_args("PGP Verify", args)[0]
    keys = _pgp_load_keyring(pub_armored, is_secret=False)
    s = str(data)
    m = re.search(
        r"-----BEGIN PGP SIGNED MESSAGE-----\r?\n(?:[^\r\n]+:[^\r\n]+\r?\n)*\r?\n(.*?)\r?\n(-----BEGIN PGP SIGNATURE-----.*?-----END PGP SIGNATURE-----)",
        s,
        re.S,
    )
    if m:
        body_text = m.group(1)
        sig_armor = m.group(2)
        raw_lines = body_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        unescaped = [ln[2:] if ln.startswith("- ") else ln for ln in raw_lines]
        canonical = "\r\n".join(ln.rstrip(" \t") for ln in unescaped).encode("utf-8")
        _, sig_raw = _pgp_dearmor(sig_armor)
        pkts = _pgp_parse_packets(sig_raw)
        for tag, body in pkts:
            if tag == 2:
                si = _pgp_parse_sig_packet(body)
                if _pgp_verify_v4_sig(si, keys, canonical):
                    return "\n".join(unescaped)
        raise ValueError("PGP signature verification failed")

    # Fallback: signed PGP MESSAGE (OPS + Literal + Signature)
    _, raw = _pgp_dearmor(s)
    inner = _pgp_unpack_inner(raw)
    lit_content = None
    sig_info = None
    for tag, body in inner:
        if tag == 11:
            _, _, _, lit_content = _pgp_parse_literal(body)
        elif tag == 2:
            sig_info = _pgp_parse_sig_packet(body)
    if lit_content is not None and sig_info is not None:
        if _pgp_verify_v4_sig(sig_info, keys, lit_content):
            return bytes_to_str(lit_content)
    raise ValueError("PGP signature verification failed")


@register("PGP Encrypt and Sign")
def pgp_encrypt_and_sign(data, args):
    priv_armored, passphrase, pub_armored = normalize_args("PGP Encrypt and Sign", args)
    sign_keys = _pgp_load_keyring(priv_armored, is_secret=True, passphrase=passphrase)
    enc_keys = _pgp_load_keyring(pub_armored, is_secret=False)
    skey = _pick_sign_key(sign_keys)
    ekey = _pick_encrypt_key(enc_keys)

    msg_bytes = to_bytes(data)
    ops_body = bytes([3, 0x00, 8, skey["alg"]]) + skey["key_id"] + bytes([1])
    lit_body = _pgp_build_literal(msg_bytes, fmt=b"b")
    sig_body = _pgp_build_v4_sig(skey, 0x00, msg_bytes, hash_alg=8)
    inner_packets = _pgp_pack_packet(4, ops_body) + _pgp_pack_packet(11, lit_body) + _pgp_pack_packet(2, sig_body)
    msg_pkts = _pgp_build_pkesk_and_seipd(ekey, inner_packets)
    return _pgp_armor("PGP MESSAGE", msg_pkts)


@register("PGP Decrypt and Verify")
def pgp_decrypt_and_verify(data, args):
    pub_armored, priv_armored, passphrase = normalize_args("PGP Decrypt and Verify", args)
    verify_keys = _pgp_load_keyring(pub_armored, is_secret=False)
    dec_keys = _pgp_load_keyring(priv_armored, is_secret=True, passphrase=passphrase)
    _, raw = _pgp_dearmor(data)
    inner = _pgp_decrypt_message(_pgp_parse_packets(raw), dec_keys)

    lit_content = None
    sig_info = None
    for tag, body in inner:
        if tag == 11:
            _, _, _, lit_content = _pgp_parse_literal(body)
        elif tag == 2:
            sig_info = _pgp_parse_sig_packet(body)
    if lit_content is None:
        raise ValueError("No literal data found in decrypted PGP message")
    if sig_info is None:
        raise ValueError("No signature found in decrypted PGP message")
    if not _pgp_verify_v4_sig(sig_info, verify_keys, lit_content):
        raise ValueError("PGP signature verification failed")
    return bytes_to_str(lit_content)
